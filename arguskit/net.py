"""Network layer: HTTP with proxy rotation, DNS over HTTPS, TLS, whois, geo."""
from __future__ import annotations

import gzip
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Callable

from . import data, store

STATE = {
    "timeout": float(store.SETTINGS.get("timeout", 12.0)),
    "verify_tls": bool(store.SETTINGS.get("verify_tls", False)),
    "delay": float(store.SETTINGS.get("delay", 0.08)),
    "retries": 2,
    "max_body": int(store.SETTINGS.get("max_body", 140000)),
    "proxy_enabled": bool(store.SETTINGS.get("use_proxy", False)),
}
_state_lock = threading.RLock()


def snapshot_state() -> dict:
    """Return a copy of the mutable runtime state (for tests/embedders)."""
    with _state_lock:
        return dict(STATE)


def reset_caches() -> None:
    """Clear DNS, rate-limit, opener and stat caches (tests and long runs)."""
    with _state_lock:
        _dns_cache.clear()
        _last_hit.clear()
    with _lock:
        for key in STATS:
            STATS[key] = 0
    for attr in ("openers", "jar"):
        if hasattr(_cookie_local, attr):
            delattr(_cookie_local, attr)


def restore_state(snapshot: dict) -> None:
    with _state_lock:
        STATE.clear()
        STATE.update(snapshot)


def dry_run() -> bool:
    return bool(store.SETTINGS.get("dry_run"))


def sync_state() -> None:
    """Re-read store.SETTINGS into STATE. Never raises."""
    with _state_lock:
        try:
            STATE["timeout"] = float(store.SETTINGS.get("timeout", STATE["timeout"]))
        except (TypeError, ValueError):
            pass
        try:
            STATE["delay"] = float(store.SETTINGS.get("delay", STATE["delay"]))
        except (TypeError, ValueError):
            pass
        try:
            STATE["verify_tls"] = bool(store.SETTINGS.get("verify_tls", STATE["verify_tls"]))
        except Exception:  # noqa: BLE001
            pass
        try:
            STATE["max_body"] = int(store.SETTINGS.get("max_body", STATE["max_body"]))
        except (TypeError, ValueError):
            pass
        try:
            STATE["proxy_enabled"] = bool(store.SETTINGS.get("use_proxy", STATE["proxy_enabled"]))
        except Exception:  # noqa: BLE001
            pass

STATS = {"requests": 0, "ok": 0, "fail": 0, "bytes": 0}
_lock = threading.Lock()
_last_hit: dict[str, float] = {}
_cookie_local = threading.local()
_proxy_provider: "Callable[[], str | None] | None" = None
_dns_cache: dict[tuple[str, str], tuple[float, list[str]]] = {}
_DNS_TTL = 300.0
_CACHE_MAX = 4096


def _cookie_jar() -> http.cookiejar.CookieJar:
    """Per-thread cookie jar: CookieJar itself is not thread-safe."""
    jar = getattr(_cookie_local, "jar", None)
    if jar is None:
        jar = http.cookiejar.CookieJar()
        _cookie_local.jar = jar
    return jar


def _build_cached_opener(key: tuple, handlers: list):
    """Reuse urllib openers per thread; building one per request is wasteful."""
    cache = getattr(_cookie_local, "openers", None)
    if cache is None:
        cache = {}
        _cookie_local.openers = cache
    opener = cache.get(key)
    if opener is None:
        opener = urllib.request.build_opener(*handlers)
        if len(cache) > 16:
            cache.clear()
        cache[key] = opener
    return opener

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]


@dataclass
class Resp:
    url: str
    status: int = 0
    headers: dict = field(default_factory=dict)
    header_list: list = field(default_factory=list)
    text: str = ""
    final: str = ""
    error: str = ""
    elapsed: float = 0.0
    size: int = 0

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def json(self):
        try:
            return json.loads(self.text)
        except Exception:
            return None

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.final or self.url).hostname or ""

    @property
    def body_lower(self) -> str:
        return self.text.lower()


def set_proxy_provider(fn) -> None:
    """Register a callable returning a proxy URL string or None."""
    global _proxy_provider
    _proxy_provider = fn


def proxy_enabled() -> bool:
    return bool(STATE["proxy_enabled"] and _proxy_provider is not None)


def current_proxy() -> str | None:
    provider = _proxy_provider
    if STATE["proxy_enabled"] and provider is not None:
        try:
            p = provider()
            if p:
                return str(p)
        except Exception:  # noqa: BLE001
            return None
    return None


def rand_ua() -> str:
    return random.choice(USER_AGENTS)


def stats() -> dict:
    """Snapshot of request counters for reports and the end-of-run summary."""
    with _lock:
        snap: dict[str, object] = {}
        snap.update(STATS)
        snap["human_bytes"] = human_bytes(STATS["bytes"])
    return snap


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


# --------------------------------------------------------------------------- socks
def _proxy_parts(proxy: str) -> tuple[str, str, int, str, str]:
    raw = proxy if "://" in proxy else "socks5://" + proxy
    parts = urllib.parse.urlsplit(raw)
    scheme = (parts.scheme or "socks5").lower()
    host = parts.hostname or ""
    port = parts.port or (1080 if scheme.startswith("socks") else 8080)
    user = urllib.parse.unquote(parts.username or "")
    password = urllib.parse.unquote(parts.password or "")
    return scheme, host, int(port), user, password


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise OSError("socks proxy closed the connection")
        buf += chunk
    return buf


def _socks5_connect(proxy: str, host: str, port: int, timeout: float) -> socket.socket:
    _scheme, phost, pport, user, password = _proxy_parts(proxy)
    sock = socket.create_connection((phost, pport), timeout=timeout)
    try:
        sock.settimeout(timeout)
        methods = b"\x00\x02" if user else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise OSError("socks5: no acceptable authentication method")
        if method == 0x02:
            u = (user or "").encode("utf-8")[:255]
            p = (password or "").encode("utf-8")[:255]
            sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            _ver, status = _recv_exact(sock, 2)
            if status != 0:
                raise OSError("socks5: authentication failed")
        try:
            ip = ipaddress.ip_address(host)
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            hb = host.encode("idna")
            addr = b"\x03" + bytes([len(hb)]) + hb
        sock.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != 5 or rep != 0:
            raise OSError(f"socks5: connect failed (code {rep})")
        if atyp == 1:
            _recv_exact(sock, 4)
        elif atyp == 4:
            _recv_exact(sock, 16)
        elif atyp == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _socks4_connect(proxy: str, host: str, port: int, timeout: float) -> socket.socket:
    _scheme, phost, pport, user, _password = _proxy_parts(proxy)
    sock = socket.create_connection((phost, pport), timeout=timeout)
    try:
        sock.settimeout(timeout)
        try:
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                raise ValueError
            addr, extra = ip.packed, b""
        except ValueError:
            addr, extra = b"\x00\x00\x00\x01", host.encode("idna") + b"\x00"
        sock.sendall(
            b"\x04\x01" + struct.pack("!H", port) + addr + user.encode("utf-8") + b"\x00" + extra
        )
        response = _recv_exact(sock, 8)
        if response[1] != 0x5A:
            raise OSError(f"socks4: connect failed (code {response[1]})")
        return sock
    except Exception:
        sock.close()
        raise


def _socks_connect(proxy: str, host: str, port: int, timeout: float) -> socket.socket:
    scheme = _proxy_parts(proxy)[0]
    if scheme.startswith("socks4"):
        return _socks4_connect(proxy, host, port, timeout)
    return _socks5_connect(proxy, host, port, timeout)


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, proxy: str, **kwargs):
        self._socks_proxy = proxy
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = _socks_connect(self._socks_proxy, self.host, self.port, self.timeout or 10.0)


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, proxy: str, **kwargs):
        self._socks_proxy = proxy
        self._proxy_context = kwargs.get("context") or ssl.create_default_context()
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        raw = _socks_connect(self._socks_proxy, self.host, self.port, self.timeout or 10.0)
        self.sock = self._proxy_context.wrap_socket(raw, server_hostname=self.host)


class _SocksHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, proxy: str):
        super().__init__()
        self.proxy = proxy

    def http_open(self, req):
        return self.do_open(lambda host, **kw: _SocksHTTPConnection(host, proxy=self.proxy, **kw), req)


class _SocksHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, proxy: str, context: ssl.SSLContext | None = None):
        super().__init__(context=context)
        self.proxy = proxy

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _SocksHTTPSConnection(host, proxy=self.proxy, **kw),
            req,
            context=getattr(self, "_context", None),
        )


def wait(host: str | None = None) -> None:
    d = STATE["delay"]
    if d <= 0:
        return
    if not host:
        time.sleep(d)
        return
    with _lock:
        now = time.time()
        last = _last_hit.get(host)
        nxt = now if last is None else max(now, last + d)
        _last_hit[host] = nxt
        if len(_last_hit) > _CACHE_MAX:
            for stale in sorted(_last_hit, key=lambda k: _last_hit[k])[: _CACHE_MAX // 8]:
                _last_hit.pop(stale, None)
    delta = nxt - time.time()
    if delta > 0:
        time.sleep(min(delta, 2.0))


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    with _state_lock:
        verify = bool(STATE["verify_tls"])
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _decode_body(raw: bytes, hdrs: dict) -> str:
    enc = hdrs.get("content-encoding", "").lower()
    try:
        if "gzip" in enc:
            raw = gzip.decompress(raw)
        elif "deflate" in enc:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        pass
    charset = "utf-8"
    m = re.search(r"charset=([\w\-]+)", hdrs.get("content-type", ""), re.I)
    if m:
        charset = m.group(1)
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _retry_delay(value: str, fallback: float) -> float:
    try:
        secs = float(value)
    except (TypeError, ValueError):
        secs = fallback
    return max(0.0, min(secs, 30.0))


def request(
    method: str,
    url: str,
    headers: dict | None = None,
    data=None,
    timeout: float | None = None,
    retries: int | None = None,
    allow_redirects: bool = True,
    max_body: int | None = None,
    proxy: str | None = None,
) -> Resp:
    method = method.upper()
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        return Resp(url=url, error=f"desteklenmeyen sema: {scheme or 'yok'}")
    if dry_run():
        return Resp(url=url, error="dry-run: agi istegi atlandi")
    if proxy is None and STATE["proxy_enabled"] and current_proxy() is None:
        return Resp(url=url, error="proxy aktif ama kullanilabilir proxy yok")
    timeout = float(STATE["timeout"]) if timeout is None else float(timeout)
    retries = int(STATE["retries"]) if retries is None else int(retries)
    max_body = int(STATE["max_body"]) if max_body is None else int(max_body)
    hdrs = {"User-Agent": rand_ua(), "Accept": "*/*", "Accept-Language": "en-US,en;q=0.8"}
    hdrs.update(headers or {})
    body = None
    if data is not None:
        if isinstance(data, dict):
            body = urllib.parse.urlencode(data).encode()
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif isinstance(data, str):
            body = data.encode()
        else:
            body = data
    if method == "GET" and body:
        url = url + ("&" if "?" in url else "?") + body.decode()
        body = None

    host = urllib.parse.urlsplit(url).hostname or ""
    last = Resp(url=url)
    for attempt in range(max(1, retries + 1)):
        wait(host)
        selected = proxy if proxy is not None else current_proxy()
        ctx = _ssl_context()
        handlers: list = [urllib.request.HTTPCookieProcessor(_cookie_jar())]
        if selected:
            pscheme = urllib.parse.urlsplit(selected if "://" in selected else "socks5://" + selected).scheme.lower()
            if pscheme.startswith("socks"):
                handlers.extend(
                    [
                        _SocksHTTPHandler(selected),
                        _SocksHTTPSHandler(selected, context=ctx),
                        urllib.request.ProxyHandler({}),
                    ]
                )
            else:
                handlers.append(urllib.request.ProxyHandler({"http": selected, "https": selected}))
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
        else:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if not allow_redirects:
            handlers.append(_NoRedirect())
        opener = _build_cached_opener(
            (selected or "", allow_redirects, bool(STATE["verify_tls"])), handlers
        )
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        t0 = time.time()
        try:
            try:
                r = opener.open(req, timeout=timeout)
                status = r.status
                hl = list(r.headers.items())
                raw = r.read(max_body)
                final = r.geturl()
                r.close()
            except urllib.error.HTTPError as exc:
                status = exc.code
                hl = list(exc.headers.items()) if exc.headers else []
                raw = exc.read(max_body) if exc.fp else b""
                final = exc.geturl() if hasattr(exc, "geturl") else url
            hmap: dict[str, str] = {}
            for k, v in hl:
                key = k.lower()
                hmap[key] = (hmap[key] + "\n" + v) if key in hmap else v
            resp = Resp(
                url=url,
                status=status,
                headers=hmap,
                header_list=hl,
                text=_decode_body(raw, hmap),
                final=final or url,
                elapsed=time.time() - t0,
                size=len(raw),
            )
            if status in (429, 503) and attempt < retries:
                time.sleep(_retry_delay(hmap.get("retry-after", ""), 1.0 * (attempt + 1)))
                continue
            with _lock:
                STATS["requests"] += 1
                STATS["ok" if resp.ok else "fail"] += 1
                STATS["bytes"] += len(raw)
            return resp
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            socket.timeout,
            TimeoutError,
            ConnectionError,
            ssl.SSLError,
            OSError,
            ValueError,
        ) as exc:
            reason = getattr(exc, "reason", exc)
            last = Resp(url=url, error=store.redact(f"{type(exc).__name__}: {reason}"), elapsed=time.time() - t0)
            with _lock:
                STATS["requests"] += 1
                STATS["fail"] += 1
            if attempt < retries:
                time.sleep(min(0.4 * (attempt + 1), 2.0) * (0.5 + random.random()))
                continue
            return last
    return last


def get(url: str, **kw) -> Resp:
    return request("GET", url, **kw)


def head(url: str, **kw) -> Resp:
    kw.setdefault("allow_redirects", True)
    return request("HEAD", url, **kw)


def post(url: str, data=None, **kw) -> Resp:
    return request("POST", url, data=data, **kw)


# --------------------------------------------------------------------------- dns
_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def doh(name: str, rtype: str = "A", timeout: float = 8.0) -> list[str]:
    key = (name.lower(), rtype)
    cached = _dns_cache.get(key)
    if cached and time.time() - cached[0] < _DNS_TTL:
        return list(cached[1])
    if dry_run():
        return []
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={rtype}"
    r = get(url, headers={"accept": "application/dns-json"}, retries=1, timeout=timeout)
    out: list[str] = []
    if r.ok:
        data = r.json() or {}
        want = _DNS_TYPES.get(rtype)
        for ans in data.get("Answer") or []:
            if want is None or ans.get("type") == want or rtype == "ANY":
                val = str(ans.get("data", "")).strip().strip('"')
                if val and val not in out:
                    out.append(val)
    _dns_cache[key] = (time.time(), out)
    if len(_dns_cache) > _CACHE_MAX:
        for stale in sorted(_dns_cache, key=lambda k: _dns_cache[k][0])[: _CACHE_MAX // 8]:
            _dns_cache.pop(stale, None)
    return list(out)


def dns_all(domain: str) -> dict[str, list[str]]:
    out = {}
    for t in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA"):
        out[t] = doh(domain, t)
    return out


def resolve(host: str) -> list[str]:
    ips = doh(host, "A")
    if not ips:
        try:
            return sorted({ip for ip in socket.gethostbyname_ex(host)[2]})
        except Exception:
            return []
    return ips


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# --------------------------------------------------------------------------- tls
def _name_fields(rdns) -> dict[str, str]:
    """Flatten ``((('commonName', 'x'),),)`` into ``{'commonName': 'x'}``."""
    out: dict[str, str] = {}
    for rdn in rdns or ():
        for item in rdn:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                out[str(item[0])] = str(item[1])
    return out


def tls_report(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    info = {"host": host, "port": port}
    if dry_run():
        info["error"] = "dry-run"
        return info
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                info["tls_version"] = s.version()
                cipher = s.cipher()
                info["cipher"] = cipher[0] if cipher else ""
                der = s.getpeercert(binary_form=True)
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
        return info
    if not der:
        info["error"] = "sertifika alinamadi"
        return info
    info["sha256"] = ":".join(f"{b:02x}" for b in hashlib.sha256(der).digest())
    path = None
    try:
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        cert = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]  # noqa: SLF001
    except Exception:
        cert = {}
    finally:
        if path:
            try:
                os.unlink(path)
            except Exception:
                pass
    if cert:
        subj = _name_fields(cert.get("subject", ()))
        iss = _name_fields(cert.get("issuer", ()))
        info["subject"] = subj.get("commonName", "")
        info["org"] = subj.get("organizationName", "")
        info["issuer"] = iss.get("organizationName") or iss.get("commonName", "")
        info["issuer_cn"] = iss.get("commonName", "")
        info["not_before"] = cert.get("notBefore", "")
        info["not_after"] = cert.get("notAfter", "")
        info["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        info["serial"] = cert.get("serialNumber", "")
        try:
            exp = ssl.cert_time_to_seconds(str(info["not_after"]))
            info["days_left"] = int((exp - time.time()) // 86400)
        except Exception:
            pass
        info["self_signed"] = bool(info.get("subject") and info.get("subject") == info.get("issuer_cn"))
    return info


# --------------------------------------------------------------------------- sockets
def port_open(host: str, port: int, timeout: float = 1.2) -> bool:
    if dry_run():
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def grab_banner(host: str, port: int, timeout: float = 1.5, size: int = 512) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8080, 8000, 8888):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host.encode())
            elif port == 443:
                return "tls"
            data = s.recv(size)
            return "".join(chr(b) if 32 <= b < 127 else "." for b in data).strip()[:160]
    except Exception:
        return ""


# --------------------------------------------------------------------------- whois
def _whois_raw(server: str, query: str, timeout: float = 10.0) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall(query.encode() + b"\r\n")
            chunks = []
            total = 0
            while total < 300000:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
    except Exception as exc:
        return f"__error__ {type(exc).__name__}: {exc}"
    return b"".join(chunks).decode("utf-8", "replace")


def whois(target: str, timeout: float = 10.0) -> str:
    if dry_run():
        return "__dry-run__"
    first = _whois_raw("whois.iana.org", target, timeout)
    if first.startswith("__error__"):
        return first
    refer = None
    for pattern in (r"(?im)^refer:\s*(\S+)", r"(?im)^whois:\s*(\S+)", r"(?im)^ReferralServer:\s*whois://(\S+)"):
        m = re.search(pattern, first)
        if m:
            refer = m.group(1).strip()
            break
    if refer and refer != "whois.iana.org":
        second = _whois_raw(refer, target, timeout)
        if not second.startswith("__error__") and second.strip():
            return second
    return first


# --------------------------------------------------------------------------- intel api
def geo(ip: str, timeout: float = 8.0) -> dict:
    fields = "status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    r = get(f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields={fields}", retries=1, timeout=timeout)
    data = r.json() or {}
    return data if data.get("status") == "success" else {"error": data.get("message") or r.error or "geo lookup failed"}


def public_ip(timeout: float = 6.0) -> str:
    for url in ("https://api.ipify.org?format=json", "https://ifconfig.me/ip", "https://icanhazip.com"):
        r = get(url, retries=0, timeout=timeout)
        if r.ok and r.text.strip():
            if url.endswith("json"):
                j = r.json() or {}
                if j.get("ip"):
                    return j["ip"]
            else:
                cand = r.text.strip().splitlines()[0]
                if re.fullmatch(r"[0-9a-fA-F:.]+", cand):
                    return cand
    return ""


def crtsh(domain: str, timeout: float = 40.0) -> list[str]:
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    r = get(url, timeout=timeout, retries=1)
    names: set[str] = set()
    if not r.ok:
        return []
    try:
        d = domain.strip().lower().strip(".")
        for row in r.json() or []:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                ok = name == d or name.endswith("." + d)
                if ok and " " not in name:
                    names.add(name)
    except Exception:
        pass
    return sorted(names)


# --------------------------------------------------------------------------- helpers
def to_url(target: str) -> str:
    t = target.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", t):
        t = "https://" + t
    return t


def host_of(url: str) -> str:
    return urllib.parse.urlsplit(to_url(url)).hostname or ""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    v = value.strip().lower().strip(".")
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", v):
        return False
    # Require a known TLD so "john.doe" or "file.txt" are not treated as domains.
    return v.rsplit(".", 1)[-1] in data.KNOWN_TLDS


def is_email(value: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}", value.strip()))


def is_phone(value: str) -> bool:
    digits = re.sub(r"[^\d+]", "", value)
    return len(re.sub(r"\D", "", digits)) >= 7 and digits.strip("+").isdigit()


def target_type(value: str) -> str:
    v = value.strip()
    if is_email(v):
        return "email"
    if is_ip(v):
        return "ip"
    if re.match(r"^\+?\d[\d\s\-()]{6,}$", v):
        return "phone"
    cand = v.lower().strip(".")
    if not is_domain(cand):
        cand = host_of(v).lower().strip(".")
    if re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+", cand):
        tld = cand.rsplit(".", 1)[-1]
        if cand.count(".") >= 2 or tld in data.KNOWN_TLDS:
            return "domain"
    if re.match(r"^[\w.\-]{1,64}$", v):
        return "username"
    return "unknown"


def title_of(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120]


def links_of(html: str, base: str) -> list[str]:
    out = []
    for m in re.finditer(r"""(?:href|src)=["']([^"'#]+)["']""", html, re.I):
        u = urllib.parse.urljoin(base, m.group(1))
        if u.startswith("http") and u not in out:
            out.append(u)
    return out


def human_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024.0
    return f"{size:.1f}TB"


sync_state()
