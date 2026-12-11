"""Attack Surface & Web/Vuln scanners: fingerprint, headers, paths, ports, subs, tools."""
from __future__ import annotations

import concurrent.futures as cf
import random
import re
import string
import urllib.parse
from typing import Any

from .. import config, data, net, platform_ops, store, theme, ui
from . import pipeline


def _base(url: str) -> str:
    return net.to_url(url).rstrip("/")


def _host(url: str) -> str:
    return urllib.parse.urlsplit(_base(url)).hostname or ""


# --------------------------------------------------------------------------- fingerprint
def fingerprint(url: str) -> dict:
    base = _base(url)
    theme.section(f"Fingerprint: {base}")
    try:
        config.add_history("fingerprint", base)
    except Exception:
        pass
    r = net.get(base, retries=1, timeout=15)
    if r.error and not r.status:
        theme.err(f"baglanti yok: {r.error}")
        return {"url": base, "error": r.error}
    blob = "\n".join(f"{k}: {v}" for k, v in r.header_list).lower() + "\n" + r.body_lower
    tech = []
    for name, where, pattern in data.TECH_SIGNATURES:
        target = "\n".join(f"{k}: {v}" for k, v in r.header_list).lower() if where == "header" else r.body_lower
        if re.search(pattern, target, re.I | re.M):
            tech.append(name)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text, re.I)
    waf = [name for name, pattern in data.WAF_HINTS if re.search(pattern, blob, re.I)]
    cookies = [v.split(";")[0] for k, v in r.header_list if k.lower() == "set-cookie"]

    theme.kv(
        [
            ("url", r.final),
            ("status", r.status),
            ("server", r.header("server") or "-"),
            ("powered-by", r.header("x-powered-by") or "-"),
            ("title", net.title_of(r.text) or "-"),
            ("boyut", net.human_bytes(r.size)),
            ("sure", f"{r.elapsed * 1000:.0f}ms"),
            ("cdn/waf", ", ".join(waf) or "-"),
            ("tech", ", ".join(tech) or "-"),
            ("cookie", (cookies[0][:60] if cookies else "-")),
        ]
    )
    if gen:
        theme.info(f"generator: {gen.group(1)}")
    report = {
        "url": base,
        "status": r.status,
        "final": r.final,
        "server": r.header("server"),
        "powered_by": r.header("x-powered-by"),
        "title": net.title_of(r.text),
        "tech": tech,
        "waf": waf,
        "cookies": cookies,
        "headers": {k: v for k, v in r.header_list},
    }
    store.save_report("fingerprint", f"fp:{_host(base)}", report)
    return report


def security_headers(url: str) -> dict:
    base = _base(url)
    r = net.get(base, retries=1, timeout=15)
    theme.section(f"Security headers: {base}")
    if r.error and not r.status:
        theme.err(r.error)
        return {"error": r.error}
    rows = []
    score = 0
    for name, sev, why in data.SECURITY_HEADERS:
        val = r.header(name)
        if val:
            rows.append((theme.severity("pass"), name, val[:70], why))
            score += 1
        else:
            rows.append((theme.severity("fail"), name, theme.c("yok", "red"), why))
    t = theme.Table("", "Header", "Deger", "Neden", aligns="llll")
    for row in rows:
        t.row(*row)
    t.print()
    theme.note(f"skor: {score}/{len(data.SECURITY_HEADERS)}")

    theme.section("Cookie bayraklari")
    ck = [v for k, v in r.header_list if k.lower() == "set-cookie"]
    if not ck:
        theme.note("cookie yok")
    else:
        ct = theme.Table("Cookie", "Secure", "HttpOnly", "SameSite", aligns="llll")
        for c in ck:
            low = c.lower()
            ct.row(
                c.split("=")[0][:28],
                "var" if "secure" in low else theme.c("yok", "red"),
                "var" if "httponly" in low else theme.c("yok", "red"),
                "var" if "samesite" in low else theme.c("yok", "yellow"),
            )
        ct.print()
    rep = {"url": base, "score": score, "total": len(data.SECURITY_HEADERS), "missing": [n for n, _, _ in data.SECURITY_HEADERS if not r.header(n)], "cookies": ck}
    store.save_report("headers", f"headers:{_host(base)}", rep)
    return rep


def tls_info(url: str) -> dict:
    parts = urllib.parse.urlsplit(net.to_url(url))
    host = parts.hostname or ""
    scheme = (parts.scheme or "https").lower()
    theme.section(f"TLS: {host}")
    info: dict[str, Any]
    if scheme != "https":
        port = parts.port
        if port is None:
            theme.warn("hedef http; TLS taramasi atlandi (https URL veya acik port belirtin)")
            info = {"host": host, "skipped": True, "error": "http hedefi icin TLS atlandi"}
            store.save_report("tls", f"tls:{host}", info)
            return info
        info = net.tls_report(host, port)
    else:
        info = net.tls_report(host, parts.port or 443)
    if "error" in info:
        theme.err(str(info["error"]))
        return info
    theme.kv(
        [
            ("tls", info.get("tls_version", "?")),
            ("cipher", info.get("cipher", "?")),
            ("subject", info.get("subject", "?")),
            ("issuer", f"{info.get('issuer', '?')} ({info.get('issuer_cn', '')})"),
            ("gecerlilik", f"{info.get('not_before', '')} -> {info.get('not_after', '')}"),
            ("kalan gun", info.get("days_left", "?")),
            ("sans", str(len(info.get("sans", [])))),
            ("sha256", info.get("sha256", "")[:47] + "..."),
        ]
    )
    if info.get("days_left") is not None and info["days_left"] < 14:
        theme.warn("sertifika yakinda bitiyor")
    if info.get("sans"):
        st = theme.Table("SAN", aligns="l", limit=20)
        for s in info["sans"]:
            st.row(s)
        st.print()
    store.save_report("tls", f"tls:{host}", info)
    return info


def http_methods(url: str) -> dict:
    base = _base(url)
    theme.section(f"HTTP methods: {base}")
    allowed = []
    r = net.request("OPTIONS", base, retries=0, timeout=10)
    allow = r.header("allow") or r.header("access-control-allow-methods")
    if r.ok:
        theme.kv([("OPTIONS", r.status), ("allow", allow or "-")])
    else:
        theme.warn(f"OPTIONS -> {r.status or r.error}")
    if not allow:
        fallback = net.get(base, retries=0, timeout=10)
        allow = fallback.header("allow") or fallback.header("access-control-allow-methods")
        if allow:
            theme.note("Allow basligi normal yanittan alindi")
    if allow:
        allowed = [a.strip().upper() for a in allow.split(",") if a.strip()]
        if not r.ok:
            theme.note(f"Allow basligi yine de bildirildi: {', '.join(allowed)}")
    dangerous = [m for m in allowed if m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
    if dangerous:
        theme.warn("riskli metotlar acik: " + ", ".join(dangerous))
    rep = {"url": base, "allow": allowed, "dangerous": dangerous}
    store.save_report("methods", f"methods:{_host(base)}", rep)
    return rep


# --------------------------------------------------------------------------- paths
def _soft_baseline(base: str) -> tuple[int, int, str]:
    rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    r = net.get(f"{base}/argus_{rnd}", allow_redirects=False, retries=0, timeout=10)
    return r.status, r.size, net.title_of(r.text)


def exposed_paths(url: str, threads: int | None = None) -> list[dict]:
    base = _base(url)
    threads = threads or int(store.SETTINGS.get("threads", 24))
    theme.section(f"Exposed paths: {base}")
    b_status, b_size, b_title = _soft_baseline(base)
    if b_status == 0:
        theme.err("hedefe ulasilamadi (baseline status 0); tarama yapilmadi")
        return []
    theme.note(f"soft-404 baseline: {b_status} / {b_size}B / {b_title[:30] or '-'}")

    def probe(item):
        path, sev, note = item
        r = net.get(base + path, allow_redirects=False, retries=0, timeout=10)
        title = net.title_of(r.text)
        size = r.size
        soft = b_status == r.status and abs(size - b_size) <= max(60, b_size * 0.2) and title == b_title
        return {"path": path, "severity": sev, "note": note, "status": r.status, "size": size, "title": title, "location": r.header("location"), "soft": soft, "ms": int(r.elapsed * 1000)}

    results = []
    with cf.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(probe, item) for item in data.EXPOSED_PATHS]
        for fut in cf.as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                theme.warn(f"probe hatasi: {exc}")
    hits = [r for r in results if r["status"] in (200, 201, 401, 403, 500) and not r["soft"]]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    hits.sort(key=lambda r: (order.get(r["severity"], 9), r["path"]))
    if hits:
        t = theme.Table("Sev", "Yol", "HTTP", "Boyut", "Baslik", aligns="lllrl")
        for r in hits:
            t.row(theme.severity(r["severity"]), r["path"], r["status"], r["size"], (r["title"] or r["location"] or "")[:40])
        t.print()
        theme.ok(f"{len(hits)} bulgu")
    else:
        theme.note("kayda deger yol bulunamadi")
    store.save_report("paths", f"paths:{_host(base)}", {"url": base, "hits": hits, "scanned": len(results)})
    return hits


def dir_brute(url: str, wordlist: str | None = None, threads: int | None = None, ext: str = "") -> list[dict]:
    base = _base(url)
    threads = threads or int(store.SETTINGS.get("threads", 24))
    theme.section(f"Directory brute: {base}")
    words = _load_words(wordlist, data.COMMON_DIRS)
    theme.note(f"{len(words)} kelime" + (f" + .{ext}" if ext else ""))
    b_status, b_size, b_title = _soft_baseline(base)

    def probe(word):
        path = "/" + word.strip("/")
        if ext:
            path += "." + ext.lstrip(".")
        r = net.get(base + path, allow_redirects=False, retries=0, timeout=8)
        title = net.title_of(r.text)
        soft = b_status == r.status and abs(r.size - b_size) <= max(60, b_size * 0.2) and title == b_title
        return {"path": path, "status": r.status, "size": r.size, "title": title, "location": r.header("location"), "soft": soft}

    out = []
    done = 0
    with cf.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(probe, w) for w in words]
        for fut in cf.as_completed(futures):
            done += 1
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                theme.warn(f"path probe hatasi: {exc}")
                continue
            if res["status"] in (200, 201, 204, 301, 302, 307, 401, 403) and not res["soft"]:
                out.append(res)
            if done % 40 == 0:
                theme.progress(done, len(futures), "path")
    out.sort(key=lambda r: r["path"])
    if out:
        t = theme.Table("Yol", "HTTP", "Boyut", "Baslik/Location", aligns="llrl")
        for r in out:
            t.row(r["path"], r["status"], r["size"], (r["title"] or r["location"] or "")[:50])
        t.print()
    else:
        theme.note("sonuc yok")
    store.save_report("dirbrute", f"dirs:{_host(base)}", {"url": base, "found": out})
    return out


def _load_words(path: str | None, fallback: list[str]) -> list[str]:
    if path:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except Exception as exc:  # noqa: BLE001
            theme.warn(f"wordlist okunamadi: {exc}")
    return list(fallback)


# --------------------------------------------------------------------------- ports
def port_scan(host: str, ports: list[tuple[int, str]] | None = None, threads: int = 64, banners: bool = True) -> list[dict]:
    host = _host(host) or host
    ports = ports or data.TOP_PORTS
    theme.section(f"Port scan: {host} ({len(ports)} port)")

    def probe(item):
        port, name = item
        if not net.port_open(host, port, 1.0):
            return None
        banner = net.grab_banner(host, port) if banners else ""
        return {"port": port, "service": name, "banner": banner}

    found = []
    with cf.ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
        futures = [pool.submit(probe, item) for item in ports]
        for fut in cf.as_completed(futures):
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                theme.warn(f"port probe hatasi: {exc}")
                continue
            if res:
                found.append(res)
    found.sort(key=lambda r: r["port"])
    if found:
        t = theme.Table("Port", "Servis", "Banner", aligns="lll")
        for r in found:
            t.row(r["port"], r["service"], r["banner"][:60])
        t.print()
        theme.ok(f"{len(found)} acik port")
    else:
        theme.note("acik port yok / filtreli")
    store.save_report("ports", f"ports:{host}", {"host": host, "open": found, "scanned": len(ports)})
    return found


# --------------------------------------------------------------------------- subdomains
def subdomains(domain: str, use_crtsh: bool = True, brute: bool = True, threads: int = 32) -> list[str]:
    domain = domain.strip().lower()
    theme.section(f"Subdomain enum: {domain}")
    found: dict[str, str] = {}
    if use_crtsh:
        names = net.crtsh(domain)
        for n in names:
            found.setdefault(n, "crt.sh")
        theme.note(f"crt.sh: {len(names)} isim")
    wildcard = ""
    if brute:
        rnd = "".join(random.choices(string.ascii_lowercase, k=10))
        wc = net.doh(f"{rnd}.{domain}", "A")
        if wc:
            wildcard = ", ".join(wc)
            theme.warn(f"wildcard DNS aktif ({wildcard}) - brute sonuclari dogrulanmali")

        def probe(sub):
            fqdn = f"{sub}.{domain}"
            ips = net.doh(fqdn, "A")
            if ips and (not wildcard or set(ips) != set(wildcard.split(", "))):
                return fqdn, ips
            return None

        done = 0
        with cf.ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            futures = [pool.submit(probe, s) for s in data.SUBDOMAINS]
            for fut in cf.as_completed(futures):
                done += 1
                try:
                    res = fut.result()
                except Exception as exc:  # noqa: BLE001
                    theme.warn(f"dns probe hatasi: {exc}")
                    continue
                if res:
                    found.setdefault(res[0], ",".join(res[1]))
                if done % 40 == 0:
                    theme.progress(done, len(futures), "dns")
        theme.note(f"brute: {len(data.SUBDOMAINS)} kelime")
    if found:
        t = theme.Table("Subdomain", "Kaynak/IP", aligns="ll", limit=300)
        for name, src in sorted(found.items()):
            t.row(name, src)
        t.print()
        theme.ok(f"{len(found)} benzersiz subdomain")
    else:
        theme.note("bulunamadi")
    store.save_report("subdomains", f"subs:{domain}", {"domain": domain, "subdomains": found, "wildcard": wildcard})
    return sorted(found)


# --------------------------------------------------------------------------- misc checks
def cors_check(url: str) -> dict:
    base = _base(url)
    theme.section(f"CORS: {base}")
    origin = "https://argus.invalid"
    r = net.get(base, headers={"Origin": origin}, retries=0)
    if r.error and not r.status:
        theme.err(f"CORS kontrolu yapilamadi: {r.error}")
        rep = {"url": base, "error": r.error}
        store.save_report("cors", f"cors:{_host(base)}", rep)
        return rep
    acao = r.header("access-control-allow-origin")
    acac = r.header("access-control-allow-credentials")
    theme.kv([("allow-origin", acao or "-"), ("allow-credentials", acac or "-")])
    if acao == origin and acac.lower() == "true":
        theme.err("ciddi: origin yansitiliyor + credentials true")
    elif acao == "*" and acac.lower() == "true":
        theme.err("riskli: wildcard + credentials")
    elif acao == origin or acao == "*":
        theme.warn("CORS acik, credentials yok")
    else:
        theme.ok("yansitma yok")
    rep = {"url": base, "allow_origin": acao, "allow_credentials": acac}
    store.save_report("cors", f"cors:{_host(base)}", rep)
    return rep


def redirect_check(url: str) -> dict:
    base = _base(url)
    theme.section(f"Open redirect: {base}")
    params = ["next", "url", "redirect", "redirect_uri", "return", "returnUrl", "continue", "dest", "target", "r", "u", "callback"]
    payload = "https://argus.invalid/redir"
    hits = []
    errors = []
    for p in params:
        target = f"{base}/?{p}={urllib.parse.quote(payload, safe='')}"
        r = net.get(target, allow_redirects=False, retries=0, timeout=8)
        if r.error and not r.status:
            errors.append(r.error)
            continue
        loc = r.header("location")
        if loc and urllib.parse.urlsplit(loc).hostname == "argus.invalid":
            hits.append({"param": p, "status": r.status, "location": loc})
    if errors and not hits and len(errors) == len(params):
        theme.err(f"open redirect kontrolu yapilamadi: {errors[0]}")
        rep = {"url": base, "error": errors[0]}
        store.save_report("redirect", f"redirect:{_host(base)}", rep)
        return rep
    if hits:
        t = theme.Table("Parametre", "HTTP", "Location", aligns="lll")
        for h in hits:
            t.row(h["param"], h["status"], h["location"])
        t.print()
        theme.err("open redirect olabilir")
    else:
        theme.ok("yansitma bulunamadi")
    store.save_report("redirect", f"redirect:{_host(base)}", {"url": base, "hits": hits})
    return {"url": base, "hits": hits}


def waf_check(url: str) -> dict:
    base = _base(url)
    theme.section(f"WAF tespiti: {base}")
    clean = net.get(base, retries=0, timeout=10)
    if clean.error and not clean.status:
        theme.err(f"WAF kontrolu yapilamadi: {clean.error}")
        rep: dict[str, Any] = {"url": base, "error": clean.error}
        store.save_report("waf", f"waf:{_host(base)}", rep)
        return rep
    probe = net.get(f"{base}/?argus=%3Cscript%3Ealert(1)%3C/script%3E", retries=0, timeout=10)
    blob = "\n".join(f"{k}: {v}" for k, v in clean.header_list).lower()
    hits = [name for name, pattern in data.WAF_HINTS if re.search(pattern, blob, re.I)]
    if probe.error and not probe.status:
        theme.warn(f"probe istegi basarisiz ({probe.error}); WAF degerlendirmesi sinirli")
        rep = {"url": base, "error": probe.error, "signatures": hits, "clean_status": clean.status, "probe_status": probe.status}
        store.save_report("waf", f"waf:{_host(base)}", rep)
        return rep
    blocked = probe.status in (403, 406, 429, 501) or "access denied" in probe.body_lower or "blocked" in probe.body_lower
    theme.kv([("temiz istek", clean.status), ("probe istek", probe.status), ("imza", ", ".join(hits) or "-"), ("blok", "evet" if blocked else "hayir")])
    if hits or blocked:
        theme.warn("WAF/CDN olasi; tarama hizini dusur ve proxy kullan")
    else:
        theme.ok("belirgin WAF izi yok")
    rep = {"url": base, "signatures": hits, "blocked": blocked, "clean_status": clean.status, "probe_status": probe.status}
    store.save_report("waf", f"waf:{_host(base)}", rep)
    return rep


# --------------------------------------------------------------------------- full
def full_scan(url: str, deep: bool = True) -> dict:
    base = _base(url)
    theme.info(f"full scan: {base}")
    report: dict[str, Any] = {"url": base}
    report["fingerprint"] = fingerprint(base)
    report["headers"] = security_headers(base)
    report["tls"] = tls_info(base)
    report["waf"] = waf_check(base)
    report["methods"] = http_methods(base)
    report["cors"] = cors_check(base)
    report["redirect"] = redirect_check(base)
    if deep:
        report["paths"] = exposed_paths(base)
        report["subdomains"] = subdomains(_host(base))
    jpath, mpath = store.save_report("fullscan", f"scan:{_host(base)}", report, _scan_md(report))
    theme.section("Ozet")
    theme.kv(
        [
            ("server", report["fingerprint"].get("server", "-")),
            ("tech", ", ".join(report["fingerprint"].get("tech", []))[:60] or "-"),
            ("waf", ", ".join(report["waf"].get("signatures", [])) or "-"),
            ("eksik header", len(report["headers"].get("missing", []))),
            ("path bulgu", len(report.get("paths", []))),
            ("subdomain", len(report.get("subdomains", []))),
            ("rapor", str(jpath)),
        ]
    )
    return report


def _scan_md(rep: dict) -> str:
    fp = rep.get("fingerprint", {})
    lines = [
        f"Hedef: `{rep.get('url')}`",
        "",
        f"- server: {fp.get('server')}",
        f"- tech: {', '.join(fp.get('tech', []))}",
        f"- waf: {', '.join(rep.get('waf', {}).get('signatures', []))}",
        f"- eksik guvenlik header: {len(rep.get('headers', {}).get('missing', []))}",
        "",
    ]
    paths = rep.get("paths", [])
    if paths:
        lines += ["| Sev | Yol | HTTP | Boyut |", "|---|---|---|---|"]
        for p in paths:
            lines.append(f"| {p['severity']} | `{p['path']}` | {p['status']} | {p['size']} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- external tools
EXTERNAL = {
    "nuclei": lambda u, h, d, w: ["nuclei", "-u", u, "-silent", "-severity", "low,medium,high,critical", "-rl", "40"],
    "httpx": lambda u, h, d, w: ["httpx", "-u", u, "-title", "-tech-detect", "-status-code", "-silent"],
    "katana": lambda u, h, d, w: ["katana", "-u", u, "-silent", "-d", "2", "-rl", "40"],
    "naabu": lambda u, h, d, w: ["naabu", "-host", h, "-top-ports", "100", "-silent"],
    "subfinder": lambda u, h, d, w: ["subfinder", "-d", d, "-silent"],
    "dalfox": lambda u, h, d, w: ["dalfox", "url", u, "--silence"],
    "nikto": lambda u, h, d, w: ["nikto", "-h", u, "-nointeractive"],
    "sqlmap": lambda u, h, d, w: ["sqlmap", "-u", u, "--batch", "--smart", "--level", "1", "--risk", "1"],
    "wpscan": lambda u, h, d, w: ["wpscan", "--url", u, "--no-banner", "--random-user-agent", "--disable-tls-checks"],
    "whatweb": lambda u, h, d, w: ["whatweb", u],
    "gobuster": lambda u, h, d, w: ["gobuster", "dir", "-u", u, "-w", w, "-q"],
    "ffuf": lambda u, h, d, w: ["ffuf", "-u", u + "/FUZZ", "-w", w, "-mc", "200,204,301,302,403", "-s"],
    "amass": lambda u, h, d, w: ["amass", "enum", "-d", d, "-silent"],
    "theHarvester": lambda u, h, d, w: ["theHarvester", "-d", d, "-b", "duckduckgo"],
}


def find_wordlist() -> str:
    candidates = [
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
        "/usr/share/wfuzz/wordlist/general/common.txt",
    ]
    for c in candidates:
        try:
            if __import__("pathlib").Path(c).exists():
                return c
        except Exception:
            pass
    fallback = store.HOME / "wordlists" / "common.txt"
    fallback.parent.mkdir(parents=True, exist_ok=True)
    if not fallback.exists():
        fallback.write_text("\n".join(data.COMMON_DIRS), encoding="utf-8")
    return str(fallback)


def _tool_path(name: str) -> str | None:
    exe = platform_ops.BACKEND.which(name)
    if not exe and name == "nikto":
        exe = platform_ops.BACKEND.which("nikto.pl")
    if not exe and name == "theHarvester":
        exe = platform_ops.BACKEND.which("theHarvester.py")
    return exe


def run_tool(name: str, url: str) -> None:
    base = _base(url)
    host = _host(base)
    domain = host
    if name not in EXTERNAL:
        theme.err(f"bilinmeyen arac: {name}")
        return
    exe = _tool_path(name)
    if not exe:
        theme.err(f"{name} kurulu degil")
        theme.info("kurulum: " + platform_ops.install_hint(name))
        return
    args = EXTERNAL[name](base, host, domain, find_wordlist())
    if name in ("nikto", "theHarvester"):
        args[0] = exe
    theme.section(f"{name}: {' '.join(args[:4])} ...")
    lines = [0]

    def on_line(line: str) -> None:
        if not line.strip():
            return
        lines[0] += 1
        if lines[0] <= 400:
            print("  " + theme.c(line[:150], "grey"))

    rc = platform_ops.BACKEND.stream(args, on_line)
    theme.note(f"cikis kodu {rc}, {lines[0]} satir")


def tools_menu(url: str | None = None) -> None:
    while True:
        ui.header("External tools")
        t = theme.Table("Arac", "Durum", "Kurulum", aligns="lll")
        for name in EXTERNAL:
            path = _tool_path(name)
            t.row(name, theme.c("var", "green") if path else theme.c("yok", "red"), "" if path else platform_ops.install_hint(name))
        t.print()
        if not url:
            url = ui.ask("hedef url")
        name = ui.ask("arac adi (bos = geri)", allow_empty=True)
        if not name:
            return
        run_tool(name.strip(), url)
        url = None
        ui.pause()


# --------------------------------------------------------------------------- menu
def menu() -> None:
    while True:
        ui.header("Attack Surface & Web/Vuln")
        m = ui.Menu(
            "Attack Surface & Web/Vuln Scanners",
            [
                ("1", "Fingerprint", "server/tech/waf/cookie"),
                ("2", "Security headers audit", "9 header + cookie bayragi"),
                ("3", "TLS raporu", "sertifika/SAN/suresi"),
                ("4", "Exposed paths", f"{len(data.EXPOSED_PATHS)} hassas yol"),
                ("5", "Directory brute", f"{len(data.COMMON_DIRS)} kelime veya wordlist"),
                ("6", "Port scan", f"{len(data.TOP_PORTS)} port + banner"),
                ("7", "Subdomain enum", "crt.sh + dns brute"),
                ("8", "CORS / open redirect", "iki hizli kontrol"),
                ("9", "Full scan", "1-4-8 + subs"),
                ("10", "External tools", "nuclei/sqlmap/nikto..."),
                ("11", "Wayback + JS endpoint taramasi", "arsiv URL + parametre + secret"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                fingerprint(ui.ask("url"))
            elif choice == "2":
                security_headers(ui.ask("url"))
            elif choice == "3":
                tls_info(ui.ask("url"))
            elif choice == "4":
                exposed_paths(ui.ask("url"))
            elif choice == "5":
                url = ui.ask("url")
                wl = ui.ask("wordlist yolu (bos = dahili)", allow_empty=True)
                ext = ui.ask("eklenti (php/bak, bos = yok)", allow_empty=True)
                dir_brute(url, wl or None, ext=ext)
            elif choice == "6":
                port_scan(ui.ask("host veya url"))
            elif choice == "7":
                subdomains(ui.ask("domain"))
            elif choice == "8":
                u = ui.ask("url")
                cors_check(u)
                redirect_check(u)
            elif choice == "9":
                full_scan(ui.ask("url"))
            elif choice == "10":
                tools_menu()
            elif choice == "11":
                dom = ui.ask("domain")
                res = pipeline.run_pipeline(dom)
                theme.section("Pipeline sonucu")
                theme.kv([
                    ("workspace", res.get("workspace", "-")),
                    ("subdomain", len(res.get("subdomains", []))),
                    ("alive", len(res.get("alive", []))),
                    ("wayback URL", len(res.get("wayback_urls", []))),
                    ("XSS aday", len(res.get("params", {}).get("xss", []))),
                    ("SQLi aday", len(res.get("params", {}).get("sqli", []))),
                    ("SSRF aday", len(res.get("params", {}).get("ssrf", []))),
                ])
            ui.pause()
        except ui.Quit:
            return
