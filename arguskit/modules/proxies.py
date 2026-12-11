"""Proxy Manager: pool, health checks, rotation policy, public sources."""
from __future__ import annotations

import concurrent.futures as cf
import json
import random
import re
import threading
import time
import urllib.parse
from pathlib import Path

from .. import data, net, store, theme, ui

TEST_URL = "https://api.ipify.org?format=json"
_PROTOCOLS = ("http", "https", "socks4", "socks5", "socks")
_BASE_ITEM = {"proto": "http", "http": True, "ok": None, "ms": 0, "fails": 0, "last_ok": 0, "source": "?"}


def pool_file() -> Path:
    return store.HOME / "proxies.json"


def _mask_credentials(url: str) -> str:
    return re.sub(r"(://)[^/@]+@", r"\1***@", url)


def normalize(raw: str) -> tuple[str, str, bool]:
    """Return (url, proto, http_capable)."""
    t = raw.strip()
    if not t or t.startswith("#"):
        return "", "", False
    proto = "http"
    if "://" in t:
        proto, _, t = t.partition("://")
        proto = proto.lower()
    if proto not in _PROTOCOLS:
        proto = "http"
    if not t:
        return "", "", False
    try:
        parts = urllib.parse.urlsplit(f"{proto}://{t}")
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "", "", False
    if not host or port is None or not (1 <= port <= 65535):
        return "", "", False
    url = f"{proto}://{parts.netloc}"
    return url, proto, proto in ("http", "https")


class Pool:
    def __init__(self) -> None:
        self.items: list[dict] = []
        self._rr = 0
        self._rr_lock = threading.Lock()
        self.load()

    # -- persistence -------------------------------------------------------
    def load(self) -> None:
        path = pool_file()
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = []
                for i in raw:
                    if not isinstance(i, dict) or not i.get("url"):
                        continue
                    item = {**_BASE_ITEM, **i}
                    if "http" not in i:
                        item["http"] = str(item.get("proto", "http")).lower() in ("http", "https")
                    items.append(item)
                self.items = items
            except Exception:
                self.items = []

    def save(self) -> None:
        store.ensure_dirs()
        path = pool_file()
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(self.items, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        store.secure_file(path)

    # -- mutations ---------------------------------------------------------
    def add(self, lines, source: str = "manual") -> int:
        added = 0
        seen = {i["url"] for i in self.items}
        for line in lines:
            url, proto, http_ok = normalize(line)
            if not url or url in seen:
                continue
            self.items.append(
                {
                    "url": url,
                    "proto": proto,
                    "http": http_ok,
                    "ok": None,
                    "ms": 0,
                    "fails": 0,
                    "last_ok": 0,
                    "source": source,
                }
            )
            seen.add(url)
            added += 1
        if added:
            self.save()
        return added

    def remove(self, index: int) -> bool:
        if 0 <= index < len(self.items):
            self.items.pop(index)
            self.save()
            return True
        return False

    def clear_dead(self) -> int:
        before = len(self.items)
        self.items = [i for i in self.items if i.get("ok") is not False]
        self.save()
        return before - len(self.items)

    def alive(self) -> list[dict]:
        return [i for i in self.items if i.get("ok") is True]

    def http_alive(self) -> list[dict]:
        return [i for i in self.alive() if i.get("http")]

    # -- picking -----------------------------------------------------------
    def pick(self) -> str | None:
        pool = self.alive()
        if not pool:
            return None
        policy = store.SETTINGS.get("proxy_policy", "round-robin")
        if policy == "fastest":
            return min(pool, key=lambda i: i.get("ms") or 9999)["url"]
        if policy == "random":
            return random.choice(pool)["url"]
        with self._rr_lock:
            self._rr = (self._rr + 1) % len(pool)
            idx = self._rr
        return pool[idx]["url"]

    # -- testing -----------------------------------------------------------
    def test(self, item: dict, timeout: float = 8.0) -> dict:
        t0 = time.time()
        try:
            r = net.get(TEST_URL, retries=0, timeout=timeout, proxy=item.get("url", ""))
            body = r.text.encode("utf-8", "replace") if r.text else b""
            ok = r.ok and b"ip" in body
            item["ok"] = bool(ok)
            item["ms"] = int((time.time() - t0) * 1000)
            item["last_ok"] = int(time.time()) if ok else item.get("last_ok", 0)
            item.pop("note", None)
            if not ok:
                item["fails"] = item.get("fails", 0) + 1
                item["note"] = (r.error or f"http {r.status}")[:60]
        except Exception as exc:  # noqa: BLE001
            item["ok"] = False
            item["ms"] = int((time.time() - t0) * 1000)
            item["fails"] = item.get("fails", 0) + 1
            item["note"] = str(exc)[:40]
        return item

    def test_all(self, threads: int = 50) -> None:
        targets = self.items
        if not targets:
            theme.warn("havuz bos")
            return
        theme.info(f"{len(targets)} proxy test ediliyor (thread {threads})")
        done = 0
        with cf.ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            futures = [pool.submit(self.test, item) for item in targets]
            for _ in cf.as_completed(futures):
                done += 1
                theme.progress(done, len(futures), "proxy")
        self.save()

    def test_one(self, index: int) -> None:
        if 0 <= index < len(self.items):
            item = self.test(self.items[index])
            self.save()
            theme.kv([("proxy", item.get("url", "")), ("durum", "calisiyor" if item.get("ok") else ("socks/atlandi" if item.get("ok") is None else "olu")), ("ms", item.get("ms", 0))])

    # -- sources -----------------------------------------------------------
    def fetch(self, names: list[str] | None = None, limit_per_source: int = 400) -> int:
        sources = data.PROXY_SOURCES
        if names:
            wanted = {n.lower() for n in names}
            sources = [s for s in sources if s[0].lower() in wanted]
        total = 0
        for name, url, proto in sources:
            theme.info(f"kaynak: {name}")
            r = net.get(url, retries=1, timeout=20)
            if not r.ok:
                theme.warn(f"{name}: http {r.status or r.error}")
                continue
            lines = [ln.strip() for ln in r.text.splitlines() if ln.strip()]
            scheme = "http" if proto == "mixed" else proto
            lines = [ln if "://" in ln else f"{scheme}://{ln}" for ln in lines]
            total += self.add(lines[:limit_per_source], source=name)
            theme.note(f"{len(lines)} satir, {min(len(lines), limit_per_source)} alindi")
        self.save()
        return total

    # -- reporting ---------------------------------------------------------
    def stats(self) -> dict:
        ok = sum(1 for i in self.items if i.get("ok") is True)
        dead = sum(1 for i in self.items if i.get("ok") is False)
        return {"total": len(self.items), "alive": ok, "dead": dead, "untested": len(self.items) - ok - dead}

    def table(self, limit: int = 60) -> theme.Table:
        t = theme.Table("#", "Proxy", "Proto", "Durum", "ms", "Fails", "Kaynak", aligns="llllrrl")
        for idx, item in enumerate(self.items[:limit]):
            state = theme.c("ok", "green") if item.get("ok") else (theme.c("olu", "red") if item.get("ok") is False else theme.c("?", "grey"))
            shown = _mask_credentials(item.get("url", "")).replace("http://", "").replace("https://", "")
            t.row(idx, shown, item.get("proto", "?"), state, item.get("ms", 0), item.get("fails", 0), item.get("source", "?")[:14])
        if len(self.items) > limit:
            t.row("...", f"{len(self.items) - limit} tane daha", "", "", "", "", "")
        return t

    def export(self, fmt: str = "txt") -> Path:
        store.ensure_dirs()
        stamp = time.strftime("%Y%m%d_%H%M%S")
        if fmt.lower() == "json":
            out = store.REPORTS / f"proxies_{stamp}.json"
            out.write_text(json.dumps(self.items, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            out = store.REPORTS / f"proxies_{stamp}.txt"
            out.write_text("\n".join(i.get("url", "") for i in self.alive()), encoding="utf-8")
        store.secure_file(out)
        return out


POOL = Pool()


def activate(enabled: bool) -> None:
    store.SETTINGS["use_proxy"] = bool(enabled)
    store.SETTINGS.save()
    net.STATE["proxy_enabled"] = bool(enabled)
    net.set_proxy_provider(POOL.pick)
    if enabled and not POOL.alive():
        theme.warn("havuzda test edilmis proxy yok; 'tumunu test et' calistir")
    theme.ok("proxy kullanimi: " + ("ACIK" if enabled else "kapali"))


def init_from_settings() -> None:
    net.set_proxy_provider(POOL.pick)
    net.STATE["proxy_enabled"] = bool(store.SETTINGS.get("use_proxy", False))


# --------------------------------------------------------------------------- cli
def cli(action: str, value: str = "", extra: str = "") -> None:
    if action == "list":
        s = POOL.stats()
        theme.kv(s)
        POOL.table().print()
    elif action == "add":
        n = POOL.add(value.splitlines() if "\n" in value else [value], source="cli")
        theme.ok(f"{n} proxy eklendi")
    elif action == "file":
        path = Path(value)
        if not path.is_file():
            theme.err("dosya yok")
            return
        n = POOL.add(path.read_text(encoding="utf-8", errors="replace").splitlines(), source=path.name)
        theme.ok(f"{n} proxy eklendi")
    elif action == "fetch":
        n = POOL.fetch(limit_per_source=int(extra) if extra.isdigit() else 300)
        theme.ok(f"{n} yeni proxy")
    elif action == "test":
        if value.isdigit():
            POOL.test_one(int(value))
        else:
            POOL.test_all()
        s = POOL.stats()
        theme.kv(s)
    elif action == "use":
        activate(True)
    elif action == "off":
        activate(False)
    elif action == "clear":
        n = POOL.clear_dead()
        theme.ok(f"{n} olu proxy silindi")
    else:
        theme.err("bilinmeyen komut (list/add/file/fetch/test/use/off/clear)")


# --------------------------------------------------------------------------- menu
def menu() -> None:
    while True:
        ui.header("Proxy Manager")
        s = POOL.stats()
        theme.kv({"toplam": s["total"], "calisan": s["alive"], "olu": s["dead"], "test edilmemis": s["untested"], "kullanim": "ACIK" if store.SETTINGS.get("use_proxy") else "kapali", "politika": store.SETTINGS.get("proxy_policy")})
        print()
        POOL.table(limit=15).print()
        m = ui.Menu(
            "Proxy Manager",
            [
                ("1", "Tum listeyi goster", f"{s['total']} kayit"),
                ("2", "Tek proxy test et", "index ile"),
                ("3", "Tumunu test et", "paralel health check"),
                ("4", "Proxy ekle", "tek satir / dosya"),
                ("5", "Kaynaklardan cek", "9 public liste"),
                ("6", "Proxy sil", "index ile"),
                ("7", "Kullanimi ac/kapat", "http istekleri icin"),
                ("8", "Politika", "round-robin/random/fastest"),
                ("9", "Olu olanlari temizle", ""),
                ("10", "Disa aktar", "json/txt"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                POOL.table(limit=500).print()
            elif choice == "2":
                POOL.test_one(ui.ask_int("index", 0, 0, max(0, len(POOL.items) - 1)))
            elif choice == "3":
                POOL.test_all(ui.ask_int("thread", 50, 2, 200))
                theme.kv(POOL.stats())
            elif choice == "4":
                kind = ui.choose("kaynak", [("one", "tek satir"), ("many", "cok satir"), ("file", "dosya")])
                if kind == "one":
                    n = POOL.add([ui.ask("proxy (ip:port veya socks5://ip:port)")], source="manual")
                    theme.ok(f"{n} eklendi")
                elif kind == "many":
                    theme.note("her satira bir proxy, bitirmek icin bos satir")
                    lines = []
                    while True:
                        ln = ui.ask("proxy", allow_empty=True)
                        if not ln:
                            break
                        lines.append(ln)
                    n = POOL.add(lines, source="manual")
                    theme.ok(f"{n} eklendi")
                else:
                    cli("file", ui.ask("dosya yolu"))
            elif choice == "5":
                names = ui.ask("kaynak adi (bos = hepsi)", allow_empty=True)
                n = POOL.fetch([names] if names else None, ui.ask_int("kaynak basina limit", 300, 20, 2000))
                theme.ok(f"{n} yeni proxy eklendi")
            elif choice == "6":
                idx = ui.ask_int("index", 0, 0, max(0, len(POOL.items) - 1))
                theme.ok("silindi" if POOL.remove(idx) else "silinemedi")
            elif choice == "7":
                activate(not bool(store.SETTINGS.get("use_proxy")))
            elif choice == "8":
                policy = ui.choose("politika", [("round-robin", "sirayla"), ("random", "rastgele"), ("fastest", "en hizli")])
                store.SETTINGS["proxy_policy"] = policy
                store.SETTINGS.save()
                theme.ok(f"politika: {policy}")
            elif choice == "9":
                theme.ok(f"{POOL.clear_dead()} kayit silindi")
            elif choice == "10":
                fmt = ui.choose("format", [("txt", "txt (sadece calisan URL)"), ("json", "json (tum havuz)")])
                out = POOL.export(fmt)
                theme.ok(f"{out}")
            ui.pause()
        except ui.Quit:
            return
