"""Account Checker Suite: username / email existence engines."""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import re
import subprocess
import threading
import urllib.parse

from .. import config, data, net, platform_ops, store, theme, ui

_print_lock = threading.Lock()


def _as_tuple(value, default) -> tuple:
    try:
        if value is None:
            return tuple(default)
        if isinstance(value, (list, tuple, set)):
            return tuple(value)
        return (value,)
    except Exception:  # noqa: BLE001
        return tuple(default)


def _history(module: str, target: str) -> None:
    try:
        config.add_history(module, target)
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- sites
def load_sites() -> list[dict]:
    sites = list(data.SITES)
    custom = store.HOME / "sites.json"
    if custom.exists():
        try:
            extra = json.loads(custom.read_text(encoding="utf-8"))
            for item in extra if isinstance(extra, list) else []:
                if not isinstance(item, dict):
                    store.log(f"sites.json: gecersiz kayit atlandi: {item!r}"[:200])
                    continue
                url = item.get("url")
                if not isinstance(url, str) or not url.strip() or "{u}" not in url:
                    store.log(f"sites.json: '{item.get('name', '?')}' gecersiz url, atlandi")
                    continue
                try:
                    sites.append(
                        {
                            "name": item.get("name", "custom"),
                            "url": url,
                            "absent": _as_tuple(item.get("absent"), [404]),
                            "exists": _as_tuple(item.get("exists"), [200]),
                            "marker": item.get("marker"),
                            "anti": item.get("anti"),
                            "note": item.get("note", "custom"),
                            "reliable": bool(item.get("reliable", True)),
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    store.log(f"sites.json: kayit eklenemedi ({item!r}): {exc}"[:250])
        except Exception as exc:  # noqa: BLE001
            store.log(f"sites.json okunamadi: {exc}")
    return sites


def add_site(name: str, url: str, absent=(404,), marker: str | None = None) -> None:
    if not isinstance(url, str) or "{u}" not in url:
        raise ValueError("url sablonu '{u}' icermeli (ornek: https://site.com/{u})")
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("url http:// veya https:// ile baslamali")
    store.ensure_dirs()
    path = store.HOME / "sites.json"
    items = []
    if path.exists():
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            items = []
    if not isinstance(items, list):
        items = []
    items.append({"name": name, "url": url, "absent": list(absent), "marker": marker})
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    store.secure_file(path)


# --------------------------------------------------------------------------- engine
def judge(site: dict, resp: net.Resp) -> tuple[str, str]:
    """Return (state, detail) with state in present/absent/blocked/unknown/error."""
    if resp.error:
        return "error", resp.error[:60]
    body = resp.body_lower
    final = (resp.final or "").lower()
    if resp.status in site["absent"]:
        return "absent", f"http {resp.status}"
    if site["anti"] and site["anti"].lower() in body:
        return "absent", "soft-404 isareti"
    if resp.status in (401, 403):
        return "blocked", f"http {resp.status}"
    if any(x in final for x in ("/login", "signin", "auth", "captcha", "challenge")):
        return "blocked", "login/captcha yonlendirmesi"
    if resp.status in site["exists"]:
        if site["marker"] and site["marker"].lower() not in body:
            return "unknown", "beklenen isaret yok"
        if not site["reliable"]:
            return "possible", site["note"] or "dogrulanmali"
        return "present", f"http {resp.status}"
    return "unknown", f"http {resp.status}"


def check_site(site: dict, username: str) -> dict:
    url = site["url"].replace("{u}", urllib.parse.quote(username, safe=""))
    resp = net.get(url, allow_redirects=True)
    state, detail = judge(site, resp)
    return {
        "site": site["name"],
        "url": url,
        "state": state,
        "detail": detail,
        "status": resp.status,
        "ms": int(resp.elapsed * 1000),
        "final": resp.final,
        "engine": "builtin",
    }


# --------------------------------------------------------------------------- external engines
def _which(name: str) -> str | None:
    return platform_ops.BACKEND.which(name)


def run_sherlock(username: str, timeout: int = 180) -> list[dict]:
    sherlock_path = _which("sherlock")
    if not sherlock_path:
        return []
    cmd = [sherlock_path, username, "--print-found", "--no-color", "--timeout", "20"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        store.log(f"sherlock error for {username}: {exc}")
        return []
    rc = getattr(proc, "returncode", 0)
    if rc not in (0, None):
        err = str(getattr(proc, "stderr", "") or "").strip()
        store.log(f"sherlock exit {rc} for {username}: {err[:400]}")
    out: list[dict] = []
    pattern = re.compile(r"^\[\+\]\s+(.+?):\s+(https?://\S+)")
    for line in (proc.stdout or "").splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        name, url = m.group(1).strip(), m.group(2).strip()
        out.append(
            {
                "site": name,
                "url": url,
                "state": "present",
                "detail": "sherlock",
                "status": 200,
                "ms": 0,
                "final": url,
                "engine": "sherlock",
            }
        )
    return out


def run_holehe(email: str, timeout: int = 120) -> list[dict]:
    holehe_path = _which("holehe")
    if not holehe_path:
        return []
    cmd = [holehe_path, email, "--no-color", "--only-used"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        store.log(f"holehe error for {email}: {exc}")
        return []
    rc = getattr(proc, "returncode", 0)
    if rc not in (0, None):
        err = str(getattr(proc, "stderr", "") or "").strip()
        store.log(f"holehe exit {rc} for {email}: {err[:400]}")
    out: list[dict] = []
    pattern = re.compile(r"^\[\+\]\s+(\S+)")
    for line in (proc.stdout or "").splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        name = m.group(1).strip()
        out.append(
            {
                "site": name,
                "url": f"https://{name}",
                "state": "present",
                "detail": "holehe",
                "status": 200,
                "ms": 0,
                "final": "",
                "engine": "holehe",
            }
        )
    return out


_STATE_STYLE = {
    "present": ("[+]", "green", "present"),
    "possible": ("[?]", "yellow", "possible"),
    "absent": ("[-]", "grey", "absent"),
    "blocked": ("[!]", "orange", "blocked"),
    "unknown": ("[?]", "grey", "unknown"),
    "error": ("[x]", "red", "error"),
}


def scan(username: str, threads: int | None = None, names: list[str] | None = None, quiet_absent: bool = True, use_sherlock: bool = False) -> dict:
    _history("username", username)
    wanted = {n.lower() for n in names} if names else None
    sherlock_results: list[dict] = []
    if use_sherlock and _which("sherlock"):
        theme.note("sherlock bulundu, 2500+ site taranacak")
        sherlock_results = run_sherlock(username)

    sites = load_sites()
    if wanted:
        sites = [s for s in sites if s["name"].lower() in wanted]
    threads = threads or int(store.SETTINGS.get("threads", 24))
    results = []
    counts = {"present": 0, "possible": 0, "absent": 0, "blocked": 0, "unknown": 0, "error": 0}

    print()
    theme.info(f"hedef: {theme.c(username, 'bold', 'white')}  |  site: {len(sites)}  |  thread: {threads}")
    print(theme.c("  " + "-" * 78, "grey"))

    with cf.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = {pool.submit(check_site, s, username): s for s in sites}
        for fut in cf.as_completed(futures):
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                site = futures[fut]
                res = {"site": site["name"], "url": site["url"], "state": "error", "detail": str(exc)[:60], "status": 0, "ms": 0, "final": "", "engine": "builtin"}
            results.append(res)
            counts[res["state"]] = counts.get(res["state"], 0) + 1
            if quiet_absent and res["state"] == "absent":
                continue
            tag, col, _ = _STATE_STYLE.get(res["state"], ("[?]", "grey", "?"))
            with _print_lock:
                print(
                    "  "
                    + theme.c(tag, col, "bold")
                    + " "
                    + theme.c(f"{res['site']:<22.22}", "white")
                    + theme.c(f"{res['state']:<9}", col)
                    + theme.c(f"{res['status']:<4}", "grey")
                    + theme.c(f"{res['ms']:>5}ms  ", "grey")
                    + theme.c(res["detail"][:40], "grey")
                )

    builtin_count = len(results)
    seen_sites = {r["site"].lower() for r in results}
    sherlock_count = 0
    for sr in sherlock_results:
        if wanted and sr["site"].lower() not in wanted:
            continue
        if sr["site"].lower() not in seen_sites:
            seen_sites.add(sr["site"].lower())
            results.append(sr)
            counts[sr["state"]] = counts.get(sr["state"], 0) + 1
            sherlock_count += 1

    found = [r for r in results if r["state"] in ("present", "possible")]
    found.sort(key=lambda r: (r["state"] != "present", r["site"]))
    print()
    theme.section("Sonuc")
    t = theme.Table("Site", "Durum", "HTTP", "URL", aligns="llll")
    for r in found:
        t.row(theme.c(r["site"], "white"), _STATE_STYLE.get(r["state"], ("[?]", "grey", "?"))[2], r["status"], r["url"])
    if found:
        t.print()
    else:
        theme.warn("Kayit bulunamadi.")
    counts_line = "  ".join(f"{k}={v}" for k, v in counts.items() if v)
    theme.note(counts_line)
    report = {
        "target": username,
        "type": "username",
        "counts": counts,
        "engines": {"builtin": builtin_count, "sherlock": sherlock_count, "holehe": 0},
        "found": found,
        "results": sorted(results, key=lambda r: r["site"]),
    }
    jpath, mpath = store.save_report("username", f"username:{username}", report, _username_md(username, found, counts))
    theme.ok(f"rapor: {jpath}")
    store.log(f"username scan {username} -> {len(found)} hits")
    return report


def _username_md(username: str, found: list[dict], counts: dict) -> str:
    lines = [f"Hedef: `{username}`", "", "| Site | Durum | URL |", "|---|---|---|"]
    for r in found:
        lines.append(f"| {r['site']} | {r['state']} | {r['url']} |")
    lines += ["", "Sayim: " + ", ".join(f"{k}={v}" for k, v in counts.items() if v)]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- email
def gravatar_check(email: str) -> dict:
    digest = hashlib.md5(email.strip().lower().encode(), usedforsecurity=False).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    r = net.get(url, allow_redirects=False)
    return {"md5": digest, "url": f"https://gravatar.com/{digest}", "exists": r.status == 200, "status": r.status}


def hibp_check(email: str) -> dict:
    key = store.SETTINGS.key("hibp")
    if not key:
        return {"skipped": True, "reason": "HIBP anahtari yok"}
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}?truncateResponse=false"
    r = net.get(url, headers={"hibp-api-key": key, "User-Agent": "ARGUS-OSINT"}, retries=1)
    if r.status == 404:
        return {"breaches": [], "count": 0}
    if not r.ok:
        return {"error": f"http {r.status} {r.text[:80]}"}
    items = r.json() or []
    return {
        "breaches": [{"name": b.get("Name"), "date": b.get("BreachDate"), "pwned": b.get("PwnCount"), "data": b.get("DataClasses")} for b in items],
        "count": len(items),
    }


def email_dns(domain: str) -> dict:
    mx = net.doh(domain, "MX")
    txt = net.doh(domain, "TXT")
    spf = [t for t in txt if "v=spf1" in t.lower()]
    dmarc = net.doh(f"_dmarc.{domain}", "TXT")
    return {
        "mx": mx,
        "spf": spf,
        "dmarc": dmarc,
        "null_mx": any("." == m.strip(". ") or m.endswith(" .") for m in mx),
    }


def email_report(email: str, probes: bool = False) -> dict:
    email = email.strip()
    domain = email.split("@")[-1] if "@" in email else ""
    theme.section("Email intelligence")
    valid = net.is_email(email)
    rows = [("email", email), ("sozdizimi", "gecerli" if valid else "GECERSIZ"), ("domain", domain)]
    theme.kv(rows)
    if not valid:
        theme.err("Email formati gecersiz, devam edilmiyor.")
        return {"target": email, "valid": False}

    theme.section("DNS / mail yapisi")
    info = email_dns(domain)
    t = theme.Table("Kayit", "Deger", aligns="ll")
    t.row("MX", ", ".join(info["mx"][:6]) or "-")
    t.row("SPF", info["spf"][0][:90] if info["spf"] else theme.c("yok", "yellow"))
    t.row("DMARC", info["dmarc"][0][:90] if info["dmarc"] else theme.c("yok", "yellow"))
    t.row("disposable", theme.c("EVET", "red") if domain.lower() in data.DISPOSABLE_DOMAINS else "hayir")
    t.print()

    theme.section("Gravatar / breach")
    g = gravatar_check(email)
    theme.kv([("gravatar", "kayitli" if g["exists"] else "yok"), ("profil", g["url"])])
    h = hibp_check(email)
    if h.get("skipped"):
        theme.warn(h["reason"] + " (Settings > API keys)")
    elif h.get("error"):
        theme.err(h["error"])
    else:
        if h["count"]:
            theme.err(f"{h['count']} breach kaydi")
            bt = theme.Table("Breach", "Tarih", "Etkilenen", aligns="lll")
            for b in h["breaches"][:20]:
                bt.row(b["name"], b["date"], f"{b['pwned']:,}" if isinstance(b["pwned"], int) else b["pwned"])
            bt.print()
        else:
            theme.ok("bilinen breach yok")

    probe_results = []
    if probes:
        theme.section("Servis probe (dogrulanmamis)")
        probe_results = run_probes(email)
        pt = theme.Table("Servis", "Durum", "Guven", "Not", aligns="llll")
        for p in probe_results:
            pt.row(p["name"], p["state"], "verified" if p["verified"] else "unverified", p["note"])
        pt.print()

    holehe_results: list[dict] = []
    if _which("holehe"):
        holehe_results = run_holehe(email)
        theme.section("Holehe kayitlari")
        ht = theme.Table("Site", "Durum", aligns="ll")
        for hr in holehe_results:
            ht.row(hr["site"], hr["state"])
        if holehe_results:
            ht.print()
        else:
            theme.warn("Holehe kayit bulamadi.")

    theme.section("Pivot linkleri")
    quoted = urllib.parse.quote(email)
    links = [
        ("Google", f"https://www.google.com/search?q=%22{quoted}%22"),
        ("Bing", f"https://www.bing.com/search?q=%22{quoted}%22"),
        ("GitHub", f"https://github.com/search?q={quoted}&type=users"),
        ("HaveIBeenPwned", f"https://haveibeenpwned.com/account/{quoted}"),
        ("Hunter", f"https://hunter.io/email-verifier/{quoted}"),
        ("Epieos", f"https://epieos.com/?q={quoted}"),
    ]
    lt = theme.Table("Kaynak", "URL", aligns="ll")
    for name, url in links:
        lt.row(name, url)
    lt.print()

    report = {"target": email, "valid": True, "domain": domain, "dns": info, "gravatar": g, "hibp": h, "probes": probe_results, "holehe": holehe_results, "links": links}
    jpath, _ = store.save_report("email", f"email:{email}", report)
    theme.ok(f"rapor: {jpath}")
    return report


def run_probes(email: str) -> list[dict]:
    out = []
    for spec in data.EMAIL_PROBES:
        url = spec["url"].replace("{email}", urllib.parse.quote(email))
        body = spec.get("data", "").replace("{email}", urllib.parse.quote(email)) if spec.get("data") else None
        r = net.request(spec["method"], url, data=body, retries=0)
        state = "unknown"
        detail = r.error or f"http {r.status}"
        if r.ok or r.status in (400, 401, 403):
            low = r.body_lower
            if spec["exists"].lower() in low:
                state = "present"
                detail = "isaret bulundu"
            elif spec["absent"].lower() in low:
                state = "absent"
                detail = "yok isareti"
            else:
                detail = "isaret yok"
        out.append(
            {
                "name": spec["name"],
                "state": state,
                "verified": spec["verified"],
                "note": spec["note"],
                "detail": detail,
                "status": r.status,
            }
        )
    return out


# --------------------------------------------------------------------------- bulk
def bulk(path: str, kind: str = "username", threads: int | None = None) -> None:
    from pathlib import Path

    file = Path(path)
    if not file.is_file():
        theme.err(f"dosya yok veya klasor: {file}")
        return
    targets = [ln.strip() for ln in file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")]
    theme.info(f"{len(targets)} hedef okundu")
    rows = []
    for i, target in enumerate(targets, 1):
        print()
        theme.section(f"[{i}/{len(targets)}] {target}")
        if kind == "username":
            rep = scan(target, threads=threads)
            found = rep["found"]
            rows.append([target, len(found), ";".join(r["site"] for r in found)])
        else:
            rep = email_report(target)
            rows.append([target, rep.get("hibp", {}).get("count", ""), rep.get("domain", "")])
    out = store.export_csv(f"bulk_{kind}", ["target", "found", "detail"], rows)
    theme.ok(f"toplu sonuc: {out}")


# --------------------------------------------------------------------------- menu
def menu() -> None:
    while True:
        ui.header("Account Checker Suite")
        m = ui.Menu(
            "Account Checker Suite",
            [
                ("1", "Username taramasi", "tek hedef, 110+ site"),
                ("2", "Toplu username taramasi", "dosyadan liste"),
                ("3", "Email intelligence", "MX/SPF/DMARC/gravatar/breach"),
                ("4", "Email servis probe", "kayit var mi (dogrulanmamis)"),
                ("5", "Site listesi", "builtin + custom"),
                ("6", "Custom site ekle", "url sablonu {u}"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                target = ui.ask("username")
                scan(target)
                ui.pause()
            elif choice == "2":
                path = ui.ask("dosya yolu")
                kind = ui.choose("tur", [("username", "username listesi"), ("email", "email listesi")])
                bulk(path, kind=kind)
                ui.pause()
            elif choice == "3":
                email = ui.ask("email")
                email_report(email, probes=ui.confirm("servis probe da calissin mi", False))
                ui.pause()
            elif choice == "4":
                email = ui.ask("email")
                res = run_probes(email)
                t = theme.Table("Servis", "Durum", "Guven", "HTTP", "Not", aligns="lllll")
                for r in res:
                    t.row(r["name"], r["state"], "verified" if r["verified"] else "unverified", r["status"], r["note"])
                t.print()
                ui.pause()
            elif choice == "5":
                sites = load_sites()
                t = theme.Table("Site", "URL", "Not", aligns="lll", limit=200)
                for s in sites:
                    t.row(s["name"], s["url"], s["note"] or ("reliable" if s["reliable"] else ""))
                t.print()
                ui.pause()
            elif choice == "6":
                name = ui.ask("site adi")
                url = ui.ask("url sablonu ({u} kullan)")
                marker = ui.ask("varlik isareti (bos = sadece status)", allow_empty=True)
                add_site(name, url, marker=marker or None)
                theme.ok("eklendi")
                ui.pause()
        except ui.Quit:
            return
