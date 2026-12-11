"""OSINT Intelligence: domain, ip, phone, person, dorks, combined profile."""
from __future__ import annotations

import re
import unicodedata
import urllib.parse
from typing import Any

from .. import config, data, net, store, theme, ui
from . import recon_extra

try:  # optional dependency, graceful fallback
    import phonenumbers
    from phonenumbers import carrier as ph_carrier
    from phonenumbers import geocoder as ph_geocoder
    from phonenumbers import timezone as ph_timezone
except Exception:  # noqa: BLE001
    phonenumbers = None  # type: ignore[assignment]


# --------------------------------------------------------------------------- whois
_WHOIS_KEYS = {
    "created": ["creation date", "created on", "registered on", "registration time", "domain registration date", "created"],
    "updated": ["updated date", "last updated on", "changed", "last modified"],
    "expires": ["registry expiry date", "expiry date", "expiration date", "paid-till", "expire date", "expires"],
    "registrar": ["registrar", "sponsoring registrar", "registrar name", "registrar organization"],
    "nameserver": ["name server", "nameservers", "nserver"],
    "status": ["domain status", "status"],
    "org": ["registrant organization", "registrant organisation", "organization", "org"],
    "country": ["registrant country", "country"],
    "dnssec": ["dnssec"],
}


def whois_fields(raw: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {k: [] for k in _WHOIS_KEYS}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if not val:
            continue
        for norm, aliases in _WHOIS_KEYS.items():
            if key in aliases:
                if val not in out[norm]:
                    out[norm].append(val)
                break
    return out


def _history(module: str, target: str) -> None:
    """Record a target in history; failures must never break a report."""
    try:
        config.add_history(module, target)
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- domain
def domain_report(domain: str, deep: bool = True) -> dict:
    domain = domain.strip().lower().strip(".")
    if not net.is_domain(domain):
        theme.err(f"gecersiz domain: {domain}")
        return {"error": "invalid domain"}
    store.remember_target(domain)
    _history("domain", domain)
    theme.section(f"Domain intelligence: {domain}")

    dns = net.dns_all(domain)
    t = theme.Table("Kayit", "Deger", aligns="ll")
    for rtype, values in dns.items():
        if not values:
            continue
        for v in values[:8]:
            t.row(rtype, v[:100])
    t.print()

    ips = dns.get("A", [])
    geo: dict = {}
    if ips:
        theme.section("IP / geo")
        geo = net.geo(ips[0])
        g = geo
        if "error" in g:
            theme.warn(g["error"])
        else:
            theme.kv(
                [
                    ("ip", g.get("query", ips[0])),
                    ("ulke", f"{g.get('country', '?')} ({g.get('countryCode', '?')})"),
                    ("sehir", f"{g.get('city', '')} / {g.get('regionName', '')}"),
                    ("asn", g.get("as", "")),
                    ("org", g.get("org", "")),
                    ("hosting", str(g.get("hosting"))),
                ]
            )

    theme.section("WHOIS")
    raw = net.whois(domain)
    if raw.startswith("__error__"):
        theme.warn("whois basarisiz: " + raw.replace("__error__", "").strip())
        fields = {}
    else:
        fields = whois_fields(raw)
        rows = []
        for key, vals in fields.items():
            if vals:
                rows.append((key, ", ".join(vals[:4])[:110]))
        if rows:
            theme.kv(rows)
    theme.note(f"whois satir sayisi: {len(raw.splitlines())}")

    theme.section("RDAP")
    rdap: dict = {}
    try:
        rdap = recon_extra.rdap_lookup(domain)
        if isinstance(rdap, dict) and "error" not in rdap:
            events = rdap.get("events", [])
            for ev in events[:6]:
                action = ev.get("eventAction", "?")
                date = ev.get("eventDate", "?")
                print(f"  {theme.c(action, 'grey'):<24} {date}")
            entities = rdap.get("entities", [])
            try:
                for ent in entities[:4]:
                    roles = ",".join(ent.get("roles", []))
                    vcard = ent.get("vcardArray", [None, []])
                    name = ""
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "fn":
                                name = item[3]
                                break
                    if name or roles:
                        print(f"  {theme.c(roles or 'entity', 'grey'):<24} {name}")
            except Exception as exc:  # noqa: BLE001
                theme.warn(f"RDAP vcard hatasi: {exc}")
        else:
            theme.warn("RDAP yanit vermedi")
    except Exception as exc:
        rdap = {"error": str(exc)}
        theme.warn(f"RDAP hatasi: {exc}")

    theme.section("HTTP / TLS")
    http = {}
    for scheme in ("https", "http"):
        r = net.get(f"{scheme}://{domain}", retries=1, timeout=10)
        if r.status or r.error:
            http = {"url": r.final or r.url, "status": r.status, "server": r.header("server"), "title": net.title_of(r.text), "error": r.error}
            break
    if http:
        theme.kv([("url", http["url"]), ("status", http["status"]), ("server", http["server"] or "-"), ("title", http["title"] or "-")])
    tls = net.tls_report(domain) if net.port_open(domain, 443, 3) else {"error": "443 kapali"}
    if "error" not in tls:
        theme.kv(
            [
                ("tls", tls.get("tls_version", "")),
                ("issuer", tls.get("issuer", "")),
                ("sans", str(len(tls.get("sans", [])))),
                ("bitis", f"{tls.get('not_after', '?')} ({tls.get('days_left', '?')} gun)"),
            ]
        )
    else:
        theme.warn(tls["error"])

    subs = []
    if deep:
        theme.section("Subdomain (crt.sh)")
        subs = net.crtsh(domain)
        if subs:
            theme.ok(f"{len(subs)} benzersiz isim")
            st = theme.Table("Subdomain", aligns="l", limit=40)
            for s in subs:
                st.row(s)
            st.print()
        else:
            theme.warn("crt.sh sonuc vermedi (yavas veya engelli)")

    theme.section("Well-known dosyalar")
    wk = []
    for path in ("/.well-known/security.txt", "/robots.txt", "/sitemap.xml", "/.git/HEAD"):
        r = net.get(f"https://{domain}{path}", retries=0)
        wk.append((path, r.status, len(r.text)))
    wt = theme.Table("Yol", "HTTP", "Boyut", aligns="llr")
    for row in wk:
        wt.row(*row)
    wt.print()

    report = {"target": domain, "type": "domain", "dns": dns, "geo": geo, "whois": fields, "whois_raw": raw[:4000], "rdap": rdap, "http": http, "tls": tls, "subdomains": subs, "wellknown": wk}
    jpath, _ = store.save_report("domain", f"domain:{domain}", report)
    theme.ok(f"rapor: {jpath}")
    return report


# --------------------------------------------------------------------------- ip
def _api_error(resp: net.Resp) -> str:
    """Turn an API error response into a short, readable message."""
    try:
        payload = resp.json() or {}
    except Exception:  # noqa: BLE001
        payload = {}
    err = payload.get("error") if isinstance(payload, dict) else None
    detail = ""
    if isinstance(err, dict):
        detail = str(err.get("message") or err.get("info") or err.get("type") or err.get("code") or "")
    elif err:
        detail = str(err)
    if not detail:
        detail = (resp.text or "").strip()[:100]
    return f"http {resp.status}: {detail}".strip()[:180]


def shodan_host(ip: str, key: str | None = None) -> dict:
    """Optional Shodan host lookup (requires an API key in settings)."""
    key = key or store.SETTINGS.key("shodan")
    if not key:
        return {"skipped": True, "reason": "Shodan anahtari yok"}
    query = urllib.parse.urlencode({"key": key, "minify": "true"})
    r = net.get(f"https://api.shodan.io/shodan/host/{urllib.parse.quote(ip)}?{query}", retries=0, timeout=15)
    if not r.ok:
        return {"error": _api_error(r)}
    data = r.json() or {}
    return {
        "ports": data.get("ports", []),
        "org": data.get("org", ""),
        "isp": data.get("isp", ""),
        "os": data.get("os", "") or "",
        "hostnames": (data.get("hostnames") or [])[:10],
        "vulns": sorted((data.get("vulns") or {}).keys()),
        "last_update": data.get("last_update", ""),
    }


def virustotal_ip(ip: str, key: str | None = None) -> dict:
    """Optional VirusTotal IP reputation lookup."""
    key = key or store.SETTINGS.key("virustotal")
    if not key:
        return {"skipped": True, "reason": "VirusTotal anahtari yok"}
    r = net.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}",
        headers={"x-apikey": key, "accept": "application/json"},
        retries=0,
        timeout=15,
    )
    if not r.ok:
        return {"error": _api_error(r)}
    attrs = ((r.json() or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "as_owner": attrs.get("as_owner", ""),
        "country": attrs.get("country", ""),
        "reputation": attrs.get("reputation", 0),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }


def ip_report(ip: str, ports: bool = True) -> dict:
    ip = ip.strip()
    if not net.is_ip(ip):
        theme.err(f"gecersiz ip: {ip}")
        return {"error": "invalid ip"}
    _history("ip", ip)
    theme.section(f"IP intelligence: {ip}")
    g = net.geo(ip)
    if "error" in g:
        theme.warn(g["error"])
    else:
        theme.kv(
            [
                ("ip", g.get("query", ip)),
                ("ulke", f"{g.get('country', '?')} ({g.get('countryCode', '?')})"),
                ("sehir", f"{g.get('city', '')} / {g.get('regionName', '')}"),
                ("koordinat", f"{g.get('lat', '')}, {g.get('lon', '')}"),
                ("timezone", g.get("timezone", "")),
                ("asn", g.get("as", "")),
                ("asname", g.get("asname", "")),
                ("org", g.get("org", "")),
                ("reverse", g.get("reverse", "") or net.reverse_dns(ip) or "-"),
                ("proxy/vpn", str(g.get("proxy"))),
                ("hosting", str(g.get("hosting"))),
            ]
        )

    open_ports = []
    if ports:
        theme.section("Hizli port taramasi (top 40)")
        quick = data.TOP_PORTS[:40]
        from concurrent.futures import ThreadPoolExecutor

        def probe(item):
            port, name = item
            return (port, name, net.port_open(ip, port, 0.8))

        with ThreadPoolExecutor(max_workers=24) as pool:
            for port, name, is_open in pool.map(probe, quick):
                if is_open:
                    open_ports.append({"port": port, "service": name})
        if open_ports:
            pt = theme.Table("Port", "Servis", aligns="ll")
            for p in open_ports:
                pt.row(p["port"], p["service"])
            pt.print()
        else:
            theme.note("acik port bulunamadi (veya filtreli)")

    theme.section("DNSBL kontrolu")
    bl: dict = {}
    try:
        bl = recon_extra.dnsbl_check(ip)
        if bl:
            bt = theme.Table("Blacklist", "Durum", aligns="ll")
            for name, listed in bl.items():
                bt.row(name, theme.c("LISTED", "red", "bold") if listed else theme.c("temiz", "green"))
            bt.print()
            listed_count = sum(1 for v in bl.values() if v)
            if listed_count:
                theme.warn(f"{listed_count} blacklist'te listeli")
            else:
                theme.ok("blacklist'lerde temiz")
        else:
            theme.warn("DNSBL sonuc yok")
    except Exception as exc:
        theme.warn(f"DNSBL hatasi: {exc}")

    api: dict = {}
    if store.SETTINGS.key("shodan") or store.SETTINGS.key("virustotal"):
        theme.section("API zenginlestirme")
        if store.SETTINGS.key("shodan"):
            sh = shodan_host(ip)
            api["shodan"] = sh
            if sh.get("error"):
                theme.warn(f"Shodan: {sh['error']}")
            elif sh.get("skipped"):
                theme.note(f"Shodan: {sh['reason']}")
            else:
                theme.kv(
                    [
                        ("shodan portlari", ", ".join(str(p) for p in sh.get("ports", [])[:20]) or "-"),
                        ("shodan org", sh.get("org", "-") or "-"),
                        ("shodan os", sh.get("os", "-") or "-"),
                        ("shodan vulns", ", ".join(sh.get("vulns", [])[:10]) or "-"),
                    ]
                )
        if store.SETTINGS.key("virustotal"):
            vt = virustotal_ip(ip)
            api["virustotal"] = vt
            if vt.get("error"):
                theme.warn(f"VirusTotal: {vt['error']}")
            else:
                theme.kv(
                    [
                        ("vt as_owner", vt.get("as_owner", "-") or "-"),
                        ("vt reputation", vt.get("reputation", 0)),
                        ("vt malicious/suspicious", f"{vt.get('malicious', 0)}/{vt.get('suspicious', 0)}"),
                        ("vt harmless/undetected", f"{vt.get('harmless', 0)}/{vt.get('undetected', 0)}"),
                    ]
                )

    theme.section("Pivot linkleri")
    q = urllib.parse.quote(ip)
    links = [
        ("Shodan", f"https://www.shodan.io/host/{q}"),
        ("Censys", f"https://search.censys.io/hosts/{q}"),
        ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{q}"),
        ("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"),
        ("IPInfo", f"https://ipinfo.io/{q}"),
        ("GreyNoise", f"https://viz.greynoise.io/ip/{q}"),
    ]
    lt = theme.Table("Kaynak", "URL", aligns="ll")
    for name, url in links:
        lt.row(name, url)
    lt.print()

    report = {"target": ip, "type": "ip", "geo": g, "open_ports": open_ports, "dnsbl": bl, "api": api, "links": links}
    jpath, _ = store.save_report("ip", f"ip:{ip}", report)
    theme.ok(f"rapor: {jpath}")
    return report


# --------------------------------------------------------------------------- phone
def normalize_phone(raw: str) -> str:
    raw = (raw or "").strip()
    has_plus = raw.startswith("+")
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 7:
        return ""
    if has_plus:
        return "+" + digits
    cc = str(store.SETTINGS.get("country_code", "90"))
    digits = digits.lstrip("0")
    if len(digits) < 7:
        return ""
    if digits.startswith(cc) and len(digits) > len(cc) + 6:
        return "+" + digits
    return "+" + cc + digits


def country_for_number(number: str) -> tuple[str, str]:
    """Return (country name, ISO code) using the longest matching prefix.

    phonenumbers is preferred when installed, but the prefix lookup always
    provides a fallback (regional codes can be ambiguous).
    """
    digits = re.sub(r"\D", "", number)
    best = ""
    for key in data.COUNTRY_CODES:
        if digits.startswith(key) and len(key) > len(best):
            best = key
    fallback = data.COUNTRY_CODES.get(best, ("bilinmiyor", ""))
    if phonenumbers is not None:
        try:
            pn = phonenumbers.parse(number, None)
            region = phonenumbers.region_code_for_number(pn)
            if region:
                for name, iso in data.COUNTRY_CODES.values():
                    if iso == region:
                        return name, iso
        except Exception:  # noqa: BLE001
            pass
    return fallback


def numverify_lookup(number: str, key: str | None = None) -> dict:
    """Optional Numverify validation (requires an API key in settings)."""
    key = key or store.SETTINGS.key("numverify")
    if not key:
        return {"skipped": True, "reason": "Numverify anahtari yok"}
    digits = re.sub(r"\D", "", number)
    query = urllib.parse.urlencode({"access_key": key, "number": digits, "format": 1})
    r = net.get(f"https://apilayer.net/api/validate?{query}", retries=0, timeout=15)
    if not r.ok:
        return {"error": _api_error(r)}
    data = r.json() or {}
    if data.get("success") is False or data.get("error"):
        err = data.get("error") or {}
        if isinstance(err, dict):
            return {"error": f"{err.get('type', 'api')}: {err.get('info', '')}".strip()[:120]}
        return {"error": str(err)[:120]}
    return {
        "valid": bool(data.get("valid")),
        "number": data.get("number", ""),
        "local_format": data.get("local_format", ""),
        "international_format": data.get("international_format", ""),
        "country_name": data.get("country_name", ""),
        "location": data.get("location", ""),
        "carrier": data.get("carrier", ""),
        "line_type": data.get("line_type", ""),
    }


def phone_report(raw: str) -> dict:
    number = normalize_phone(raw)
    if not number:
        theme.err(f"gecersiz telefon: {raw}")
        return {"error": "invalid phone"}
    _history("phone", number)
    theme.section(f"Phone intelligence: {number}")
    info: dict[str, Any] = {"target": number, "type": "phone"}
    country = country_for_number(number)
    rows = [("normalized", number), ("ulke (prefix)", f"{country[0]} ({country[1]})")]

    if phonenumbers is not None:
        try:
            pn = phonenumbers.parse(number, None)
            ptype = phonenumbers.number_type(pn)
            type_labels = {
                -1: "bilinmiyor",
                0: "sabit hat",
                1: "mobil",
                2: "sabit/mobil",
                3: "ucretsiz",
                4: "premium",
                5: "paylasilan",
                6: "voip",
                7: "kisisel numara",
                8: "pager",
                9: "uan",
                10: "sesli mesaj",
            }
            rows += [
                ("gecerli", "evet" if phonenumbers.is_valid_number(pn) else "hayir"),
                ("tip", type_labels.get(int(ptype), str(ptype))),
                ("carrier", ph_carrier.name_for_number(pn, "en") or "-"),
                ("bolge", ph_geocoder.description_for_number(pn, "en") or "-"),
                ("timezone", ", ".join(ph_timezone.time_zones_for_number(pn))),
                ("E164", phonenumbers.format_number(pn, phonenumbers.PhoneNumberFormat.E164)),
            ]
        except Exception as exc:  # noqa: BLE001
            rows.append(("parse", f"hata: {exc}"))
    else:
        rows.append(("phonenumbers", "kurulu degil (pip install phonenumbers)"))
        rows.append(("uzunluk", str(len(re.sub(r'\D', '', number)))))
    theme.kv(rows)

    if store.SETTINGS.key("numverify"):
        theme.section("Numverify")
        nv = numverify_lookup(number)
        info["numverify"] = nv
        if nv.get("error"):
            theme.warn(f"Numverify: {nv['error']}")
        else:
            theme.kv(
                [
                    ("numverify valid", "evet" if nv.get("valid") else "hayir"),
                    ("carrier", nv.get("carrier") or "-"),
                    ("line_type", nv.get("line_type") or "-"),
                    ("location", nv.get("location") or "-"),
                    ("country", nv.get("country_name") or "-"),
                ]
            )

    theme.section("Pivot linkleri")
    digits = number.lstrip("+")
    links = [
        ("WhatsApp", f"https://wa.me/{digits}"),
        ("Telegram", f"https://t.me/+{digits}"),
        ("Truecaller", f"https://www.truecaller.com/search/tr/{digits}"),
        ("Google", f"https://www.google.com/search?q=%22{digits}%22"),
        ("NumVerify", f"https://numverify.com/{digits}"),
    ]
    lt = theme.Table("Kaynak", "URL", aligns="ll")
    for name, url in links:
        lt.row(name, url)
    lt.print()
    info["details"] = rows
    info["links"] = links
    jpath, _ = store.save_report("phone", f"phone:{number}", info)
    theme.ok(f"rapor: {jpath}")
    return info


# --------------------------------------------------------------------------- dorks
def dork_report(target: str, categories: list[str] | None = None) -> dict:
    target = target.strip()
    _history("dorks", target)
    cats = categories or list(data.DORKS.keys())
    rows = []
    theme.section(f"Google dorks: {target}")
    for cat in cats:
        print()
        print("  " + theme.c(cat.upper(), "magenta", "bold"))
        t = theme.Table("Dork", "Google", "DuckDuckGo", aligns="lll")
        for tpl in data.DORKS.get(cat, []):
            dork = tpl.replace("{t}", target)
            g = "https://www.google.com/search?q=" + urllib.parse.quote(dork)
            d = "https://duckduckgo.com/?q=" + urllib.parse.quote(dork)
            t.row(dork, g, d)
            rows.append({"category": cat, "dork": dork, "google": g, "duckduckgo": d})
        t.print()
    jpath, _ = store.save_report("dorks", f"dorks:{target}", {"target": target, "dorks": rows})
    theme.ok(f"rapor: {jpath}")
    return {"target": target, "dorks": rows}


# --------------------------------------------------------------------------- person
_TR_TRANSLIT = str.maketrans(
    {
        "ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g",
        "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c",
    }
)


def person_variants(name: str) -> list[str]:
    text = (name or "").translate(_TR_TRANSLIT)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    clean = re.sub(r"[^\w .-]", "", text).strip().lower()
    clean = re.sub(r"\s+", " ", clean)
    parts = [p for p in re.split(r"[ ._]+", clean) if p]
    variants = {clean.replace(" ", ""), clean.replace(" ", "."), clean.replace(" ", "_"), clean.replace(" ", "-")}
    if len(parts) >= 2:
        variants |= {parts[0] + parts[-1], parts[0] + "." + parts[-1], parts[0][0] + parts[-1], parts[0] + parts[1][0]}
    variants |= {p for p in parts if len(p) > 2}
    return sorted(v for v in variants if 2 < len(v) < 40)


def person_report(name: str, run_scan: bool = False) -> dict:
    theme.section(f"Person pivot: {name}")
    _history("person", name)
    variants = person_variants(name)
    theme.info("aday kullanici adlari: " + ", ".join(variants))
    q = urllib.parse.quote(name)
    links = [
        ("Google", f"https://www.google.com/search?q=%22{q}%22"),
        ("Bing", f"https://www.bing.com/search?q=%22{q}%22"),
        ("Yandex", f"https://yandex.com/search/?text=%22{q}%22"),
        ("LinkedIn", f"https://www.linkedin.com/search/results/all/?keywords={q}"),
        ("X", f"https://x.com/search?q={q}&f=user"),
        ("Facebook", f"https://www.facebook.com/search/people/?q={q}"),
        ("GitHub", f"https://github.com/search?q={q}&type=users"),
        ("Instagram", f"https://www.instagram.com/explore/tags/{q}/"),
        ("TikTok", f"https://www.tiktok.com/search/user?q={q}"),
        ("Telegram", f"https://t.me/{q}"),
    ]
    lt = theme.Table("Kaynak", "URL", aligns="ll")
    for n, u in links:
        lt.row(n, u)
    lt.print()
    result = {"target": name, "variants": variants, "links": links}
    if run_scan and variants:
        print()
        rep = accounts_scan(variants[0])
        result["scan"] = rep
    store.save_report("person", f"person:{name}", result)
    return result


def accounts_scan(username: str):
    from . import accounts

    return accounts.scan(username)


# --------------------------------------------------------------------------- full
def full_profile(target: str, deep_username_scan: bool = False) -> dict:
    kind = net.target_type(target)
    theme.info(f"hedef tipi: {theme.c(kind, 'magenta', 'bold')}")
    if kind == "email":
        from . import accounts

        rep = accounts.email_report(target, probes=False)
        if deep_username_scan:
            local = target.split("@")[0]
            theme.section("Email local-part username taramasi")
            scan_rep = accounts.scan(local)
            rep["username_scan"] = {"local_part": local, "found": scan_rep.get("found", []), "counts": scan_rep.get("counts", {})}
    elif kind == "domain":
        rep = domain_report(target)
        theme.section("Dorklar")
        dork_report(target, ["general", "documents", "secrets", "infra"])
    elif kind == "ip":
        rep = ip_report(target)
    elif kind == "phone":
        rep = phone_report(target)
    elif kind == "username":
        rep = accounts_scan(target)
        theme.section("Dorklar")
        dork_report(target, ["general", "social"])
    else:
        theme.err("hedef tipi belirlenemedi")
        return {"error": "unknown target"}
    return rep


# --------------------------------------------------------------------------- menu
def menu() -> None:
    from . import accounts

    while True:
        ui.header("OSINT Intelligence")
        m = ui.Menu(
            "OSINT Intelligence",
            [
                ("1", "Domain intelligence", "dns+whois+tls+crt.sh"),
                ("2", "IP intelligence", "geo+asn+port"),
                ("3", "Phone intelligence", "parse+carrier+links"),
                ("4", "Email intelligence", "mx+spf+gravatar+breach"),
                ("5", "Username taramasi", "account checker motoru"),
                ("6", "Person pivot", "isim -> kullanici adi + link"),
                ("7", "Google dorks", "10 kategori"),
                ("8", "Full profile", "tip otomatik, hepsini kos"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                dm = ui.ask("domain")
                domain_report(dm, deep=ui.confirm("crt.sh subdomain taramasi", True))
            elif choice == "2":
                ip_report(ui.ask("ip adresi"), ports=ui.confirm("hizli port taramasi", True))
            elif choice == "3":
                phone_report(ui.ask("telefon (+90...)"))
            elif choice == "4":
                accounts.email_report(ui.ask("email"), probes=ui.confirm("servis probe", False))
            elif choice == "5":
                accounts.scan(ui.ask("username"))
            elif choice == "6":
                person_report(ui.ask("isim soyisim"), run_scan=ui.confirm("adaylardan ilkini tara", False))
            elif choice == "7":
                dork_report(ui.ask("hedef (domain/isim)"))
            elif choice == "8":
                target = ui.ask("hedef (email/domain/ip/telefon/username)")
                if net.target_type(target) == "email":
                    deep = ui.confirm("100+ site username taramasi", False)
                else:
                    deep = False
                full_profile(target, deep_username_scan=deep)
            ui.pause()
        except ui.Quit:
            return
