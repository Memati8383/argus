"""Automated recon pipeline: Wayback archive mining, JS endpoint/secret extraction & param discovery."""
from __future__ import annotations

import concurrent.futures as cf
import re
import urllib.parse
from typing import Any

from .. import config, net, store, workspace
from . import recon_extra

_PARAM_RULES: dict[str, tuple[str, ...]] = {
    "xss": ("q", "s", "search", "query", "keyword", "lang", "msg", "title", "name", "callback"),
    "sqli": ("id", "uid", "pid", "cat", "page", "order", "sort", "filter", "user", "item"),
    "ssrf": ("url", "uri", "redirect", "next", "dest", "target", "fetch", "proxy", "img", "src"),
}

_JS_ENDPOINT_RE = re.compile(r"""["']((?:/|https?://)[a-zA-Z0-9_./:?=&%-]{3,120})["']""")
_SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "generic_api_key": re.compile(r"""(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,64})["']"""),
}


def wayback_urls(domain: str, limit: int = 200) -> list[str]:
    """Fetch historical URLs for ``domain`` from the Wayback Machine CDX API."""
    try:
        t = int(config.load_config().get("timeout", 8))
    except (TypeError, ValueError):
        t = 8
    q = urllib.parse.quote(f"*.{domain.strip()}/*")
    url = f"https://web.archive.org/cdx/search/cdx?url={q}&output=json&fl=original&collapse=urlkey&limit={limit}"
    r = net.get(url, retries=1, timeout=t, max_body=2_000_000)
    if not r.ok:
        return []
    rows = r.json()
    if not isinstance(rows, list) or len(rows) <= 1:
        return []
    return sorted({str(row[0]) for row in rows[1:] if row})


def extract_js_endpoints(js_text: str) -> list[str]:
    """Extract candidate API/URL endpoints from JavaScript source."""
    return sorted({m.group(1) for m in _JS_ENDPOINT_RE.finditer(js_text)})


def scan_js_secrets(js_text: str) -> dict[str, list[str]]:
    """Scan JavaScript source for common hardcoded secret patterns."""
    found: dict[str, list[str]] = {}
    for name, pat in _SECRET_PATTERNS.items():
        matches = sorted({m.group(0) if m.lastindex is None else m.group(1) for m in pat.finditer(js_text)})
        if matches:
            found[name] = matches
    return found


def extract_params(urls: list[str]) -> dict[str, list[str]]:
    """Group URLs with query parameters into XSS, SQLi, SSRF, and other buckets."""
    buckets: dict[str, set[str]] = {"xss": set(), "sqli": set(), "ssrf": set(), "other": set()}
    for u in urls:
        parsed = urllib.parse.urlparse(u)
        if not parsed.query:
            continue
        params = urllib.parse.parse_qs(parsed.query).keys()
        matched_any = False
        for p in params:
            pl = p.lower()
            for kind, keys in _PARAM_RULES.items():
                if pl in keys:
                    buckets[kind].add(u)
                    matched_any = True
        if not matched_any:
            buckets["other"].add(u)
    return {k: sorted(v) for k, v in buckets.items()}


def run_pipeline(domain: str, max_resolve: int = 100) -> dict[str, Any]:
    """Run crt.sh -> DNS resolve -> Wayback -> Param discovery and save to workspace."""
    ws = workspace.get_workspace(domain)
    subs: list[str] = []
    try:
        subs = recon_extra.crtsh_subdomains(domain)
    except Exception as exc:  # noqa: BLE001
        store.log(f"pipeline crtsh error for {domain}: {exc}")
        subs = [domain]
    if not subs:
        subs = [domain]
    resolved = recon_extra.batch_resolve(subs[:max_resolve])
    alive = sorted([h for h, ip in resolved.items() if ip])
    try:
        urls = wayback_urls(domain)
    except Exception as exc:  # noqa: BLE001
        store.log(f"pipeline wayback error for {domain}: {exc}")
        urls = []
    js_findings = scan_js_from_urls(urls)
    params = extract_params(urls)

    report = {
        "domain": domain,
        "subdomains": subs,
        "subdomains_total": len(subs),
        "resolved_limit": max_resolve,
        "alive": alive,
        "resolved": resolved,
        "wayback_urls": urls,
        "params": params,
        "js_secrets": js_findings.get("secrets", {}),
        "js_endpoints": js_findings.get("endpoints", []),
    }
    workspace.save_json(ws, "pipeline_report", report)
    sections = {
        "Alive Subdomains": alive,
        "Wayback URLs": urls[:50],
        "XSS Candidates": params["xss"],
        "SQLi Candidates": params["sqli"],
        "SSRF Candidates": params["ssrf"],
        "JS Secrets": [f"{k}: {v}" for k, vals in js_findings.get("secrets", {}).items() for v in vals[:10]],
        "JS Endpoints": js_findings.get("endpoints", [])[:50],
    }
    workspace.save_markdown(ws, "pipeline_report", f"ARGUS Recon: {domain}", sections)
    workspace.save_html(ws, "pipeline_report", f"ARGUS Recon: {domain}", sections)
    return {"workspace": str(ws), "js_fetched": js_findings.get("fetched", 0), **report}


def scan_js_from_urls(urls: list[str], max_files: int = 30, timeout: int = 8) -> dict[str, Any]:
    """Fetch .js URLs from archive list and scan for endpoints/secrets."""
    js_urls = [u for u in urls if u.lower().split("?")[0].endswith(".js")][:max_files]
    all_endpoints: set[str] = set()
    all_secrets: dict[str, list[str]] = {}
    fetched = 0

    def fetch(js_url: str) -> str | None:
        try:
            r = net.get(js_url, retries=0, timeout=timeout, max_body=500_000)
        except Exception as exc:  # noqa: BLE001
            store.log(f"pipeline js fetch error {js_url}: {exc}")
            return None
        if not r.ok:
            store.log(f"pipeline js fetch error {js_url}: http {r.status or r.error}")
            return None
        return r.text

    bodies: list[tuple[str, str]] = []
    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch, js_url): js_url for js_url in js_urls}
        for fut in cf.as_completed(futures):
            js_url = futures[fut]
            try:
                body = fut.result()
            except Exception as exc:  # noqa: BLE001
                store.log(f"pipeline js fetch error {js_url}: {exc}")
                continue
            if body is not None:
                bodies.append((js_url, body))

    for _js_url, body in sorted(bodies, key=lambda item: item[0]):
        fetched += 1
        for ep in extract_js_endpoints(body):
            all_endpoints.add(ep)
        for name, vals in scan_js_secrets(body).items():
            bucket = all_secrets.setdefault(name, [])
            for v in vals:
                if v not in bucket:
                    bucket.append(v)
    return {
        "fetched": fetched,
        "total_js": len(js_urls),
        "endpoints": sorted(all_endpoints),
        "secrets": all_secrets,
    }
