"""Extra OSINT & Recon sources: crt.sh, RDAP/WHOIS, DNSBL, and parallel batch scan."""
from __future__ import annotations

import socket
import urllib.parse
from typing import Any

from .. import concurrent_ops, config, net

DNSBL_SERVERS = (
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl.sorbs.net",
)


def _get_json(url: str, timeout: int | None = None) -> Any:
    """Fetch JSON through the shared net layer (retries, proxy, TLS policy)."""
    t = timeout or int(config.load_config().get("timeout", 12))
    r = net.get(url, retries=1, timeout=t)
    if not r.ok:
        raise RuntimeError(f"http {r.status or r.error or 'error'}")
    data = r.json()
    if data is None:
        raise ValueError("invalid JSON response")
    return data


def crtsh_subdomains(domain: str) -> list[str]:
    """Query crt.sh Certificate Transparency logs for subdomains of ``domain``."""
    d = domain.strip().lower().strip(".")
    q = urllib.parse.quote(f"%.{d}")
    data = _get_json(f"https://crt.sh/?q={q}&output=json")
    found: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name_val = str(entry.get("name_value", ""))
            for line in name_val.splitlines():
                host = line.strip().lower().lstrip("*.").strip(".")
                # strict suffix check: "evil-example.com" must not match "example.com"
                if host == d or host.endswith("." + d):
                    found.add(host)
    return sorted(found)


def rdap_lookup(target: str) -> dict[str, Any]:
    """Query RDAP for a domain or IP address."""
    clean = target.strip()
    kind = "ip" if net.is_ip(clean) else "domain"
    return _get_json(f"https://rdap.org/{kind}/{urllib.parse.quote(clean)}")


def dnsbl_check(ip: str) -> dict[str, bool]:
    """Check an IPv4 address against common DNSBL blacklists in parallel."""
    parts = ip.strip().split(".")
    if len(parts) != 4:
        raise ValueError("IPv4 address required for DNSBL check")
    rev = ".".join(reversed(parts))

    def _probe(bl: str) -> bool:
        try:
            socket.gethostbyname(f"{rev}.{bl}")
            return True
        except socket.gaierror:
            return False

    results = concurrent_ops.run_parallel(_probe, DNSBL_SERVERS, max_workers=len(DNSBL_SERVERS))
    return {bl: bool(res) for bl, res, err in results if err is None}


def batch_resolve(hosts: list[str]) -> dict[str, str | None]:
    """Resolve multiple hostnames to IPv4 addresses in parallel."""
    def _resolve(host: str) -> str | None:
        ips = net.resolve(host.strip())
        return ips[0] if ips else None

    results = concurrent_ops.run_parallel(_resolve, hosts)
    return {host: res for host, res, err in results if err is None}
