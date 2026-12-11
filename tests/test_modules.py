"""ARGUS test suite (offline, no network)."""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from arguskit import (
    data,
)
from arguskit.modules import accounts, osint, recon_extra, webscan
from tests.support import TempHomeMixin


class TestAccounts(TempHomeMixin, unittest.TestCase):
    def _resp(self, status=200, body="", final="", error=""):
        r = MagicMock()
        r.status = status
        r.body_lower = body.lower()
        r.final = final
        r.error = error
        r.ok = 200 <= status < 400
        r.elapsed = 0.05
        return r

    def test_judge_absent_status(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": None, "marker": None, "reliable": True, "note": ""}
        state, _ = accounts.judge(site, self._resp(404))
        self.assertEqual(state, "absent")

    def test_judge_present(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": None, "marker": None, "reliable": True, "note": ""}
        state, _ = accounts.judge(site, self._resp(200, "profile"))
        self.assertEqual(state, "present")

    def test_judge_blocked(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": None, "marker": None, "reliable": True, "note": ""}
        state, _ = accounts.judge(site, self._resp(403))
        self.assertEqual(state, "blocked")

    def test_judge_soft404(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": "no such user", "marker": None, "reliable": True, "note": ""}
        state, _ = accounts.judge(site, self._resp(200, "No such user."))
        self.assertEqual(state, "absent")

    def test_judge_error(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": None, "marker": None, "reliable": True, "note": ""}
        state, _ = accounts.judge(site, self._resp(0, error="timeout"))
        self.assertEqual(state, "error")

    def test_judge_possible(self) -> None:
        site = {"absent": (404,), "exists": (200,), "anti": None, "marker": None, "reliable": False, "note": "dogrulanmali"}
        state, _ = accounts.judge(site, self._resp(200, "x"))
        self.assertEqual(state, "possible")

    def test_load_sites_has_builtin(self) -> None:
        sites = accounts.load_sites()
        self.assertGreater(len(sites), 50)
        self.assertTrue(any(s["name"] == "GitHub" for s in sites))

    def test_run_sherlock_missing(self) -> None:
        with patch.object(accounts, "_which", return_value=None):
            self.assertEqual(accounts.run_sherlock("user"), [])

    def test_run_sherlock_parses(self) -> None:
        fake = MagicMock()
        fake.stdout = "[+] GitHub: https://github.com/user\n[+] Twitter: https://x.com/user\n[-] Foo: nope\n"
        with patch.object(accounts, "_which", return_value="/usr/bin/sherlock"):
            with patch.object(accounts.subprocess, "run", return_value=fake):
                out = accounts.run_sherlock("user")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["engine"], "sherlock")

    def test_run_holehe_parses(self) -> None:
        fake = MagicMock()
        fake.stdout = "[+] spotify.com\n[+] twitter.com\n"
        with patch.object(accounts, "_which", return_value="/usr/bin/holehe"):
            with patch.object(accounts.subprocess, "run", return_value=fake):
                out = accounts.run_holehe("a@b.com")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["engine"], "holehe")

    def test_add_site_and_load(self) -> None:
        accounts.add_site("Custom", "https://custom.example/{u}")
        sites = {s["name"]: s for s in accounts.load_sites()}
        self.assertIn("Custom", sites)
        self.assertEqual(sites["Custom"]["url"], "https://custom.example/{u}")

    def test_add_site_rejects_bad_url(self) -> None:
        with self.assertRaises(ValueError):
            accounts.add_site("Bad", "https://custom.example/no-template")
        with self.assertRaises(ValueError):
            accounts.add_site("Bad", "ftp://custom.example/{u}")

    def test_scan_uses_builtin_when_no_sherlock(self) -> None:
        with patch.object(accounts, "_which", return_value=None):
            with patch.object(accounts, "check_site", return_value={
                "site": "X", "url": "http://x", "state": "present",
                "detail": "", "status": 200, "ms": 1, "final": "", "engine": "builtin",
            }):
                with patch.object(accounts, "load_sites", return_value=[
                    {"name": "X", "url": "http://x/{u}", "absent": (404,), "exists": (200,),
                     "marker": None, "anti": None, "reliable": True, "note": ""}
                ]):
                    rep = accounts.scan("user", threads=1, quiet_absent=False)
        self.assertEqual(rep["engines"]["builtin"], 1)
        self.assertEqual(rep["engines"]["sherlock"], 0)


# --------------------------------------------------------------------------- osint


class TestOsint(TempHomeMixin, unittest.TestCase):
    def test_whois_fields(self) -> None:
        raw = "Creation Date: 2020-01-01\nRegistrar: Foo Inc\nName Server: ns1.foo.com\nName Server: ns2.foo.com\n"
        f = osint.whois_fields(raw)
        self.assertEqual(f["created"], ["2020-01-01"])
        self.assertEqual(f["registrar"], ["Foo Inc"])
        self.assertEqual(len(f["nameserver"]), 2)

    def test_person_variants(self) -> None:
        v = osint.person_variants("John Doe")
        self.assertIn("johndoe", v)
        self.assertIn("john.doe", v)
        self.assertIn("john_doe", v)

    def test_person_variants_empty(self) -> None:
        self.assertEqual(osint.person_variants(""), [])

    def test_domain_report_invalid(self) -> None:
        rep = osint.domain_report("not a domain")
        self.assertIn("error", rep)

    def test_ip_report_invalid(self) -> None:
        rep = osint.ip_report("not-an-ip")
        self.assertIn("error", rep)

    def test_normalize_phone(self) -> None:
        self.assertEqual(osint.normalize_phone("+905551112233"), "+905551112233")
        self.assertEqual(osint.normalize_phone("05551112233"), "+905551112233")
        self.assertEqual(osint.normalize_phone("905551112233"), "+905551112233")

    def test_shodan_without_key_is_skipped(self) -> None:
        with patch.object(osint.store.SETTINGS, "key", return_value=""):
            self.assertTrue(osint.shodan_host("1.1.1.1")["skipped"])

    def test_shodan_parses_response(self) -> None:
        fake = MagicMock(ok=True, status=200, text="")
        fake.json.return_value = {"ports": [22, 443], "org": "Org", "hostnames": ["a"], "vulns": {"CVE-2": {}, "CVE-1": {}}}
        with patch.object(osint.net, "get", return_value=fake):
            rep = osint.shodan_host("1.1.1.1", key="k")
        self.assertEqual(rep["ports"], [22, 443])
        self.assertEqual(rep["vulns"], ["CVE-1", "CVE-2"])

    def test_virustotal_parses_response(self) -> None:
        fake = MagicMock(ok=True, status=200, text="")
        fake.json.return_value = {
            "data": {
                "attributes": {
                    "as_owner": "ORG",
                    "country": "US",
                    "reputation": -5,
                    "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 5},
                }
            }
        }
        with patch.object(osint.net, "get", return_value=fake):
            rep = osint.virustotal_ip("1.1.1.1", key="k")
        self.assertEqual(rep["as_owner"], "ORG")
        self.assertEqual(rep["malicious"], 2)

    def test_api_error_is_reported(self) -> None:
        fake = MagicMock(ok=False, status=401, text="denied")
        with patch.object(osint.net, "get", return_value=fake):
            self.assertIn("401", osint.shodan_host("1.1.1.1", key="k")["error"])
            self.assertIn("401", osint.virustotal_ip("1.1.1.1", key="k")["error"])

    def test_numverify_parses_and_handles_api_error(self) -> None:
        ok = MagicMock(ok=True, status=200, text="")
        ok.json.return_value = {"valid": True, "carrier": "Turk Telekom", "line_type": "mobile", "country_name": "Turkey"}
        with patch.object(osint.net, "get", return_value=ok):
            rep = osint.numverify_lookup("+905551112233", key="k")
        self.assertTrue(rep["valid"])
        self.assertEqual(rep["line_type"], "mobile")
        bad = MagicMock(ok=True, status=200, text="")
        bad.json.return_value = {"success": False, "error": {"type": "invalid_access_key", "info": "bad"}}
        with patch.object(osint.net, "get", return_value=bad):
            self.assertIn("invalid_access_key", osint.numverify_lookup("+905551112233", key="k")["error"])

    def test_domain_report_mocked(self) -> None:
        fake_dns = {"A": ["1.2.3.4"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "SOA": [], "CNAME": [], "CAA": []}
        with patch.object(osint.net, "dns_all", return_value=fake_dns):
            with patch.object(osint.net, "geo", return_value={"error": "skip"}):
                with patch.object(osint.net, "whois", return_value="__error__ none"):
                    with patch.object(osint.net, "get", return_value=MagicMock(status=0, error="x", final="", url="", text="", header=lambda k: "")):
                        with patch.object(osint.net, "port_open", return_value=False):
                            with patch.object(osint.net, "crtsh", return_value=[]):
                                with patch.object(recon_extra, "rdap_lookup", side_effect=Exception("skip")):
                                    rep = osint.domain_report("example.com", deep=False)
        self.assertEqual(rep["target"], "example.com")
        self.assertIn("rdap", rep)


class TestWebscan(TempHomeMixin, unittest.TestCase):
    def _resp(self, status=200, ok=True, headers=None, error=""):
        r = MagicMock()
        r.status = status
        r.ok = ok
        r.error = error
        headers = headers or {}
        r.header = lambda name: headers.get(name.lower(), "")
        return r

    def test_methods_parses_allow_on_error_status(self) -> None:
        with patch.object(webscan.net, "request", return_value=self._resp(405, False, {"allow": "GET, HEAD, OPTIONS"})):
            rep = webscan.http_methods("https://example.com")
        self.assertEqual(rep["allow"], ["GET", "HEAD", "OPTIONS"])
        self.assertEqual(rep["dangerous"], [])

    def test_methods_flags_dangerous(self) -> None:
        with patch.object(webscan.net, "request", return_value=self._resp(200, True, {"allow": "GET, PUT, DELETE"})):
            rep = webscan.http_methods("https://example.com")
        self.assertIn("PUT", rep["dangerous"])
        self.assertIn("DELETE", rep["dangerous"])

    def test_methods_falls_back_to_get_headers(self) -> None:
        get_resp = self._resp(200, True, {"allow": "GET, HEAD"})
        with patch.object(webscan.net, "request", return_value=self._resp(405, False, {})), patch.object(
            webscan.net, "get", return_value=get_resp
        ):
            rep = webscan.http_methods("https://example.com")
        self.assertEqual(rep["allow"], ["GET", "HEAD"])

    def test_hibp_without_key_is_skipped(self) -> None:
        with patch.object(webscan.store.SETTINGS, "key", return_value=None):
            self.assertTrue(accounts.hibp_check("a@b.com")["skipped"])


# --------------------------------------------------------------------------- data


class TestData(unittest.TestCase):
    def test_sites_unique(self) -> None:
        names = [s["name"] for s in data.SITES]
        self.assertEqual(len(names), len(set(names)))

    def test_sites_have_url(self) -> None:
        for s in data.SITES:
            self.assertIn("{u}", s["url"])

    def test_ports_unique(self) -> None:
        ports = [p for p, _ in data.TOP_PORTS]
        self.assertEqual(len(ports), len(set(ports)))

    def test_dorks_have_placeholder(self) -> None:
        for cat, items in data.DORKS.items():
            for d in items:
                self.assertIn("{t}", d, f"{cat}: {d}")

    def test_disposable_domains(self) -> None:
        self.assertIn("mailinator.com", data.DISPOSABLE_DOMAINS)

    def test_security_headers(self) -> None:
        names = [n for n, _, _ in data.SECURITY_HEADERS]
        self.assertIn("content-security-policy", names)
        self.assertIn("strict-transport-security", names)


if __name__ == "__main__":
    unittest.main()
