"""ARGUS test suite (offline, no network)."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from arguskit.modules import pipeline, proxies, recon_extra
from tests.support import TempHomeMixin


class TestProxies(TempHomeMixin, unittest.TestCase):
    def test_normalize_http(self) -> None:
        url, proto, http_ok = proxies.normalize("1.2.3.4:8080")
        self.assertEqual(url, "http://1.2.3.4:8080")
        self.assertTrue(http_ok)

    def test_normalize_socks5(self) -> None:
        url, proto, http_ok = proxies.normalize("socks5://1.2.3.4:1080")
        self.assertEqual(proto, "socks5")
        self.assertFalse(http_ok)

    def test_normalize_invalid(self) -> None:
        url, _, _ = proxies.normalize("")
        self.assertEqual(url, "")

    def test_pool_add_and_pick(self) -> None:
        pool = proxies.Pool()
        pool.items = []
        n = pool.add(["1.2.3.4:8080", "5.6.7.8:9090"], source="test")
        self.assertEqual(n, 2)
        pool.items[0]["ok"] = True
        pool.items[0]["http"] = True
        pool.items[1]["ok"] = True
        pool.items[1]["http"] = True
        picked = pool.pick()
        self.assertIn(picked, ("http://1.2.3.4:8080", "http://5.6.7.8:9090"))

    def test_pool_clear_dead(self) -> None:
        pool = proxies.Pool()
        pool.items = [{"url": "http://a", "ok": False}, {"url": "http://b", "ok": True}]
        removed = pool.clear_dead()
        self.assertEqual(removed, 1)
        self.assertEqual(len(pool.items), 1)


# --------------------------------------------------------------------------- recon_extra


class TestReconExtra(unittest.TestCase):
    def test_dnsbl_invalid_ip(self) -> None:
        with self.assertRaises(ValueError):
            recon_extra.dnsbl_check("not-an-ip")

    def test_dnsbl_mocked(self) -> None:
        def fake_gethostbyname(host):
            if "spamhaus" in host:
                return "127.0.0.2"
            raise __import__("socket").gaierror("nxdomain")

        with patch.object(recon_extra.socket, "gethostbyname", side_effect=fake_gethostbyname):
            res = recon_extra.dnsbl_check("1.2.3.4")
        self.assertTrue(res["zen.spamhaus.org"])
        self.assertFalse(res["bl.spamcop.net"])

    def test_batch_resolve(self) -> None:
        def fake(host):
            if host == "a.com":
                return ["1.1.1.1"]
            return []

        with patch.object(recon_extra.net, "resolve", side_effect=fake):
            res = recon_extra.batch_resolve(["a.com", "b.com"])
        self.assertEqual(res["a.com"], "1.1.1.1")
        self.assertIsNone(res["b.com"])


# --------------------------------------------------------------------------- pipeline


class TestPipeline(TempHomeMixin, unittest.TestCase):
    def test_extract_js_endpoints(self) -> None:
        js = 'fetch("/api/users"); const u = "https://x.io/v1";'
        out = pipeline.extract_js_endpoints(js)
        self.assertIn("/api/users", out)
        self.assertIn("https://x.io/v1", out)

    def test_scan_js_secrets_aws(self) -> None:
        js = 'const k = "AKIAIOSFODNN7EXAMPLE";'
        out = pipeline.scan_js_secrets(js)
        self.assertIn("aws_access_key", out)

    def test_scan_js_secrets_clean(self) -> None:
        self.assertEqual(pipeline.scan_js_secrets("console.log(1)"), {})

    def test_extract_params(self) -> None:
        urls = ["https://x.io/?q=hello", "https://x.io/?id=5", "https://x.io/page"]
        out = pipeline.extract_params(urls)
        self.assertEqual(len(out["xss"]), 1)
        self.assertEqual(len(out["sqli"]), 1)

    def test_run_pipeline_mocked(self) -> None:
        with patch.object(pipeline.recon_extra, "crtsh_subdomains", return_value=["a.example.com", "b.example.com"]):
            with patch.object(pipeline.recon_extra, "batch_resolve", return_value={"a.example.com": "1.1.1.1", "b.example.com": None}):
                with patch.object(pipeline, "wayback_urls", return_value=["https://x.io/app.js", "https://x.io/?q=1"]):
                    with patch.object(pipeline, "scan_js_from_urls", return_value={"fetched": 1, "total_js": 1, "endpoints": ["/api"], "secrets": {}}):
                        res = pipeline.run_pipeline("example.com")
        self.assertIn("subdomains", res)
        self.assertEqual(len(res["alive"]), 1)
        self.assertEqual(res["js_fetched"], 1)


# --------------------------------------------------------------------------- data sanity
