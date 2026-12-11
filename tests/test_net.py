"""Focused unit tests for the ARGUS network layer (no real sockets)."""
from __future__ import annotations

import gzip
import io
import json
import socket
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from arguskit import net, store
from tests.support import TempHomeMixin


class FakeResponse:
    def __init__(self, status=200, body=b"hello", headers=None, url="http://example.com/"):
        self.status = status
        self._body = body
        self.headers = MagicMock()
        self.headers.items.return_value = (headers or {"Content-Type": "text/plain"}).items()
        self._url = url
        self.closed = False

    def read(self, size):
        return self._body[:size]

    def geturl(self):
        return self._url

    def close(self):
        self.closed = True


def fake_opener(response=None, error=None):
    opener = MagicMock()
    if error is not None:
        opener.open.side_effect = error
    else:
        opener.open.return_value = response
    return opener


class TestResp(unittest.TestCase):
    def test_resp_helpers(self) -> None:
        r = net.Resp(url="http://example.com/a", status=200, text='{"a": 1}', headers={"x": "y"}, final="http://example.com/b")
        self.assertTrue(r.ok)
        self.assertEqual(r.header("X"), "y")
        self.assertEqual(r.json(), {"a": 1})
        self.assertEqual(r.host, "example.com")
        self.assertEqual(r.body_lower, '{"a": 1}')
        self.assertFalse(net.Resp(url="x", status=500).ok)
        self.assertIsNone(net.Resp(url="x", text="nope").json())


class TestRequest(TempHomeMixin, unittest.TestCase):
    def test_unsupported_scheme(self) -> None:
        r = net.get("ftp://example.com")
        self.assertEqual(r.status, 0)
        self.assertIn("sema", r.error)

    def test_dry_run(self) -> None:
        store.SETTINGS["dry_run"] = True
        r = net.get("http://example.com")
        self.assertIn("dry-run", r.error)

    def test_fail_closed_without_proxy(self) -> None:
        state = net.snapshot_state()
        try:
            net.STATE["proxy_enabled"] = True
            net.set_proxy_provider(lambda: None)
            r = net.get("http://example.com")
        finally:
            net.restore_state(state)
        self.assertIn("proxy", r.error)

    def test_get_success(self) -> None:
        resp = FakeResponse(body=b'{"ok": true}', headers={"Content-Type": "application/json"})
        opener = fake_opener(resp)
        with patch.object(net.urllib.request, "build_opener", return_value=opener), patch.object(net.time, "sleep"):
            r = net.get("http://example.com")
        self.assertTrue(r.ok)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json(), {"ok": True})
        self.assertEqual(r.size, len(b'{"ok": true}'))
        self.assertGreaterEqual(r.elapsed, 0.0)

    def test_post_dict_and_str(self) -> None:
        resp = FakeResponse()
        opener = fake_opener(resp)
        with patch.object(net.urllib.request, "build_opener", return_value=opener):
            for data in ({"a": "b"}, "raw"):
                r = net.post("http://example.com", data=data)
                self.assertTrue(r.ok)
                request = opener.open.call_args.args[0]
                self.assertIsNotNone(request.data)

    def test_get_data_appends_query(self) -> None:
        opener = fake_opener(FakeResponse())
        with patch.object(net.urllib.request, "build_opener", return_value=opener):
            net.get("http://example.com?x=1", data={"a": "b"})
        request = opener.open.call_args.args[0]
        self.assertIn("a=b", request.full_url)
        self.assertIsNone(request.data)

    def test_http_error_is_captured(self) -> None:
        headers = MagicMock()
        headers.items.return_value = [("Content-Type", "text/plain")]
        err = urllib.error.HTTPError(
            "http://example.com", 404, "not found", headers, io.BytesIO(b"missing")
        )
        opener = fake_opener(error=err)
        with patch.object(net.urllib.request, "build_opener", return_value=opener):
            r = net.get("http://example.com")
        self.assertEqual(r.status, 404)
        self.assertEqual(r.text, "missing")
        self.assertFalse(r.ok)

    def test_retry_on_429_then_success(self) -> None:
        opener = MagicMock()
        opener.open.side_effect = [
            FakeResponse(status=429, headers={"Retry-After": "0"}),
            FakeResponse(status=200),
        ]
        with patch.object(net.urllib.request, "build_opener", return_value=opener), patch.object(net.time, "sleep"):
            r = net.get("http://example.com", retries=1)
        self.assertEqual(r.status, 200)
        self.assertEqual(opener.open.call_count, 2)

    def test_retry_on_network_error_then_fail(self) -> None:
        opener = fake_opener(error=urllib.error.URLError("down"))
        with patch.object(net.urllib.request, "build_opener", return_value=opener), patch.object(net.time, "sleep"):
            r = net.get("http://example.com", retries=1)
        self.assertEqual(r.status, 0)
        self.assertIn("URLError", r.error)
        self.assertEqual(opener.open.call_count, 2)

    def test_socks_proxy_handlers_selected(self) -> None:
        state = net.snapshot_state()
        try:
            net.STATE["proxy_enabled"] = True
            net.set_proxy_provider(lambda: "socks5://127.0.0.1:1080")
            with patch.object(net.urllib.request, "build_opener", return_value=fake_opener(FakeResponse())) as build:
                net.get("http://example.com")
            handlers = build.call_args.args
            self.assertTrue(any(isinstance(h, net._SocksHTTPHandler) for h in handlers))  # noqa: SLF001
        finally:
            net.restore_state(state)

    def test_http_proxy_handler_selected(self) -> None:
        state = net.snapshot_state()
        try:
            net.STATE["proxy_enabled"] = True
            net.set_proxy_provider(lambda: "http://127.0.0.1:8080")
            with patch.object(net.urllib.request, "build_opener", return_value=fake_opener(FakeResponse())) as build:
                net.get("http://example.com")
            self.assertTrue(any(isinstance(h, net.urllib.request.ProxyHandler) for h in build.call_args.args))
        finally:
            net.restore_state(state)

    def test_no_redirect_handler(self) -> None:
        with patch.object(net.urllib.request, "build_opener", return_value=fake_opener(FakeResponse())) as build:
            net.get("http://example.com", allow_redirects=False)
        self.assertTrue(any(isinstance(h, net._NoRedirect) for h in build.call_args.args))  # noqa: SLF001


class TestDecodeAndState(TempHomeMixin, unittest.TestCase):
    def test_decode_body_gzip_deflate_and_charset(self) -> None:
        raw = gzip.compress("merhaba".encode())
        self.assertEqual(net._decode_body(raw, {"content-encoding": "gzip"}), "merhaba")  # noqa: SLF001
        import zlib

        self.assertEqual(net._decode_body(zlib.compress(b"abc"), {"content-encoding": "deflate"}), "abc")  # noqa: SLF001
        self.assertEqual(net._decode_body(b"abc", {"content-type": "text/plain; charset=iso-8859-1"}), "abc")
        self.assertEqual(net._decode_body(b"\xff", {"content-type": "text/plain; charset=no-such"}), "\ufffd")

    def test_retry_delay(self) -> None:
        self.assertEqual(net._retry_delay("2", 1.0), 2.0)  # noqa: SLF001
        self.assertEqual(net._retry_delay("nope", 1.5), 1.5)  # noqa: SLF001
        self.assertEqual(net._retry_delay("999", 1.0), 30.0)  # noqa: SLF001
        self.assertEqual(net._retry_delay("-1", 1.0), 0.0)  # noqa: SLF001

    def test_state_snapshot_restore_and_sync(self) -> None:
        snap = net.snapshot_state()
        self.assertIsInstance(snap, dict)
        store.SETTINGS.update({"timeout": 3.0, "delay": 0.0, "verify_tls": True, "max_body": 100, "use_proxy": True})
        net.sync_state()
        self.assertEqual(net.STATE["timeout"], 3.0)
        self.assertTrue(net.STATE["verify_tls"])
        self.assertEqual(net.STATE["max_body"], 100)
        self.assertTrue(net.STATE["proxy_enabled"])
        store.SETTINGS.update({"timeout": "bad", "delay": "bad", "max_body": "bad"})
        net.sync_state()
        self.assertEqual(net.STATE["timeout"], 3.0)
        net.restore_state(snap)

    def test_proxy_provider(self) -> None:
        state = net.snapshot_state()
        try:
            net.set_proxy_provider(lambda: "http://p:1")
            net.STATE["proxy_enabled"] = True
            self.assertEqual(net.current_proxy(), "http://p:1")
            self.assertTrue(net.proxy_enabled())
            net.set_proxy_provider(lambda: (_ for _ in ()).throw(RuntimeError("x")))
            self.assertIsNone(net.current_proxy())
            net.set_proxy_provider(None)
            self.assertFalse(net.proxy_enabled())
        finally:
            net.restore_state(state)

    def test_rand_ua(self) -> None:
        self.assertTrue(net.rand_ua())

    def test_wait_delay(self) -> None:
        state = net.snapshot_state()
        try:
            net.STATE["delay"] = 0
            net.wait("example.com")
            net.STATE["delay"] = 0.5
            with patch.object(net.time, "sleep") as sleep:
                net.wait(None)
                net.wait("example.com")
                net.wait("example.com")
            self.assertEqual(sleep.call_count, 2)
        finally:
            net.restore_state(state)

    def test_cookie_jar_per_thread(self) -> None:
        self.assertIs(net._cookie_jar(), net._cookie_jar())  # noqa: SLF001


class TestDns(TempHomeMixin, unittest.TestCase):
    def test_doh_parses_and_caches(self) -> None:
        net._dns_cache.clear()  # noqa: SLF001
        payload = {"Answer": [{"type": 1, "data": "1.2.3.4"}, {"type": 1, "data": "1.2.3.4"}]}
        r = net.Resp(url="x", status=200, text=json.dumps(payload))
        with patch.object(net, "get", return_value=r) as mock_get:
            first = net.doh("example.com", "A")
            second = net.doh("example.com", "A")
        self.assertEqual(first, ["1.2.3.4"])
        self.assertEqual(second, first)
        self.assertEqual(mock_get.call_count, 1)

    def test_doh_dry_run(self) -> None:
        store.SETTINGS["dry_run"] = True
        self.assertEqual(net.doh("example.com"), [])

    def test_doh_any_type(self) -> None:
        r = net.Resp(url="x", status=200, text=json.dumps({"Answer": [{"type": 99, "data": "v"}]}))
        net._dns_cache.clear()  # noqa: SLF001
        with patch.object(net, "get", return_value=r):
            self.assertEqual(net.doh("example.com", "ANY"), ["v"])

    def test_dns_all(self) -> None:
        with patch.object(net, "doh", side_effect=lambda name, t: [t]):
            out = net.dns_all("example.com")
        self.assertEqual(out["A"], ["A"])
        self.assertEqual(len(out), 8)

    def test_resolve_fallback_and_error(self) -> None:
        with patch.object(net, "doh", return_value=[]), patch.object(
            net.socket, "gethostbyname_ex", return_value=("h", [], ["1.1.1.1", "2.2.2.2", "1.1.1.1"])
        ):
            self.assertEqual(net.resolve("h"), ["1.1.1.1", "2.2.2.2"])
        with patch.object(net, "doh", return_value=[]), patch.object(
            net.socket, "gethostbyname_ex", side_effect=socket.gaierror("nx")
        ):
            self.assertEqual(net.resolve("h"), [])

    def test_resolve_doh_result(self) -> None:
        with patch.object(net, "doh", return_value=["9.9.9.9"]):
            self.assertEqual(net.resolve("h"), ["9.9.9.9"])

    def test_reverse_dns(self) -> None:
        with patch.object(net.socket, "gethostbyaddr", return_value=("h", [], [])):
            self.assertEqual(net.reverse_dns("1.1.1.1"), "h")
        with patch.object(net.socket, "gethostbyaddr", side_effect=OSError("x")):
            self.assertEqual(net.reverse_dns("1.1.1.1"), "")


class TestTlsAndSockets(TempHomeMixin, unittest.TestCase):
    def test_tls_dry_run(self) -> None:
        store.SETTINGS["dry_run"] = True
        self.assertEqual(net.tls_report("example.com")["error"], "dry-run")

    def test_tls_connection_error(self) -> None:
        with patch.object(net.socket, "create_connection", side_effect=OSError("no")):
            info = net.tls_report("example.com")
        self.assertIn("OSError", info["error"])

    def test_tls_no_certificate(self) -> None:
        sock = MagicMock()
        wrapped = MagicMock()
        wrapped.version.return_value = "TLSv1.3"
        wrapped.cipher.return_value = ("TLS_AES",)
        wrapped.getpeercert.return_value = b""
        sock.__enter__.return_value = sock
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value.__enter__.return_value = wrapped
        with patch.object(net.socket, "create_connection", return_value=sock), patch.object(
            net.ssl, "create_default_context", return_value=fake_ctx
        ):
            info = net.tls_report("example.com")
        self.assertEqual(info["tls_version"], "TLSv1.3")
        self.assertEqual(info["error"], "sertifika alinamadi")

    def test_name_fields_real_shape(self) -> None:
        cert = {"subject": ((("commonName", "example.com"),),), "issuer": ((("organizationName", "Org"),), (("commonName", "CA"),))}
        self.assertEqual(net._name_fields(cert["subject"]), {"commonName": "example.com"})  # noqa: SLF001
        self.assertEqual(net._name_fields(cert["issuer"]), {"organizationName": "Org", "commonName": "CA"})  # noqa: SLF001

    def test_tls_decode_receives_pem(self) -> None:
        sock = MagicMock()
        sock.__enter__.return_value = sock
        wrapped = MagicMock()
        wrapped.version.return_value = "TLSv1.2"
        wrapped.cipher.return_value = None
        wrapped.getpeercert.return_value = b"der-bytes"
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value.__enter__.return_value = wrapped
        captured: dict[str, str] = {}

        def decode(path):
            captured["head"] = __import__("pathlib").Path(path).read_text(encoding="ascii").splitlines()[0]
            return {}

        with patch.object(net.socket, "create_connection", return_value=sock), patch.object(
            net.ssl, "create_default_context", return_value=fake_ctx
        ), patch.object(net.ssl._ssl, "_test_decode_cert", side_effect=decode, create=True):
            info = net.tls_report("example.com")
        self.assertEqual(captured["head"], "-----BEGIN CERTIFICATE-----")
        self.assertIn("sha256", info)

    def test_tls_success(self) -> None:
        sock = MagicMock()
        sock.__enter__.return_value = sock
        wrapped = MagicMock()
        wrapped.version.return_value = "TLSv1.2"
        wrapped.cipher.return_value = None
        wrapped.getpeercert.return_value = b"der"
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value.__enter__.return_value = wrapped
        cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "CA"),), (("organizationName", "Org"),)),
            "subjectAltName": (("DNS", "example.com"),),
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "serialNumber": "01",
        }
        with patch.object(net.socket, "create_connection", return_value=sock), patch.object(
            net.ssl, "create_default_context", return_value=fake_ctx
        ), patch.object(net.ssl._ssl, "_test_decode_cert", return_value=cert, create=True):
            info = net.tls_report("example.com")
        self.assertEqual(info["subject"], "example.com")
        self.assertEqual(info["issuer"], "Org")
        self.assertEqual(info["sans"], ["example.com"])
        self.assertIn("days_left", info)

    def test_tls_bad_cert_decode(self) -> None:
        sock = MagicMock()
        sock.__enter__.return_value = sock
        wrapped = MagicMock()
        wrapped.version.return_value = "TLSv1.2"
        wrapped.cipher.return_value = None
        wrapped.getpeercert.return_value = b"der"
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value.__enter__.return_value = wrapped
        with patch.object(net.socket, "create_connection", return_value=sock), patch.object(
            net.ssl, "create_default_context", return_value=fake_ctx
        ), patch.object(net.ssl._ssl, "_test_decode_cert", side_effect=ValueError("bad"), create=True):
            info = net.tls_report("example.com")
        self.assertIn("sha256", info)

    def test_port_open(self) -> None:
        with patch.object(net.socket, "create_connection"):
            self.assertTrue(net.port_open("h", 80))
        with patch.object(net.socket, "create_connection", side_effect=OSError("x")):
            self.assertFalse(net.port_open("h", 80))
        store.SETTINGS["dry_run"] = True
        self.assertFalse(net.port_open("h", 80))

    def test_grab_banner(self) -> None:
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.recv.return_value = b"220 hello\x00"
        with patch.object(net.socket, "create_connection", return_value=sock):
            banner = net.grab_banner("h", 25)
        self.assertIn("220 hello", banner)
        with patch.object(net.socket, "create_connection", return_value=sock):
            self.assertEqual(net.grab_banner("h", 443), "tls")
        with patch.object(net.socket, "create_connection", side_effect=OSError("x")):
            self.assertEqual(net.grab_banner("h", 25), "")


class TestWhoisGeoCrtsh(TempHomeMixin, unittest.TestCase):
    def test_whois_raw_success_and_error(self) -> None:
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.recv.side_effect = [b"data", b""]
        with patch.object(net.socket, "create_connection", return_value=sock):
            self.assertEqual(net._whois_raw("s", "q"), "data")  # noqa: SLF001
        with patch.object(net.socket, "create_connection", side_effect=OSError("x")):
            self.assertIn("__error__", net._whois_raw("s", "q"))  # noqa: SLF001

    def test_whois_follows_referral(self) -> None:
        with patch.object(net, "_whois_raw", side_effect=["refer: whois.example\n", "second"]):
            self.assertEqual(net.whois("example.com"), "second")
        with patch.object(net, "_whois_raw", side_effect=["ReferralServer: whois://whois.example\n", "second"]):
            self.assertEqual(net.whois("example.com"), "second")

    def test_whois_error_and_no_referral(self) -> None:
        with patch.object(net, "_whois_raw", return_value="__error__ boom"):
            self.assertEqual(net.whois("example.com"), "__error__ boom")
        with patch.object(net, "_whois_raw", return_value="no refer here"):
            self.assertEqual(net.whois("example.com"), "no refer here")

    def test_whois_dry_run(self) -> None:
        store.SETTINGS["dry_run"] = True
        self.assertEqual(net.whois("example.com"), "__dry-run__")

    def test_geo(self) -> None:
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text='{"status":"success","query":"1"}')):
            self.assertEqual(net.geo("1.1.1.1")["query"], "1")
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text='{"status":"fail","message":"bad"}')):
            self.assertEqual(net.geo("1.1.1.1")["error"], "bad")

    def test_public_ip(self) -> None:
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text='{"ip":"1.2.3.4"}')):
            self.assertEqual(net.public_ip(), "1.2.3.4")
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text="1.2.3.4\n")):
            self.assertEqual(net.public_ip(), "1.2.3.4")
        with patch.object(net, "get", return_value=net.Resp(url="x", status=500)):
            self.assertEqual(net.public_ip(), "")

    def test_crtsh(self) -> None:
        payload = [{"name_value": "example.com\n*.sub.example.com\nevil-example.com"}]
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text=json.dumps(payload))):
            names = net.crtsh("example.com")
        self.assertEqual(names, ["example.com", "sub.example.com"])
        with patch.object(net, "get", return_value=net.Resp(url="x", status=500)):
            self.assertEqual(net.crtsh("example.com"), [])
        with patch.object(net, "get", return_value=net.Resp(url="x", status=200, text="not json")):
            self.assertEqual(net.crtsh("example.com"), [])


class TestHelpers(unittest.TestCase):
    def test_to_url_and_host_of(self) -> None:
        self.assertEqual(net.to_url("example.com"), "https://example.com")
        self.assertEqual(net.to_url("http://example.com"), "http://example.com")
        self.assertEqual(net.host_of("example.com/x"), "example.com")

    def test_is_ip(self) -> None:
        self.assertTrue(net.is_ip("1.2.3.4"))
        self.assertTrue(net.is_ip("::1"))
        self.assertTrue(net.is_ip("[::1]"))
        self.assertFalse(net.is_ip("1.2.3.999"))

    def test_is_domain(self) -> None:
        self.assertTrue(net.is_domain("example.com"))
        self.assertTrue(net.is_domain("sub.example.co.uk"))
        self.assertFalse(net.is_domain("john.doe"))
        self.assertFalse(net.is_domain("localhost"))

    def test_is_email_phone(self) -> None:
        self.assertTrue(net.is_email("a@b.com"))
        self.assertFalse(net.is_email("bad"))
        self.assertTrue(net.is_phone("+90 555 111 22 33"))
        self.assertFalse(net.is_phone("123"))

    def test_target_type(self) -> None:
        self.assertEqual(net.target_type("a@b.com"), "email")
        self.assertEqual(net.target_type("1.2.3.4"), "ip")
        self.assertEqual(net.target_type("example.com"), "domain")
        self.assertEqual(net.target_type("+905551112233"), "phone")
        self.assertEqual(net.target_type("john.doe"), "username")
        self.assertEqual(net.target_type("!!!"), "unknown")

    def test_title_and_links(self) -> None:
        self.assertEqual(net.title_of("<title> Hello \n World </title>"), "Hello World")
        self.assertEqual(net.title_of("no title"), "")
        links = net.links_of('<a href="/a">a</a><img src="http://x/b">', "http://example.com")
        self.assertEqual(links, ["http://example.com/a", "http://x/b"])

    def test_human_bytes(self) -> None:
        self.assertEqual(net.human_bytes(10), "10B")
        self.assertEqual(net.human_bytes(2048), "2.0KB")
        self.assertEqual(net.human_bytes(1024**4), "1.0TB")

    def test_stats_snapshot(self) -> None:
        s = net.stats()
        for key in ("requests", "ok", "fail", "bytes", "human_bytes"):
            self.assertIn(key, s)


if __name__ == "__main__":
    unittest.main()
