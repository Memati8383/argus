"""Integration smoke tests for ARGUS.

The comprehensive offline suite lives in the repository root (``test_argus.py``).
Everything here is isolated from the real ``~/.argus`` directory.
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arguskit import __main__, config, logging_setup, net, store, theme, ui, workspace
from arguskit.modules import accounts, kali, osint, proxies, settings, sysrecon, utils, webscan


class IsolatedHome(unittest.TestCase):
    def setUp(self) -> None:
        os_env = __import__("os").environ
        self._env_backup = {
            key: os.environ.get(key) for key in ("ARGUS_NO_COLOR", "ARGUS_NO_CLEAR", "ARGUS_YES")
        }
        os_env["ARGUS_NO_CLEAR"] = "1"
        theme.init(no_color=True)
        net.reset_caches()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self._orig = {
            "HOME": store.HOME,
            "REPORTS": store.REPORTS,
            "CACHE": store.CACHE,
            "LOG": store.LOG,
            "SETTINGS_FILE": store.SETTINGS_FILE,
            "SETTINGS": store.SETTINGS,
            "WORKSPACES": workspace.WORKSPACES_DIR,
        }
        store.HOME = self.tmp_path
        store.REPORTS = self.tmp_path / "reports"
        store.CACHE = self.tmp_path / "cache"
        store.LOG = self.tmp_path / "session.log"
        store.SETTINGS_FILE = self.tmp_path / "settings.json"
        store.SETTINGS = store.Settings(self.tmp_path / "settings.json")
        workspace.WORKSPACES_DIR = self.tmp_path / "workspaces"
        self._patches = [
            patch.object(config, "CONFIG_DIR", self.tmp_path),
            patch.object(config, "CONFIG_PATH", self.tmp_path / "config.json"),
        ]
        for p in self._patches:
            p.start()
        store.ensure_dirs()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        store.HOME = self._orig["HOME"]
        store.REPORTS = self._orig["REPORTS"]
        store.CACHE = self._orig["CACHE"]
        store.LOG = self._orig["LOG"]
        store.SETTINGS_FILE = self._orig["SETTINGS_FILE"]
        store.SETTINGS = self._orig["SETTINGS"]
        workspace.WORKSPACES_DIR = self._orig["WORKSPACES"]
        for key, value in self._env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        logging_setup.reset()
        net.reset_caches()
        self._tmp.cleanup()


class TestMenuSmoke(IsolatedHome):
    def test_all_menus_back_out_cleanly(self) -> None:
        for mod in (osint, accounts, webscan, utils, proxies, sysrecon, settings, kali):
            with self.subTest(module=mod.__name__):
                with patch("builtins.input", return_value="0"), patch("sys.stdout", io.StringIO()):
                    try:
                        mod.menu()
                    except ui.Quit:
                        pass

    def test_main_and_direct_flags(self) -> None:
        with patch("builtins.input", return_value="0"), patch("sys.stdout", io.StringIO()):
            self.assertEqual(__main__.main(["--no-color"]), 0)
            for flag in ("--osint", "--accounts", "--webscan", "--utils", "--proxies", "--sysrecon", "--settings"):
                with self.subTest(flag=flag):
                    self.assertEqual(__main__.main(["--no-color", flag]), 0)

    def test_cli_threads_and_timeout_override(self) -> None:
        with patch("builtins.input", return_value="0"), patch("sys.stdout", io.StringIO()):
            self.assertEqual(__main__.main(["--no-color", "--threads", "8", "--timeout", "5"]), 0)
        self.assertEqual(store.SETTINGS["threads"], 8)
        self.assertEqual(net.STATE["timeout"], 5.0)


class TestCliScanMode(IsolatedHome):
    def test_scan_requires_target(self) -> None:
        with patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()):
            self.assertEqual(__main__.main(["--no-color", "--scan", "domain"]), 2)

    def test_scan_emits_json(self) -> None:
        out = io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", io.StringIO()):
            rc = __main__.main(["--no-color", "--dry-run", "--json", "--scan", "domain", "--target", "example.com"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["action"], "domain")
        self.assertEqual(payload["target"], "example.com")

    def test_scan_writes_output_file(self) -> None:
        target = self.tmp_path / "out.json"
        with patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()):
            rc = __main__.main(
                ["--no-color", "--dry-run", "--json", "--scan", "ip", "--target", "127.0.0.1", "--output", str(target)]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(payload["action"], "ip")

    def test_scan_failure_returns_one(self) -> None:
        with patch.object(__main__, "_run_scan", side_effect=RuntimeError("boom")), patch(
            "sys.stdout", io.StringIO()
        ), patch("sys.stderr", io.StringIO()):
            rc = __main__.main(["--no-color", "--json", "--scan", "domain", "--target", "example.com"])
        self.assertEqual(rc, 1)

    def test_invalid_target_payload_returns_one(self) -> None:
        out = io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", io.StringIO()):
            rc = __main__.main(["--no-color", "--json", "--scan", "domain", "--target", "not a domain"])
        self.assertEqual(rc, 1)
        self.assertIn("error", json.loads(out.getvalue()))


class TestLoggingAndProxyInternals(IsolatedHome):
    def test_redaction(self) -> None:
        text = logging_setup.redact("https://user:pass@host/x?api_key=abc&token=def Bearer zzz")
        self.assertNotIn("user:pass", text)
        self.assertNotIn("abc", text)
        self.assertNotIn("def", text)
        self.assertIn("***", text)

    def test_proxy_parts(self) -> None:
        scheme, host, port, user, password = net._proxy_parts("socks5://u:p@127.0.0.1:1080")  # noqa: SLF001
        self.assertEqual((scheme, host, port, user, password), ("socks5", "127.0.0.1", 1080, "u", "p"))

    def test_socks5_handshake(self) -> None:
        class FakeSock:
            def __init__(self) -> None:
                self.sent = b""
                self.buf = b"\x05\x00" + b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"

            def settimeout(self, _timeout) -> None:
                pass

            def sendall(self, data) -> None:
                self.sent += data

            def recv(self, size) -> bytes:
                chunk, self.buf = self.buf[:size], self.buf[size:]
                return chunk

            def close(self) -> None:
                pass

        fake = FakeSock()
        with patch.object(net.socket, "create_connection", return_value=fake):
            sock = net._socks5_connect("socks5://127.0.0.1:1080", "example.com", 443, 2.0)  # noqa: SLF001
        self.assertIs(sock, fake)
        self.assertIn(b"example.com", fake.sent)
        self.assertTrue(fake.sent.startswith(b"\x05\x01\x00"))

    def test_socks4_handshake(self) -> None:
        class FakeSock:
            def __init__(self) -> None:
                self.sent = b""
                self.buf = b"\x00\x5a\x00\x00\x00\x00\x00\x00"

            def settimeout(self, _timeout) -> None:
                pass

            def sendall(self, data) -> None:
                self.sent += data

            def recv(self, size) -> bytes:
                chunk, self.buf = self.buf[:size], self.buf[size:]
                return chunk

            def close(self) -> None:
                pass

        fake = FakeSock()
        with patch.object(net.socket, "create_connection", return_value=fake):
            sock = net._socks4_connect("socks4://127.0.0.1:1080", "example.com", 80, 2.0)  # noqa: SLF001
        self.assertIs(sock, fake)
        self.assertTrue(fake.sent.startswith(b"\x04\x01"))


class TestIsolationGuarantees(IsolatedHome):
    def test_settings_are_written_under_temp_home(self) -> None:
        store.SETTINGS["threads"] = 3
        store.SETTINGS.save()
        self.assertTrue((self.tmp_path / "settings.json").exists())

    def test_config_history_stays_in_temp_dir(self) -> None:
        config.add_history("unit", "example.com")
        cfg = config.load_config()
        self.assertEqual(cfg["history"][0]["target"], "example.com")
        self.assertTrue((self.tmp_path / "config.json").exists())


class TestRuntimeContext(unittest.TestCase):
    def test_two_profiles_do_not_leak(self) -> None:
        from arguskit import runtime, workspace

        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            with runtime.activate(runtime.AppContext(home=Path(a), threads=4, timeout=3.0)):
                self.assertEqual(store.SETTINGS["threads"], 4)
                self.assertEqual(net.STATE["timeout"], 3.0)
                self.assertEqual(workspace.WORKSPACES_DIR, Path(a) / "workspaces")
                store.SETTINGS["profile"] = "a"
                store.SETTINGS.save()
            with runtime.activate(runtime.AppContext(home=Path(b), threads=9, timeout=7.0)):
                self.assertEqual(store.SETTINGS["threads"], 9)
                self.assertEqual(net.STATE["timeout"], 7.0)
                self.assertNotEqual(store.SETTINGS.get("profile"), "a")
                self.assertEqual(workspace.WORKSPACES_DIR, Path(b) / "workspaces")
                store.SETTINGS.save()
            self.assertTrue((Path(a) / "settings.json").exists())
            self.assertTrue((Path(b) / "settings.json").exists())


if __name__ == "__main__":
    unittest.main()
