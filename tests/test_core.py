"""ARGUS test suite (offline, no network)."""
from __future__ import annotations

import json
import sys
import unittest
from unittest.mock import MagicMock, patch

from arguskit import (
    __app_name__,
    __version__,
    concurrent_ops,
    config,
    i18n,
    logging_setup,
    net,
    platform_ops,
    store,
    theme,
    workspace,
)
from arguskit.modules import osint, proxies, recon_extra, utils
from tests.support import TempHomeMixin


class TestCore(TempHomeMixin, unittest.TestCase):
    def test_version(self) -> None:
        self.assertEqual(__version__, "1.0.0")
        self.assertEqual(__app_name__, "ARGUS")

    def test_platform_detect(self) -> None:
        plat = platform_ops.detect()
        self.assertIn(plat.system, ("Windows", "Linux", "Darwin"))
        self.assertIn(plat.badge(), ("WIN", "WSL", "LNX"))
        self.assertTrue(plat.describe())

    def test_theme_no_color(self) -> None:
        theme.init(no_color=True)
        self.assertFalse(theme.color_on())
        self.assertEqual(theme.c("hello", "red", "bold"), "hello")

    def test_theme_table(self) -> None:
        theme.init(no_color=True)
        t = theme.Table("A", "B", aligns="ll")
        t.row("1", "2")
        rendered = t.render()
        self.assertIn("A", rendered)
        self.assertIn("1", rendered)

    def test_i18n(self) -> None:
        with patch.object(config, "load_config", return_value={"lang": "tr"}):
            self.assertIn("Modül", i18n.t("select_module"))
        with patch.object(config, "load_config", return_value={"lang": "en"}):
            self.assertIn("module", i18n.t("select_module").lower())

    def test_config_defaults(self) -> None:
        cfg = config.load_config()
        self.assertIn("lang", cfg)
        self.assertIn("threads", cfg)
        self.assertIsInstance(cfg.get("history"), list)

    def test_store_settings_roundtrip(self) -> None:
        s = store.Settings(self.tmp_path / "s.json")
        s["threads"] = 7
        s.save()
        s2 = store.Settings(self.tmp_path / "s.json")
        self.assertEqual(s2["threads"], 7)

    def test_store_save_report(self) -> None:
        jpath, mpath = store.save_report("test", "title", {"a": 1})
        self.assertTrue(jpath.exists())
        self.assertTrue(mpath.exists())
        data_json = json.loads(jpath.read_text(encoding="utf-8"))
        self.assertEqual(data_json["kind"], "test")
        self.assertEqual(data_json["data"]["a"], 1)

    def test_store_export_csv(self) -> None:
        path = store.export_csv("test", ["a", "b"], [[1, 2], [3, 4]])
        self.assertTrue(path.exists())
        content = path.read_text(encoding="utf-8")
        self.assertIn("a,b", content)
        self.assertIn("1,2", content)

    def test_workspace_roundtrip(self) -> None:
        ws = workspace.get_workspace("example.com", base_dir=self.tmp_path / "ws")
        workspace.save_json(ws, "rep", {"k": "v"})
        workspace.save_markdown(ws, "rep", "Title", {"Sec": ["a", "b"]})
        workspace.save_html(ws, "rep", "Title", {"Sec": ["a"]})
        self.assertTrue((ws / "rep.json").exists())
        self.assertTrue((ws / "rep.md").exists())
        self.assertTrue((ws / "rep.html").exists())

    def test_concurrent_ops(self) -> None:
        results = concurrent_ops.run_parallel(lambda x: x * 2, [1, 2, 3], max_workers=2)
        self.assertEqual(len(results), 3)
        for item, res, err in results:
            self.assertIsNone(err)
            self.assertEqual(res, item * 2)

    def test_concurrent_ops_error(self) -> None:
        def boom(x):
            if x == 2:
                raise ValueError("boom")
            return x

        results = concurrent_ops.run_parallel(boom, [1, 2, 3], max_workers=2)
        errors = [e for _, _, e in results if e is not None]
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)


# --------------------------------------------------------------------------- accounts


class TestNetHelpers(unittest.TestCase):
    def test_is_ip(self) -> None:
        self.assertTrue(osint.net.is_ip("1.2.3.4"))
        self.assertTrue(osint.net.is_ip("::1"))
        self.assertFalse(osint.net.is_ip("abc"))

    def test_is_email(self) -> None:
        self.assertTrue(osint.net.is_email("a@b.com"))
        self.assertFalse(osint.net.is_email("a@b"))
        self.assertFalse(osint.net.is_email("abc"))

    def test_is_domain(self) -> None:
        self.assertTrue(osint.net.is_domain("example.com"))
        self.assertFalse(osint.net.is_domain("localhost"))
        self.assertFalse(osint.net.is_domain("a b"))
        self.assertFalse(osint.net.is_domain("john.doe"))

    def test_target_type(self) -> None:
        self.assertEqual(osint.net.target_type("a@b.com"), "email")
        self.assertEqual(osint.net.target_type("1.2.3.4"), "ip")
        self.assertEqual(osint.net.target_type("example.com"), "domain")
        self.assertEqual(osint.net.target_type("+905551112233"), "phone")
        self.assertEqual(osint.net.target_type("john.doe"), "username")

    def test_title_of(self) -> None:
        self.assertEqual(osint.net.title_of("<title>Hello</title>"), "Hello")

    def test_human_bytes(self) -> None:
        self.assertEqual(osint.net.human_bytes(500), "500B")
        self.assertIn("KB", osint.net.human_bytes(2048))


# --------------------------------------------------------------------------- regressions


class TestRegressions(TempHomeMixin, unittest.TestCase):
    def test_config_defaults_not_shared(self) -> None:
        first = config.load_config()
        first["history"].append({"module": "x", "target": "y"})
        second = config.load_config()
        self.assertEqual(second["history"], [])

    def test_html_unescape(self) -> None:
        self.assertEqual(utils.htmlent("&lt;b&gt;", "dec"), "<b>")
        self.assertEqual(utils.htmlent("<b>"), "&lt;b&gt;")

    def test_proxy_legacy_schema_loads(self) -> None:
        path = store.HOME / "proxies.json"
        path.write_text(json.dumps([{"url": "http://1.2.3.4:8080", "ok": True}]), encoding="utf-8")
        pool = proxies.Pool()
        self.assertEqual(pool.items[0]["proto"], "http")
        self.assertTrue(pool.items[0]["http"])
        self.assertEqual(pool.pick(), "http://1.2.3.4:8080")

    def test_workspace_blocks_traversal(self) -> None:
        base = self.tmp_path / "ws"
        ws = workspace.get_workspace("..", base_dir=base)
        self.assertEqual(ws, (base / "default").resolve())

    def test_theme_can_reenable_color(self) -> None:
        import os

        fake = MagicMock()
        fake.isatty.return_value = True
        env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "ARGUS_NO_COLOR")}
        try:
            with patch.dict(os.environ, env, clear=True), patch("sys.stdout", fake), patch("sys.stderr", fake):
                theme.init(no_color=True)
                self.assertFalse(theme.color_on())
                theme.init(no_color=False)
                self.assertTrue(theme.color_on())
        finally:
            theme.init(no_color=True)

    def test_phone_country_longest_prefix(self) -> None:
        name, iso = osint.country_for_number("+905551112233")
        self.assertEqual(iso, "TR")
        self.assertNotIn(iso, ("", "BILINMIYOR"))

    def test_crtsh_strict_suffix(self) -> None:
        payload = [
            {"name_value": "evil-example.com"},
            {"name_value": "example.com\n*.sub.example.com"},
        ]
        with patch.object(recon_extra, "_get_json", return_value=payload):
            names = recon_extra.crtsh_subdomains("example.com")
        self.assertIn("example.com", names)
        self.assertIn("sub.example.com", names)
        self.assertNotIn("evil-example.com", names)

    def test_net_rejects_unknown_scheme(self) -> None:
        resp = net.get("file:///etc/passwd")
        self.assertEqual(resp.status, 0)
        self.assertIn("sema", resp.error)

    def test_net_fail_closed_without_proxy(self) -> None:
        original = dict(net.STATE)
        try:
            net.STATE["proxy_enabled"] = True
            with patch.object(net, "_proxy_provider", None):
                resp = net.get("http://example.com")
        finally:
            net.STATE.update(original)
        self.assertEqual(resp.status, 0)
        self.assertIn("proxy", resp.error)

    def test_platform_stream(self) -> None:
        lines: list[str] = []
        rc = platform_ops.BACKEND.stream([sys.executable, "-c", "print('ok')"], lines.append, timeout=30)
        self.assertEqual(rc, 0)
        self.assertIn("ok", lines)

    def test_platform_stream_timeout(self) -> None:
        lines: list[str] = []
        rc = platform_ops.BACKEND.stream(
            [sys.executable, "-c", "import time; time.sleep(10)"], lines.append, timeout=0.5
        )
        self.assertEqual(rc, 124)
        self.assertTrue(any("timeout" in line for line in lines))


class TestConfigAndWorkspace(TempHomeMixin, unittest.TestCase):
    def test_detect_language_from_env(self) -> None:
        with patch.object(config.os, "name", "posix"), patch.dict(
            config.os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "tr_TR.UTF-8"}, clear=False
        ):
            self.assertEqual(config.detect_system_lang(), "tr")
        with patch.object(config.os, "name", "posix"), patch.dict(
            config.os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "en_US.UTF-8"}, clear=False
        ):
            self.assertEqual(config.detect_system_lang(), "en")

    def test_detect_language_windows_and_locale_fallback(self) -> None:
        win32 = MagicMock()
        win32.kernel32.GetUserDefaultUILanguage.return_value = 0x1F
        with patch.object(config.os, "name", "nt"), patch.object(config.ctypes, "windll", win32, create=True):
            self.assertEqual(config.detect_system_lang(), "tr")
        win32.kernel32.GetUserDefaultUILanguage.return_value = 0x09
        with patch.object(config.os, "name", "nt"), patch.object(config.ctypes, "windll", win32, create=True):
            self.assertEqual(config.detect_system_lang(), "en")
        win32.kernel32.GetUserDefaultUILanguage.side_effect = OSError("nope")
        with patch.object(config.os, "name", "nt"), patch.object(config.ctypes, "windll", win32, create=True), patch.dict(
            config.os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": ""}, clear=False
        ), patch.object(config.locale, "getlocale", return_value=("tr_TR", "UTF-8")):
            self.assertEqual(config.detect_system_lang(), "tr")
        with patch.object(config.os, "name", "posix"), patch.dict(
            config.os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": ""}, clear=False
        ), patch.object(config.locale, "getlocale", side_effect=ValueError("x")):
            self.assertEqual(config.detect_system_lang(), "en")

    def test_load_config_paths(self) -> None:
        config.CONFIG_PATH.write_text("{not json", encoding="utf-8")
        self.assertIsInstance(config.load_config()["history"], list)
        config.CONFIG_PATH.write_text(json.dumps({"history": "bad", "lang": "tr"}), encoding="utf-8")
        cfg = config.load_config()
        self.assertEqual(cfg["history"], [])
        self.assertEqual(cfg["lang"], "tr")

    def test_history_dedup_and_limits(self) -> None:
        config.save_config({"history": []})
        config.add_history("domain", "example.com")
        config.add_history("domain", "example.com")
        cfg = config.load_config()
        self.assertEqual(len(cfg["history"]), 1)
        for i in range(4):
            config.add_history("ip", f"1.1.1.{i}", limit=3)
        self.assertEqual(len(config.load_config()["history"]), 3)

    def test_history_failure_is_logged(self) -> None:
        with patch.object(config, "load_config", side_effect=RuntimeError("boom")):
            config.add_history("domain", "example.com")

    def test_save_config_failure_is_logged(self) -> None:
        with patch.object(config.Path, "write_text", side_effect=OSError("denied")):
            config.save_config({"history": []})

    def test_workspace_exports(self) -> None:
        ws = workspace.get_workspace("example.com", base_dir=self.tmp_path / "ws")
        self.assertTrue(ws.exists())
        j = workspace.save_json(ws, "data", {"a": 1})
        self.assertIn('"a": 1', j.read_text(encoding="utf-8"))
        empty = workspace.save_csv(ws, "empty", [])
        self.assertEqual(empty.read_text(encoding="utf-8"), "")
        csv_path = workspace.save_csv(ws, "rows", [{"a": 1, "b": 2}, {"a": 3, "c": 4}])
        body = csv_path.read_text(encoding="utf-8")
        self.assertIn("a,b,c", body)
        md = workspace.save_markdown(ws, "doc", "Title", {"Sec": ["x", "y"]})
        self.assertIn("## Sec (2)", md.read_text(encoding="utf-8"))
        html_path = workspace.save_html(ws, "page", "Title <x>", {"Sec": ["<b>"]})
        page = html_path.read_text(encoding="utf-8")
        self.assertIn("Title &lt;x&gt;", page)
        self.assertIn("&lt;b&gt;", page)

    def test_workspace_default_targets(self) -> None:
        base = self.tmp_path / "ws2"
        self.assertEqual(workspace.get_workspace("", base_dir=base), (base / "default").resolve())
        self.assertEqual(workspace.get_workspace("..", base_dir=base), (base / "default").resolve())

    def test_logging_configure_reset_and_redact(self) -> None:
        logging_setup.reset()
        logging_setup.configure(self.tmp_path, verbose=False)
        logging_setup.get_logger("unit").info("hello")
        self.assertTrue((self.tmp_path / "argus.log").exists())
        logging_setup.configure(self.tmp_path / "other", verbose=True)
        logging_setup.reset()
        self.assertIn("***", logging_setup.redact("https://u:p@h/?token=abc"))


class TestStore(TempHomeMixin, unittest.TestCase):
    def test_settings_load_failure_merge_and_key(self) -> None:
        path = self.tmp_path / "bad.json"
        path.write_text("{bad", encoding="utf-8")
        s = store.Settings(path)
        self.assertEqual(s["threads"], store.DEFAULTS["threads"])
        self.assertEqual(s.key("missing"), "")
        path.write_text(json.dumps({"api_keys": {"shodan": "k"}}), encoding="utf-8")
        s2 = store.Settings(path)
        self.assertEqual(s2.key("shodan"), "k")
        self.assertEqual(s2["api_keys"]["hibp"], "")

    def test_settings_save_failure_is_logged(self) -> None:
        with patch.object(store.os, "replace", side_effect=OSError("x")):
            store.SETTINGS.save()

    def test_transient_overrides_are_not_persisted(self) -> None:
        path = self.tmp_path / "s.json"
        s = store.Settings(path)
        s["threads"] = 24
        s["dry_run"] = False
        s.save()
        s.override("threads", 8)
        s.override("dry_run", True)
        s.save()
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["threads"], 24)
        self.assertFalse(data["dry_run"])
        self.assertEqual(s["threads"], 8)
        self.assertTrue(s["dry_run"])
        s.clear_overrides()
        self.assertEqual(s["threads"], 24)
        self.assertFalse(s["dry_run"])

    def test_remember_target_without_persist_keeps_file(self) -> None:
        path = self.tmp_path / "s.json"
        s = store.Settings(path)
        s.save()
        before = path.read_text(encoding="utf-8")
        with patch.object(store, "SETTINGS", s):
            store.remember_target("example.com", persist=False)
        self.assertEqual(path.read_text(encoding="utf-8"), before)
        self.assertEqual(s["last_targets"][0], "example.com")

    def test_log_and_log_exc_failures_are_swallowed(self) -> None:
        with patch.object(store, "ensure_dirs", side_effect=OSError("x")):
            store.log("hello")
        store.log_exc("boom")
        store.log("works")
        self.assertIn("works", (store.LOG).read_text(encoding="utf-8"))

    def test_reports_export_read_and_tip(self) -> None:
        jpath, mpath = store.save_report("unit", "baslik", {"a": 1})
        self.assertTrue(jpath.exists())
        self.assertTrue(mpath.exists())
        self.assertIn("baslik", mpath.read_text(encoding="utf-8"))
        self.assertIn('"a": 1', jpath.read_text(encoding="utf-8"))
        self.assertEqual(store.read_report(jpath), jpath.read_text(encoding="utf-8"))
        self.assertIn(jpath, store.recent_reports(5))
        csv_path = store.export_csv("rows", ["a"], [[1], [2]])
        self.assertIn("a", csv_path.read_text(encoding="utf-8"))
        self.assertIn(store.tip(), store.TIPS)

    def test_remember_target_dedup_limit_and_failure(self) -> None:
        with patch.object(store, "SETTINGS", store.Settings(self.tmp_path / "s.json")):
            for i in range(15):
                store.remember_target(f"t{i}")
            self.assertEqual(len(store.SETTINGS["last_targets"]), 12)
            store.remember_target("t14")
            self.assertEqual(store.SETTINGS["last_targets"][0], "t14")
            self.assertEqual(store.SETTINGS["last_targets"].count("t14"), 1)
            with patch.object(config, "add_history", side_effect=RuntimeError("x")):
                store.remember_target("z")

    def test_secure_file_posix(self) -> None:
        with patch.object(store.os, "name", "posix"), patch.object(store.os, "chmod") as chmod:
            store.secure_file(self.tmp_path / "f")
        chmod.assert_called_once()


# --------------------------------------------------------------------------- accounts engine
