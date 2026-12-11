"""Settings & History module for ARGUS."""
from __future__ import annotations

from .. import config, i18n, net, store, theme, ui


def _cfg_int(cfg: dict, key: str, fallback: int) -> int:
    try:
        return int(cfg.get(key, fallback))
    except (TypeError, ValueError):
        return fallback


def menu() -> None:
    while True:
        cfg = config.load_config()
        cfg_threads = _cfg_int(cfg, "threads", 24)
        threads_val = store.SETTINGS.get("threads", cfg_threads)
        try:
            threads_val = int(threads_val)
        except (TypeError, ValueError):
            threads_val = cfg_threads
        ui.header(i18n.t("settings_title"))
        print(f"  1) {i18n.t('lang_label')}: {theme.cyan(cfg.get('lang', 'tr'))}")
        print(f"  2) {i18n.t('threads_label')}: {theme.cyan(str(threads_val))}")
        print(f"  3) {i18n.t('timeout_label')}: {theme.cyan(str(cfg.get('timeout', 12)))}")
        color_state = "OFF" if cfg.get("no_color") else "ON"
        print(f"  4) {i18n.t('color_label')}: {theme.cyan(color_state)}")
        print(f"  5) {i18n.t('history_view')} ({len(cfg.get('history', []))})")
        print(f"  6) {i18n.t('history_clear')}")
        print("  7) API anahtarlari")
        print(f"  0) {i18n.t('back')}")
        print()
        choice = ui.ask(i18n.t("select_module"), default="0")
        if choice == "0":
            return
        if choice == "1":
            new_lang = ui.choose(i18n.t("lang_label"), [("tr", "Türkçe"), ("en", "English")], default=cfg.get("lang", "tr"))
            cfg["lang"] = new_lang
            config.save_config(cfg)
            theme.ok(i18n.t("saved"))
            ui.pause()
        elif choice == "2":
            threads = ui.ask_int(i18n.t("threads_label"), default=threads_val, lo=1, hi=64)
            cfg["threads"] = threads
            config.save_config(cfg)
            store.SETTINGS["threads"] = threads
            store.SETTINGS.save()
            net.sync_state()
            theme.ok(i18n.t("saved"))
            ui.pause()
        elif choice == "3":
            timeout = ui.ask_int(i18n.t("timeout_label"), default=_cfg_int(cfg, "timeout", 12), lo=1, hi=60)
            cfg["timeout"] = timeout
            config.save_config(cfg)
            store.SETTINGS["timeout"] = float(timeout)
            store.SETTINGS.save()
            net.sync_state()
            theme.ok(i18n.t("saved"))
            ui.pause()
        elif choice == "4":
            cfg["no_color"] = not bool(cfg.get("no_color", False))
            config.save_config(cfg)
            theme.init(no_color=cfg["no_color"])
            theme.ok(i18n.t("saved"))
            ui.pause()
        elif choice == "5":
            hist = cfg.get("history", [])
            if not hist:
                theme.info(i18n.t("history_empty"))
            else:
                for idx, item in enumerate(hist[:20], 1):
                    print(f"  {idx:>2}. [{item.get('module', '?')}] {item.get('target', '')}")
            ui.pause()
        elif choice == "6":
            cfg["history"] = []
            config.save_config(cfg)
            theme.ok(i18n.t("history_cleared"))
            ui.pause()
        elif choice == "7":
            keys = store.SETTINGS.get("api_keys")
            if not isinstance(keys, dict):
                keys = {}
                store.SETTINGS["api_keys"] = keys
            for name, label in (("hibp", "HIBP"), ("shodan", "Shodan"), ("virustotal", "VirusTotal"), ("numverify", "Numverify")):
                keys[name] = ui.ask(f"{label} API anahtari", default=str(keys.get(name, "") or "") or None, allow_empty=True)
            store.SETTINGS.save()
            theme.ok(i18n.t("saved"))
            ui.pause()
        else:
            theme.warn(f"{i18n.t('invalid_choice')}: {choice}")
            ui.pause()
