"""Persistent configuration and search history for ARGUS."""
from __future__ import annotations

import copy
import ctypes
import json
import locale
import os
from pathlib import Path
from typing import Any

from . import logging_setup

CONFIG_DIR = Path(os.environ.get("ARGUS_HOME") or (Path.home() / ".argus"))
CONFIG_PATH = CONFIG_DIR / "config.json"


def detect_system_lang() -> str:
    """Detect system language ('tr' or 'en') from OS/locale."""
    if os.name == "nt":
        try:
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
            if (lang_id & 0x3FF) == 0x1F:  # LANG_TURKISH
                return "tr"
            return "en"
        except Exception:
            pass
    for env_key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_key, "").strip().lower()
        if val:
            return "tr" if val.startswith("tr") else "en"
    try:
        loc, _ = locale.getlocale()
        if loc and loc.lower().startswith(("tr", "turkish")):
            return "tr"
    except Exception:
        pass
    return "en"


DEFAULT_CONFIG: dict[str, Any] = {
    "lang": detect_system_lang(),
    "threads": 24,
    "timeout": 12,
    "no_color": False,
    "history": [],
}


def load_config() -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    try:
        if CONFIG_PATH.exists():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cfg.update(data)
    except Exception:  # noqa: BLE001
        logging_setup.get_logger("config").debug("config load failed: %s", CONFIG_PATH, exc_info=True)
    if not isinstance(cfg.get("history"), list):
        cfg["history"] = []
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, CONFIG_PATH)
        try:
            from . import store

            store.secure_file(CONFIG_PATH)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        logging_setup.get_logger("config").exception("config save failed: %s", CONFIG_PATH)


def add_history(module: str, target: str, limit: int = 50) -> None:
    try:
        cfg = load_config()
        hist = cfg.get("history")
        if not isinstance(hist, list):
            hist = []
        target = str(target)
        entry = {"module": module, "target": target}
        if hist and isinstance(hist[0], dict) and hist[0].get("target") == target:
            hist[0] = entry
        else:
            hist.insert(0, entry)
        cfg["history"] = hist[:limit]
        save_config(cfg)
    except Exception:  # noqa: BLE001
        logging_setup.get_logger("config").exception("history update failed")
