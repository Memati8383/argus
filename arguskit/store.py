"""Persistence: settings, reports, logs, exports."""
from __future__ import annotations

import csv
import json
import os
import time
from pathlib import Path

from . import logging_setup

HOME = Path(os.environ.get("ARGUS_HOME") or (Path.home() / ".argus"))
REPORTS = HOME / "reports"
CACHE = HOME / "cache"
LOG = HOME / "session.log"
SETTINGS_FILE = HOME / "settings.json"

DEFAULTS = {
    "threads": 24,
    "timeout": 12.0,
    "delay": 0.08,
    "verify_tls": False,
    "max_body": 140000,
    "country_code": "90",
    "use_proxy": False,
    "dry_run": False,
    "proxy_policy": "round-robin",
    "api_keys": {"hibp": "", "shodan": "", "virustotal": "", "numverify": ""},
    "last_targets": [],
}

TIPS = [
    "Ayni hedefi once 'full profile' ile tara, sonra tek tek modullere in.",
    "Proxy havuzunu 'test all' ile temizle; olu proxy taramayi yavaslatir.",
    "Toplu username taramasinda --threads 24 uzerine cikmadan once delay'i artir.",
    "Raporlar ~/.argus/reports altinda JSON ve Markdown olarak durur.",
    "HIBP anahtari girersen email breach kontrolu de calisir.",
    "Nuclei kuruluysa web taramasindan sonra 'external tools' ile sema kosabilirsin.",
    "Kali'de /usr/share/seclists varsa dir brute icin otomatik kullanilir.",
    "Windows'ta ANSI renkler icin Windows Terminal kullan, eski conhost'da soluk kalir.",
    "Bir hedefte 403 aliyorsan once WAF tespiti yap, sonra proxy ile tekrar dene.",
    "Dork'lar hedefe gore uretilir; sonucu tarayiciya 'o' ile acabilirsin.",
]


def ensure_dirs() -> None:
    for p in (HOME, REPORTS, CACHE):
        p.mkdir(parents=True, exist_ok=True)


def secure_file(path: Path) -> None:
    """Best-effort owner-only permissions for files holding credentials."""
    try:
        if os.name == "posix":
            os.chmod(path, 0o600)
    except Exception:  # noqa: BLE001
        pass


def redact(value: object) -> str:
    return logging_setup.redact(value)


def log_exc(msg: str) -> None:
    """Log an exception with traceback to the configured rotating log."""
    logging_setup.get_logger("store").exception(redact(msg))


class Settings(dict):
    def __init__(self, path: Path = SETTINGS_FILE):
        super().__init__(json.loads(json.dumps(DEFAULTS)))
        self.path = path
        self._transient: dict[str, object] = {}
        ensure_dirs()
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._merge(data)
            except Exception:  # noqa: BLE001
                logging_setup.get_logger("store").debug("settings load failed: %s", path, exc_info=True)

    def _merge(self, data: dict) -> None:
        for k, v in data.items():
            if isinstance(v, dict) and isinstance(self.get(k), dict):
                self[k].update(v)
            else:
                self[k] = v

    def override(self, key: str, value: object) -> None:
        """Set a process-local override that is never persisted to disk."""
        if key not in self._transient:
            self._transient[key] = self.get(key, None)
        self[key] = value

    def clear_overrides(self) -> None:
        for key, original in self._transient.items():
            if original is None:
                self.pop(key, None)
            else:
                self[key] = original
        self._transient.clear()

    def save(self) -> None:
        try:
            ensure_dirs()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = dict(self)
            for key, original in self._transient.items():
                if original is None:
                    payload.pop(key, None)
                else:
                    payload[key] = original
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
            secure_file(self.path)
        except Exception:  # noqa: BLE001
            log_exc(f"settings save failed: {self.path}")

    def key(self, name: str) -> str:
        return str(self.get("api_keys", {}).get(name, "") or "")


SETTINGS = Settings()


def log(msg: str) -> None:
    try:
        ensure_dirs()
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{stamp} | {redact(msg)}\n")
        secure_file(LOG)
        logging_setup.get_logger("session").info(redact(msg))
    except Exception:  # noqa: BLE001
        pass


def _slug(text: str) -> str:
    keep = [ch if (ch.isalnum() or ch in "-_.") else "_" for ch in text]
    return "".join(keep)[:60].strip("_") or "report"


def save_report(kind: str, title: str, data: dict, md: str | None = None) -> tuple[Path, Path]:
    ensure_dirs()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base = f"{stamp}_{_slug(kind)}"
    jpath = REPORTS / f"{base}.json"
    mpath = REPORTS / f"{base}.md"
    payload = {
        "tool": "ARGUS",
        "kind": kind,
        "title": title,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "data": data,
    }
    jpath.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    body = md if md is not None else "```json\n" + json.dumps(data, indent=2, ensure_ascii=False) + "\n```\n"
    mpath.write_text(
        f"# ARGUS report: {title}\n\n"
        f"- kind: `{kind}`\n- generated: {payload['generated']}\n- host: {os.uname().nodename if hasattr(os, 'uname') else os.environ.get('COMPUTERNAME', '?')}\n\n"
        + body,
        encoding="utf-8",
    )
    secure_file(jpath)
    secure_file(mpath)
    return jpath, mpath


def export_csv(name: str, headers: list[str], rows: list[list]) -> Path:
    ensure_dirs()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    path = REPORTS / f"{stamp}_{_slug(name)}.csv"
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(headers)
        for r in rows:
            w.writerow(r)
    secure_file(path)
    return path


def recent_reports(limit: int = 15) -> list[Path]:
    ensure_dirs()
    files = sorted(REPORTS.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[:limit]


def read_report(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def tip() -> str:
    import random

    return random.choice(TIPS)


def remember_target(target: str, persist: bool = True) -> None:
    lst = SETTINGS.setdefault("last_targets", [])
    if target in lst:
        lst.remove(target)
    lst.insert(0, target)
    del lst[12:]
    if persist:
        SETTINGS.save()
    try:
        from . import config

        config.add_history("target", target)
    except Exception:
        pass
