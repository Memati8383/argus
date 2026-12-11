"""Explicit runtime context for ARGUS.

Historically ``store``, ``config`` and ``net`` exposed process-global state.  This
module makes that state swappable so tests, embedders and multi-profile runs can
use two independent configurations inside the same interpreter.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from unittest.mock import patch

from . import config, net, store, workspace


@dataclass
class AppContext:
    """A self-contained ARGUS profile (home directory + runtime settings)."""

    home: Path
    threads: int = 24
    timeout: float = 12.0
    delay: float = 0.08
    dry_run: bool = False
    use_proxy: bool = False
    extras: dict = field(default_factory=dict)


@contextmanager
def activate(ctx: AppContext) -> Iterator[AppContext]:
    """Temporarily bind the process globals to ``ctx`` and restore them after."""
    home = Path(ctx.home).expanduser()
    previous: dict[str, Any] = {
        "HOME": store.HOME,
        "REPORTS": store.REPORTS,
        "CACHE": store.CACHE,
        "LOG": store.LOG,
        "SETTINGS_FILE": store.SETTINGS_FILE,
        "SETTINGS": store.SETTINGS,
    }
    state = net.snapshot_state()
    patches = [
        patch.object(config, "CONFIG_DIR", home),
        patch.object(config, "CONFIG_PATH", home / "config.json"),
        patch.object(workspace, "WORKSPACES_DIR", home / "workspaces"),
    ]
    for p in patches:
        p.start()
    try:
        store.HOME = home
        store.REPORTS = home / "reports"
        store.CACHE = home / "cache"
        store.LOG = home / "session.log"
        store.SETTINGS_FILE = home / "settings.json"
        store.SETTINGS = store.Settings(store.SETTINGS_FILE)
        store.SETTINGS.update(
            {
                "threads": max(1, min(64, int(ctx.threads))),
                "timeout": max(0.1, float(ctx.timeout)),
                "delay": max(0.0, float(ctx.delay)),
                "dry_run": bool(ctx.dry_run),
                "use_proxy": bool(ctx.use_proxy),
            }
        )
        store.SETTINGS.update(ctx.extras)
        store.ensure_dirs()
        net.reset_caches()
        net.sync_state()
        yield ctx
    finally:
        net.restore_state(state)
        for p in reversed(patches):
            p.stop()
        store.SETTINGS = previous["SETTINGS"]
        store.HOME = previous["HOME"]
        store.REPORTS = previous["REPORTS"]
        store.CACHE = previous["CACHE"]
        store.LOG = previous["LOG"]
        store.SETTINGS_FILE = previous["SETTINGS_FILE"]
