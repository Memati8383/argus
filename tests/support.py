"""Shared fixtures for the ARGUS test suite."""
from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

from arguskit import config, logging_setup, net, store, theme, workspace


class TempHomeMixin:
    """Redirect store.HOME and config dir to a temp directory per test."""

    def setUp(self) -> None:  # noqa: D401
        theme.init(no_color=True)
        net.reset_caches()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self._orig_home = store.HOME
        self._orig_reports = store.REPORTS
        self._orig_cache = store.CACHE
        self._orig_log = store.LOG
        self._orig_settings_file = store.SETTINGS_FILE
        self._orig_settings = store.SETTINGS
        self._orig_workspaces = workspace.WORKSPACES_DIR
        store.HOME = self.tmp_path
        store.REPORTS = self.tmp_path / "reports"
        store.CACHE = self.tmp_path / "cache"
        store.LOG = self.tmp_path / "session.log"
        store.SETTINGS_FILE = self.tmp_path / "settings.json"
        store.SETTINGS = store.Settings(self.tmp_path / "settings.json")
        workspace.WORKSPACES_DIR = self.tmp_path / "workspaces"
        self._cfg_dir_patch = patch.object(config, "CONFIG_DIR", self.tmp_path)
        self._cfg_path_patch = patch.object(config, "CONFIG_PATH", self.tmp_path / "config.json")
        self._cfg_dir_patch.start()
        self._cfg_path_patch.start()
        store.ensure_dirs()

    def tearDown(self) -> None:  # noqa: D401
        self._cfg_path_patch.stop()
        self._cfg_dir_patch.stop()
        store.SETTINGS = self._orig_settings
        store.HOME = self._orig_home
        store.REPORTS = self._orig_reports
        store.CACHE = self._orig_cache
        store.LOG = self._orig_log
        store.SETTINGS_FILE = self._orig_settings_file
        workspace.WORKSPACES_DIR = self._orig_workspaces
        logging_setup.reset()
        net.reset_caches()
        self._tmp.cleanup()
