"""Central logging and secret-redaction helpers for ARGUS."""
from __future__ import annotations

import logging
import logging.handlers
import os
import re
from pathlib import Path

_CONFIGURED = False
_CURRENT_HOME: Path | None = None


def redact(value: object) -> str:
    """Mask credentials and API keys before they reach a log or report."""
    text = str(value)
    text = re.sub(r"(://)[^/@\s]+@", r"\1***@", text)
    text = re.sub(r"(?i)(api[_-]?key|token|secret|password|passwd)=([^&\s]+)", r"\1=***", text)
    text = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", text)
    return text


def _logger() -> logging.Logger:
    logger = logging.getLogger("argus")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    return logger


def reset() -> None:
    """Close and drop all handlers (used by tests and after a home switch)."""
    global _CONFIGURED, _CURRENT_HOME
    logger = _logger()
    for handler in list(logger.handlers):
        try:
            handler.flush()
            handler.close()
        except Exception:  # noqa: BLE001 - logging must never break the tool
            pass
        logger.removeHandler(handler)
    _CONFIGURED = False
    _CURRENT_HOME = None


def configure(home: Path | None = None, verbose: bool = False) -> None:
    """Attach a rotating file handler (and optional console handler) once."""
    global _CONFIGURED, _CURRENT_HOME
    logger = _logger()
    base = Path(home or (Path(os.environ.get("ARGUS_HOME") or (Path.home() / ".argus"))))
    if (_CONFIGURED and _CURRENT_HOME is not None and base != _CURRENT_HOME) or (
        _CONFIGURED and _CURRENT_HOME is not None and not base.exists()
    ):
        reset()
        logger = _logger()
    if _CONFIGURED:
        if verbose and not any(
            isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
            for h in logger.handlers
        ):
            _attach_console(logger)
        return
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s | %(message)s")
    try:
        base.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            base / "argus.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8", delay=True
        )
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
        _CURRENT_HOME = base
    except Exception:  # noqa: BLE001 - logging must never break the tool
        pass
    if verbose:
        _attach_console(logger, fmt)
    _CONFIGURED = True


def _attach_console(logger: logging.Logger, fmt: logging.Formatter | None = None) -> None:
    fmt = fmt or logging.Formatter("%(levelname)-7s %(name)s | %(message)s")
    try:
        sh = logging.StreamHandler()
        sh.setLevel(logging.DEBUG)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    except Exception:  # noqa: BLE001
        pass


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger("argus." + name)
