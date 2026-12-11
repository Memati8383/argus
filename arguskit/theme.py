"""ARGUS terminal theme: palette, banner, tables, progress."""
from __future__ import annotations

import os
import re
import shutil
import sys

APP_NAME = "ARGUS"
APP_VERSION = "1.0.0"
APP_TAGLINE = "All-in-one Recon & Gathering Unified Suite"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_R = "\x1b[0m"

_CODES = {
    "red": "\x1b[38;5;203m",
    "green": "\x1b[38;5;114m",
    "yellow": "\x1b[38;5;221m",
    "blue": "\x1b[38;5;75m",
    "magenta": "\x1b[38;5;177m",
    "cyan": "\x1b[38;5;80m",
    "grey": "\x1b[38;5;244m",
    "white": "\x1b[38;5;253m",
    "orange": "\x1b[38;5;215m",
    "purple": "\x1b[38;5;141m",
    "teal": "\x1b[38;5;79m",
    "pink": "\x1b[38;5;218m",
}
_STYLES = {
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "italic": "\x1b[3m",
    "under": "\x1b[4m",
}

_enabled = True

BANNER = r"""
    _    ____   ____ _   _ ____
   / \  |  _ \ / ___| | | / ___|
  / _ \ | |_) | |  _| | | \___ \
 / ___ \|  _ <| |_| | |_| |___) |
/_/   \_\_| \_\\____|\___/|____/
"""

BANNER_LINES = [ln for ln in BANNER.strip("\n").splitlines()]
BANNER_WIDTH = max(len(ln) for ln in BANNER_LINES)
_GRADIENT = ["cyan", "teal", "blue", "purple", "magenta"]


def init(no_color: bool = False) -> None:
    """Enable ANSI on Windows and decide whether color is used."""
    global _enabled
    _enabled = True
    if os.name == "nt":
        try:
            import ctypes

            k = ctypes.windll.kernel32  # type: ignore[attr-defined]
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                k.SetConsoleMode(h, mode.value | 0x0004)
        except Exception:
            pass
    if no_color or "NO_COLOR" in os.environ or os.environ.get("ARGUS_NO_COLOR"):
        _enabled = False
    elif not (sys.stdout.isatty() and sys.stderr.isatty()):
        _enabled = False


def color_on() -> bool:
    return _enabled


def c(text: object, *styles: str) -> str:
    s = str(text)
    if not _enabled or not styles:
        return s
    prefix = "".join(_STYLES.get(st, "") + _CODES.get(st, "") for st in styles)
    if not prefix:
        return s
    return f"{prefix}{s}{_R}"


# short helpers -------------------------------------------------------------
def red(t): return c(t, "red")
def green(t): return c(t, "green")
def yellow(t): return c(t, "yellow")
def blue(t): return c(t, "blue")
def cyan(t): return c(t, "cyan")
def grey(t): return c(t, "grey")
def magenta(t): return c(t, "magenta")
def orange(t): return c(t, "orange")
def bold(t): return c(t, "bold")
def dim(t): return c(t, "dim")
def accent(t): return c(t, "magenta", "bold")
def ok_tag(): return c("[+]", "green", "bold")
def bad_tag(): return c("[-]", "red", "bold")
def warn_tag(): return c("[!]", "yellow", "bold")
def info_tag(): return c("[*]", "cyan", "bold")
def arrow(): return c(">", "magenta", "bold")


def width(minimum: int = 60, maximum: int = 132) -> int:
    try:
        w = shutil.get_terminal_size((100, 30)).columns
    except Exception:
        w = 100
    return max(minimum, min(maximum, w))


def rule(char: str = "-") -> str:
    return c(char * width(), "grey")


def title(text: str) -> None:
    print()
    print(c(" " + text + " ", "bold", "white") + " " + c("-" * max(1, width() - len(text) - 3), "grey"))


def section(text: str) -> None:
    print()
    print(c(":: ", "magenta", "bold") + c(text, "bold", "white"))


def ok(msg: str) -> None:
    print(f"  {ok_tag()} {msg}")


def warn(msg: str) -> None:
    print(f"  {warn_tag()} {c(msg, 'yellow')}")


def err(msg: str) -> None:
    print(f"  {bad_tag()} {c(msg, 'red')}")


def info(msg: str) -> None:
    print(f"  {info_tag()} {msg}")


def note(msg: str) -> None:
    print(f"  {grey(msg)}")


def bullet(msg: str) -> None:
    print(f"   {c('-', 'grey')} {msg}")


def startup_animation(plat_badge: str = "WIN", no_color: bool = False) -> None:
    from . import terminal

    terminal.startup_animation(plat_badge=plat_badge, no_color=no_color)


def banner(platform_line: str = "", plat_badge: str = "") -> None:
    from . import terminal

    terminal.banner(platform_line=platform_line, plat_badge=plat_badge)


def header(crumb: str = "") -> None:
    w = width()
    left = c(" ARGUS ", "magenta", "bold") + c(" // ", "grey") + c(crumb, "white")
    right = c(f"v{APP_VERSION} ", "grey")
    fill = max(1, w - _vis(left) - _vis(right) - 2)
    print(c("-" * w, "grey"))
    print(left + " " * fill + right)
    print(c("-" * w, "grey"))


def _vis(s: str) -> int:
    return len(ANSI_RE.sub("", s))


def _trunc(s: str, limit: int) -> str:
    if _vis(s) <= limit:
        return s
    out = []
    n = 0
    i = 0
    while i < len(s) and n < limit - 1:
        m = ANSI_RE.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        out.append(s[i])
        n += 1
        i += 1
    out.append("~")
    if "\x1b" in s:
        out.append(_R)
    return "".join(out)


def _pad(s: str, size: int, align: str) -> str:
    s = _trunc(s, size)
    gap = size - _vis(s)
    if gap <= 0:
        return s
    if align == "right":
        return " " * gap + s
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    return s + " " * gap


class Table:
    """Small unicode table renderer that understands ANSI escapes."""

    def __init__(self, *headers: str, aligns: str | None = None, limit: int = 0):
        self.headers = list(headers)
        self.rows: list[list[str]] = []
        self.aligns = list(aligns) if aligns else []
        self.limit = limit

    def row(self, *cells: object) -> None:
        self.rows.append([str(x) for x in cells])

    def extend(self, rows) -> None:
        for r in rows:
            self.row(*r)

    def _align(self, idx: int) -> str:
        if idx < len(self.aligns):
            return {"l": "left", "r": "right", "c": "center"}[self.aligns[idx]]
        return "left"

    def render(self) -> str:
        cols = len(self.headers) or (len(self.rows[0]) if self.rows else 0)
        if not cols:
            return ""
        rows = self.rows[: self.limit] if self.limit else self.rows
        widths = [_vis(str(h)) for h in self.headers] if self.headers else [0] * cols
        for r in rows:
            for i in range(cols):
                cell = r[i] if i < len(r) else ""
                widths[i] = max(widths[i], _vis(cell))
        # cap wide columns and give the last one more room
        hard = max(24, width() - 6)
        for i in range(cols):
            cap = hard if i == cols - 1 else max(12, hard // 2)
            widths[i] = min(widths[i], cap)
        out = []
        if self.headers:
            head = " | ".join(_pad(c(str(h), "bold", "white"), widths[i], self._align(i)) for i, h in enumerate(self.headers))
            out.append(" " + head)
            out.append(c(" " + "-+-".join("-" * w for w in widths), "grey"))
        for r in rows:
            cells = []
            for i in range(cols):
                cell = r[i] if i < len(r) else ""
                cells.append(_pad(cell, widths[i], self._align(i)))
            out.append(" " + " | ".join(cells))
        if self.limit and len(self.rows) > self.limit:
            out.append(c(f"  ... {len(self.rows) - self.limit} more rows", "grey"))
        return "\n".join(out)

    def print(self) -> None:
        print(self.render())


def kv(items, indent: str = "  ") -> None:
    if isinstance(items, dict):
        items = list(items.items())
    key_w = max([_vis(str(k)) for k, _ in items] or [0])
    for k, v in items:
        print(f"{indent}{c(_pad(str(k), key_w, 'left'), 'grey')}  {c(v, 'white')}")


def bar(done: int, total: int, size: int = 24) -> str:
    total = max(1, total)
    filled = int(size * min(done, total) / total)
    pct = int(100 * min(done, total) / total)
    return c("#" * filled, "green") + c("-" * (size - filled), "grey") + c(f" {pct:3d}%", "white")


def progress(done: int, total: int, label: str = "") -> None:
    line = f"\r  {bar(done, total)} {label:<34.34}"
    sys.stdout.write(line)
    if done >= total:
        sys.stdout.write("\n")
    sys.stdout.flush()


def severity(level: str) -> str:
    level = level.lower()
    m = {
        "critical": ("CRIT", "red"),
        "high": ("HIGH", "orange"),
        "medium": ("MED ", "yellow"),
        "low": ("LOW ", "green"),
        "info": ("INFO", "grey"),
        "pass": ("PASS", "green"),
        "fail": ("FAIL", "red"),
    }
    tag, col = m.get(level, (level[:4].upper(), "white"))
    return c(tag, col, "bold")


def panel(lines, heading: str = "") -> None:
    w = width()
    inner = w - 4
    print(c("+" + "-" * (w - 2) + "+", "grey"))
    if heading:
        print(c("| ", "grey") + c(_pad(heading, inner, "left"), "bold", "white") + c(" |", "grey"))
        print(c("|" + "-" * (w - 2) + "|", "grey"))
    for ln in lines:
        print(c("| ", "grey") + _pad(ln, inner, "left") + c(" |", "grey"))
    print(c("+" + "-" * (w - 2) + "+", "grey"))


def tree(lines) -> None:
    for i, ln in enumerate(lines):
        last = i == len(lines) - 1
        print("   " + c("`-" if last else "|-", "grey") + " " + ln)
