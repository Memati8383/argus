"""Console interaction layer: menus, prompts, pager."""
from __future__ import annotations

import os
import sys

from . import i18n, theme
from .theme import c


class Quit(Exception):
    """Raised when the user asks to leave the current context."""


def clear() -> None:
    if os.environ.get("ARGUS_NO_CLEAR"):
        return
    if not sys.stdout.isatty():
        return
    # ANSI works on Windows 10+ once theme.init() enables virtual terminal mode.
    sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.flush()


def header(crumb: str) -> None:
    clear()
    theme.header(crumb)


def ask(text: str, default: str | None = None, allow_empty: bool = False) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"  {theme.arrow()} {c(text, 'white')}{c(suffix, 'grey')}: ").strip()
    except EOFError as exc:
        raise Quit() from exc
    except KeyboardInterrupt as exc:
        raise Quit() from exc
    if not val:
        if default is not None:
            return default
        if allow_empty:
            return ""
        theme.warn(i18n.t("cannot_be_empty"))
        return ask(text, default, allow_empty)
    return val


def ask_int(text: str, default: int | None = None, lo: int | None = None, hi: int | None = None) -> int:
    while True:
        raw = ask(text, str(default) if default is not None else None)
        try:
            val = int(raw)
        except ValueError:
            theme.warn(i18n.t("enter_number"))
            continue
        if lo is not None and val < lo:
            theme.warn(i18n.t("min_val").format(val=lo))
            continue
        if hi is not None and val > hi:
            theme.warn(i18n.t("max_val").format(val=hi))
            continue
        return val


def confirm(text: str, default: bool = False) -> bool:
    if os.environ.get("ARGUS_YES"):
        return True
    d = "E/h" if default else "e/H"
    raw = ask(f"{text} ({d})", "e" if default else "h").lower()
    return raw in ("e", "y", "evet", "yes", "1")


def choose(text: str, options: list[tuple[str, str]], default: str | None = None) -> str:
    for i, (val, label) in enumerate(options, 1):
        print(f"   {c(str(i), 'magenta', 'bold')}) {label}")
    raw = ask(text, default)
    if raw.isdigit() and 1 <= int(raw) <= len(options):
        return options[int(raw) - 1][0]
    values = [v for v, _ in options]
    return raw if raw in values else default or values[0]


def pause(msg: str | None = None) -> None:
    if os.environ.get("ARGUS_YES"):
        return
    label = msg if msg is not None else i18n.t("press_enter")
    try:
        input(f"\n  {c(label + ' ...', 'grey')}")
    except (EOFError, KeyboardInterrupt):
        pass


def pager(text: str) -> None:
    lines = text.splitlines()
    height = max(10, (os.get_terminal_size().lines if sys.stdout.isatty() else 40) - 6)
    for i in range(0, len(lines), height):
        print("\n".join(lines[i : i + height]))
        if i + height < len(lines):
            pause(i18n.t("continue_prompt"))
    print()


def notice(text: str) -> None:
    print()
    print("  " + c("!" * 1, "yellow", "bold") + " " + c(text, "yellow"))


def note(text: str) -> None:
    print("  " + c(text, "grey"))


class Menu:
    """Numbered menu with optional direct keys."""

    def __init__(self, title: str, items, subtitle: str = "", back: str = "Geri"):
        self.title = title
        self.subtitle = subtitle
        self.items = []
        for it in items:
            if isinstance(it, (tuple, list)) and len(it) >= 2:
                key, label = it[0], it[1]
                hint = it[2] if len(it) > 2 else ""
            else:
                key, label, hint = None, str(it), ""
            self.items.append({"key": key, "label": label, "hint": hint})
        self.back = back

    def render(self) -> None:
        theme.section(self.title)
        if self.subtitle:
            theme.note(self.subtitle)
        print()
        used = [i["key"] for i in self.items if i["key"]]
        auto = 1
        for item in self.items:
            if not item["key"]:
                while str(auto) in used:
                    auto += 1
                item["key"] = str(auto)
                used.append(str(auto))
                auto += 1
            key = item["key"]
            label = item["label"]
            line = f"   {c(key.rjust(2), 'magenta', 'bold')}) {label}"
            if item["hint"]:
                line += "  " + c(item["hint"], "grey")
            print(line)
        print()
        print(f"   {c(' 0', 'grey', 'bold')}) {c(self.back if self.back != 'Geri' else i18n.t('back'), 'grey')}")
        print(f"   {c(' q', 'grey', 'bold')}) {c(i18n.t('exit'), 'grey')}")

    def run(self) -> str | None:
        self.render()
        keys = {i["key"]: i["key"] for i in self.items}
        while True:
            try:
                raw = input(f"  {theme.arrow()} {c(i18n.t('choice_prompt'), 'grey')}: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                raise Quit()
            if raw in ("q", "quit", "exit"):
                raise Quit()
            if raw in ("0", "b", "back", ""):
                return None
            if raw in keys:
                return keys[raw]
            theme.warn("Gecersiz secim.")
