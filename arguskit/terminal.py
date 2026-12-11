"""ARGUS terminal gorunumleri: Linux/WSL ve Windows icin ayri ekranlar.

Genel API: startup_animation(), banner().
Yalnizca standart kutuphane kullanir. `theme` modulunden APP_VERSION, APP_TAGLINE ve color_on() alir.

Linux/WSL : acilis kontrolleri + /proc ve /etc/os-release uzerinden sistem ozeti
Windows   : baslik cubugu + PowerShell tarzi ozellik listesi (yalnizca 16 renk)
Acilis animasyonunu atlamak icin ARGUS_NO_ANIM=1 ayarlayin.
"""
from __future__ import annotations

import getpass
import os
import platform
import shutil
import sys
import time
import unicodedata

from . import theme

LINUX_BADGES = ("LNX", "WSL")

LOGO_BLOCK = (
    " █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗",
    "██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝",
    "███████║██████╔╝██║  ███╗██║   ██║███████╗",
    "██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║",
    "██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║",
    "╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝",
)
LOGO_ASCII = (
    r"    _    ____   ____ _   _ ____",
    r"   / \  |  _ \ / ___| | | / ___|",
    r"  / _ \ | |_) | |  _| | | \___ \ ",
    r" / ___ \|  _ <| |_| | |_| |___) |",
    r"/_/   \_\_| \_\\____|\___/|____/",
)

# Anlamsal stiller: Linux 256 renk, Windows temel 16 renk kullanir.
LINUX = {"accent": "38;5;48", "key": "38;5;44", "dim": "38;5;244",
         "ok": "38;5;48", "warn": "38;5;214", "strong": "1",
         "logo": ("38;5;51", "38;5;50", "38;5;49", "38;5;48", "38;5;42", "38;5;36")}
WINDOWS = {"accent": "96", "key": "36", "dim": "90", "ok": "92",
           "warn": "93", "strong": "1", "bar": "97;44", "logo": ("96",)}


# ---------------------------------------------------------------- temel yardimcilar

def _enable_vt() -> bool:
    """Windows konsolunda ANSI islemeyi acar; ANSI kullanilabiliyorsa True doner."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        kernel = ctypes.windll.kernel32  # type: ignore[attr-defined]
        kernel.GetStdHandle.restype = ctypes.c_void_p
        handle = ctypes.c_void_p(kernel.GetStdHandle(-11))
        mode = ctypes.c_uint32()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            return bool(os.environ.get("TERM"))  # mintty ve benzeri terminaller
        return bool(kernel.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError):
        return False


def _color() -> bool:
    if "NO_COLOR" in os.environ or not sys.stdout.isatty():
        return False
    return bool(theme.color_on()) and _enable_vt()


def _unicode() -> bool:
    try:
        "█╗─■·".encode(sys.stdout.encoding or "ascii")
        return True
    except (UnicodeError, LookupError):
        return False


def _paint(text: object, *codes: object) -> str:
    if not _color() or not codes:
        return str(text)
    return f"\x1b[{';'.join(str(c) for c in codes)}m{text}\x1b[0m"


def _width() -> int:
    return min(shutil.get_terminal_size((80, 24)).columns, 80)


def _fit(text: str, limit: int) -> str:
    """Kontrol karakterlerini temizler ve metni terminal hucre genisligine gore kirpar."""
    enc = sys.stdout.encoding or "ascii"
    text = "".join(ch for ch in str(text) if ch.isprintable())
    text = text.encode(enc, "replace").decode(enc, "replace")

    def cells(ch: str) -> int:
        if unicodedata.combining(ch):
            return 0
        return 2 if unicodedata.east_asian_width(ch) in "WF" else 1

    if sum(map(cells, text)) <= limit:
        return text
    out, used = "", 0
    for ch in text:
        if used + cells(ch) > limit - 2:
            break
        out += ch
        used += cells(ch)
    return out + ".."


# ---------------------------------------------------------------- sistem bilgileri

def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _duration(seconds: float) -> str:
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    return (f"{days} gun " if days else "") + f"{hours} sa {minutes} dk"


def _meter(used: float, total: float) -> str:
    ratio = max(0.0, min(1.0, used / total))
    full, empty = ("■", "·") if _unicode() else ("#", "-")
    filled = round(ratio * 12)
    return f"{full * filled}{empty * (12 - filled)} {used:.1f}/{total:.1f} GiB"


def _user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "user"


def _linux_facts(wsl: bool) -> list[tuple[str, str]]:
    rows = []
    release = dict(
        line.split("=", 1) for line in _read("/etc/os-release").splitlines() if "=" in line
    )
    name = release.get("PRETTY_NAME", "").strip("\"'")
    if name:
        rows.append(("dagitim", name + (" (WSL)" if wsl else "")))
    rows.append(("cekirdek", f"{platform.release()} {platform.machine()}"))
    uptime = _read("/proc/uptime").split()
    if uptime:
        rows.append(("calisma", _duration(float(uptime[0]))))
    load = _read("/proc/loadavg").split()
    if load:
        rows.append(("yuk", "  ".join(load[:3])))
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        key, _, value = line.partition(":")
        if value:
            mem[key] = int(value.split()[0]) / 1048576
    if mem.get("MemTotal") and "MemAvailable" in mem:
        rows.append(("bellek", _meter(mem["MemTotal"] - mem["MemAvailable"], mem["MemTotal"])))
    shell = os.environ.get("SHELL")
    if shell:
        rows.append(("kabuk", os.path.basename(shell)))
    if hasattr(os, "geteuid"):
        rows.append(("yetki", "root" if os.geteuid() == 0 else "normal kullanici"))
    return rows


def _windows_facts() -> list[tuple[str, str]]:
    rows = []
    if platform.system() == "Windows":
        last = platform.version().split(".")[-1]
        build = int(last) if last.isdigit() else 0
        release = "11" if build >= 22000 and platform.release() == "10" else platform.release()
        rows.append(("Sistem", f"Windows {release} (build {build})"))
        rows.append(("Mimari", platform.machine()))
    rows.append(("Konsol", "Windows Terminal" if os.environ.get("WT_SESSION") else "Klasik konsol"))
    try:
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
                (n, ctypes.c_uint64) for n in
                ("total", "avail", "tp", "ap", "tv", "av", "ax")
            ]

        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        kernel = ctypes.windll.kernel32  # type: ignore[attr-defined]
        if kernel.GlobalMemoryStatusEx(ctypes.byref(status)):
            gib = 1024 ** 3
            rows.append(("Bellek", _meter((status.total - status.avail) / gib, status.total / gib)))
        kernel.GetTickCount64.restype = ctypes.c_uint64
        rows.append(("Calisma", _duration(kernel.GetTickCount64() / 1000)))
        admin = ctypes.windll.shell32.IsUserAnAdmin()  # type: ignore[attr-defined]
        rows.append(("Yetki", "Yonetici" if admin else "Standart kullanici"))
    except (ImportError, AttributeError, OSError):
        pass
    return rows


def _checks(linux: bool) -> list[tuple[bool, str, str]]:
    """Gercek ortam kontrolleri: (basarili, etiket, detay)."""
    results = [(True, "Python", platform.python_version())]
    proxy = any(os.environ.get(k) or os.environ.get(k.lower())
                for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"))
    # Proxy URL'sini asla yazdirma: icinde parola bulunabilir.
    results.append((True, "Proxy", "ortam degiskeni tanimli" if proxy else "tanimsiz"))
    tools = ("curl", "dig", "whois", "nmap") if linux else ("curl", "nslookup", "nmap")
    for tool in tools:
        found = shutil.which(tool)
        results.append((bool(found), tool, "hazir" if found else "PATH icinde yok"))
    return results


# ---------------------------------------------------------------- acilis sekansi

def startup_animation(plat_badge: str = "WIN", no_color: bool = False) -> None:
    """Gercek kontrollerin kisa acilis gunlugu. Ekrani temizlemez."""
    if no_color or os.environ.get("ARGUS_NO_ANIM") or not _color():
        return
    linux = plat_badge in LINUX_BADGES
    style = LINUX if linux else WINDOWS
    room = max(10, _width() - 22)
    print()
    for ok, label, detail in _checks(linux):
        if linux:  # systemd tarzi
            tag = _paint("  OK  ", style["ok"]) if ok else _paint(" YOK  ", style["warn"])
            print(f"[{tag}] {label:<8} {_paint(_fit(detail, room), style['dim'])}")
        else:      # PowerShell tarzi
            mark = _paint("[+]", style["ok"]) if ok else _paint("[!]", style["warn"])
            print(f"  {mark} {label:<10} {_paint(_fit(detail, room), style['dim'])}")
        sys.stdout.flush()
        time.sleep(0.06)


# ---------------------------------------------------------------- ekranlar

def _logo(style: dict, width: int) -> None:
    art = LOGO_BLOCK if _unicode() else LOGO_ASCII
    if width < max(map(len, art)) + 2:
        print("  " + _paint("ARGUS", style["accent"], style["strong"]))
        return
    for i, line in enumerate(art):
        print("  " + _paint(line, style["logo"][i % len(style["logo"])]))


def _linux_screen(platform_line: str, wsl: bool) -> None:
    s, w = LINUX, _width()
    _logo(s, w)
    print("  " + _paint(_fit(f"v{theme.APP_VERSION}  {theme.APP_TAGLINE}", w - 2), s["dim"]))
    print()
    host = _fit(f"{_user()}@{platform.node() or 'argus'}", w - 4)
    print("  " + _paint(host, s["accent"], s["strong"]))
    print("  " + _paint(("─" if _unicode() else "-") * len(host), s["dim"]))
    for key, value in _linux_facts(wsl):
        print(f"  {_paint(f'{key:<10}', s['key'])}{_fit(value, max(8, w - 12))}")
    if platform_line:
        prompt = "$".ljust(10)
        print(f"\n  {_paint(prompt, s['accent'])}{_paint(_fit(platform_line, max(8, w - 12)), s['dim'])}")


def _windows_screen(platform_line: str) -> None:
    s, w = WINDOWS, _width()
    title = _fit(f" ARGUS {theme.APP_VERSION} | Windows", w - 1)
    if _color():
        print(_paint(title.ljust(w - 1), s["bar"], s["strong"]))
    else:
        print(title.strip())
        print("=" * len(title.strip()))
    print()
    _logo(s, w)
    print("  " + _paint(_fit(theme.APP_TAGLINE, w - 2), s["dim"]))
    print()
    for key, value in _windows_facts():
        print(f"  {_paint(f'{key:<9}', s['key'])}: {_fit(value, max(8, w - 14))}")
    if platform_line:
        print()
        print(f"  {_paint('PS ARGUS>', s['accent'], s['strong'])} {_fit(platform_line, max(8, w - 13))}")


def banner(platform_line: str = "", plat_badge: str = "") -> None:
    """Isletim sistemine ozel baslangic ekranini cizer."""
    print()
    if plat_badge in LINUX_BADGES:
        _linux_screen(platform_line, plat_badge == "WSL")
    elif plat_badge == "WIN":
        _windows_screen(platform_line)
    else:
        w = _width()
        _logo(LINUX, w)
        print("  " + _fit(f"v{theme.APP_VERSION}  {theme.APP_TAGLINE}", w - 2))
        if platform_line:
            print("  " + _fit(platform_line, w - 2))
    print()


def developer_info() -> None:
    """Gelistirici iletisim ve sosyal medya hesaplarini gosterir."""
    from . import ui

    ui.clear()
    theme.section("Gelistirici")
    theme.kv(
        [
            ("Instagram", "https://instagram.com/ferit22901 (@ferit22901)"),
            ("GitHub", "https://github.com/Memati8383 (Memati8383)"),
        ]
    )
    print()
    ui.pause()
