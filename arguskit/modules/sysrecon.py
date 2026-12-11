"""Native System Recon: platform adapted host, network and readiness report."""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

from .. import net, platform_ops, store, theme, ui


def _mem() -> dict:
    out = {}
    if platform_ops.IS_WINDOWS:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            out["total_gb"] = round(stat.ullTotalPhys / 2**30, 1)
            out["free_gb"] = round(stat.ullAvailPhys / 2**30, 1)
            out["load"] = f"{stat.dwMemoryLoad}%"
    else:
        try:
            info = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, _, val = line.partition(":")
                info[key.strip()] = int(val.strip().split()[0]) * 1024
            total = info.get("MemTotal", 0)
            avail = info.get("MemAvailable", 0)
            out["total_gb"] = round(total / 2**30, 1)
            out["free_gb"] = round(avail / 2**30, 1)
            out["load"] = f"{round(100 * (1 - avail / total)) if total else 0}%"
        except Exception:
            pass
    return out


def overview() -> dict:
    info = platform_ops.INFO
    mem = _mem()
    disks = platform_ops.BACKEND.disks()
    dns_rows, _ = platform_ops.BACKEND.dns_config()
    pub = net.public_ip() if net.STATE.get("timeout") else ""
    theme.section("Sistem")
    theme.kv(
        [
            ("platform", info.describe()),
            ("mod", info.badge() + (" (WSL)" if info.is_wsl else "")),
            ("kernel", info.kernel),
            ("mimari", info.arch),
            ("hostname", info.hostname),
            ("kullanici", info.user + (" (admin)" if info.admin else "")),
            ("python", info.python + " / " + sys.platform),
            ("shell", info.shell),
            ("uptime", platform_ops.BACKEND.uptime()),
            ("cpu", f"{os.cpu_count()} cekirdek"),
            ("ram", f"{mem.get('total_gb', '?')}G toplam, {mem.get('free_gb', '?')}G bos ({mem.get('load', '?')})"),
            ("public ip", pub or "-"),
            ("proxy modu", "ACIK" if store.SETTINGS.get("use_proxy") else "kapali"),
        ]
    )
    if disks:
        theme.section("Disk")
        t = theme.Table("Yol", "Toplam", "Kullanilan", "Dolu", aligns="llll")
        for row in disks:
            t.row(*row)
        t.print()
    if dns_rows:
        theme.section("DNS sunuculari")
        t = theme.Table("Arayuz", "Sunucular", aligns="ll")
        for row in dns_rows[:8]:
            t.row(*row)
        t.print()
    return {
        "platform": info.describe(),
        "is_wsl": info.is_wsl,
        "kernel": info.kernel,
        "arch": info.arch,
        "hostname": info.hostname,
        "user": info.user,
        "admin": info.admin,
        "python": info.python,
        "uptime": platform_ops.BACKEND.uptime(),
        "cpu": os.cpu_count(),
        "memory": mem,
        "disks": disks,
        "dns": dns_rows,
        "public_ip": pub,
    }


def _show(headers, rows, aligns="ll", raw: str = "", limit: int = 60) -> None:
    if rows:
        t = theme.Table(*headers, aligns=aligns, limit=limit)
        for r in rows:
            t.row(*r)
        t.print()
    elif raw:
        theme.note("ham cikti (ilk 25 satir):")
        for line in raw.splitlines()[:25]:
            print("   " + theme.c(line[:130], "grey"))
    else:
        theme.note("veri yok (yetki veya arac eksik olabilir)")


def interfaces() -> None:
    rows, raw = platform_ops.BACKEND.interfaces()
    theme.section("Ag arayuzleri")
    _show(["Arayuz", "IPv4", "Durum/GW", "MAC/Tan Mayo"], rows, "llll", raw)


def routes() -> None:
    rows, raw = platform_ops.BACKEND.routes()
    theme.section("Rotalar")
    _show(["Hedef", "Gateway", "Arayuz", "Metrik"], rows, "lllr", raw, 40)


def neighbors() -> None:
    rows, raw = platform_ops.BACKEND.neighbors()
    theme.section("Komsular (ARP/NDP)")
    _show(["IP", "MAC", "Durum", "Arayuz"], rows, "llll", raw)


def listeners() -> None:
    rows, raw = platform_ops.BACKEND.listeners()
    theme.section("Dinleyen portlar")
    _show(["Proto", "Yerel", "Surec", "Durum"], rows, "llll", raw, 80)


def firewall() -> None:
    rows, raw = platform_ops.BACKEND.firewall()
    theme.section("Firewall")
    if rows:
        _show(["Profil", "Durum", "Giris", "Cikis"], rows, "llll")
    if raw:
        for line in raw.splitlines()[:30]:
            print("   " + theme.c(line[:130], "grey"))


def processes() -> None:
    rows, raw = platform_ops.BACKEND.processes(15)
    theme.section("Surecler (cpu/mem)")
    _show(["PID", "Ad", "Kaynak"], rows, "lll", raw, 20)


def dns_config() -> None:
    rows, raw = platform_ops.BACKEND.dns_config()
    theme.section("DNS yapilandirmasi")
    _show(["Arayuz", "Sunucular"], rows, "ll", raw)


def readiness() -> dict:
    info = platform_ops.INFO
    theme.section(f"Arac hazirlik raporu ({info.badge()})")
    tools = platform_ops.tool_status()
    have = [t for t in tools if t["path"]]
    t = theme.Table("Arac", "Kategori", "Durum", "Kurulum", aligns="llll")
    for item in tools:
        t.row(item["name"], item["cat"], theme.c("var", "green") if item["path"] else theme.c("yok", "red"), "" if item["path"] else item["hint"][:52])
    t.print()
    theme.ok(f"{len(have)}/{len(tools)} arac mevcut")

    theme.section("Wordlist dizinleri")
    wt = theme.Table("Dizin", "Durum", aligns="ll")
    for path, exists in platform_ops.BACKEND.wordlist_dirs():
        wt.row(path, theme.c("var", "green") if exists else theme.c("yok", "grey"))
    wt.print()

    theme.section("Uygulama yollari")
    theme.kv(
        [
            ("home", str(store.HOME)),
            ("reports", str(store.REPORTS)),
            ("settings", str(store.SETTINGS_FILE)),
            ("wordlist (dahili)", str(store.HOME / "wordlists")),
        ]
    )
    return {"tools": tools, "have": len(have), "total": len(tools)}


def export_all() -> None:
    data = {
        "overview": overview(),
        "interfaces": platform_ops.BACKEND.interfaces()[0],
        "routes": platform_ops.BACKEND.routes()[0],
        "neighbors": platform_ops.BACKEND.neighbors()[0],
        "listeners": platform_ops.BACKEND.listeners()[0],
        "processes": platform_ops.BACKEND.processes(20)[0],
        "readiness": readiness(),
    }
    path, _ = store.save_report("system", f"system:{platform_ops.INFO.hostname}", data)
    theme.ok(f"rapor: {path}")


def menu() -> None:
    while True:
        ui.header("Native System Recon")
        m = ui.Menu(
            "Native System Recon",
            [
                ("1", "Genel bakis", "os/ram/disk/ip"),
                ("2", "Ag arayuzleri", "ip addr / Get-NetIPConfiguration"),
                ("3", "Rotalar", "ip route / Get-NetRoute"),
                ("4", "Komsular (ARP)", "ip neigh / Get-NetNeighbor"),
                ("5", "Dinleyen portlar", "ss / Get-NetTCPConnection"),
                ("6", "Firewall", "ufw-iptables / netsh"),
                ("7", "Surecler", "ps / Get-Process"),
                ("8", "DNS yapilandirmasi", "resolv.conf / Get-DnsClientServerAddress"),
                ("9", "Arac hazirlik raporu", "nuclei/sqlmap/nmap..."),
                ("10", "Hepsini raporla", "json"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                overview()
            elif choice == "2":
                interfaces()
            elif choice == "3":
                routes()
            elif choice == "4":
                neighbors()
            elif choice == "5":
                listeners()
            elif choice == "6":
                firewall()
            elif choice == "7":
                processes()
            elif choice == "8":
                dns_config()
            elif choice == "9":
                readiness()
            elif choice == "10":
                export_all()
            ui.pause()
        except ui.Quit:
            return
