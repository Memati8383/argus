"""Kali Linux-only OSINT & Recon Arsenal module."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .. import i18n, platform_ops, theme, ui

KALI_TOOLS: list[tuple[str, str, str]] = [
    ("nmap", "nmap", "Network & port scanner"),
    ("theHarvester", "theharvester", "Email, subdomain & OSINT harvester"),
    ("amass", "amass", "OWASP attack surface & DNS mapper"),
    ("sherlock", "sherlock", "Username OSINT across social networks"),
    ("recon-ng", "recon-ng", "Modular web reconnaissance framework"),
    ("whatweb", "whatweb", "Web technology fingerprinter"),
    ("nikto", "nikto", "Web server vulnerability scanner"),
    ("gobuster", "gobuster", "Directory, DNS & vhost brute-forcer"),
    ("ffuf", "ffuf", "Fast web fuzzer"),
    ("subfinder", "subfinder", "Passive subdomain discovery"),
    ("nuclei", "nuclei", "Template-based vulnerability scanner"),
    ("httpx", "httpx-toolkit", "Fast HTTP prober"),
    ("sqlmap", "sqlmap", "Automated SQL injection tool"),
    ("dnsenum", "dnsenum", "DNS enumeration & zone transfer"),
    ("macchanger", "macchanger", "MAC address spoofer"),
    ("proxychains4", "proxychains4", "Route any tool through SOCKS/HTTP proxy"),
]


def is_kali() -> bool:
    """Return True only when running on Kali Linux (native or WSL)."""
    plat = platform_ops.detect()
    if not plat.is_linux:
        return False
    if "kali" in plat.distro.lower():
        return True
    if "kali" in os.environ.get("WSL_DISTRO_NAME", "").lower():
        return True
    try:
        os_rel = Path("/etc/os-release").read_text(errors="replace").lower()
        return "id=kali" in os_rel or "kali gnu/linux" in os_rel
    except Exception:
        return False


def check_tools() -> list[dict[str, str | bool]]:
    """Return installation status for each Kali tool."""
    out: list[dict[str, str | bool]] = []
    for bin_name, pkg_name, desc in KALI_TOOLS:
        path = shutil.which(bin_name)
        out.append({
            "bin": bin_name,
            "pkg": pkg_name,
            "desc": desc,
            "installed": path is not None,
            "path": path or "",
        })
    return out


def menu() -> None:
    ui.header(i18n.t("mod_kali"))
    if not is_kali():
        theme.err(i18n.t("kali_only_err"))
        ui.pause()
        return

    while True:
        ui.header(i18n.t("mod_kali"))
        tools = check_tools()
        installed_count = sum(1 for item in tools if item["installed"])
        theme.info(f"Kali Linux detected | Tools ready: {installed_count}/{len(tools)}")
        print()
        print(f"  1) {i18n.t('kali_list_tools')}")
        print(f"  2) {i18n.t('kali_run_tool')}")
        print(f"  3) {i18n.t('kali_install_meta')}")
        print(f"  0) {i18n.t('back')}")
        print()
        choice = ui.ask(i18n.t("select_module"), default="0")
        if choice == "0":
            return
        if choice == "1":
            for item in tools:
                tag = theme.ok_tag() if item["installed"] else theme.bad_tag()
                print(f"  {tag} {theme.bold(str(item['bin'])):<14} {theme.grey(str(item['desc']))}")
            ui.pause()
        elif choice == "2":
            bin_name = ui.ask("Tool", default="nmap")
            if not shutil.which(bin_name):
                theme.warn(f"{bin_name} not installed.")
                ui.pause()
                continue
            args = ui.ask("Args", allow_empty=True)
            cmd = [bin_name] + (args.split() if args else [])
            subprocess.run(cmd, check=False)
            ui.pause()
        elif choice == "3":
            if ui.confirm("sudo apt update && sudo apt install -y kali-tools-information-gathering"):
                subprocess.run(["sudo", "apt", "update"], check=False)
                subprocess.run(["sudo", "apt", "install", "-y", "kali-tools-information-gathering"], check=False)
            ui.pause()
        else:
            theme.warn(f"{i18n.t('invalid_choice')}: {choice}")
