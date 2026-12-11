"""Platform abstraction: Windows / Linux / WSL detection and native commands."""
from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

IS_WINDOWS = os.name == "nt"


# --------------------------------------------------------------------------- info
@dataclass
class PlatformInfo:
    system: str
    is_windows: bool
    is_linux: bool
    is_wsl: bool
    distro: str
    kernel: str
    arch: str
    hostname: str
    user: str
    python: str
    shell: str
    admin: bool

    def describe(self) -> str:
        if self.is_windows:
            return f"Windows {platform.release()} ({self.arch})"
        if self.is_wsl:
            return f"{self.distro} on WSL2 ({self.arch})"
        return f"{self.distro} ({self.kernel}, {self.arch})"

    def badge(self) -> str:
        if self.is_windows:
            return "WIN"
        if self.is_wsl:
            return "WSL"
        return "LNX"


def _distro_name() -> str:
    if IS_WINDOWS:
        return f"Windows {platform.release()}"
    try:
        rel = platform.freedesktop_os_release()
        return rel.get("PRETTY_NAME") or rel.get("NAME") or "Linux"
    except Exception:
        pass
    try:
        for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    return platform.system()


def _is_admin() -> bool:
    try:
        if IS_WINDOWS:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)
    except Exception:
        return False


def detect() -> PlatformInfo:
    rel = platform.release().lower()
    is_wsl = (not IS_WINDOWS) and ("microsoft" in rel or "wsl" in rel or "WSL_DISTRO_NAME" in os.environ)
    distro = _distro_name()
    if is_wsl and os.environ.get("WSL_DISTRO_NAME"):
        distro = f"{distro} [{os.environ['WSL_DISTRO_NAME']}]"
    shell = os.environ.get("SHELL") or ("powershell" if IS_WINDOWS else "/bin/sh")
    return PlatformInfo(
        system=platform.system(),
        is_windows=IS_WINDOWS,
        is_linux=(not IS_WINDOWS) and platform.system() == "Linux",
        is_wsl=is_wsl,
        distro=distro,
        kernel=platform.release(),
        arch=platform.machine(),
        hostname=platform.node() or "?",
        user=os.environ.get("USERNAME") or os.environ.get("USER") or "?",
        python=platform.python_version(),
        shell=Path(shell).name,  # nosec
        admin=_is_admin(),
    )


INFO = detect()


# --------------------------------------------------------------------------- backend
class Backend:
    name = "generic"

    def __init__(self) -> None:
        self._ps_ok: bool | None = None

    # -- process helpers ---------------------------------------------------
    def _flags(self) -> int:
        if IS_WINDOWS:
            return getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return 0

    def run(self, args, timeout: float = 25, cwd: str | None = None) -> tuple[int, str]:
        if isinstance(args, str):
            args = [args]
        try:
            p = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                cwd=cwd,
                creationflags=self._flags(),
            )
            out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr and p.returncode else "")
            return p.returncode, out.strip()
        except FileNotFoundError:
            return 127, f"command not found: {args[0]}"
        except subprocess.TimeoutExpired:
            return 124, f"timeout after {timeout}s: {args[0]}"
        except Exception as exc:  # noqa: BLE001
            return 1, f"{type(exc).__name__}: {exc}"

    def which(self, tool: str) -> str | None:
        return shutil.which(tool)

    def stream(self, args, on_line, timeout: float = 1800) -> int:
        """Run a tool and feed each output line to a callback.

        The child is killed when ``timeout`` seconds elapse so a hung external
        tool cannot freeze the console forever.
        """
        try:
            p = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=self._flags(),
            )
        except FileNotFoundError:
            on_line(f"command not found: {args[0]}")
            return 127

        def _pump() -> None:
            assert p.stdout is not None
            try:
                for line in p.stdout:
                    on_line(line.rstrip("\r\n"))
            except Exception:  # noqa: BLE001
                pass

        reader = threading.Thread(target=_pump, daemon=True)
        reader.start()
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            try:
                p.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
            on_line(f"timeout after {timeout}s: {args[0]}")
            return 124
        reader.join(timeout=5)
        return rc

    # -- json helper -------------------------------------------------------
    def _json(self, args, timeout: float = 25):
        rc, out = self.run(args, timeout=timeout)
        if rc != 0 or not out.strip():
            return None, out
        try:
            return json.loads(out), out
        except json.JSONDecodeError:
            return None, out

    # -- console -----------------------------------------------------------
    def clear(self) -> None:
        if os.environ.get("ARGUS_NO_CLEAR"):
            return
        sys.stdout.write("\x1b[2J\x1b[H")
        sys.stdout.flush()

    def set_title(self, text: str) -> None:
        sys.stdout.write(f"\x1b]0;{text}\x07")
        sys.stdout.flush()
        if IS_WINDOWS:
            try:
                ctypes.windll.kernel32.SetConsoleTitleW(text)  # type: ignore[attr-defined]
            except Exception:
                pass

    def open_url(self, url: str) -> bool:
        try:
            if IS_WINDOWS:
                os.startfile(url)  # type: ignore[attr-defined]
            elif INFO.is_wsl:
                if shutil.which("wslview"):
                    self.run(["wslview", url])
                else:
                    self.run(["explorer.exe", url])
            elif shutil.which("xdg-open"):
                self.run(["xdg-open", url])
            elif shutil.which("termux-open-url"):
                self.run(["termux-open-url", url])
            else:
                return False
            return True
        except Exception:
            return False

    # -- data collectors ---------------------------------------------------
    def uptime(self) -> str:
        return "?"

    def disks(self) -> list[tuple[str, str, str, str]]:
        rows = []
        try:
            for p in (Path.home(), Path("/") if not IS_WINDOWS else Path.home()):
                u = shutil.disk_usage(str(p))
                rows.append(
                    (str(p), f"{u.total / 2**30:.1f}G", f"{u.used / 2**30:.1f}G", f"{100 * u.used / max(1, u.total):.0f}%")
                )
                if IS_WINDOWS:
                    break
        except Exception:
            pass
        return rows

    def wordlist_dirs(self) -> list[tuple[str, bool]]:
        dirs = []
        home = Path.home()
        candidates = [
            home / "wordlists",
            Path.cwd() / "assets" / "wordlists",
        ]
        if not IS_WINDOWS:
            candidates += [
                Path("/usr/share/wordlists"),
                Path("/usr/share/seclists"),
                Path("/usr/share/dirb/wordlists"),
                Path("/usr/share/wfuzz/wordlist"),
                Path("/usr/share/nmap/scripts"),
            ]
        for d in candidates:
            dirs.append((str(d), d.exists()))
        return dirs

    def pkg_hint(self) -> str:
        return "bilinmiyor"

    # -- platform data (overridden by concrete backends) -------------------
    def interfaces(self) -> list:
        return []

    def routes(self) -> list:
        return []

    def neighbors(self) -> list:
        return []

    def listeners(self) -> list:
        return []

    def firewall(self) -> dict:
        return {}

    def dns_config(self) -> dict:
        return {}

    def processes(self, limit: int = 15) -> list:
        return []


class WindowsBackend(Backend):
    name = "windows"

    def _ps(self, script: str, timeout: float = 30) -> tuple[int, str]:
        # Force UTF-8 console output; the Windows default is the OEM code page.
        prefix = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; "
        return self.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                prefix + script,
            ],
            timeout=timeout,
        )

    def _ps_json(self, script: str, timeout: float = 30):
        rc, out = self._ps(script, timeout=timeout)
        if rc != 0 or not out.strip():
            return None, out
        try:
            return json.loads(out), out
        except json.JSONDecodeError:
            return None, out

    def uptime(self) -> str:
        try:
            ms = ctypes.windll.kernel32.GetTickCount64()  # type: ignore[attr-defined]
            secs = int(ms / 1000)
            d, rem = divmod(secs, 86400)
            h, rem = divmod(rem, 3600)
            m, _ = divmod(rem, 60)
            return f"{d}g {h}s {m}dk"
        except Exception:
            return "?"

    def interfaces(self):
        data, raw = self._ps_json(
            "Get-NetIPConfiguration | Select-Object InterfaceAlias,InterfaceDescription,"
            "@{n='IPv4';e={$_.IPv4Address.IPAddress -join ','}},"
            "@{n='GW';e={$_.IPv4DefaultGateway.NextHop -join ','}} | ConvertTo-Json -Depth 3"
        )
        if isinstance(data, dict):
            data = [data]
        rows = []
        for item in data or []:
            rows.append(
                (
                    item.get("InterfaceAlias") or "?",
                    item.get("IPv4") or "-",
                    item.get("GW") or "-",
                    (item.get("InterfaceDescription") or "")[:40],
                )
            )
        return rows, raw

    def routes(self):
        data, raw = self._ps_json(
            "Get-NetRoute -AddressFamily IPv4 | Sort-Object RouteMetric | "
            "Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric | ConvertTo-Json -Depth 2"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [
            (i.get("DestinationPrefix", "?"), i.get("NextHop", "?"), i.get("InterfaceAlias", "?"), str(i.get("RouteMetric", "")))
            for i in data or []
        ]
        return rows, raw

    def neighbors(self):
        data, raw = self._ps_json(
            "Get-NetNeighbor -AddressFamily IPv4 | Where-Object {$_.State -ne 'Unreachable'} | "
            "Select-Object -First 200 IPAddress,LinkLayerAddress,State,InterfaceAlias | ConvertTo-Json -Depth 2"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [
            (i.get("IPAddress", "?"), i.get("LinkLayerAddress", "?"), i.get("State", "?"), i.get("InterfaceAlias", ""))
            for i in data or []
        ]
        return rows, raw

    def listeners(self):
        data, raw = self._ps_json(
            "Get-NetTCPConnection -State Listen | ForEach-Object { "
            "[pscustomobject]@{Addr=$_.LocalAddress;Port=$_.LocalPort;Pid=$_.OwningProcess;"
            "Name=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName} } | "
            "Sort-Object Port | ConvertTo-Json -Depth 2"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [
            ("tcp", f"{i.get('Addr', '?')}:{i.get('Port', '?')}", i.get("Name") or "?", str(i.get("Pid", "")))
            for i in data or []
        ]
        # include UDP listeners too
        data2, _ = self._ps_json(
            "Get-NetUDPEndpoint | ForEach-Object { [pscustomobject]@{Addr=$_.LocalAddress;Port=$_.LocalPort;Pid=$_.OwningProcess;"
            "Name=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName} } | "
            "Sort-Object Port | ConvertTo-Json -Depth 2"
        )
        if isinstance(data2, dict):
            data2 = [data2]
        for i in data2 or []:
            rows.append(("udp", f"{i.get('Addr', '?')}:{i.get('Port', '?')}", i.get("Name") or "?", str(i.get("Pid", ""))))
        return rows, raw

    def firewall(self):
        data, raw = self._ps_json(
            "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [
            (i.get("Name", "?"), "acik" if i.get("Enabled") else "KAPALI", str(i.get("DefaultInboundAction", "")), str(i.get("DefaultOutboundAction", "")))
            for i in data or []
        ]
        return rows, raw

    def dns_config(self):
        data, raw = self._ps_json(
            "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} | "
            "Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Depth 2"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [(i.get("InterfaceAlias", "?"), ", ".join(i.get("ServerAddresses") or [])) for i in data or []]
        return rows, raw

    def processes(self, limit: int = 15):
        data, raw = self._ps_json(
            f"Get-Process | Sort-Object -Descending WS | Select-Object -First {limit} "
            "Name,Id,@{n='MB';e={[math]::Round($_.WS/1MB,1)}} | ConvertTo-Json"
        )
        if isinstance(data, dict):
            data = [data]
        rows = [(str(i.get("Id", "")), i.get("Name", "?"), str(i.get("MB", ""))) for i in data or []]
        return rows, raw

    def pkg_hint(self) -> str:
        return "winget / scoop"


class LinuxBackend(Backend):
    name = "linux"

    def _ipj(self, args):
        data, raw = self._json(["ip", "-j"] + args)
        return data, raw

    def uptime(self) -> str:
        try:
            secs = int(float(Path("/proc/uptime").read_text().split()[0]))
            d, rem = divmod(secs, 86400)
            h, rem = divmod(rem, 3600)
            m, _ = divmod(rem, 60)
            return f"{d}g {h}s {m}dk"
        except Exception:
            rc, out = self.run(["uptime", "-p"])
            return out if rc == 0 else "?"

    def interfaces(self):
        data, raw = self._ipj(["addr", "show"])
        rows = []
        for link in data or []:
            name = link.get("ifname", "?")
            for a in link.get("addr_info", []) or []:
                if a.get("family") == "inet":
                    rows.append((name, f"{a.get('local')}/{a.get('prefixlen')}", link.get("operstate", ""), link.get("address", "")))
        if not rows:
            rc, out = self.run(["ip", "-brief", "-4", "addr"])
            raw = out
        return rows, raw

    def routes(self):
        data, raw = self._ipj(["route", "show"])
        rows = []
        for r in data or []:
            rows.append((r.get("dst", "default"), r.get("gateway", "-"), r.get("dev", "?"), str(r.get("metric", ""))))
        return rows, raw

    def neighbors(self):
        data, raw = self._ipj(["neigh", "show"])
        rows = []
        for n in data or []:
            rows.append((n.get("dst", "?"), n.get("lladdr", "?"), n.get("state", [""])[0] if isinstance(n.get("state"), list) else str(n.get("state", "")), n.get("dev", "")))
        return rows, raw

    def listeners(self):
        if self.which("ss"):
            rc, out = self.run(["ss", "-tulpn"])
        else:
            rc, out = self.run(["netstat", "-tulpn"])
        rows = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            proto = parts[0].lower()
            state = parts[1] if parts[1] in ("LISTEN", "UNCONN", "ESTAB") else ""
            local = parts[4] if state else parts[3]
            proc = parts[-1] if "/" in parts[-1] else ""
            rows.append((proto, local, proc or "-", state or "-"))
        return rows, out

    def firewall(self):
        if self.which("ufw"):
            rc, out = self.run(["ufw", "status", "verbose"])
            if rc == 0:
                return [], out
        rc, out = self.run(["iptables", "-S"], timeout=15)
        if rc != 0:
            rc, out = self.run(["nft", "list", "ruleset"], timeout=15)
        return [], out

    def dns_config(self):
        rows = []
        try:
            for line in Path("/etc/resolv.conf").read_text(errors="replace").splitlines():
                if line.strip().startswith("nameserver"):
                    rows.append(("resolv.conf", line.split()[1]))
        except Exception:
            pass
        return rows, ""

    def processes(self, limit: int = 15):
        rc, out = self.run(["ps", "-eo", "pid,comm,pcpu,pmem", "--sort=-pcpu"])
        rows = []
        for line in out.splitlines()[1 : limit + 1]:
            parts = line.split(None, 3)
            if len(parts) == 4:
                rows.append((parts[0], parts[1], f"{parts[2]}% cpu / {parts[3]}% mem"))
        return rows, out

    def pkg_hint(self) -> str:
        for mgr in ("apt", "dnf", "pacman", "zypper", "apk"):
            if self.which(mgr):
                return mgr
        return "bilinmiyor"


def backend() -> Backend:
    return WindowsBackend() if IS_WINDOWS else LinuxBackend()


BACKEND = backend()


# --------------------------------------------------------------------------- tools
TOOLS = [
    {"name": "nmap", "cat": "port/service", "win": "winget install -e --id Insecure.Nmap", "linux": "sudo apt install -y nmap"},
    {"name": "masscan", "cat": "port scan", "win": "WSL onerilir: sudo apt install masscan", "linux": "sudo apt install -y masscan"},
    {"name": "nuclei", "cat": "vuln templates", "all": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    {"name": "httpx", "cat": "http probe", "all": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"},
    {"name": "katana", "cat": "crawler", "all": "go install github.com/projectdiscovery/katana/cmd/katana@latest"},
    {"name": "naabu", "cat": "port scan", "all": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"},
    {"name": "subfinder", "cat": "subdomains", "all": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
    {"name": "dnsx", "cat": "dns", "all": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
    {"name": "ffuf", "cat": "fuzzing", "all": "go install github.com/ffuf/ffuf/v2@latest"},
    {"name": "gobuster", "cat": "dir/dns brute", "all": "go install github.com/OJ/gobuster/v3@latest"},
    {"name": "dalfox", "cat": "xss", "all": "go install github.com/hahwul/dalfox/v2@latest"},
    {"name": "sqlmap", "cat": "sqli", "all": "pip install sqlmap"},
    {"name": "nikto", "cat": "web server scan", "win": "git clone https://github.com/sullo/nikto", "linux": "sudo apt install -y nikto"},
    {"name": "wpscan", "cat": "wordpress", "win": "Docker/WSL: gem install wpscan", "linux": "sudo gem install wpscan"},
    {"name": "whatweb", "cat": "fingerprint", "win": "WSL: sudo apt install whatweb", "linux": "sudo apt install -y whatweb"},
    {"name": "amass", "cat": "attack surface", "win": "go install github.com/owasp-amass/amass/v4/...@master", "linux": "sudo snap install amass"},
    {"name": "theHarvester", "cat": "emails/subs", "all": "pip install theHarvester"},
    {"name": "recon-ng", "cat": "framework", "all": "pip install recon-ng"},
    {"name": "exiftool", "cat": "metadata", "win": "winget install -e --id exiftool", "linux": "sudo apt install -y libimage-exiftool-perl"},
    {"name": "whois", "cat": "whois", "win": "winget install -e --id whois", "linux": "sudo apt install -y whois"},
    {"name": "dig", "cat": "dns", "win": "WSL: sudo apt install dnsutils", "linux": "sudo apt install -y dnsutils"},
    {"name": "curl", "cat": "http", "win": "winget install -e --id cURL.cURL", "linux": "sudo apt install -y curl"},
    {"name": "jq", "cat": "json", "win": "winget install -e --id jqlang.jq", "linux": "sudo apt install -y jq"},
    {"name": "tshark", "cat": "pcap", "win": "winget install -e --id WiresharkFoundation.Wireshark", "linux": "sudo apt install -y tshark"},
    {"name": "go", "cat": "build tool", "win": "winget install -e --id GoLang.Go", "linux": "sudo apt install -y golang"},
]


def tool_status() -> list[dict]:
    out = []
    for t in TOOLS:
        path = BACKEND.which(t["name"])
        if not path and t["name"] == "theHarvester":
            path = BACKEND.which("theHarvester.py")
        hint = t.get("win" if INFO.is_windows else "linux") or t.get("all", "")
        out.append({"name": t["name"], "cat": t["cat"], "path": path, "hint": hint})
    return out


def install_hint(name: str) -> str:
    for t in TOOLS:
        if t["name"].lower() == name.lower():
            return t.get("win" if INFO.is_windows else "linux") or t.get("all", "?")
    npm = {"nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"}
    return npm.get(name, f"{name} icin paket yoneticisi: {BACKEND.pkg_hint()}")


def fmt_uptime() -> str:
    return BACKEND.uptime()
