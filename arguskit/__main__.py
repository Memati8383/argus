"""Main entry point and interactive console menu for ARGUS."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Callable

from . import (
    __app_name__,
    __version__,
    config,
    i18n,
    logging_setup,
    net,
    platform_ops,
    store,
    terminal,
    theme,
    ui,
)
from .modules import accounts, kali, osint, proxies, settings, sysrecon, utils, webscan

MODULES = [
    ("1", "mod_osint", "desc_osint", osint.menu),
    ("2", "mod_accounts", "desc_accounts", accounts.menu),
    ("3", "mod_webscan", "desc_webscan", webscan.menu),
    ("4", "mod_utils", "desc_utils", utils.menu),
    ("5", "mod_proxies", "desc_proxies", proxies.menu),
    ("6", "mod_sysrecon", "desc_sysrecon", sysrecon.menu),
    ("7", "mod_settings", "desc_settings", settings.menu),
    ("8", "mod_kali", "desc_kali", kali.menu),
    ("9", "Gelistirici", "Instagram & GitHub", terminal.developer_info),
]

SCAN_ACTIONS = ("domain", "ip", "phone", "username", "email", "person", "dork", "full")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description=f"{__app_name__} v{__version__} — Cross-platform OSINT & Recon Console",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--no-animation", action="store_true", help="Skip the startup animation")
    parser.add_argument("--osint", action="store_true", help="Open OSINT Intelligence directly")
    parser.add_argument("--accounts", action="store_true", help="Open Account Checker Suite directly")
    parser.add_argument("--webscan", action="store_true", help="Open Attack Surface & Web/Vuln Scanners directly")
    parser.add_argument("--utils", action="store_true", help="Open Utilities Toolkit directly")
    parser.add_argument("--proxies", action="store_true", help="Open Proxy Manager Interface directly")
    parser.add_argument("--sysrecon", action="store_true", help="Open System Recon directly")
    parser.add_argument("--settings", action="store_true", help="Open Settings & History directly")
    parser.add_argument("--kali", action="store_true", help="Open Kali Linux Arsenal (Kali-only)")
    parser.add_argument("--threads", type=int, default=None, help="Override worker thread count (1-64)")
    parser.add_argument("--timeout", type=float, default=None, help="Override network timeout in seconds")
    parser.add_argument(
        "--scan",
        choices=SCAN_ACTIONS,
        default=None,
        help="Run a single scan non-interactively (requires --target)",
    )
    parser.add_argument("--target", default=None, help="Target for --scan (domain, IP, phone, user, email, name)")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout")
    parser.add_argument("--quiet", action="store_true", help="Suppress banners and progress output")
    parser.add_argument("--output", default=None, help="Write the non-interactive result to a file")
    parser.add_argument("--verbose", action="store_true", help="Log debug output to stderr and ~/.argus/argus.log")
    parser.add_argument("--dry-run", action="store_true", help="Do not send any network requests")
    parser.add_argument("--yes", action="store_true", help="Assume yes for confirmation prompts")
    return parser


def _direct_target(args: argparse.Namespace):
    mapping = {
        "osint": osint.menu,
        "accounts": accounts.menu,
        "webscan": webscan.menu,
        "utils": utils.menu,
        "proxies": proxies.menu,
        "sysrecon": sysrecon.menu,
        "settings": settings.menu,
        "kali": kali.menu,
    }
    for flag, fn in mapping.items():
        if getattr(args, flag, False):
            return fn
    return None


def _run_scan(action: str, target: str) -> dict:
    dispatch: dict[str, Callable[[str], object]] = {
        "domain": osint.domain_report,
        "ip": osint.ip_report,
        "phone": osint.phone_report,
        "username": accounts.scan,
        "email": accounts.email_report,
        "person": osint.person_report,
        "dork": osint.dork_report,
        "full": osint.full_profile,
    }
    fn = dispatch[action]
    result = fn(target)
    if isinstance(result, dict):
        return result
    return {"result": result}


def _emit(payload: dict, args: argparse.Namespace) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
        store.secure_file(path)
        if not args.quiet and not args.json:
            theme.ok(f"cikti yazildi: {path}")
        return
    if args.json or args.quiet:
        sys.stdout.write(text + "\n")
        return
    print(text)


def _report_crash(exc: Exception, verbose: bool = False) -> None:
    """Keep an unexpected module error from tearing down the whole TUI."""
    store.log(f"module error: {type(exc).__name__}: {exc}")
    if verbose:
        import traceback

        traceback.print_exc()
    theme.err(f"beklenmeyen hata: {type(exc).__name__}: {exc}")
    theme.note(f"ayrinti: {store.LOG}")
    try:
        ui.pause()
    except (EOFError, KeyboardInterrupt):
        pass


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    store.SETTINGS.clear_overrides()

    if args.yes:
        os.environ["ARGUS_YES"] = "1"
    if args.no_animation or args.json or args.quiet or not sys.stdout.isatty():
        os.environ.setdefault("ARGUS_NO_CLEAR", "1")
        os.environ.setdefault("ARGUS_NO_COLOR", "1")

    logging_setup.configure(store.HOME, verbose=args.verbose)
    logging_setup.get_logger("cli").debug("argv=%s", argv if argv is not None else sys.argv[1:])

    if args.threads is not None:
        store.SETTINGS.override("threads", max(1, min(64, int(args.threads))))
    if args.timeout is not None:
        store.SETTINGS.override("timeout", max(1.0, min(300.0, float(args.timeout))))
    if args.dry_run:
        store.SETTINGS.override("dry_run", True)
    net.sync_state()

    cfg = config.load_config()
    theme.init(no_color=args.no_color or bool(cfg.get("no_color", False)))

    if args.scan:
        if not args.target:
            theme.err("--scan icin --target zorunlu")
            return 2
        store.remember_target(args.target, persist=False)
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                payload = _run_scan(args.scan, args.target)
        except KeyboardInterrupt:
            return 130
        except Exception as exc:  # noqa: BLE001
            store.log(f"scan failed: {type(exc).__name__}: {exc}")
            if args.verbose:
                import traceback

                traceback.print_exc()
            error = {"error": f"{type(exc).__name__}: {exc}", "action": args.scan, "target": args.target}
            if args.json or args.quiet:
                sys.stdout.write(json.dumps(error, indent=2, ensure_ascii=False) + "\n")
            else:
                theme.err(error["error"])
            return 1
        payload.setdefault("action", args.scan)
        payload.setdefault("target", args.target)
        payload.setdefault("stats", net.stats())
        _emit(payload, args)
        return 1 if payload.get("error") else 0

    proxies.init_from_settings()
    plat = platform_ops.detect()
    plat_line = f"{plat.describe()} [{plat.badge()}] | user: {plat.user} | py: {plat.python}"

    direct = _direct_target(args)
    if direct is not None:
        try:
            direct()
        except (ui.Quit, KeyboardInterrupt):
            print()
        except Exception as exc:  # noqa: BLE001
            _report_crash(exc, verbose=args.verbose)
            return 1
        return 0

    if not args.quiet:
        terminal.startup_animation(
            plat_badge=plat.badge(),
            no_color=args.no_color or bool(cfg.get("no_color", False)),
        )

    while True:
        if not args.quiet:
            ui.clear()
            terminal.banner(plat_line, plat_badge=plat.badge())
            print()
        visible_modules = [m for m in MODULES if not (m[0] == "8" and plat.is_windows)]
        if not args.quiet:
            for key, title_key, desc_key, _ in visible_modules:
                print(
                    f"  {theme.c(key, 'magenta', 'bold')}) {theme.bold(i18n.t(title_key))}  "
                    f"{theme.grey(i18n.t(desc_key))}"
                )
            print(f"  {theme.c('0', 'grey', 'bold')}) {theme.grey(i18n.t('exit'))}")
            print()
        try:
            choice = ui.ask(i18n.t("select_module"), default="1")
        except (ui.Quit, KeyboardInterrupt):
            print()
            break

        if choice in ("0", "q", "quit", "exit"):
            break

        matched = next((fn for key, _, _, fn in visible_modules if key == choice), None)
        if matched is None:
            theme.warn(f"{i18n.t('invalid_choice')}: {choice}")
            ui.pause()
            continue

        try:
            matched()
        except ui.Quit:
            continue
        except KeyboardInterrupt:
            print()
            continue
        except Exception as exc:  # noqa: BLE001
            _report_crash(exc, verbose=args.verbose)
            continue

    theme.info(i18n.t("session_closed"))
    if not args.quiet:
        s = net.stats()
        theme.note(
            f"istek: {s['requests']} | basarili: {s['ok']} | hata: {s['fail']} | veri: {s['human_bytes']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
