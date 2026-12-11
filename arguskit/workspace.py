"""Target-isolated workspaces and JSON/CSV/Markdown/HTML report export."""
from __future__ import annotations

import csv
import html
import json
import os
from pathlib import Path
from typing import Any

WORKSPACES_DIR = Path(os.environ.get("ARGUS_HOME") or (Path.home() / ".argus")) / "workspaces"


def get_workspace(target: str, base_dir: Path | None = None) -> Path:
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in str(target or "").strip())
    safe = safe.strip("._")
    if not safe or safe in (".", ".."):
        safe = "default"
    base = Path(base_dir or WORKSPACES_DIR).resolve()
    root = (base / safe).resolve()
    try:
        inside = root.is_relative_to(base)
    except AttributeError:
        inside = str(root).startswith(str(base) + os.sep) or root == base
    if not inside or root == base:
        root = (base / "default").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def save_json(ws: Path, name: str, data: Any) -> Path:
    out = ws / f"{name}.json"
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def save_csv(ws: Path, name: str, rows: list[dict[str, Any]]) -> Path:
    out = ws / f"{name}.csv"
    if not rows:
        out.write_text("", encoding="utf-8")
        return out
    keys: list[str] = []
    for row in rows:
        for k in row.keys():
            if k not in keys:
                keys.append(k)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return out


def save_markdown(ws: Path, name: str, title: str, sections: dict[str, list[str]]) -> Path:
    out = ws / f"{name}.md"
    lines = [f"# {title}", ""]
    for sec, items in sections.items():
        lines.append(f"## {sec} ({len(items)})")
        for item in items:
            lines.append(f"- {item}")
        lines.append("")
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def save_html(ws: Path, name: str, title: str, sections: dict[str, list[str]]) -> Path:
    out = ws / f"{name}.html"
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        f"<title>{html.escape(title)}</title>",
        "<style>body{font-family:sans-serif;max-width:960px;margin:2rem auto;background:#111;color:#eee}h1,h2{color:#c084fc}li{font-family:monospace}</style>",
        f"</head><body><h1>{html.escape(title)}</h1>",
    ]
    for sec, items in sections.items():
        parts.append(f"<h2>{html.escape(sec)} ({len(items)})</h2><ul>")
        for item in items:
            parts.append(f"<li>{html.escape(item)}</li>")
        parts.append("</ul>")
    parts.append("</body></html>")
    out.write_text("\n".join(parts), encoding="utf-8")
    return out
