"""Recon tool registry — discovers which CLI tools are available to workers."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

RECON_TOOLS: list[dict[str, str]] = [
    {"name": "subfinder", "description": "Fast passive subdomain enumeration", "category": "recon"},
    {"name": "httpx", "description": "Fast HTTP probing and tech detection", "category": "recon"},
    {"name": "nuclei", "description": "Vulnerability scanner with community templates", "category": "scanning"},
    {"name": "naabu", "description": "Fast port scanner", "category": "recon"},
    {"name": "katana", "description": "Web crawler and spidering", "category": "recon"},
    {"name": "uncover", "description": "Discover hosts using Shodan/Censys/Fofa", "category": "recon"},
    {"name": "dnsx", "description": "Fast multi-purpose DNS toolkit", "category": "recon"},
    {"name": "anew", "description": "Append unique lines to file", "category": "utility"},
    {"name": "gf", "description": "Grep for patterns (XSS, SSRF, etc.)", "category": "utility"},
    {"name": "waybackurls", "description": "Fetch URLs from Wayback Machine", "category": "recon"},
    {"name": "qsreplace", "description": "Replace query string parameter values", "category": "utility"},
    {"name": "assetfinder", "description": "Find related domains and subdomains", "category": "recon"},
    {"name": "gau", "description": "Fetch known URLs from AlienVault/Wayback/CommonCrawl", "category": "recon"},
    {"name": "dalfox", "description": "XSS scanner and parameter analysis", "category": "scanning"},
    {"name": "ffuf", "description": "Fast web fuzzer", "category": "fuzzing"},
    {"name": "sqlmap", "description": "Automatic SQL injection exploitation", "category": "exploitation"},
    {"name": "nmap", "description": "Network scanner and service detection", "category": "recon"},
    {"name": "curl", "description": "HTTP client for manual requests", "category": "utility"},
    {"name": "python3", "description": "Python interpreter for custom scripts", "category": "runtime"},
    {"name": "git", "description": "Version control", "category": "utility"},
]

_SCRIPTS_BASE = Path.home() / ".cairn" / "skill-scripts"


def get_scripts_base() -> Path:
    _SCRIPTS_BASE.mkdir(parents=True, exist_ok=True)
    return _SCRIPTS_BASE


def check_tool(name: str) -> dict[str, Any]:
    path = shutil.which(name)
    return {
        "name": name,
        "available": path is not None,
        "path": path or "",
    }


def check_all_tools() -> list[dict[str, Any]]:
    results = []
    for tool in RECON_TOOLS:
        status = check_tool(tool["name"])
        status["description"] = tool["description"]
        status["category"] = tool["category"]
        results.append(status)
    return results


def format_tools_for_prompt(tools: list[dict[str, Any]] | None = None) -> str:
    """Format available tools into a prompt section for workers."""
    if tools is None:
        tools = check_all_tools()

    available = [t for t in tools if t["available"]]
    unavailable = [t for t in tools if not t["available"]]

    if not available:
        return ""

    lines = [
        "\n\n# Available Tools",
        "The following CLI tools are installed and available on PATH:\n",
    ]
    for t in available:
        lines.append(f"- **{t['name']}** — {t['description']} (`{t['path']}`)")

    if unavailable:
        lines.append("\nThe following tools are NOT available (not installed):")
        for t in unavailable:
            lines.append(f"- ~~{t['name']}~~ — {t['description']}")

    lines.append(
        "\nUse these tools directly via shell commands. "
        "Prefer tools that are available; adapt your approach if a tool is missing."
    )
    return "\n".join(lines) + "\n"


def format_scripts_for_prompt(skill_name: str, scripts_dir: str | None) -> str:
    """Format skill script paths into a prompt section."""
    if not scripts_dir:
        return ""
    scripts_path = Path(scripts_dir)
    if not scripts_path.is_dir():
        return ""

    script_files = sorted(scripts_path.rglob("*"))
    script_files = [f for f in script_files if f.is_file()]
    if not script_files:
        return ""

    lines = [f"\n#### Scripts for {skill_name}"]
    lines.append(f"Scripts directory: `{scripts_dir}`\n")
    for f in script_files:
        rel = f.relative_to(scripts_path)
        suffix = " (executable)" if os.access(f, os.X_OK) else ""
        lines.append(f"- `{rel}`{suffix}")
    lines.append(
        f"\nRun scripts from this directory. Example: `bash {scripts_dir}/<script>.sh`"
    )
    return "\n".join(lines)
