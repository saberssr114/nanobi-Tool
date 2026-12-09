"""Internet update checks for the Nmap/Zenmap engine and optional nanobi manifest.

All checks are read-only HTTPS/HTTP GETs with short timeouts. Nothing is
downloaded or installed unless the user explicitly agrees.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.request
from pathlib import Path

DOWNLOAD_PAGE = "https://nmap.org/download.html"
DIST_URL = "https://nmap.org/dist/"


def version_tuple(text: str) -> tuple[int, ...]:
    """Turn '7.993' or 'Nmap version 7.95' into a comparable tuple."""
    match = re.search(r"(\d+(?:\.\d+)+)", text or "")
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def latest_nmap() -> dict:
    """Read the official download page for the current stable installer."""
    try:
        with urllib.request.urlopen(DOWNLOAD_PAGE, timeout=15) as page:
            html = page.read(500_000).decode("utf-8", "ignore")
        match = re.search(r"(nmap-(\d+(?:\.\d+)+)-setup\.exe)", html)
        if match:
            return {
                "version": match.group(2),
                "installer": match.group(1),
                "url": DIST_URL + match.group(1),
                "error": "",
            }
        return {"version": "", "installer": "", "url": "", "error": "No installer link found"}
    except (OSError, ValueError) as exc:
        return {"version": "", "installer": "", "url": "", "error": f"Offline: {exc}"}


def installed_nmap_version(nmap_path: str) -> str:
    if not nmap_path or not Path(nmap_path).is_file():
        return ""
    try:
        result = subprocess.run(
            [nmap_path, "--version"], capture_output=True, text=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = result.stdout + result.stderr
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"Nmap version\s+(\d+(?:\.\d+)+)", text, re.IGNORECASE)
    return match.group(1) if match else ""


def zenmap_path() -> str:
    candidates = [
        shutil.which("zenmap") or "",
        r"C:\Program Files\Nmap\zenmap.exe",
        r"C:\Program Files (x86)\Nmap\zenmap.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return ""


def check_engine(nmap_path: str) -> dict:
    """Compare installed Nmap/Zenmap with the latest public release."""
    latest = latest_nmap()
    current = installed_nmap_version(nmap_path)
    zenmap = zenmap_path()
    newer = bool(latest["version"] and current and
                 version_tuple(latest["version"]) > version_tuple(current))
    return {
        "current": current or "not installed",
        "latest": latest["version"] or "unknown",
        "newer": newer,
        "url": latest["url"],
        "installer": latest["installer"],
        "zenmap": Path(zenmap).name if zenmap else "not found",
        "error": latest["error"],
    }


def check_manifest(url: str, current_version: str = "1.0.0") -> dict:
    """Optional self-update check against a JSON manifest the user configures.

    Expected manifest: {"version": "1.1.0", "notes": "...", "download": "https://..."}
    """
    if not url.strip():
        return {"enabled": False, "newer": False, "error": ""}
    try:
        with urllib.request.urlopen(url.strip(), timeout=12) as response:
            data = json.loads(response.read(65_536).decode("utf-8", "ignore"))
        latest = str(data.get("version", ""))
        newer = bool(latest and version_tuple(latest) > version_tuple(current_version))
        return {
            "enabled": True, "newer": newer, "version": latest,
            "notes": str(data.get("notes", "")),
            "download": str(data.get("download", "")), "error": "",
        }
    except (OSError, ValueError) as exc:
        return {"enabled": True, "newer": False, "error": f"Manifest check failed: {exc}"}


def summary(engine: dict, manifest: dict) -> str:
    if engine.get("error") and not engine["current"]:
        return "update check offline"
    if engine["newer"]:
        return f"Nmap {engine['latest']} available"
    if manifest.get("newer"):
        return f"nanobi {manifest['version']} available"
    if engine["current"] == "not installed":
        return "Nmap not installed"
    return f"up to date ({engine['current']})"
