"""Local Tor / I2P status checks for the Privacy tab.

This module only reads local state: which loopback proxy ports are listening and
whether Tor Browser or I2P is installed in the usual Windows locations. It never
changes your proxy settings, firewall or routing table.

AnonSurf's ``start``/``stop``/``change`` commands rewrite Linux iptables and
restart the Tor service. That needs a Linux kernel, systemd and root rights, so
it cannot be implemented inside this Windows app.
"""

from __future__ import annotations

import os
import socket
from functools import lru_cache
from pathlib import Path

try:  # Windows registry lookup for real install locations
    import winreg
except ImportError:  # non-Windows test environments
    winreg = None


TOR_DOWNLOAD = "https://www.torproject.org/download/"
TOR_ABOUT = "https://www.torproject.org/about/overview.html"
I2P_DOWNLOAD = "https://geti2p.net/en/download"
I2P_ABOUT = "https://geti2p.net/en/about/intro"

TOR_PORTS = {
    9050: "Tor service SOCKS proxy",
    9150: "Tor Browser SOCKS proxy",
    9051: "Tor control port",
}
I2P_PORTS = {
    4444: "I2P HTTP proxy",
    4445: "I2P HTTPS proxy",
    4446: "I2P SOCKS proxy",
    7657: "I2P web console",
}


@lru_cache(maxsize=1)
def _registry_install_locations() -> tuple[Path, ...]:
    """Read InstallLocation from Windows uninstall keys (fast, read-only)."""
    if winreg is None:
        return []
    found: list[Path] = []
    hives = (getattr(winreg, "HKEY_CURRENT_USER", None),
             getattr(winreg, "HKEY_LOCAL_MACHINE", None))
    subkeys = (
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    )
    for hive in hives:
        if hive is None:
            continue
        for base in subkeys:
            try:
                with winreg.OpenKey(hive, base) as root:
                    index = 0
                    while True:
                        try:
                            name = winreg.EnumKey(root, index)
                        except OSError:
                            break
                        index += 1
                        try:
                            with winreg.OpenKey(root, name) as item:
                                display = str(winreg.QueryValueEx(
                                    item, "DisplayName")[0]).lower()
                                location = str(winreg.QueryValueEx(
                                    item, "InstallLocation")[0])
                        except OSError:
                            continue
                        if ("tor browser" in display or "i2p" in display) and location:
                            found.append(Path(location))
            except OSError:
                continue
    return tuple(found)


@lru_cache(maxsize=1)
def _roots() -> tuple[Path, ...]:
    home = Path.home()
    raw = (
        os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")),
        os.environ.get("APPDATA", str(home / "AppData" / "Roaming")),
        os.environ.get("ProgramFiles", "C:/Program Files"),
        os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)"),
        os.environ.get("USERPROFILE", str(home)),
        os.environ.get("PUBLIC", "C:/Users/Public"),
        str(home / "Desktop"),
        str(home / "Downloads"),
        "C:/ProgramData",
    )
    roots = [Path(item) for item in raw if item]
    roots.extend(_registry_install_locations())
    unique: list[Path] = []
    for root in roots:
        if root not in unique:
            unique.append(root)
    return tuple(unique)


def _candidate_paths(relative: str) -> list[Path]:
    return [root / relative for root in _roots()]


# The browser executable is what the user sees; the service/router executable is
# kept separately so the Privacy tab can report both and launch the browser.
TOR_BROWSER_PATHS = (
    "Tor Browser/Browser/firefox.exe",
    "Tor Browser/Browser/TorBrowser/App/Browser/firefox.exe",
    "Tor Browser/App/Browser/firefox.exe",
    "Tor Browser/firefox.exe",
    "tor-browser/Browser/firefox.exe",
    "Tor Browser/Browser/start-tor-browser.exe",
    "Browser/firefox.exe",  # when InstallLocation already points at Tor Browser
)
TOR_PATHS = (
    "Tor Browser/Browser/TorBrowser/Tor/tor.exe",
    "Tor Browser/Browser/tor.exe",
)
I2P_BROWSER_PATHS = (
    "I2P Browser/Browser/firefox.exe",
    "I2P Browser/firefox.exe",
    "i2p-browser/Browser/firefox.exe",
    "I2P/Browser/firefox.exe",
    "Browser/firefox.exe",  # when InstallLocation already points at the browser
)
I2P_PATHS = (
    "I2P/i2p.exe",
    "I2P/i2psvc.exe",
    "i2p.exe",  # when InstallLocation already points at the I2P folder
)


def port_open(port: int, host: str = "127.0.0.1",
              timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def local_app(paths: tuple[str, ...]) -> str:
    for relative in paths:
        for candidate in _candidate_paths(relative):
            if candidate.is_file():
                return str(candidate)
    return ""


def tor_status() -> dict:
    ports = {f"{port} {label}": port_open(port) for port, label in TOR_PORTS.items()}
    browser = local_app(TOR_BROWSER_PATHS)
    service = local_app(TOR_PATHS)
    return {
        "ports": ports,
        "running": any(ports.values()),
        "app": browser or service,
        "browser": browser,
        "service": service,
        "note": "A listening SOCKS port means Tor may be available, not that "
                "your browser is using it.",
    }


def i2p_status() -> dict:
    ports = {f"{port} {label}": port_open(port) for port, label in I2P_PORTS.items()}
    browser = local_app(I2P_BROWSER_PATHS)
    router = local_app(I2P_PATHS)
    return {
        "ports": ports,
        "running": any(ports.values()),
        "app": browser or router,
        "browser": browser,
        "router": router,
        "note": "I2P ports are checked on this PC only; nothing is tunnelled "
                "by nanobi.",
    }


def status_report() -> dict:
    return {"tor": tor_status(), "i2p": i2p_status()}


def _section(title: str, data: dict) -> list[str]:
    lines = [title, "=" * len(title)]
    lines.append("  Local proxy ports:")
    for label, listening in data.get("ports", {}).items():
        lines.append(f"    {'LISTENING' if listening else 'closed   '}  {label}")
    lines.append(f"  Running locally : {'yes' if data.get('running') else 'no'}")
    lines.append(f"  Browser exe     : {data.get('browser') or 'not found'}")
    lines.append(f"  Service / router: {data.get('service') or data.get('router') or 'not found'}")
    lines.append(f"  Installed at    : {data.get('app') or 'not found'}")
    lines.append("  " + data.get("note", ""))
    lines.append("")
    return lines


def status_text(report: dict) -> str:
    lines = [
        "TOR / I2P PRIVACY STATUS (local checks only)",
        "===============================================",
        "nanobi does not reroute your traffic. It reports which local Tor/I2P "
        "ports are open and where the apps are installed.",
        "",
    ]
    lines.extend(_section("TOR", report.get("tor", {})))
    lines.extend(_section("I2P", report.get("i2p", {})))
    lines.append("System-wide anonymising under Linux iptables (AnonSurf "
                 "start/stop/change) cannot run in this Windows app.")
    lines.append("For a live check of the IP the internet sees, use My IP.")
    return "\n".join(lines) + "\n"
