"""nanobi - a black-themed multi-tool security workspace for Windows.

Bundled capabilities:
  * Nmap front-end with profiles, live output and parsed host/port tables
  * Consent-based link intelligence (IP, coarse geo, device/OS from headers)
  * Standalone toolbox (geo IP, RDAP, DNS, HTTP headers, ping, port scan)

Run: python nanobi.py   |   Build: python build_setup.py
"""

from __future__ import annotations

import ctypes
import csv
import json
import os
import queue
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path

import tkinter as tk
from tkinter import colorchooser, filedialog, messagebox, ttk, simpledialog

try:  # provided by PyInstaller only when the EXE is built with --splash
    import pyi_splash  # type: ignore
except ImportError:  # running from source
    pyi_splash = None

import nanobi_camera as camera
import nanobi_droid as droid
import nanobi_ipinfo as ipinfo
import nanobi_linkintel as linkintel
import nanobi_memscan as memscan
import nanobi_osint as osint
import nanobi_phone as phoneintel
import nanobi_privacy as privacy
import nanobi_social as social
import nanobi_tempmail as tempmail
import nanobi_tools as toolbox
import nanobi_updates as updates

SOURCE_DIR = Path(__file__).resolve().parent
FROZEN = bool(getattr(sys, "frozen", False))


def splash_message(text: str) -> None:
    """Update the boot splash text when running from the frozen EXE."""
    if pyi_splash is None:
        return
    try:
        pyi_splash.update_text(text)
    except Exception:  # noqa: BLE001 - splash API is optional/experimental
        pass


def close_splash() -> None:
    """Dismiss the boot splash once the real window is ready."""
    splash_message("Ready")
    if pyi_splash is None:
        return
    try:
        pyi_splash.close()
    except Exception:  # noqa: BLE001
        pass


splash_message("Loading nanobi workspace...")


def resource_path(relative: str) -> Path:
    if FROZEN:
        return Path(getattr(sys, "_MEIPASS", SOURCE_DIR)) / relative
    return SOURCE_DIR / relative


def writable_dir() -> Path:
    if FROZEN:
        target = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "nanobi"
    else:
        target = SOURCE_DIR
    target.mkdir(parents=True, exist_ok=True)
    return target


ASSETS = resource_path("assets")
DATA_DIR = writable_dir()
CONFIG = DATA_DIR / "nanobi_config.json"
HISTORY = DATA_DIR / "link_events.jsonl"

# ------------------------------------------------------------------ black theme
BG = "#000000"
BG_2 = "#050505"
BG_3 = "#0A0A0A"
BG_4 = "#111111"
LINE = "#333333"
FG = "#FFFFFF"
MUTED = "#FFFFFF"
CYAN = "#FFFFFF"
CYAN_DIM = "#2A2A2A"
MINT = "#FFFFFF"
RED = "#FFFFFF"
AMBER = "#FFFFFF"
FONT_SIZE = 10
ACTIVE_THEME = "Midnight"

# Selectable palettes. "Midnight" is the original strict black/white brand;
# the others are optional themes chosen in Settings.
THEMES: dict[str, dict[str, str]] = {
    "Midnight": {"bg": "#000000", "bg2": "#050505", "bg3": "#0A0A0A",
                 "bg4": "#111111", "line": "#333333", "fg": "#FFFFFF",
                 "muted": "#FFFFFF", "accent": "#FFFFFF",
                 "accent_dim": "#2A2A2A", "red": "#FFFFFF", "amber": "#FFFFFF"},
    "Graphite": {"bg": "#0E0E10", "bg2": "#161619", "bg3": "#1D1D21",
                 "bg4": "#26262B", "line": "#3D3D44", "fg": "#EDEDED",
                 "muted": "#B8B8C0", "accent": "#D0D0D8",
                 "accent_dim": "#33333A", "red": "#FF6B6B", "amber": "#FFCC80"},
    "Ocean": {"bg": "#06121F", "bg2": "#0B1E30", "bg3": "#102A42",
              "bg4": "#163B5A", "line": "#295A7A", "fg": "#EAF6FF",
              "muted": "#A9CCE3", "accent": "#4DA3FF",
              "accent_dim": "#173E5E", "red": "#FF6B6B", "amber": "#FFC857"},
    "Forest": {"bg": "#08150D", "bg2": "#0E2015", "bg3": "#15301E",
               "bg4": "#1D4029", "line": "#2E6B44", "fg": "#E9F7EE",
               "muted": "#A9D5B8", "accent": "#5ED294",
               "accent_dim": "#1B4A31", "red": "#FF7A7A", "amber": "#FFD166"},
    "Crimson": {"bg": "#160809", "bg2": "#220D10", "bg3": "#301318",
                "bg4": "#421B22", "line": "#6E2F3A", "fg": "#FFECEF",
                "muted": "#E0AEB6", "accent": "#FF6B81",
                "accent_dim": "#5A2530", "red": "#FF5D73", "amber": "#FFC857"},
    "Light": {"bg": "#F4F6F8", "bg2": "#FFFFFF", "bg3": "#EAEFF3",
              "bg4": "#DDE5EB", "line": "#B8C3CB", "fg": "#17232E",
              "muted": "#445563", "accent": "#2563EB",
              "accent_dim": "#D6E4FF", "red": "#C62828", "amber": "#B26A00"},
}

APP_TITLE = "nanobi-scan  -  Multi-Tool Security Workspace"
NMAP_DIST = "https://nmap.org/dist/"
NMAP_FALLBACK_INSTALLER = "nmap-7.993-setup.exe"

PROFILES: dict[str, tuple[str, str]] = {
    "Intense scan": ("-T4 -A -v", "OS, versions, scripts and traceroute. Best all-round scan."),
    "Intense scan, all TCP ports": ("-p 1-65535 -T4 -A -v", "Very thorough; scans every TCP port. Slow."),
    "Intense scan, no ping": ("-T4 -A -v -Pn", "For hosts that block ICMP ping requests."),
    "Intense scan plus UDP": ("-sS -sU -T4 -A -v", "TCP + UDP raw/UDP probes. Needs Npcap (optional add-on)."),
    "Quick scan": ("-T4 -F", "Fast scan of the 100 most common ports."),
    "Quick scan plus": ("-sV -T4 -O -F --version-light", "Fast scan with version and OS detection."),
    "Ping scan": ("-sn", "Host discovery only - no port scan."),
    "Regular scan": ("", "Default scan; uses connect mode when Npcap is absent."),
    "Slow comprehensive scan": (
        '-sS -sU -T4 -A -v -PE -PP -PS80,443 -PA3389 -PU40125 -PY -g 53 '
        '--script "default or (discovery and safe)"',
        "Maximum detail; raw TCP/UDP probes need Npcap (optional add-on).",
    ),
}

EVENT_FIELDS = [
    "time", "campaign", "token", "ip", "forwarded_for", "country",
    "country_code", "country_flag", "region", "city", "lat", "lon",
    "isp", "asn", "device", "phone_os", "os", "os_version", "platform",
    "cpu_cores", "cpu_arch", "cpu_bits", "ram_gb", "gpu", "gpu_vendor",
    "screen", "pixel_ratio", "color_depth", "touch_points", "battery_pct",
    "charging", "network_type", "downlink_mbps", "rtt_ms", "timezone",
    "languages", "precise_location", "secure_context",
    "browser", "browser_version", "bot", "collect_ms", "server_ms",
    "link_opened_at", "link_clicked_at", "click_delay_ms", "geo_opted_in",
    "collect_error", "user_agent", "referer", "language", "host",
]


HELP_TEXTS = {
    "Dashboard": "Dashboard shows live status for Nmap, the link server, LAN address, events and updates. Use the quick-action buttons to start a scan, start the link server, open the data folder or check for Nmap updates. The tool list at the bottom shows every tool and its purpose; select one and press Tool help.",
    "My IP": "My IP runs live public-IP lookups: IP, country flag, ISP/ASN, VPN/proxy/Tor status, local IP with adapter MAC, real primary-screen size from Windows (physical pixels, diagonal inches and PPI from the display's EDID), local modem/gateway details, a real network speed test and a Google Maps button for the IP location. Use Refresh to look up again, Country codes for ISO/numeric/dialing codes, and Settings for themes and size.",
    "OSINT": "OSINT has four panels. Domain/IP runs passive DNS, RDAP, IP geo, exposure grading, GDELT news and dorks; a full URL is also fetched for its real HTTP status, page title, server and final URL. Email checks the mailbox domain with DNS (MX/SPF/DMARC), looks for a public Gravatar, RDAP registration, resolved IP/geo and dorks - it never uses breach databases or passwords. Phone number parses country/area, optionally uses Neutrino credentials for carrier/line type, links to Tellows/SpamCalls/c-qui.fr/OpenStreetMap and generates dorks; Batch reads one number per line from a text file. Social media takes a username or any profile link and builds public profile links for Facebook, Instagram, Telegram, YouTube, TikTok, Snapchat, X/Twitter, LinkedIn, GitHub, Pinterest, Reddit, Twitch, Threads, Bluesky, Tumblr and Mastodon. Find profiles fills the table, Check public pages reports HTTP reachability, Open all opens every link, Copy selected/Copy links copy URLs and Google search looks the handle up across those sites. Double-click a row to open it. Status is an HTTP hint only; nanobi never logs in, scrapes private data or bypasses privacy settings, so login-walled details stay hidden. All OSINT details are mirrored to the Console tab. Use only authorised targets.",
    "Temp Mail": "Temp Mail creates a real, receive-only temporary inbox through the Guerrilla Mail public API. Press New address to get a working address, then use Copy address anywhere a throw-away sign-up asks for email. Incoming mail is real: press Refresh inbox (or leave Auto-refresh on, checked every 20 seconds) and double-click a message to read it. Custom name sets the part before @ (3-24 letters, digits, dot, dash or underscore). Save inbox/Save message export text, Copy buttons copy to the clipboard, Delete message removes one mail and Delete mailbox abandons the address immediately. Only the provider session id and address are stored locally, so the inbox can be reopened after a restart. There is deliberately no send function - this tool cannot be used for spam or mail bombing. The provider can see your connection IP, so never use a temporary inbox for banking, passwords, identity documents or anything private; messages and the address can expire at any time.",
    "Network Scan": "Enter a target, choose a profile and press Scan (F5); F6 stops. Portable Nmap is bundled and ready. Add any extra Nmap options in EXTRA NMAP FLAGS (for example -p 1-1024 -sV --script safe) and they are appended to the selected profile. Output is live and mirrored to the Console; hosts and ports are parsed into tables. Raw SYN/UDP profiles need optional Npcap. The Zenmap section can download/install the official Nmap package (which includes the Zenmap GUI) and then enables Open Zenmap; nanobi detects it automatically after install.",
    "Link Intel": "Start the link server, copy the shared link and open it in a browser. The visitor sees a consent page first; after Continue, all details appear here in the Captured Visits table and in the per-event detail view. CSV export and JSONL history include every field. Use the Local link for browser permissions; LAN HTTP is blocked by browsers.",
    "Devil Engine": "Devil Engine - read-only process memory scanner. Lists running processes (pid, name, memory) and scans a chosen process's readable memory for a hex byte pattern (e.g. 4D5A or DEADBEEF). Strictly read-only: nanobi never writes or manipulates the target process; it is a viewer/scanner for your own games and programs. All results can be copied or saved.",
    "Hash ID": "Paste a hash to identify likely hashcat modes and get command templates. Select an attack type for a different template. nanobi never bundles hashcat, wordlists or hashes and never runs a crack - identification and guidance only.",
    "Wi-Fi Recon": "Passive read-only netsh scan when a Wi-Fi connection is detected. SSID is white, signal blue, other columns red. Copy saves the table. No deauth, injection or password recovery is included.",
    "Camera & Mic": "Camera & mic self-test starts a local loopback page on 127.0.0.1 only. Your own browser shows its normal permission prompt, the live preview stays in that tab, and a mic level meter (no playback) is optional. Nothing is recorded, saved or uploaded: the page has no recorder, no canvas export, no network calls (CSP connect-src 'none'), and it disappears when you press Stop or close nanobi. There is no link to share and no remote capture.",

    "About": "Branding, logo brand sheet, GitHub link (github.com/saberssr114) and the authorised-use notice.",
    "Droid": "Android analysis only. Android Devices lists attached phones through adb in read-only mode - authorise the USB debugging prompt on the device first and use Get platform-tools if adb is missing. APK Analyzer hashes a file and shows its package, versions, signing type, native libraries and declared permissions; sensitive permissions are marked !. Package details need aapt from Android build-tools. Metasploit is detection only, with links to the official docs and download. nanobi never builds payloads or controls phones.",
    "Console": "A local shell on this PC running with your user rights. Type a command and press Enter; Up/Down recalls history, Clear empties the screen. Output and exit codes appear inline. Commands you run are your responsibility and are not logged by nanobi. There is no payload generator built in.",
    "Bluetooth": "Lists Bluetooth radios and devices present on this PC using Windows' own device inventory. Press Scan devices to list them; opening this tab never starts a scan. The report is grouped into radios/adapters, paired devices and services with state, device ID and the Bluetooth address Windows reports (also in a unique ADDRESSES list for copying; LE devices may use a private/random address). Copy and Save export the text. The PING SCANNER pings a list of targets with ordinary Windows ICMP - enter single IPs/hostnames, CIDR (192.168.1.0/24), ranges (192.168.1.1-50), wildcards (192.168.1.*) or comma-separated targets. All options are available: Count, Bytes, Timeout ms, Workers (parallel hosts), Resolve hostname and Show offline. Start begins the sweep, Stop halts it, Clear empties it, and Copy/Save export every host. Select a row for full details: each reply with source, bytes, time and TTL, plus sent/received/lost, percent loss, min/avg/max RTT and the real MAC Windows learned from ARP. MAC is only available for reachable LAN hosts; a MAC alone cannot be pinged, and Kali arping raw frames need a packet driver this app does not bundle. The MAC ADDRESS row accepts a real LAN MAC (AA:BB:CC:DD:EE:FF, dashes or no separators). Ping MAC address finds that MAC in Windows' live ARP cache, optionally does a short local /24 ICMP sweep to populate ARP, then fills TARGETS with the matched IP and runs the visible ping scan. Use report addr copies the first Bluetooth address, but a Bluetooth BD address is not a LAN MAC and usually has no ARP entry. Show ping scan gives the ping pane more room and scrolls to the latest result. No Bluetooth pairing, control or traffic hijacking is performed.",
    "Privacy": "Read-only Tor / I2P status. Refresh / auto-find checks the local proxy ports (Tor 9050/9150/9051, I2P 4444/4445/4446/7657) and automatically finds the real Tor Browser and I2P browser executables in the usual Windows locations and in registry InstallLocation entries. The report shows the browser exe separately from the Tor service or I2P router exe; Launch starts the browser when found, otherwise the router. Download and About open the official pages. Open My IP / VPN runs the live public IP, VPN/proxy and Tor-exit check. nanobi does not change your proxy, firewall or routing table, and AnonSurf's Linux iptables commands cannot run in a Windows app.",
}

FORBIDDEN_CAPABILITIES = frozenset({
    "spam_send", "mass_sending", "mail_bombing", "brute_force", "password_cracking",
    "login_bypass", "private_scrape", "wifi_deauth", "phishing", "payload_creation",
    "account_enumeration", "stealth_collection",
})

_FORBIDDEN_KEYS = frozenset(
    re.sub(r"[\s_\-]+", "", key).lower() for key in FORBIDDEN_CAPABILITIES)


def is_forbidden_capability(capability: str) -> bool:
    """True when a requested feature is outside nanobi's ethical/safe scope."""
    key = re.sub(r"[\s_\-]+", "", str(capability or "").strip().lower())
    return key in _FORBIDDEN_KEYS


def load_config() -> dict:
    try:
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict):
            return {}
    except (OSError, ValueError):
        return {}
    # Bad saved values must never prevent the program from starting.
    if cfg.get("theme") not in THEMES:
        cfg["theme"] = "Midnight"
    accent = str(cfg.get("accent", "") or "")
    if accent and not re.fullmatch(r"#[0-9A-Fa-f]{6}", accent):
        accent = ""
    cfg["accent"] = accent
    try:
        size = int(cfg.get("font_size", 10))
        cfg["font_size"] = size if 7 <= size <= 20 else 10
    except (TypeError, ValueError):
        cfg["font_size"] = 10
    geometry = str(cfg.get("geometry", "") or "")
    if not re.fullmatch(r"\d{3,5}x\d{3,5}(?:[+-]\d{1,5}[+-]\d{1,5})?", geometry):
        cfg.pop("geometry", None)
    return cfg


def save_config(cfg: dict) -> None:
    try:
        CONFIG.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    except OSError:
        pass


def apply_palette(palette: dict[str, str]) -> None:
    """Set the module-level colour globals from a theme palette."""
    global BG, BG_2, BG_3, BG_4, LINE, FG, MUTED, CYAN, CYAN_DIM, MINT, RED, AMBER
    BG = palette["bg"]
    BG_2 = palette["bg2"]
    BG_3 = palette["bg3"]
    BG_4 = palette["bg4"]
    LINE = palette["line"]
    FG = palette["fg"]
    MUTED = palette["muted"]
    CYAN = palette["accent"]
    CYAN_DIM = palette["accent_dim"]
    MINT = palette["accent"]
    RED = palette["red"]
    AMBER = palette["amber"]


def bundled_portable_nmap() -> Path:
    """Locate the already-extracted Nmap runtime shipped with nanobi.

    Checked in order: beside the running EXE (fast path), bundled app data,
    then the source tree. This Nmap runs with no installation and no UAC prompt.
    """
    folders = (
        Path(sys.executable).resolve().parent / "vendor" / "nmap-portable",
        resource_path("vendor/nmap-portable"),
        SOURCE_DIR / "vendor" / "nmap-portable",
    )
    checked: set[str] = set()
    for folder in folders:
        key = str(folder).lower()
        if key in checked or not folder.is_dir():
            continue
        checked.add(key)
        candidate = folder / "nmap.exe"
        try:
            if candidate.is_file() and candidate.stat().st_size > 1_000_000:
                return candidate
        except OSError:
            continue
    return Path()


def nmap_label(path: str) -> str:
    """Short engine label for the dashboard card and header badge."""
    if not path:
        return "not found"
    portable = bundled_portable_nmap()
    if portable and Path(path).resolve() == portable.resolve():
        return "nmap.exe (bundled)"
    return Path(path).name


def find_nmap(cfg: dict) -> str:
    portable = bundled_portable_nmap()
    candidates = [
        cfg.get("nmap_path", ""),
        str(portable) if portable else "",
        shutil.which("nmap") or "",
        r"C:\Program Files\Nmap\nmap.exe",
        r"C:\Program Files (x86)\Nmap\nmap.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return ""


def find_zenmap(cfg: dict) -> str:
    """Locate an installed Zenmap GUI, including one from the Nmap installer."""
    candidates = [
        cfg.get("zenmap_path", ""),
        r"C:\Program Files\Nmap\zenmap.exe",
        r"C:\Program Files (x86)\Nmap\zenmap.exe",
        shutil.which("zenmap") or "",
    ]
    for folder in (resource_path("vendor/nmap-portable"),
                   Path(sys.executable).resolve().parent / "vendor" / "nmap-portable"):
        if folder.is_dir():
            candidates.extend(str(p) for p in folder.glob("zenmap.exe"))
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return ""


def zenmap_label(path: str) -> str:
    return Path(path).name if path else "not installed"


def latest_installer_url() -> str:
    info = updates.latest_nmap()
    return info["url"] or (NMAP_DIST + NMAP_FALLBACK_INSTALLER)


def bundled_nmap_installer() -> Path:
    """Locate the already-downloaded Nmap installer shipped with nanobi.

    Checked in order: bundled app data, the folder next to the running EXE,
    and the source tree. Any nmap-*.exe larger than 5 MB qualifies.
    """
    folders = (
        resource_path("vendor/nmap"),
        Path(sys.executable).resolve().parent / "vendor" / "nmap",
        SOURCE_DIR / "vendor" / "nmap",
    )
    checked: set[str] = set()
    for folder in folders:
        key = str(folder).lower()
        if key in checked or not folder.is_dir():
            continue
        checked.add(key)
        for candidate in sorted(folder.glob("*.exe")):
            try:
                if candidate.stat().st_size > 5_000_000:
                    return candidate
            except OSError:
                continue
    return Path()


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class NanobiApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        splash_message("Loading settings...")
        self.cfg = load_config()
        self.cfg.setdefault("check_updates", True)
        self.cfg.setdefault("update_url", "")
        self.cfg.setdefault("last_update_prompt", "")
        self.cfg.setdefault("wifi_auto_scan", True)
        self.cfg.setdefault("theme", "Midnight")
        self.cfg.setdefault("accent", "")
        self.cfg.setdefault("font_size", 10)
        self.cfg.setdefault("neutrino_id", "")
        self.cfg.setdefault("neutrino_key", "")
        self.cfg.setdefault("zenmap_path", "")
        self.zenmap_path = find_zenmap(self.cfg)
        self.zenmap_pending = False
        self.adb_checked = False
        self.bt_checked = False
        self.privacy_checked = False
        self.camera_server: camera.SelfTestServer | None = None
        global FONT_SIZE, ACTIVE_THEME
        ACTIVE_THEME = self.cfg.get("theme", "Midnight")
        palette = dict(THEMES.get(ACTIVE_THEME, THEMES["Midnight"]))
        if self.cfg.get("accent"):
            palette["accent"] = self.cfg["accent"]
            palette["accent_dim"] = self.cfg["accent"]
        apply_palette(palette)
        try:
            FONT_SIZE = max(8, min(18, int(self.cfg.get("font_size", 10))))
        except (TypeError, ValueError):
            FONT_SIZE = 10
        self.nmap_path = find_nmap(self.cfg)
        self.proc: subprocess.Popen[str] | None = None
        self.scan_thread: threading.Thread | None = None
        self.queue: queue.Queue[tuple] = queue.Queue()
        self.stop_event = threading.Event()
        self.scan_start = 0.0
        self.last_output = ""
        self.current_target = ""

        self.installing = False
        self.install_win: tk.Toplevel | None = None
        self.install_cancel = threading.Event()

        self.link_server: linkintel.LinkIntelServer | None = None
        self.update_summary = "not checked"
        self.update_info: dict = {}
        self.wifi_connected = False
        self.wifi_busy = False
        self.wifi_status_busy = False
        self.wifi_auto_started = False
        self.hash_command_text = ""
        self.ip_busy = False
        self.ip_checked = False
        self.ip_report: dict = {}
        self.osint_busy = False
        self.osint_report: dict = {}
        self.phone_report: dict = {}
        self.phone_mode = False
        self.tm_busy = False
        self.tm_sid = ""
        self.tm_rows: list[dict] = []
        self.tm_message: dict = {}
        self.tm_auto_job = None
        self.link_token = secrets.token_hex(4)
        self.events: list[dict] = []
        self._load_history()
        self.devil_results: list[dict] = []
        self.devil_status_var = tk.StringVar(value="No Process Selected")
        self.devil_value_var = tk.StringVar(value="")
        self.devil_hex_var = tk.BooleanVar(value=True)
        self.devil_scan_type_var = tk.StringVar(value="Exact Value")
        self.devil_value_type_var = tk.StringVar(value="4 Bytes")
        self.devil_start_var = tk.StringVar(value="")
        self.devil_stop_var = tk.StringVar(value="")
        self.devil_opt_all = tk.BooleanVar(value=False)
        self.devil_opt_writable = tk.BooleanVar(value=False)
        self.devil_opt_cow = tk.BooleanVar(value=False)
        self.devil_opt_active = tk.BooleanVar(value=False)
        self.devil_opt_fast = tk.BooleanVar(value=False)
        self.devil_opt_pause = tk.BooleanVar(value=False)
        self.devil_opt_unrand = tk.BooleanVar(value=False)
        self.devil_opt_spam = tk.BooleanVar(value=False)

        self.title(APP_TITLE)
        requested = self.cfg.get("geometry", "1280x840")
        try:
            self.geometry(requested)
        except tk.TclError:
            requested = "1280x840"
            self.geometry(requested)
        self.minsize(1020, 680)
        self._fit_window_to_screen(requested)
        if self.cfg.get("start_maximized", False):
            self.after(150, lambda: self.state("zoomed"))
        self.configure(bg=BG)
        try:
            self.iconbitmap(str(ASSETS / "nanobi_icon.ico"))
        except tk.TclError:
            pass

        self._styles()
        splash_message("Building interface...")
        self._build_menu()
        self._build_ui()
        splash_message("Almost ready...")
        if os.environ.get("NANOBI_EAGER_TABS") == "1":
            self._build_all_tabs()
        # The local console starts with the app and receives tool details.
        self._ensure_tab_built("Console")
        self._console_write(
            f"nanobi-scan console - {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"host {socket.gethostname()} | user {os.environ.get('USERNAME', '')}\n"
            "OSINT and tool details are mirrored here automatically.\n\n",
            "dim")
        self._tick_queue()
        self._tick_clock()

        if not self.nmap_path:
            self.after(1200, self._nmap_missing_prompt)
        if self.cfg.get("check_updates", True):
            self.after(3000, lambda: self.check_updates(startup=True))

    # ------------------------------------------------------------------ history
    def _load_history(self) -> None:
        try:
            # Only the most recent events are useful; cap the read so a large
            # history file can never slow down the first screen.
            lines = HISTORY.read_text(encoding="utf-8").splitlines()[-500:]
            self.events = [event for event in
                           (json.loads(line) for line in lines if line.strip())
                           if isinstance(event, dict)]
        except (OSError, ValueError):
            self.events = []

    def _save_event(self, event: dict) -> None:
        self.events.append(event)
        try:
            with open(HISTORY, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event) + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------------ styling
    def _styles(self) -> None:
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, font=("Segoe UI", FONT_SIZE))
        s.configure("TFrame", background=BG)
        s.configure("Panel.TFrame", background=BG_2)
        s.configure("Card.TFrame", background=BG_3)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Panel.TLabel", background=BG_2, foreground=FG)
        s.configure("Card.TLabel", background=BG_3, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("Panel.Muted.TLabel", background=BG_2, foreground=MUTED)
        s.configure("Card.Muted.TLabel", background=BG_3, foreground=MUTED)
        s.configure("Header.TLabel", background=BG_2, foreground=CYAN,
                    font=("Segoe UI", FONT_SIZE + 1, "bold"))
        s.configure("Title.TLabel", background=BG_2, foreground=CYAN,
                    font=("Segoe UI", FONT_SIZE + 12, "bold"))
        s.configure("TEntry", fieldbackground=BG_3, foreground=FG,
                    insertcolor=FG, bordercolor=LINE, padding=6)
        s.configure("TCombobox", fieldbackground=BG_3, foreground=FG,
                    insertcolor=FG, arrowcolor=CYAN, bordercolor=LINE, padding=4)
        s.configure("TButton", background=BG_3, foreground=FG, bordercolor=LINE,
                    padding=(12, 7))
        s.map("TButton", background=[("active", LINE)])
        s.configure("Accent.TButton", background=CYAN_DIM, foreground="#FFFFFF",
                    bordercolor=CYAN, font=("Segoe UI", FONT_SIZE, "bold"),
                    padding=(14, 7))
        s.map("Accent.TButton", background=[("active", CYAN)])
        s.configure("Danger.TButton", background="#5A2530", foreground="#FFD9DC",
                    bordercolor=RED, padding=(12, 7))
        s.map("Danger.TButton", background=[("active", RED)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=BG_2, foreground=MUTED,
                    padding=(16, 8), borderwidth=0)
        s.map("TNotebook.Tab", background=[("selected", BG_3)],
              foreground=[("selected", CYAN)])
        s.configure("Treeview", background=BG_2, fieldbackground=BG_2,
                    foreground=FG, rowheight=24, bordercolor=LINE)
        s.map("Treeview", background=[("selected", CYAN_DIM)],
              foreground=[("selected", "#FFFFFF")])
        s.configure("Treeview.Heading", background=BG_3, foreground=CYAN,
                    font=("Segoe UI", FONT_SIZE, "bold"), padding=(6, 5))
        s.configure("TProgressbar", background=CYAN, troughcolor=BG_3, bordercolor=BG_3)
        s.configure("TScrollbar", background=BG_3, troughcolor=BG, arrowcolor=MUTED,
                    bordercolor=BG_3)

    def _apply_theme_runtime(self, name: str, accent: str = "") -> None:
        """Switch colour theme live and recolour existing widgets."""
        global ACTIVE_THEME
        old = {"bg": BG, "bg2": BG_2, "bg3": BG_3, "bg4": BG_4, "line": LINE,
               "fg": FG, "muted": MUTED, "accent": CYAN, "accent_dim": CYAN_DIM,
               "red": RED, "amber": AMBER}
        palette = dict(THEMES.get(name, THEMES["Midnight"]))
        if accent:
            palette["accent"] = accent
            palette["accent_dim"] = accent
        apply_palette(palette)
        ACTIVE_THEME = name
        # Several old colours can be identical (Midnight uses white for text,
        # accents and warnings), so let the main text/bg roles win.
        mapping: dict[str, str] = {}
        for key in ("amber", "red", "accent_dim", "accent", "muted", "fg",
                    "line", "bg4", "bg3", "bg2", "bg"):
            mapping[old[key]] = palette[key]
        mapping = {k: v for k, v in mapping.items() if k != v}

        options = ("bg", "fg", "activebackground", "activeforeground",
                   "selectbackground", "selectforeground", "fieldbackground",
                   "insertcolor")

        def recolor(widget: tk.Misc) -> None:
            try:
                current = widget.configure()
            except (tk.TclError, AttributeError):
                current = {}
            for option in options:
                if option in current:
                    try:
                        value = str(widget.cget(option))
                    except tk.TclError:
                        continue
                    if value in mapping:
                        try:
                            widget.configure(**{option: mapping[value]})
                        except tk.TclError:
                            pass
            for child in widget.winfo_children():
                recolor(child)

        self.configure(bg=BG)
        self._styles()
        recolor(self)
        try:
            menu = self.nametowidget(self["menu"])
            recolor(menu)
        except (tk.TclError, KeyError):
            pass
        self.update_idletasks()

    # --------------------------------------------------------------------- menu
    def _build_menu(self) -> None:
        menubar = tk.Menu(self, bg=BG_2, fg=FG, activebackground=CYAN_DIM,
                          activeforeground="#FFFFFF", tearoff=False)
        self.config(menu=menubar)

        file_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        file_menu.add_command(label="Save scan output...", command=self.save_output)
        file_menu.add_command(label="Export link events CSV...", command=self.export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="Open data folder", command=self.open_data_folder)
        file_menu.add_command(label="Settings...", command=self.open_settings)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        scan_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        scan_menu.add_command(label="Start scan", accelerator="F5", command=self.start_scan)
        scan_menu.add_command(label="Stop scan", accelerator="F6", command=self.stop_scan)
        scan_menu.add_command(label="Clear scan results", command=self.clear_results)
        menubar.add_cascade(label="Scan", menu=scan_menu)

        ip_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        ip_menu.add_command(label="Refresh my IP", command=self.refresh_ip)
        ip_menu.add_command(label="Copy IP report", command=self.copy_ip_report)
        ip_menu.add_command(label="Save IP report...", command=self.save_ip_report)
        ip_menu.add_command(label="All country codes...", command=self.open_country_codes)
        ip_menu.add_command(label="Test network speed", command=self.test_ip_speed)
        ip_menu.add_command(label="Open IP location in Maps", command=self.open_ip_map)
        menubar.add_cascade(label="My IP", menu=ip_menu)

        osint_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        osint_menu.add_command(label="Run passive OSINT...", command=lambda: (
            self.nb.select(self.osint_tab), self.run_osint()))
        osint_menu.add_command(label="Copy OSINT report", command=self.copy_osint_report)
        osint_menu.add_command(label="Save OSINT report...", command=self.save_osint_report)
        osint_menu.add_separator()
        osint_menu.add_command(label="Analyse phone number...", command=lambda: (
            self.nb.select(self.osint_tab), self.run_phone_osint()))
        osint_menu.add_command(label="Phone batch from file...", command=self.run_phone_batch)
        menubar.add_cascade(label="OSINT", menu=osint_menu)

        droid_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        droid_menu.add_command(label="Refresh Android devices",
                               command=lambda: (self.nb.select(self.droid_tab),
                                                self.refresh_adb()))
        droid_menu.add_command(label="Analyse APK...", command=lambda: (
            self.nb.select(self.droid_tab), self.pick_apk()))
        droid_menu.add_separator()
        droid_menu.add_command(label="Metasploit docs",
                               command=lambda: webbrowser.open(droid.MSF_DOCS))
        menubar.add_cascade(label="Droid", menu=droid_menu)

        tools_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        tools_menu.add_command(label="Camera & mic self-test (local)...",
                               command=lambda: (self.nb.select(self.camera_tab),
                                                self.start_camera_test()))
        tools_menu.add_command(label="Stop camera self-test",
                               command=self.stop_camera_test)
        tools_menu.add_separator()
        tools_menu.add_command(label="Local console",
                               command=lambda: self.nb.select(self.console_tab))
        tools_menu.add_command(label="Bluetooth scan",
                               command=lambda: (self.nb.select(self.bt_tab),
                                                self.scan_bluetooth()))
        tools_menu.add_command(label="Ping a host...",
                               command=lambda: self.nb.select(self.bt_tab))
        tools_menu.add_command(label="Privacy / Tor - I2P status",
                               command=lambda: (self.nb.select(self.privacy_tab),
                                                self.refresh_privacy()))
        menubar.add_cascade(label="Tools", menu=tools_menu)

        intel_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        intel_menu.add_command(label="Start link server", command=self.start_link_server)
        intel_menu.add_command(label="Stop link server", command=self.stop_link_server)
        intel_menu.add_command(label="Copy tracking link", command=self.copy_link)
        menubar.add_cascade(label="Link Intel", menu=intel_menu)

        help_menu = tk.Menu(menubar, bg=BG_2, fg=FG, tearoff=False)
        help_menu.add_command(label="Help for this tab (F1)",
                              command=lambda: self.show_tab_help())
        help_menu.add_command(label="Hash ID & command guide...",
                              command=lambda: self.nb.select(self.hash_tab))
        ready = bundled_portable_nmap()
        help_menu.add_command(
            label=("Nmap ready - no install needed" if ready else "Nmap not found"),
            state="disabled")
        help_menu.add_command(label="Check for updates...", command=lambda: self.check_updates())
        help_menu.add_command(label="Install full Nmap (optional)...", command=self.install_nmap)
        help_menu.add_separator()
        help_menu.add_command(label="About nanobi", command=self.show_about)
        help_menu.add_command(label="Get Nmap...",
                              command=lambda: webbrowser.open("https://nmap.org/download.html"))
        menubar.add_cascade(label="Help", menu=help_menu)

        self.bind("<F5>", lambda _e: self.start_scan())
        self.bind("<F6>", lambda _e: self.stop_scan())
        self.bind("<F1>", lambda _e: self.show_tab_help())

    # ----------------------------------------------------------------------- ui
    def _ensure_tab_built(self, label: str) -> None:
        """Build a tab the first time it is needed; keep later visits instant."""
        if label in self._built_tabs:
            return
        builder = getattr(self, "_tab_builders", {}).get(label)
        if builder is None:
            return
        builder()
        self._built_tabs.add(label)

    def _build_all_tabs(self) -> None:
        for label in getattr(self, "_tab_builders", {}):
            self._ensure_tab_built(label)

    def _build_ui(self) -> None:
        header = ttk.Frame(self, style="Panel.TFrame")
        header.pack(fill="x")
        self.logo = tk.PhotoImage(file=str(ASSETS / "nanobi_logo.png")).subsample(4)
        tk.Label(header, image=self.logo, bg=BG_2).pack(side="left", padx=(16, 8), pady=4)
        ttk.Label(header, text="MULTI-TOOL SECURITY WORKSPACE",
                  style="Panel.Muted.TLabel").pack(side="left")
        self.tracker_badge = ttk.Label(header, text="Link server: offline",
                                       style="Panel.Muted.TLabel")
        self.tracker_badge.pack(side="right", padx=14)
        self.nmap_badge = ttk.Label(header, text="", style="Panel.Muted.TLabel")
        self.nmap_badge.pack(side="right", padx=14)
        self.zenmap_badge = ttk.Label(header, text="", style="Panel.Muted.TLabel")
        self.zenmap_badge.pack(side="right", padx=14)
        self._update_badges()

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(8, 4))
        self.dash = ttk.Frame(self.nb)
        self.ip_tab = ttk.Frame(self.nb)
        self.osint_tab = ttk.Frame(self.nb)
        self.temp_tab = ttk.Frame(self.nb)
        self.scan_tab = ttk.Frame(self.nb)
        self.intel_tab = ttk.Frame(self.nb)
        self.devil_tab = ttk.Frame(self.nb)
        self.camera_tab = ttk.Frame(self.nb)
        self.hash_tab = ttk.Frame(self.nb)
        self.wifi_tab = ttk.Frame(self.nb)
        self.droid_tab = ttk.Frame(self.nb)
        self.console_tab = ttk.Frame(self.nb)
        self.bt_tab = ttk.Frame(self.nb)
        self.privacy_tab = ttk.Frame(self.nb)
        self.about_tab = ttk.Frame(self.nb)
        self._tab_frames = {
            "Dashboard": self.dash, "My IP": self.ip_tab, "OSINT": self.osint_tab,
            "Temp Mail": self.temp_tab,
            "Network Scan": self.scan_tab, "Link Intel": self.intel_tab,
            "Devil Engine": self.devil_tab, "Camera & Mic": self.camera_tab,
            "Hash ID": self.hash_tab,
            "Wi-Fi Recon": self.wifi_tab, "Droid": self.droid_tab,
            "Console": self.console_tab, "Bluetooth": self.bt_tab,
            "Privacy": self.privacy_tab, "About": self.about_tab,
        }
        self._tab_builders = {
            "Dashboard": self._build_dashboard,
            "My IP": self._build_ip_tab,
            "OSINT": self._build_osint_tab,
            "Temp Mail": self._build_temp_mail,
            "Network Scan": self._build_scan_tab,
            "Link Intel": self._build_intel_tab,
            "Devil Engine": self._build_devil_engine,
            "Camera & Mic": self._build_camera_tab,
            "Hash ID": self._build_hash_tab,
            "Wi-Fi Recon": self._build_wifi,
            "Droid": self._build_droid,
            "Console": self._build_console,
            "Bluetooth": self._build_bt,
            "Privacy": self._build_privacy,
            "About": self._build_about,
        }
        self._built_tabs: set[str] = set()
        for label, frame in self._tab_frames.items():
            self.nb.add(frame, text=label)
        # Only the landing tab is built during startup. The rest are created
        # the first time they are opened, so the window appears much sooner.
        self._ensure_tab_built("Dashboard")
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        status = ttk.Frame(self, style="Panel.TFrame")
        status.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(status, textvariable=self.status_var,
                  style="Panel.Muted.TLabel").pack(side="left", padx=14, pady=6)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=120)
        self.progress.pack(side="right", padx=6, pady=6)
        self.clock_var = tk.StringVar(value="00:00")
        ttk.Label(status, textvariable=self.clock_var,
                  style="Panel.Muted.TLabel").pack(side="right", padx=6)

    def _build_dashboard(self) -> None:
        left = ttk.Frame(self.dash, style="Panel.TFrame", width=430)
        left.pack(side="left", fill="y", padx=12, pady=12)
        tk.Label(left, image=self.logo, bg=BG_2).pack(pady=(22, 8))
        ttk.Label(left, text="All tools. One workspace.",
                  style="Panel.Muted.TLabel").pack(pady=(0, 10))
        self._help_button(left, "Dashboard").pack(anchor="w", padx=28, pady=(0, 16))
        ttk.Button(left, text="Quick scan 127.0.0.1", style="Accent.TButton",
                   command=self._quick_scan).pack(fill="x", padx=28, pady=6)
        ttk.Button(left, text="Start link server",
                   command=self.start_link_server).pack(fill="x", padx=28, pady=6)
        ttk.Button(left, text="Open data folder",
                   command=self.open_data_folder).pack(fill="x", padx=28, pady=6)
        ttk.Button(left, text="Check for updates",
                   command=lambda: self.check_updates()).pack(fill="x", padx=28, pady=6)
        ttk.Label(left, text="Consent-based. Local only. No stealth collection.",
                  style="Panel.Muted.TLabel", wraplength=340,
                  justify="center").pack(pady=(28, 16))

        right = ttk.Frame(self.dash)
        right.pack(side="left", fill="both", expand=True, pady=12)
        cards = ttk.Frame(right)
        cards.pack(fill="x")
        self.card_vars: dict[str, tk.StringVar] = {}
        items = [
            ("nmap", "NMAP ENGINE"), ("link", "LINK SERVER"),
            ("lan", "LAN ADDRESS"), ("events", "LINK EVENTS"),
            ("update", "ENGINE UPDATES"),
        ]
        for index, (key, label) in enumerate(items):
            card = ttk.Frame(cards, style="Card.TFrame", padding=14)
            card.grid(row=index // 2, column=index % 2, sticky="nsew", padx=6, pady=6)
            cards.columnconfigure(index % 2, weight=1)
            ttk.Label(card, text=label, style="Card.Muted.TLabel",
                      font=("Segoe UI", 9, "bold")).pack(anchor="w")
            var = tk.StringVar(value="-")
            self.card_vars[key] = var
            ttk.Label(card, textvariable=var, style="Card.TLabel",
                      font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(10, 2))
        self._refresh_cards()

        tools_frame = ttk.Frame(right, style="Panel.TFrame")
        tools_frame.pack(fill="x", pady=(12, 0))
        ttk.Label(tools_frame, text="TOOLS / DETAILS", style="Header.TLabel").pack(
            anchor="w", padx=10, pady=(8, 4))
        self.tools_tree = ttk.Treeview(
            tools_frame, columns=("tool", "purpose", "status"),
            show="headings", height=5)
        for col, text, width in (("tool", "Tool", 150),
                                 ("purpose", "Purpose", 430),
                                 ("status", "Status", 90)):
            self.tools_tree.heading(col, text=text, anchor="w")
            self.tools_tree.column(col, width=width, anchor="w")
        self.tools_tree.pack(fill="x", padx=10)
        for name, (_input, _fn, description) in toolbox.TOOLS.items():
            self.tools_tree.insert("", "end", values=(name, description, "ready"))
        ttk.Button(tools_frame, text="Tool help",
                   command=self._show_selected_tool_help).pack(
                       anchor="w", padx=10, pady=(4, 8))

        ttk.Label(right, text="ACTIVITY LOG", style="Muted.TLabel").pack(
            anchor="w", pady=(16, 4))
        self.activity = tk.Text(right, bg=BG_2, fg=MUTED, relief="flat",
                                wrap="word", height=12, font=("Consolas", 10), padx=10, pady=8)
        act_scroll = ttk.Scrollbar(right, orient="vertical", command=self.activity.yview)
        self.activity.configure(yscrollcommand=act_scroll.set)
        act_scroll.pack(side="right", fill="y")
        self.activity.pack(fill="both", expand=True)
        self._log("nanobi ready. Use the tabs or the buttons on the left.")

    def _build_ip_tab(self) -> None:
        paned = ttk.PanedWindow(self.ip_tab, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=12, pady=10)
        left_outer = ttk.Frame(paned, style="Panel.TFrame", width=380)
        paned.add(left_outer, weight=0)
        right = ttk.Frame(paned, style="Panel.TFrame")
        paned.add(right, weight=1)

        # The left column is taller than a small window, so it scrolls. This
        # keeps Refresh / Copy / Save reachable at every window size.
        left_canvas = tk.Canvas(left_outer, bg=BG_2, highlightthickness=0, bd=0)
        self.ip_left_canvas = left_canvas
        left_bar = ttk.Scrollbar(left_outer, orient="vertical",
                                 command=left_canvas.yview)
        left_canvas.configure(yscrollcommand=left_bar.set)
        left_bar.pack(side="right", fill="y")
        # Actions are pinned below the scroll area so Refresh is always visible.
        left_actions = ttk.Frame(left_outer, style="Panel.TFrame")
        left_actions.pack(side="bottom", fill="x", padx=12, pady=(6, 10))
        left_canvas.pack(side="left", fill="both", expand=True)
        left = ttk.Frame(left_canvas, style="Panel.TFrame")
        left_window = left_canvas.create_window((0, 0), window=left, anchor="nw")

        def _left_region(_event=None) -> None:
            left_canvas.configure(scrollregion=left_canvas.bbox("all"))

        def _left_width(event) -> None:
            left_canvas.itemconfigure(left_window, width=event.width)

        left.bind("<Configure>", _left_region)
        left_canvas.bind("<Configure>", _left_width)

        ttk.Label(left, text="MY IP / VPN STATUS", style="Header.TLabel").pack(
            anchor="w", padx=16, pady=(16, 10))
        self._help_button(left, "My IP").pack(anchor="w", padx=16)
        self.flag_label = tk.Label(left, bg=BG_2)
        self.flag_label.pack(anchor="w", padx=16)
        self.country_var = tk.StringVar(value="")
        tk.Label(left, textvariable=self.country_var, bg=BG_2, fg=FG,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=16, pady=(0, 10))
        ttk.Label(left, text="Live public IP, approximate location, ISP and "
                             "VPN/proxy/Tor checks for this machine.",
                  style="Panel.Muted.TLabel", wraplength=320,
                  justify="left").pack(anchor="w", padx=16, pady=(0, 16))
        self.vpn_status_var = tk.StringVar(value="not checked")
        self.vpn_status_label = tk.Label(left, textvariable=self.vpn_status_var,
                                         bg=BG_2, fg=FG, wraplength=320,
                                         font=("Segoe UI", 20, "bold"),
                                         justify="left")
        self.vpn_status_label.pack(anchor="w", padx=16)
        ttk.Label(left, text="PUBLIC IP", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16, pady=(18, 2))
        self.public_ip_var = tk.StringVar(value="-")
        tk.Label(left, textvariable=self.public_ip_var, bg=BG_2, fg=FG,
                 font=("Consolas", 22, "bold")).pack(anchor="w", padx=16)
        self.ip_detail_var = tk.StringVar(value="Press Refresh to look up this machine.")
        ttk.Label(left, textvariable=self.ip_detail_var, style="Panel.Muted.TLabel",
                  wraplength=320, justify="left").pack(anchor="w", padx=16, pady=(10, 10))
        self.local_mac_var = tk.StringVar(value="LOCAL IP / MAC: -")
        tk.Label(left, textvariable=self.local_mac_var, bg=BG_2, fg=FG,
                 font=("Consolas", 11, "bold"), wraplength=320,
                 justify="left").pack(anchor="w", padx=16)
        self.screen_var = tk.StringVar(value="SCREEN: -")
        tk.Label(left, textvariable=self.screen_var, bg=BG_2, fg=FG,
                 font=("Consolas", 11, "bold"), wraplength=320,
                 justify="left").pack(anchor="w", padx=16, pady=(2, 8))
        ttk.Label(left, text="MODEM / GATEWAY", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16)
        self.modem_var = tk.StringVar(value="-")
        ttk.Label(left, textvariable=self.modem_var, style="Panel.Muted.TLabel",
                  wraplength=320, justify="left").pack(anchor="w", padx=16, pady=(2, 10))
        ttk.Label(left, text="NETWORK SPEED", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16)
        self.speed_var = tk.StringVar(value="not tested")
        ttk.Label(left, textvariable=self.speed_var, style="Panel.Muted.TLabel",
                  wraplength=320, justify="left").pack(anchor="w", padx=16, pady=(2, 12))
        self.ip_refresh_btn = ttk.Button(left_actions, text="Refresh now",
                                         style="Accent.TButton",
                                         command=self.refresh_ip)
        self.ip_refresh_btn.pack(fill="x", pady=2)
        ttk.Button(left_actions, text="Copy report",
                   command=self.copy_ip_report).pack(fill="x", pady=2)
        ttk.Button(left_actions, text="Save report...",
                   command=self.save_ip_report).pack(fill="x", pady=2)
        ttk.Button(left_actions, text="Country codes...",
                   command=self.open_country_codes).pack(fill="x", pady=2)
        ttk.Button(left_actions, text="Test network speed",
                   command=self.test_ip_speed).pack(fill="x", pady=2)
        self.ip_map_btn = ttk.Button(left_actions, text="Open IP location in Maps",
                                     command=self.open_ip_map, state="disabled")
        self.ip_map_btn.pack(fill="x", pady=2)
        ttk.Label(left, text="Live, read-only lookups via ip-api.com, ipwho.is, "
                             "ipinfo.io and check.torproject.org.",
                  style="Panel.Muted.TLabel", wraplength=320,
                  justify="left").pack(anchor="w", padx=16, pady=(16, 10))
        self._enable_wheel(left_canvas)

        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        ttk.Label(right, text="FULL REPORT", style="Header.TLabel").grid(
            row=0, column=0, sticky="w", padx=12, pady=(14, 6))

        report_pane = ttk.Frame(right, style="Panel.TFrame")
        report_pane.grid(row=1, column=0, sticky="nsew", padx=(12, 0),
                         pady=(0, 8))
        self.ip_text = tk.Text(report_pane, bg=BG_2, fg=FG, relief="flat",
                               wrap="word", font=("Consolas", 10), padx=12,
                               pady=10, height=8)
        ip_scroll = ttk.Scrollbar(report_pane, orient="vertical",
                                  command=self.ip_text.yview)
        self.ip_text.configure(yscrollcommand=ip_scroll.set, state="disabled")
        ip_scroll.pack(side="right", fill="y", padx=(0, 10))
        self.ip_text.pack(side="left", fill="both", expand=True)

        req = ttk.Frame(right, style="Panel.TFrame")
        req.grid(row=2, column=0, sticky="ew", padx=(12, 0), pady=(0, 12))
        ttk.Label(req, text="PC REQUIREMENTS (THIS PC)",
                  style="Header.TLabel").pack(anchor="w", pady=(0, 4))
        self.pc_text = tk.Text(req, bg=BG_2, fg="#00FF66", relief="flat",
                               wrap="word", font=("Consolas", 9), height=8,
                               padx=10, pady=8, state="disabled")
        self.pc_text.pack(fill="x")
        self._attach_text_menu(self.pc_text)

        def _fit_specs(_event=None) -> None:
            """Grow the block when narrow text wraps, so nothing is cut off."""
            try:
                needed = int(self.pc_text.count(
                    "1.0", "end-1c", "displaylines")[0])
            except (tk.TclError, IndexError, TypeError, ValueError):
                return
            wanted = max(8, min(needed + 1, 17))
            if int(self.pc_text.cget("height")) != wanted:
                self.pc_text.configure(height=wanted)

        self.pc_text.bind("<Configure>", _fit_specs)
        try:
            self.pc_text.configure(state="normal")
            self.pc_text.insert("1.0", ipinfo.pc_specs_text(ipinfo.pc_specs()))
            self.pc_text.configure(state="disabled")
            _fit_specs()
        except Exception:  # noqa: BLE001 - never block the tab on specs
            pass

    def _fit_window_to_screen(self, requested: str) -> None:
        """Keep the window fully on the desktop, even on small laptops."""
        try:
            screen_w = self.winfo_screenwidth()
            screen_h = self.winfo_screenheight()
        except tk.TclError:
            return
        match = re.match(r"(\d+)x(\d+)", requested)
        if not match:
            return
        max_w = max(1020, screen_w - 24)
        max_h = max(680, screen_h - 96)
        width, height = int(match.group(1)), int(match.group(2))
        new_w, new_h = min(width, max_w), min(height, max_h)
        if (new_w, new_h) == (width, height):
            return
        x = max(0, (screen_w - new_w) // 2)
        y = max(0, (screen_h - new_h) // 3)
        self.geometry(f"{new_w}x{new_h}+{x}+{y}")

    def _enable_wheel(self, canvas) -> None:
        """Let the wheel scroll a Canvas while the pointer is over its content."""
        root_path = str(canvas)

        def on_wheel(event):
            widget = canvas.winfo_containing(event.x_root, event.y_root)
            if widget is None:
                return None
            path = str(widget)
            if path != root_path and not path.startswith(root_path + "."):
                return None
            delta = getattr(event, "delta", 0)
            if delta:
                canvas.yview_scroll(-1 if delta > 0 else 1, "units")
            return "break"

        canvas.bind_all("<MouseWheel>", on_wheel, add="+")

    def _attach_entry_menu(self, entry) -> None:
        """Right-click Cut/Copy/Paste menu so Ctrl+C/Ctrl+V always has a fallback."""
        menu = tk.Menu(self, tearoff=0, bg=BG_3, fg=FG,
                       activebackground=CYAN_DIM, activeforeground=FG)
        menu.add_command(label="Cut",
                         command=lambda: entry.event_generate("<<Cut>>"))
        menu.add_command(label="Copy",
                         command=lambda: entry.event_generate("<<Copy>>"))
        menu.add_command(label="Paste",
                         command=lambda: entry.event_generate("<<Paste>>"))
        menu.add_command(label="Select all",
                         command=lambda: (entry.selection_range(0, "end"),
                                          entry.icursor("end")))
        entry.bind("<Button-3>", lambda event: menu.tk_popup(event.x_root,
                                                            event.y_root))

    def _attach_text_menu(self, widget) -> None:
        """Copy support for report panes, including read-only (disabled) Text."""
        menu = tk.Menu(self, tearoff=0, bg=BG_3, fg=FG,
                       activebackground=CYAN_DIM, activeforeground=FG)

        def selection_text() -> str:
            try:
                return widget.get("sel.first", "sel.last")
            except tk.TclError:
                return ""

        def copy_selection() -> None:
            text = selection_text()
            if text:
                self.clipboard_clear()
                self.clipboard_append(text)

        def copy_all() -> None:
            text = widget.get("1.0", "end-1c")
            if text:
                self.clipboard_clear()
                self.clipboard_append(text)

        def select_all() -> None:
            widget.tag_add("sel", "1.0", "end-1c")
            widget.focus_set()

        def on_copy(_event=None) -> str:
            copy_selection()
            return "break"

        menu.add_command(label="Copy selection", command=copy_selection)
        menu.add_command(label="Copy all", command=copy_all)
        menu.add_command(label="Select all", command=select_all)
        widget.bind("<Button-3>", lambda event: menu.tk_popup(event.x_root,
                                                             event.y_root))
        widget.bind("<Control-c>", on_copy)

    def _build_osint_tab(self) -> None:
        outer = ttk.Frame(self.osint_tab)
        outer.pack(fill="both", expand=True, padx=12, pady=10)
        controls = ttk.Notebook(outer)
        controls.pack(fill="x")
        web = ttk.Frame(controls, style="Panel.TFrame")
        phone = ttk.Frame(controls, style="Panel.TFrame")
        social_tab = ttk.Frame(controls, style="Panel.TFrame")
        email_tab = ttk.Frame(controls, style="Panel.TFrame")
        controls.add(web, text="Domain / IP")
        controls.add(phone, text="Phone number")
        controls.add(social_tab, text="Social media")
        controls.add(email_tab, text="Email")

        self._help_button(web, "OSINT").pack(anchor="e", padx=16, pady=(6, 0))
        ttk.Label(web, text="DOMAIN / IP / URL", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16, pady=(12, 2))
        self.osint_target = ttk.Entry(web, width=42)
        self.osint_target.pack(fill="x", padx=16, pady=4)
        self.osint_target.bind("<Return>", lambda _e: self.run_osint())
        self._attach_entry_menu(self.osint_target)
        self.osint_run_btn = ttk.Button(web, text="Run passive OSINT",
                                        style="Accent.TButton", command=self.run_osint)
        self.osint_run_btn.pack(fill="x", padx=16, pady=(4, 10))
        ttk.Label(web, text="Public sources: DNS-over-HTTPS, RDAP, IP geo, "
                             "GDELT and generated dorks. No API keys.",
                  style="Panel.Muted.TLabel", wraplength=560,
                  justify="left").pack(anchor="w", padx=16, pady=(0, 10))

        self._help_button(phone, "OSINT").pack(anchor="e", padx=16, pady=(6, 0))
        ttk.Label(phone, text="PHONE NUMBER", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16, pady=(12, 2))
        self.phone_number = ttk.Entry(phone, width=42)
        self.phone_number.pack(fill="x", padx=16, pady=4)
        self.phone_number.bind("<Return>", lambda _e: self.run_phone_osint())
        self._attach_entry_menu(self.phone_number)
        select_row = ttk.Frame(phone, style="Panel.TFrame")
        select_row.pack(fill="x", padx=16, pady=(2, 2))
        ttk.Label(select_row, text="Country").pack(side="left")
        codes = [f"{r['code']} - {r['name']} ({r['calling']})"
                 for r in ipinfo.country_records()]
        self.phone_country = ttk.Combobox(select_row, values=codes, width=34,
                                          state="normal")
        self.phone_country.pack(side="left", padx=(6, 14))
        ttk.Label(select_row, text="Type").pack(side="left")
        self.phone_type = ttk.Combobox(
            select_row, width=15, state="readonly",
            values=("any", "mobile", "fixed-line", "toll-free", "premium-rate",
                    "voip", "unknown"))
        self.phone_type.current(0)
        self.phone_type.pack(side="left", padx=6)
        self.phone_run_btn = ttk.Button(phone, text="Analyse phone number",
                                        style="Accent.TButton",
                                        command=self.run_phone_osint)
        self.phone_run_btn.pack(fill="x", padx=16, pady=(4, 6))
        phone_links = ttk.Frame(phone, style="Panel.TFrame")
        phone_links.pack(fill="x", padx=16, pady=2)
        ttk.Button(phone_links, text="Batch from file...",
                   command=self.run_phone_batch).pack(side="left", padx=(0, 6))
        self.phone_map_btn = ttk.Button(phone_links, text="Open map",
                                        command=lambda: self.open_phone_link("map"),
                                        state="disabled")
        self.phone_map_btn.pack(side="left", padx=6)
        ttk.Button(phone_links, text="Tellows",
                   command=lambda: self.open_phone_link("tellows")).pack(side="left", padx=6)
        ttk.Button(phone_links, text="SpamCalls",
                   command=lambda: self.open_phone_link("spamcalls")).pack(side="left", padx=6)
        ttk.Button(phone_links, text="c-qui.fr",
                   command=lambda: self.open_phone_link("c_qui_fr")).pack(side="left", padx=6)
        ttk.Label(phone, text="Country, area prefix, carrier/line type (with a "
                             "Neutrino key in Settings), community spam data, "
                             "country map and Google dorks. Country-level map "
                             "only - not a precise device location.",
                  style="Panel.Muted.TLabel", wraplength=580,
                  justify="left").pack(anchor="w", padx=16, pady=(8, 10))

        self._help_button(social_tab, "OSINT").pack(anchor="e", padx=16, pady=(6, 0))
        ttk.Label(social_tab, text="USERNAME OR PROFILE LINK",
                  style="Panel.Muted.TLabel").pack(anchor="w", padx=16, pady=(8, 2))
        self.social_target = ttk.Entry(social_tab, width=42)
        self.social_target.pack(fill="x", padx=16, pady=4)
        self.social_target.bind("<Return>", lambda _e: self.run_social())
        self._attach_entry_menu(self.social_target)
        social_actions = ttk.Frame(social_tab, style="Panel.TFrame")
        social_actions.pack(fill="x", padx=16, pady=(2, 4))
        self.social_find_btn = ttk.Button(social_actions, text="Find profiles",
                                          style="Accent.TButton",
                                          command=self.run_social)
        self.social_find_btn.pack(side="left")
        self.social_check_btn = ttk.Button(social_actions, text="Check public pages",
                                           command=self.check_social,
                                           state="disabled")
        self.social_check_btn.pack(side="left", padx=6)
        ttk.Button(social_actions, text="Open all",
                   command=self.open_all_social).pack(side="left", padx=6)
        ttk.Button(social_actions, text="Copy selected",
                   command=self.copy_social_selected).pack(side="left", padx=6)
        ttk.Button(social_actions, text="Copy links",
                   command=self.copy_social_links).pack(side="left", padx=6)
        ttk.Button(social_actions, text="Google search",
                   command=self.search_social).pack(side="left", padx=6)

        social_table = ttk.Frame(social_tab, style="Panel.TFrame")
        social_table.pack(fill="x", padx=16, pady=(2, 4))
        self.social_tree = ttk.Treeview(
            social_table, columns=("platform", "url", "status"),
            show="headings", height=6, selectmode="browse")
        for column, heading, width in (
                ("platform", "PLATFORM", 110),
                ("url", "PUBLIC PROFILE URL", 380),
                ("status", "STATUS", 150)):
            self.social_tree.heading(column, text=heading)
            self.social_tree.column(column, width=width, anchor="w")
        social_scroll = ttk.Scrollbar(social_table, orient="vertical",
                                      command=self.social_tree.yview)
        self.social_tree.configure(yscrollcommand=social_scroll.set)
        social_scroll.pack(side="right", fill="y")
        self.social_tree.pack(side="left", fill="x", expand=True)
        self.social_tree.tag_configure("ok", foreground=MINT)
        self.social_tree.tag_configure("bad", foreground=RED)
        self.social_tree.tag_configure("dim", foreground=MUTED)
        self.social_tree.bind("<Double-1>", lambda _e: self.open_social_selected())
        self.social_tree.bind("<Control-c>", self._copy_social_event)
        self.social_menu = tk.Menu(self, tearoff=0, bg=BG_3, fg=FG,
                                   activebackground=CYAN_DIM, activeforeground=FG)
        self.social_menu.add_command(label="Copy URL",
                                     command=self.copy_social_selected)
        self.social_menu.add_command(label="Open profile",
                                     command=self.open_social_selected)
        self.social_menu.add_command(label="Copy all links",
                                     command=self.copy_social_links)
        self.social_tree.bind("<Button-3>", self._popup_social_menu)
        ttk.Label(social_tab,
                  text="Builds public profile links from a username or any profile "
                       "URL. Double-click a row to open it. Status is an HTTP hint "
                       "only - login-walled data stays hidden and nothing private "
                       "is fetched.",
                  style="Panel.Muted.TLabel", wraplength=620,
                  justify="left").pack(anchor="w", padx=16, pady=(0, 8))
        self.social_handle = ""
        self.social_rows: list[dict] = []

        self._help_button(email_tab, "OSINT").pack(anchor="e", padx=16, pady=(6, 0))
        ttk.Label(email_tab, text="EMAIL ADDRESS", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16, pady=(12, 2))
        self.email_target = ttk.Entry(email_tab, width=42)
        self.email_target.pack(fill="x", padx=16, pady=4)
        self.email_target.bind("<Return>", lambda _e: self.run_email_osint())
        self._attach_entry_menu(self.email_target)
        self.email_run_btn = ttk.Button(email_tab, text="Check email",
                                        style="Accent.TButton",
                                        command=self.run_email_osint)
        self.email_run_btn.pack(fill="x", padx=16, pady=(4, 4))
        ttk.Button(email_tab, text="Open Temp Mail inbox",
                   command=lambda: self.nb.select(self.temp_tab)).pack(
                       fill="x", padx=16, pady=(0, 8))
        ttk.Label(email_tab,
                  text="Real checks: mailbox-domain DNS (MX/SPF/DMARC), public "
                       "Gravatar, RDAP registration, resolved IP and geo, HTTP "
                       "probe for links, plus generated dorks. No breach "
                       "databases, passwords or account takeover.",
                  style="Panel.Muted.TLabel", wraplength=600,
                  justify="left").pack(anchor="w", padx=16, pady=(0, 10))

        report_frame = ttk.Frame(outer, style="Panel.TFrame")
        report_frame.pack(fill="both", expand=True, pady=(8, 0))
        ttk.Label(report_frame, text="OSINT REPORT", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(12, 6))
        ttk.Button(report_frame, text="Copy report",
                   command=self.copy_osint_report).pack(anchor="w", padx=12, pady=(0, 4))
        ttk.Button(report_frame, text="Save report...",
                   command=self.save_osint_report).pack(anchor="w", padx=12, pady=(0, 6))
        self.osint_text = tk.Text(report_frame, bg=BG_2, fg=FG, relief="flat",
                                  wrap="word", font=("Consolas", 10), padx=12, pady=10)
        osint_scroll = ttk.Scrollbar(report_frame, orient="vertical",
                                     command=self.osint_text.yview)
        self.osint_text.configure(yscrollcommand=osint_scroll.set, state="disabled")
        osint_scroll.pack(side="right", fill="y", padx=(0, 10))
        self.osint_text.pack(fill="both", expand=True, padx=(12, 0), pady=(0, 12))
        self._attach_text_menu(self.osint_text)

    # ------------------------------------------------------------- temp mail
    def _build_temp_mail(self) -> None:
        outer = ttk.Frame(self.temp_tab)
        outer.pack(fill="both", expand=True, padx=12, pady=10)

        head = ttk.Frame(outer, style="Panel.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="TEMPORARY ANONYMOUS INBOX",
                  style="Header.TLabel").pack(side="left", padx=12, pady=10)
        self._help_button(head, "Temp Mail").pack(side="right", padx=12)

        address_row = ttk.Frame(outer, style="Panel.TFrame")
        address_row.pack(fill="x", padx=12, pady=(8, 2))
        ttk.Label(address_row, text="YOUR ADDRESS",
                  style="Panel.Muted.TLabel").pack(anchor="w")
        line = ttk.Frame(address_row, style="Panel.TFrame")
        line.pack(fill="x", pady=(2, 0))
        self.tm_address_var = tk.StringVar(value="")
        self.tm_address_entry = ttk.Entry(line, textvariable=self.tm_address_var,
                                          state="readonly", width=46)
        self.tm_address_entry.pack(side="left", fill="x", expand=True)
        self._attach_entry_menu(self.tm_address_entry)
        self.tm_copy_address_btn = ttk.Button(line, text="Copy address",
                                              command=self.copy_temp_address)
        self.tm_copy_address_btn.pack(side="left", padx=6)
        self.tm_new_btn = ttk.Button(line, text="New address",
                                     style="Accent.TButton",
                                     command=self.new_temp_mailbox)
        self.tm_new_btn.pack(side="left")

        alias_row = ttk.Frame(outer, style="Panel.TFrame")
        alias_row.pack(fill="x", padx=12, pady=(8, 2))
        ttk.Label(alias_row, text="CUSTOM NAME (before @)",
                  style="Panel.Muted.TLabel").pack(side="left")
        self.tm_alias_var = tk.StringVar(value="")
        self.tm_alias_entry = ttk.Entry(alias_row, textvariable=self.tm_alias_var,
                                        width=24)
        self.tm_alias_entry.pack(side="left", padx=8)
        self.tm_alias_entry.bind("<Return>", lambda _e: self.set_temp_mail_alias())
        self._attach_entry_menu(self.tm_alias_entry)
        self.tm_alias_btn = ttk.Button(alias_row, text="Set name",
                                       command=self.set_temp_mail_alias,
                                       state="disabled")
        self.tm_alias_btn.pack(side="left")

        actions = ttk.Frame(outer, style="Panel.TFrame")
        actions.pack(fill="x", padx=12, pady=(8, 2))
        self.tm_refresh_btn = ttk.Button(actions, text="Refresh inbox",
                                         command=self.refresh_temp_mail,
                                         state="disabled")
        self.tm_refresh_btn.pack(side="left")
        self.tm_auto_var = tk.BooleanVar(
            value=bool(self.cfg.get("tempmail_auto", True)))
        ttk.Checkbutton(actions, text="Auto-refresh (20 s)",
                        variable=self.tm_auto_var,
                        command=self._tm_toggle_auto).pack(side="left", padx=10)
        self.tm_copy_inbox_btn = ttk.Button(actions, text="Copy inbox",
                                            command=self.copy_temp_inbox,
                                            state="disabled")
        self.tm_copy_inbox_btn.pack(side="left", padx=(0, 6))
        self.tm_save_inbox_btn = ttk.Button(actions, text="Save inbox...",
                                            command=self.save_temp_inbox,
                                            state="disabled")
        self.tm_save_inbox_btn.pack(side="left", padx=(0, 6))
        self.tm_forget_btn = ttk.Button(actions, text="Delete mailbox",
                                        style="Danger.TButton",
                                        command=self.delete_temp_mailbox,
                                        state="disabled")
        self.tm_forget_btn.pack(side="left")

        # Reserved before the expanding body so the status and safety note are
        # always visible, even in a small window.
        footer = ttk.Frame(outer)
        footer.pack(side="bottom", fill="x", padx=12, pady=(4, 6))
        self.tm_status_var = tk.StringVar(
            value="No temporary address yet - press New address to create one.")
        ttk.Label(footer, textvariable=self.tm_status_var,
                  style="Panel.Muted.TLabel").pack(anchor="w")
        ttk.Label(footer,
                  text="Receive-only: real mail can arrive, but there is no send "
                       "function here. The provider can see your connection IP, so "
                       "never use a temp inbox for banking, passwords or private "
                       "documents. Address and messages can expire at any time.",
                  style="Panel.Muted.TLabel", wraplength=980,
                  justify="left").pack(anchor="w", pady=(2, 0))

        body = ttk.PanedWindow(outer, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(8, 0))
        inbox_frame = ttk.Frame(body, style="Panel.TFrame")
        body.add(inbox_frame, weight=3)
        message_frame = ttk.Frame(body, style="Panel.TFrame")
        body.add(message_frame, weight=4)

        ttk.Label(inbox_frame, text="INBOX", style="Header.TLabel").pack(
            anchor="w", padx=10, pady=(8, 2))
        self.tm_count_var = tk.StringVar(value="0 messages")
        ttk.Label(inbox_frame, textvariable=self.tm_count_var,
                  style="Panel.Muted.TLabel").pack(anchor="w", padx=10)
        inbox_table = ttk.Frame(inbox_frame, style="Panel.TFrame")
        inbox_table.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.tm_tree = ttk.Treeview(
            inbox_table, columns=("from", "subject", "date"),
            show="headings", selectmode="browse", height=6)
        for column, heading, width in (("from", "FROM", 150),
                                       ("subject", "SUBJECT", 240),
                                       ("date", "DATE", 120)):
            self.tm_tree.heading(column, text=heading)
            self.tm_tree.column(column, width=width, anchor="w")
        inbox_scroll = ttk.Scrollbar(inbox_table, orient="vertical",
                                     command=self.tm_tree.yview)
        self.tm_tree.configure(yscrollcommand=inbox_scroll.set)
        inbox_scroll.pack(side="right", fill="y")
        self.tm_tree.pack(side="left", fill="both", expand=True)
        self.tm_tree.tag_configure("unread", foreground=CYAN)
        self.tm_tree.tag_configure("read", foreground=MUTED)
        self.tm_tree.bind("<<TreeviewSelect>>", lambda _e: self._tm_update_buttons())
        self.tm_tree.bind("<Double-1>", lambda _e: self.open_temp_message())
        self.tm_tree.bind("<Return>", lambda _e: self.open_temp_message())

        ttk.Label(message_frame, text="MESSAGE", style="Header.TLabel").pack(
            anchor="w", padx=10, pady=(8, 2))
        message_table = ttk.Frame(message_frame, style="Panel.TFrame")
        message_table.pack(fill="both", expand=True, padx=10, pady=(0, 4))
        self.tm_message_text = tk.Text(message_table, bg=BG_2, fg=FG,
                                       relief="flat", wrap="word", height=6,
                                       font=("Consolas", 10), padx=10, pady=8)
        message_scroll = ttk.Scrollbar(message_table, orient="vertical",
                                       command=self.tm_message_text.yview)
        self.tm_message_text.configure(yscrollcommand=message_scroll.set,
                                       state="disabled")
        message_scroll.pack(side="right", fill="y")
        self.tm_message_text.pack(fill="both", expand=True)
        self._attach_text_menu(self.tm_message_text)
        self.tm_message_text.configure(state="normal")
        self.tm_message_text.insert("1.0", "Select a message to read it here.")
        self.tm_message_text.configure(state="disabled")

        message_actions = ttk.Frame(message_frame, style="Panel.TFrame")
        message_actions.pack(fill="x", padx=10, pady=(0, 8))
        self.tm_copy_message_btn = ttk.Button(message_actions,
                                              text="Copy message",
                                              command=self.copy_temp_message,
                                              state="disabled")
        self.tm_copy_message_btn.pack(side="left")
        self.tm_save_message_btn = ttk.Button(message_actions,
                                              text="Save message...",
                                              command=self.save_temp_message,
                                              state="disabled")
        self.tm_save_message_btn.pack(side="left", padx=6)
        self.tm_delete_message_btn = ttk.Button(message_actions,
                                                text="Delete message",
                                                style="Danger.TButton",
                                                command=self.delete_temp_message,
                                                state="disabled")
        self.tm_delete_message_btn.pack(side="left")

        self.tm_row_by_iid: dict[str, dict] = {}
        saved = self.cfg.get("tempmail") or {}
        if isinstance(saved, dict) and saved.get("sid"):
            self.tm_sid = str(saved.get("sid") or "")
            self.tm_address_var.set(str(saved.get("address") or ""))
            self.tm_status_var.set("Saved inbox restored - press Refresh inbox.")
        self.tm_loaded_once = bool(self.tm_sid)
        self._tm_update_buttons()
        self._tm_schedule_auto()

    def _tm_status(self, text: str) -> None:
        label = getattr(self, "tm_status_var", None)
        if label is not None:
            label.set(text)

    def _tm_update_buttons(self) -> None:
        idle = not self.tm_busy
        has_sid = bool(self.tm_sid) and idle
        for name in ("tm_refresh_btn", "tm_copy_inbox_btn", "tm_save_inbox_btn",
                     "tm_forget_btn", "tm_alias_btn"):
            button = getattr(self, name, None)
            if button is not None:
                button.configure(state="normal" if has_sid else "disabled")
        has_message = bool(self.tm_message) and idle
        for name in ("tm_copy_message_btn", "tm_save_message_btn",
                     "tm_delete_message_btn"):
            button = getattr(self, name, None)
            if button is not None:
                button.configure(state="normal" if has_message else "disabled")
        new_button = getattr(self, "tm_new_btn", None)
        if new_button is not None:
            new_button.configure(state="normal" if idle else "disabled")

    def _tm_persist(self) -> None:
        entry = getattr(self, "tm_address_var", None)
        address = entry.get().strip() if entry is not None else ""
        self.cfg["tempmail"] = (
            {"sid": self.tm_sid, "address": address} if self.tm_sid else {})
        auto = getattr(self, "tm_auto_var", None)
        self.cfg["tempmail_auto"] = bool(auto.get()) if auto is not None else True
        save_config(self.cfg)

    def _tm_schedule_auto(self) -> None:
        job = getattr(self, "tm_auto_job", None)
        if job is not None:
            try:
                self.after_cancel(job)
            except (tk.TclError, ValueError):
                pass
            self.tm_auto_job = None
        auto = getattr(self, "tm_auto_var", None)
        if (auto is None or not auto.get() or not self.tm_sid
                or self.tm_busy):
            return
        self.tm_auto_job = self.after(20000, self._tm_auto_tick)

    def _tm_auto_tick(self) -> None:
        self.tm_auto_job = None
        if not self.tm_sid:
            return
        if self.tm_busy:
            self._tm_schedule_auto()
            return
        self.refresh_temp_mail(auto=True)

    def _tm_toggle_auto(self) -> None:
        self._tm_persist()
        self._tm_schedule_auto()

    def copy_temp_address(self) -> None:
        entry = getattr(self, "tm_address_var", None)
        address = entry.get().strip() if entry is not None else ""
        if not address:
            messagebox.showinfo("nanobi - temp mail",
                                "No temporary address yet. Press New address.")
            return
        self.clipboard_clear()
        self.clipboard_append(address)
        self._tm_status("Address copied to the clipboard.")
        self._console_log("[TEMP MAIL] copied address " + address)

    def new_temp_mailbox(self) -> None:
        if self.tm_busy:
            return
        if self.tm_sid and not messagebox.askyesno(
                "nanobi - temp mail",
                "Create a new address and leave the current inbox?\n\n"
                "The old address stops receiving mail."):
            return
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Creating a real temporary address...")
        self.progress.start(12)

        def work() -> None:
            try:
                self.queue.put(("tm_account", tempmail.new_mailbox(), "new"))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "new"))

        threading.Thread(target=work, daemon=True).start()

    def set_temp_mail_alias(self) -> None:
        if self.tm_busy:
            return
        if not self.tm_sid:
            messagebox.showinfo("nanobi - temp mail",
                                "Create a temporary address first.")
            return
        alias = self.tm_alias_var.get().strip().lower()
        if not tempmail.valid_alias(alias):
            messagebox.showinfo(
                "nanobi - temp mail",
                "Custom name must be 3-24 characters: a-z, 0-9, dot, dash "
                "or underscore.")
            return
        sid = self.tm_sid
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Changing the address name...")

        def work() -> None:
            try:
                self.queue.put(("tm_alias", tempmail.set_alias(sid, alias), "alias"))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "alias"))

        threading.Thread(target=work, daemon=True).start()

    def refresh_temp_mail(self, auto: bool = False) -> None:
        if self.tm_busy:
            return
        if not self.tm_sid:
            if not auto:
                messagebox.showinfo("nanobi - temp mail",
                                    "Create a temporary address first.")
            return
        sid = self.tm_sid
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Checking the inbox...")
        if not auto:
            self.progress.start(12)

        def work() -> None:
            try:
                self.queue.put(("tm_inbox", tempmail.inbox(sid), auto))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "refresh"))

        threading.Thread(target=work, daemon=True).start()

    def _tm_render_inbox(self, report: dict) -> None:
        self.tm_rows = list(report.get("rows") or [])
        address = str(report.get("address") or "").strip()
        if address:
            self.tm_address_var.set(address)
        self.tm_tree.delete(*self.tm_tree.get_children())
        self.tm_row_by_iid = {}
        for index, row in enumerate(self.tm_rows):
            iid = str(row.get("id") or f"row-{index}")
            if iid in self.tm_row_by_iid:
                iid = f"{iid}-{index}"
            self.tm_row_by_iid[iid] = row
            tags = ("read",) if row.get("read") else ("unread",)
            self.tm_tree.insert(
                "", "end", iid=iid, tags=tags,
                values=(row.get("from", ""), row.get("subject", ""),
                        row.get("date", "")))
        self.tm_count_var.set(f"{len(self.tm_rows)} messages")
        self._tm_status(f"Inbox checked - {len(self.tm_rows)} message(s).")
        self._console_log("[TEMP MAIL] inbox for " + (address or "the address")
                          + "\n" + tempmail.as_inbox_text(
                              {"address": address,
                               "rows": self.tm_rows}))
        self._tm_update_buttons()

    def open_temp_message(self) -> None:
        if self.tm_busy:
            return
        selected = self.tm_tree.selection()
        if not selected:
            return
        row = getattr(self, "tm_row_by_iid", {}).get(selected[0]) or {}
        mail_id = str(row.get("id") or "")
        if not mail_id:
            return
        sid = self.tm_sid
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Loading the message...")

        def work() -> None:
            try:
                self.queue.put(("tm_message", tempmail.fetch(sid, mail_id)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "open"))

        threading.Thread(target=work, daemon=True).start()

    def _tm_show_message(self, message: dict) -> None:
        self.tm_message = message
        text = tempmail.as_message_text(message)
        self.tm_message_text.configure(state="normal")
        self.tm_message_text.delete("1.0", "end")
        self.tm_message_text.insert("1.0", text)
        self.tm_message_text.configure(state="disabled")
        self._tm_status("Message from " + str(message.get("from", ""))[:80])
        self._console_log("[TEMP MAIL] message\n" + text)
        self._tm_update_buttons()

    def _tm_inbox_text(self) -> str:
        entry = getattr(self, "tm_address_var", None)
        address = entry.get().strip() if entry is not None else ""
        return tempmail.as_inbox_text({"address": address,
                                       "rows": self.tm_rows})

    def copy_temp_inbox(self) -> None:
        if not self.tm_rows:
            messagebox.showinfo("nanobi - temp mail", "The inbox is empty.")
            return
        text = self._tm_inbox_text()
        self.clipboard_clear()
        self.clipboard_append(text)
        self._tm_status("Inbox copied to the clipboard.")
        self._console_log("[TEMP MAIL] copied inbox\n" + text)

    def save_temp_inbox(self) -> None:
        if not self.tm_rows:
            messagebox.showinfo("nanobi - temp mail", "The inbox is empty.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile="nanobi_temp_inbox.txt")
        if path:
            Path(path).write_text(self._tm_inbox_text(), encoding="utf-8")
            self._tm_status("Inbox saved to " + path)
            self._console_log("[TEMP MAIL] saved inbox to " + path)

    def copy_temp_message(self) -> None:
        if not self.tm_message:
            return
        text = tempmail.as_message_text(self.tm_message)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._tm_status("Message copied to the clipboard.")
        self._console_log("[TEMP MAIL] copied message\n" + text)

    def save_temp_message(self) -> None:
        if not self.tm_message:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile="nanobi_temp_message.txt")
        if path:
            Path(path).write_text(tempmail.as_message_text(self.tm_message),
                                  encoding="utf-8")
            self._tm_status("Message saved to " + path)
            self._console_log("[TEMP MAIL] saved message to " + path)

    def delete_temp_message(self) -> None:
        if self.tm_busy or not self.tm_message:
            return
        mail_id = str(self.tm_message.get("id") or "")
        if not mail_id:
            return
        if not messagebox.askyesno("nanobi - temp mail",
                                   "Delete this message from the inbox?"):
            return
        sid = self.tm_sid
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Deleting the message...")

        def work() -> None:
            try:
                tempmail.delete(sid, [mail_id])
                self.queue.put(("tm_deleted", mail_id, "message"))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "delete"))

        threading.Thread(target=work, daemon=True).start()

    def delete_temp_mailbox(self) -> None:
        if self.tm_busy or not self.tm_sid:
            return
        if not messagebox.askyesno(
                "nanobi - temp mail",
                "Delete this temporary mailbox now?\n\n"
                "The address is abandoned and cannot be restored."):
            return
        sid = self.tm_sid
        self.tm_busy = True
        self._tm_update_buttons()
        self._tm_status("Deleting the mailbox...")

        def work() -> None:
            try:
                tempmail.forget(sid)
                self.queue.put(("tm_forgotten", "deleted"))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("tm_error", str(exc), "delete"))

        threading.Thread(target=work, daemon=True).start()

    def _tm_clear_mailbox(self) -> None:
        self.tm_sid = ""
        self.tm_rows = []
        self.tm_message = {}
        if getattr(self, "tm_address_var", None) is not None:
            self.tm_address_var.set("")
        if getattr(self, "tm_tree", None) is not None:
            self.tm_tree.delete(*self.tm_tree.get_children())
        self.tm_row_by_iid = {}
        if getattr(self, "tm_count_var", None) is not None:
            self.tm_count_var.set("0 messages")
        if getattr(self, "tm_message_text", None) is not None:
            self.tm_message_text.configure(state="normal")
            self.tm_message_text.delete("1.0", "end")
            self.tm_message_text.insert("1.0", "Select a message to read it here.")
            self.tm_message_text.configure(state="disabled")
        self._tm_persist()
        self._tm_update_buttons()
        self._tm_schedule_auto()

    def _build_scan_tab(self) -> None:
        controls = ttk.Frame(self.scan_tab, padding=(10, 10))
        controls.pack(fill="x")
        self._help_button(controls, "Network Scan").pack(side="right")
        ttk.Label(controls, text="TARGET").pack(side="left")
        self.target = ttk.Combobox(controls, width=30, values=[
            "127.0.0.1", "localhost", "192.168.1.0/24", "192.168.1.1-50", "scanme.nmap.org",
        ])
        self.target.set("127.0.0.1")
        self.target.pack(side="left", padx=(8, 10))
        ttk.Label(controls, text="PROFILE").pack(side="left")
        self.profile_box = ttk.Combobox(controls, width=26, state="readonly", values=list(PROFILES))
        self.profile_box.current(0)
        self.profile_box.pack(side="left", padx=(8, 10))
        self.profile_box.bind("<<ComboboxSelected>>", lambda _e: self._show_profile_info())
        self.start_btn = ttk.Button(controls, text="Scan", style="Accent.TButton",
                                    command=self.start_scan)
        self.start_btn.pack(side="left", padx=3)
        self.stop_btn = ttk.Button(controls, text="Stop", style="Danger.TButton",
                                   command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=3)
        ttk.Button(controls, text="Clear", command=self.clear_results).pack(side="right")

        extra = ttk.Frame(self.scan_tab, padding=(10, 0, 10, 6))
        extra.pack(fill="x")
        ttk.Label(extra, text="EXTRA NMAP FLAGS").pack(side="left")
        self.custom_flags = ttk.Entry(extra, width=46)
        self.custom_flags.pack(side="left", padx=8)
        self._attach_entry_menu(self.custom_flags)
        ttk.Label(extra, text="e.g. -p 1-1024 -sV --script safe",
                  style="Muted.TLabel").pack(side="left")

        body = ttk.PanedWindow(self.scan_tab, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        side = ttk.Frame(body, style="Panel.TFrame", width=230)
        body.add(side, weight=0)
        ttk.Label(side, text="SCAN PROFILES", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(12, 6))
        self.profile_list = tk.Listbox(side, bg=BG_3, fg=FG, selectbackground=CYAN_DIM,
                                       selectforeground="#FFFFFF", relief="flat",
                                       highlightthickness=0, font=("Segoe UI", 10),
                                       activestyle="none")
        for name in PROFILES:
            self.profile_list.insert("end", name)
        self.profile_list.selection_set(0)
        self.profile_list.pack(fill="both", expand=True, padx=10)
        self.profile_list.bind("<<ListboxSelect>>", self._pick_profile)
        ttk.Label(side, text="PROFILE DETAILS", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(12, 4))
        self.detail = tk.Text(side, bg=BG_2, fg=MUTED, relief="flat", wrap="word",
                              height=5, font=("Segoe UI", 9), padx=4, pady=2)
        self.detail.pack(fill="x", padx=12, pady=(0, 10))
        self.detail.configure(state="disabled")
        self._show_profile_info()

        zen = ttk.Frame(side, style="Panel.TFrame")
        zen.pack(fill="x", padx=10, pady=(2, 10))
        ttk.Label(zen, text="ZENMAP GUI", style="Header.TLabel").pack(
            anchor="w", pady=(6, 4))
        self.zenmap_status_var = tk.StringVar(
            value="Zenmap: " + zenmap_label(self.zenmap_path))
        ttk.Label(zen, textvariable=self.zenmap_status_var,
                  style="Panel.Muted.TLabel", wraplength=200,
                  justify="left").pack(anchor="w")
        ttk.Button(zen, text="Download & install Zenmap",
                   command=self.install_zenmap).pack(fill="x", pady=(6, 2))
        self.zenmap_open_btn = ttk.Button(zen, text="Open Zenmap",
                                          command=self.open_zenmap,
                                          state="disabled")
        self.zenmap_open_btn.pack(fill="x", pady=2)
        self._refresh_zenmap()

        right = ttk.Frame(body)
        body.add(right, weight=1)
        vertical = ttk.PanedWindow(right, orient="vertical")
        vertical.pack(fill="both", expand=True)
        tables = ttk.Frame(vertical)
        vertical.add(tables, weight=3)
        self.hosts, self.ports = self._make_tables(tables)
        out_frame = ttk.Frame(vertical)
        vertical.add(out_frame, weight=2)
        ttk.Label(out_frame, text="RAW NMAP OUTPUT", style="Muted.TLabel").pack(
            anchor="w", padx=12, pady=(6, 2))
        self.output = tk.Text(out_frame, bg="#000000", fg="#FFFFFF", relief="flat",
                              wrap="none", font=("Consolas", 10), padx=10, pady=8)
        out_scroll = ttk.Scrollbar(out_frame, orient="vertical", command=self.output.yview)
        self.output.configure(yscrollcommand=out_scroll.set)
        out_scroll.pack(side="right", fill="y")
        self.output.pack(side="left", fill="both", expand=True)
        self.output.tag_configure("err", foreground=RED)
        self.output.configure(state="disabled")

    def _make_tables(self, parent: ttk.Frame):
        top = ttk.Frame(parent)
        top.pack(fill="both", expand=True, padx=8, pady=(4, 2))
        ttk.Label(top, text="DISCOVERED HOSTS", style="Muted.TLabel").pack(anchor="w")
        hosts = ttk.Treeview(top, columns=("host", "hostname", "status", "os"),
                             show="headings", height=5)
        for col, text, width in zip(("host", "hostname", "status", "os"),
                                    ("Host", "Hostname", "Status", "OS / Device"),
                                    (140, 170, 90, 260)):
            hosts.heading(col, text=text, anchor="w")
            hosts.column(col, width=width, anchor="w")
        sb = ttk.Scrollbar(top, orient="vertical", command=hosts.yview)
        hosts.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        hosts.pack(fill="both", expand=True)

        bottom = ttk.Frame(parent)
        bottom.pack(fill="both", expand=True, padx=8, pady=(2, 6))
        ttk.Label(bottom, text="OPEN PORTS & SERVICES", style="Muted.TLabel").pack(anchor="w")
        ports = ttk.Treeview(bottom, columns=("host", "port", "proto", "state", "service", "version"),
                             show="headings", height=8)
        for col, text, width in zip(
            ("host", "port", "proto", "state", "service", "version"),
            ("Host", "Port", "Proto", "State", "Service", "Version"),
            (130, 70, 65, 80, 120, 300),
        ):
            ports.heading(col, text=text, anchor="w")
            ports.column(col, width=width, anchor="w")
        sb2 = ttk.Scrollbar(bottom, orient="vertical", command=ports.yview)
        ports.configure(yscrollcommand=sb2.set)
        sb2.pack(side="right", fill="y")
        ports.pack(fill="both", expand=True)
        return hosts, ports

    def _build_intel_tab(self) -> None:
        paned = ttk.PanedWindow(self.intel_tab, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=12, pady=10)
        left = ttk.Frame(paned, style="Panel.TFrame", width=350)
        paned.add(left, weight=0)
        ttk.Label(left, text="LINK INTELLIGENCE", style="Header.TLabel").pack(
            anchor="w", padx=16, pady=(16, 4))
        self._help_button(left, "Link Intel").pack(anchor="w", padx=16)
        ttk.Label(left, text="Consent page first. After the visitor agrees, standard "
                             "browser APIs report OS, CPU, RAM, GPU and optional "
                             "location, plus open/click times. Browsers only allow "
                             "location on HTTPS or localhost - use the Local link on "
                             "this PC, or HTTPS for other devices.",
                  style="Panel.Muted.TLabel", wraplength=310,
                  justify="left").pack(anchor="w", padx=16, pady=(0, 12))

        def row(label: str, default: str = "") -> tk.StringVar:
            frame = ttk.Frame(left, style="Panel.TFrame")
            frame.pack(fill="x", padx=16, pady=5)
            ttk.Label(frame, text=label, width=12, style="Panel.Muted.TLabel").pack(side="left")
            var = tk.StringVar(value=default)
            ttk.Entry(frame, textvariable=var, width=27).pack(side="left", fill="x", expand=True)
            return var

        self.campaign_var = row("Campaign", "nanobi campaign")
        self.port_var = row("Port", "8765")
        self.token_var = row("Token", self.link_token)
        buttons = ttk.Frame(left, style="Panel.TFrame")
        buttons.pack(fill="x", padx=16, pady=10)
        self.link_start_btn = ttk.Button(buttons, text="Start server", style="Accent.TButton",
                                         command=self.start_link_server)
        self.link_start_btn.pack(side="left", padx=(0, 5))
        self.link_stop_btn = ttk.Button(buttons, text="Stop", style="Danger.TButton",
                                        command=self.stop_link_server, state="disabled")
        self.link_stop_btn.pack(side="left")
        ttk.Button(left, text="Copy link", command=self.copy_link).pack(fill="x", padx=16, pady=3)
        ttk.Button(left, text="Open link in browser", command=self.open_link).pack(fill="x", padx=16, pady=3)

        ttk.Label(left, text="LOCAL LINK", style="Panel.Muted.TLabel").pack(
            anchor="w", padx=16, pady=(14, 2))
        self.local_link_var = tk.StringVar(value="(server offline)")
        tk.Entry(left, textvariable=self.local_link_var, bg=BG_3, fg=CYAN,
                 relief="flat", state="readonly", font=("Consolas", 9)).pack(
                     fill="x", padx=16)
        ttk.Label(left, text="LAN LINK (share on your network)",
                  style="Panel.Muted.TLabel").pack(anchor="w", padx=16, pady=(10, 2))
        self.lan_link_var = tk.StringVar(value="(server offline)")
        tk.Entry(left, textvariable=self.lan_link_var, bg=BG_3, fg=MINT,
                 relief="flat", state="readonly", font=("Consolas", 9)).pack(fill="x", padx=16)
        ttk.Label(left, text="Allow the app through Windows Firewall if prompted. "
                             "For internet access, forward this port or use your own tunnel.",
                  style="Panel.Muted.TLabel", wraplength=310,
                  justify="left").pack(anchor="w", padx=16, pady=14)

        right = ttk.Frame(paned)
        paned.add(right, weight=1)
        ttk.Label(right, text="CAPTURED VISITS", style="Header.TLabel").pack(
            anchor="w", padx=10, pady=(4, 6))
        actions = ttk.Frame(right)
        actions.pack(fill="x", padx=10)
        ttk.Button(actions, text="Export CSV", command=self.export_csv).pack(side="left")
        ttk.Button(actions, text="Delete history", style="Danger.TButton",
                   command=self.delete_history).pack(side="left", padx=6)
        self.event_count_var = tk.StringVar(value="0 events")
        ttk.Label(actions, textvariable=self.event_count_var,
                  style="Muted.TLabel").pack(side="right")

        columns = ("time", "campaign", "ip", "geo", "os", "cpu", "ram", "gpu",
                   "click", "ms")
        self.events_tree = ttk.Treeview(right, columns=columns, show="headings", height=11)
        for col, text, width in zip(columns, ("Time", "Campaign", "IP", "Approx. location",
                                              "OS", "CPU", "RAM", "GPU", "Open>click",
                                              "Time (ms)"),
                                    (100, 95, 110, 120, 100, 45, 45, 150, 85, 75)):
            self.events_tree.heading(col, text=text, anchor="w")
            self.events_tree.column(col, width=width, anchor="w")
        sb = ttk.Scrollbar(right, orient="vertical", command=self.events_tree.yview)
        self.events_tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.events_tree.pack(fill="both", expand=True, padx=10, pady=6)
        self.events_tree.bind("<<TreeviewSelect>>", self._show_event_detail)
        ttk.Label(right, text="Select a visit for full details: open/click times, country flag, "
                              "browser + version, phone OS, GPU, screen, location and processing time.",
                  style="Muted.TLabel", wraplength=700, justify="left").pack(
                      anchor="w", padx=10)
        self.detail_text = tk.Text(right, bg=BG_2, fg=MUTED, relief="flat",
                                   wrap="word", height=9, font=("Consolas", 10), padx=10, pady=8)
        self.detail_text.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self._refresh_event_tree()

    def _build_camera_tab(self) -> None:
        camera_row = ttk.Frame(self.camera_tab, style="Panel.TFrame")
        camera_row.pack(fill="x", padx=12, pady=(12, 0))
        ttk.Label(camera_row, text="CAMERA & MIC SELF-TEST", style="Header.TLabel").pack(side="left", padx=(10, 8), pady=6)
        ttk.Label(camera_row, text="local 127.0.0.1 only - permission prompt, nothing recorded", style="Panel.Muted.TLabel").pack(side="left", padx=4)
        self.camera_stop_btn = ttk.Button(camera_row, text="Stop", command=self.stop_camera_test, state="disabled")
        self.camera_stop_btn.pack(side="right", padx=(4, 10), pady=4)
        self.camera_open_btn = ttk.Button(camera_row, text="Open test page", command=self.open_camera_test, state="disabled")
        self.camera_open_btn.pack(side="right", padx=4)
        ttk.Button(camera_row, text="Start local test", style="Accent.TButton", command=self.start_camera_test).pack(side="right", padx=4)

    def _build_devil_engine(self) -> None:
        container = ttk.Frame(self.devil_tab, style="Panel.TFrame")
        container.pack(fill="both", expand=True)

        top = ttk.Frame(container, style="Panel.TFrame")
        top.pack(fill="x", padx=12, pady=(8, 0))
        process_icon = tk.Label(top, text="\u25a0", bg="#3A0B12", fg="#FF2A3C", width=2, relief="flat")
        process_icon.pack(side="left", fill="y", padx=(12, 6), pady=8)
        self.mem_process_box = ttk.Combobox(top, width=34, state="readonly")
        self.mem_process_box.pack(side="left", fill="y", padx=(6, 10), pady=8)
        ttk.Label(top, textvariable=self.devil_status_var, style="Panel.Muted.TLabel").pack(
            side="left", fill="x", expand=True, padx=8, pady=8)
        right_group = ttk.Frame(top)
        right_group.pack(side="right", padx=8, fill="y")
        self.mem_refresh_btn = ttk.Button(right_group, text="Refresh process list", command=self.refresh_mem_processes)
        self.mem_refresh_btn.pack(side="right", padx=(0, 6))
        top_actions = ttk.Frame(right_group)
        top_actions.pack(side="right")
        self.devil_gear_label = tk.Label(top_actions, text="E", bg="#1A1B1F", fg="#FF2A3C", width=3, relief="raised")
        self.devil_gear_label.pack()
        self.devil_settings_btn = ttk.Button(top_actions, text="Settings", command=lambda: self._devil_menu("Settings"))
        self.devil_settings_btn.pack()
        menu_row = ttk.Frame(top_actions)
        menu_row.pack(side="top", pady=(8, 0))
        for label in reversed(("File", "Edit", "Table", "D3D", "Help")):
            ttk.Button(menu_row, text=label, width=8,
                       command=lambda _label=label: self._devil_menu(_label)).pack(side="right", padx=2)

        body = ttk.PanedWindow(container, orient="horizontal")
        body.pack(fill="both", expand=True)
        left_pane = ttk.Frame(body, style="Panel.TFrame")
        body.add(left_pane, weight=5)
        right_pane = ttk.Frame(body, style="Panel.TFrame")
        body.add(right_pane, weight=3)

        pattern_row = ttk.Frame(left_pane, style="Panel.TFrame")
        pattern_row.pack(fill="x", padx=12, pady=(10, 0))
        ttk.Label(pattern_row, text="HEX PATTERN (e.g. 4D5A or DEADBEEF) - scan readable memory", style="Panel.Muted.TLabel").pack(side="left")
        self.mem_pattern_var = tk.StringVar(value="4D5A")
        self.mem_pattern_entry = ttk.Entry(pattern_row, textvariable=self.mem_pattern_var, width=60)
        self.mem_pattern_entry.pack(side="left", padx=10)
        self.mem_all_btn = ttk.Button(pattern_row, text="Scan all processes (read-only)", command=self.scan_mem_all)
        self.mem_all_btn.pack(side="right", padx=(8, 0))

        scan_head = ttk.Frame(left_pane, style="Panel.TFrame")
        scan_head.pack(fill="x", padx=12, pady=(8, 0))
        ttk.Label(scan_head, text="SCAN RESULTS", style="Header.TLabel").pack(side="left")
        self.devil_results_tree = ttk.Treeview(left_pane, columns=("address", "value", "previous"), show="headings", height=8)
        for column, text, width in (("address", "ADDRESS", 170), ("value", "VALUE", 150), ("previous", "PREVIOUS", 150)):
            self.devil_results_tree.heading(column, text=text)
            self.devil_results_tree.column(column, width=width, anchor="w")
        results_scroll = ttk.Scrollbar(left_pane, orient="vertical", command=self.devil_results_tree.yview)
        self.devil_results_tree.configure(yscrollcommand=results_scroll.set)
        results_scroll.pack(side="right", fill="y")
        self.devil_results_tree.pack(fill="both", expand=True, padx=(0, 12), pady=(0, 4))

        saved_head = ttk.Frame(left_pane, style="Panel.TFrame")
        saved_head.pack(fill="x", padx=12, pady=(4, 0))
        ttk.Label(saved_head, text="ADDRESS LIST", style="Header.TLabel").pack(side="left")
        self.devil_saved_tree = ttk.Treeview(left_pane, columns=("active", "description", "address", "type", "value"), show="headings", height=5)
        for column, text, width in (("active", "ACTIVE", 60), ("description", "DESCRIPTION", 150), ("address", "ADDRESS", 170), ("type", "TYPE", 90), ("value", "VALUE", 150)):
            self.devil_saved_tree.heading(column, text=text)
            self.devil_saved_tree.column(column, width=width, anchor="w")
        saved_scroll = ttk.Scrollbar(left_pane, orient="vertical", command=self.devil_saved_tree.yview)
        self.devil_saved_tree.configure(yscrollcommand=saved_scroll.set)
        saved_scroll.pack(side="right", fill="y")
        self.devil_saved_tree.pack(fill="both", expand=True, padx=(0, 12), pady=(0, 4))

        bottom_row = ttk.Frame(left_pane, style="Panel.TFrame")
        bottom_row.pack(fill="x", padx=12, pady=(0, 8))
        ttk.Button(bottom_row, text="Memory View", command=self._devil_memory_view).pack(side="left")
        ttk.Button(bottom_row, text="Add Address Manually", command=self._devil_add_address).pack(side="right")

        mem_output = tk.Text(left_pane, bg="#050507", fg="#FFFFFF", relief="flat", wrap="word", font=("Consolas", 10), padx=14, pady=12)
        self.mem_output = mem_output
        mem_output_scroll = ttk.Scrollbar(left_pane, orient="vertical", command=mem_output.yview)
        mem_output.configure(yscrollcommand=mem_output_scroll.set)
        mem_output_scroll.pack(side="right", fill="y")
        mem_output.pack(fill="both", expand=True, padx=(0, 12), pady=(0, 8))

        right_outer = ttk.Frame(right_pane, style="Panel.TFrame")
        right_outer.pack(fill="both", expand=True, padx=10, pady=10)
        right_canvas = tk.Canvas(right_outer, bg="#0D0D10", highlightthickness=0)
        right_scroll = ttk.Scrollbar(right_outer, orient="vertical", command=right_canvas.yview)
        right_canvas.configure(yscrollcommand=right_scroll.set)
        right_canvas.pack(side="left", fill="both", expand=True)
        right_scroll.pack(side="right", fill="y")
        control_inner = ttk.Frame(right_canvas, style="Panel.TFrame")
        right_canvas.create_window((0, 0), window=control_inner, anchor="nw", tags="devil_ctrl")

        def _ctrl_resize(event):
            right_canvas.itemconfigure("devil_ctrl", width=event.width)

        right_canvas.bind("<Configure>", _ctrl_resize)

        ttk.Label(control_inner, text="DEVIL ENGINE CONTROLS", style="Header.TLabel").pack(anchor="w")
        button_row = ttk.Frame(control_inner)
        button_row.pack(anchor="w", pady=(6, 0))
        self.mem_scan_btn = ttk.Button(button_row, text="First Scan", style="Accent.TButton", command=self._devil_first_scan)
        self.mem_scan_btn.pack(side="left")
        self.devil_next_btn = ttk.Button(button_row, text="Next Scan", style="Accent.TButton", command=self._devil_next_scan)
        self.devil_next_btn.pack(side="left", padx=6)
        self.devil_undo_btn = ttk.Button(button_row, text="Undo Scan", style="Danger.TButton", command=self._devil_undo_scan)
        self.devil_undo_btn.pack(side="left", padx=6)
        value_row = ttk.Frame(control_inner)
        value_row.pack(anchor="w", pady=(8, 0))
        ttk.Label(value_row, text="Value:").pack(side="left")
        ttk.Entry(value_row, textvariable=self.devil_value_var, width=20).pack(side="left", padx=6)
        ttk.Checkbutton(value_row, text="Hex", variable=self.devil_hex_var).pack(side="left", padx=8)
        scan_row = ttk.Frame(control_inner)
        scan_row.pack(anchor="w", pady=(6, 0))
        ttk.Label(scan_row, text="Scan Type:").pack(side="left")
        ttk.Combobox(scan_row, textvariable=self.devil_scan_type_var, state="readonly", width=16,
                     values=("Exact Value", "Increasing Value", "Decreasing Value")).pack(side="left", padx=6)
        ttk.Label(scan_row, text="Value Type:").pack(side="left", padx=10)
        ttk.Combobox(scan_row, textvariable=self.devil_value_type_var, state="readonly", width=12,
                     values=("1 Byte", "2 Bytes", "4 Bytes", "8 Bytes")).pack(side="left", padx=6)
        options_row = ttk.Frame(control_inner)
        options_row.pack(anchor="w", pady=(6, 0))
        for text, attr in (("All", "devil_opt_all"), ("Writable", "devil_opt_writable"), ("CopyOnWrite", "devil_opt_cow"), ("Active memory only", "devil_opt_active"), ("Fast Scan 4", "devil_opt_fast"), ("Pause the game while scanning", "devil_opt_pause")):
            ttk.Checkbutton(options_row, text=text, variable=getattr(self, attr)).pack(side="left", padx=8)
        stop_row = ttk.Frame(control_inner)
        stop_row.pack(anchor="w", pady=(6, 0))
        ttk.Label(stop_row, text="Start:").pack(side="left")
        ttk.Entry(stop_row, textvariable=self.devil_start_var, width=14).pack(side="left", padx=6)
        ttk.Label(stop_row, text="Stop:").pack(side="left", padx=10)
        ttk.Entry(stop_row, textvariable=self.devil_stop_var, width=14).pack(side="left", padx=6)
        extra_row = ttk.Frame(control_inner)
        extra_row.pack(anchor="w", pady=(6, 0))
        ttk.Checkbutton(extra_row, text="Unrandomizer", variable=self.devil_opt_unrand).pack(side="left", padx=8)
        ttk.Checkbutton(extra_row, text="Enable Sp33Dh4Ck", variable=self.devil_opt_spam).pack(side="left", padx=8)
        ttk.Button(control_inner, text="Launch Devil Engine Tool...", command=self._devil_launch_external).pack(anchor="w", pady=(6, 0))
        self.mem_output = tk.Text(control_inner, bg="#050507", fg="#FFFFFF", relief="flat", wrap="word", font=("Consolas", 10), padx=12, pady=8)
        mem_output_scroll = ttk.Scrollbar(control_inner, orient="vertical", command=self.mem_output.yview)
        self.mem_output.configure(yscrollcommand=mem_output_scroll.set)
        mem_output_scroll.pack(side="right", fill="y")
        self.mem_output.pack(fill="both", expand=True, padx=(0, 8), pady=(6, 0))

    def scan_mem_now(self) -> None:
        """Read-only memory pattern scan of one chosen process."""
        selected = self.mem_process_box.get() if getattr(self, "mem_process_box", None) else ""
        found = re.search(r"PID (\d+)", selected or "")
        pid = int(found.group(1)) if found else 0
        pattern = self.mem_pattern_var.get().strip() if getattr(self, "mem_pattern_var", None) is not None else ""
        if not pid:
            messagebox.showinfo("nanobi - memory scan", "Pick a process first.")
            return
        self.status_var.set(f"Scanning memory of PID {pid} (read-only)...")
        self.mem_scan_btn.configure(state="disabled")

        def work() -> None:
            try:
                matches = memscan.scan_memory(pid, pattern)
                self.queue.put(("mem_result", memscan.matches_text(pid, pattern, matches)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("mem_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def refresh_mem_processes(self) -> None:
        """List running processes read-only."""

        def work() -> None:
            try:
                processes = memscan.list_processes()
                lines = [f"{p.get('name', '')}  PID {p.get('pid', 0)}  "
                         f"MEM {p.get('memory_kb', 0)} K"
                         for p in processes]
                self.queue.put(("mem_processes", "\n".join(lines)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("mem_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _devil_menu(self, label: str) -> None:
        messagebox.showinfo(
            "Devil Engine",
            str(label) + " menu is part of the Devil Engine framework.\n\n"
            "This build ships the read-only process memory scanner.")

    def _devil_first_scan(self) -> None:
        selected = self.mem_process_box.get() if getattr(self, "mem_process_box", None) else ""
        pid = 0
        match = re.search("PID [0-9]+", selected or "")
        if match is not None:
            digits = "".join(ch for ch in match.group() if ch.isdigit())
            pid = int(digits) if digits else 0
        value_type = str(self.devil_value_type_var.get() or "4 Bytes")
        size = 4
        digits_size = "".join(ch for ch in value_type if ch.isdigit())
        if digits_size:
            size = int(digits_size)
        value_raw = str(self.devil_value_var.get() or "").strip()
        hex_flag = bool(self.devil_hex_var.get())
        needle = b""
        if hex_flag and value_raw:
            clean_hex = re.sub("[^0-9A-Fa-f]", "", value_raw)
            if len(clean_hex) % 2 == 1:
                clean_hex = "0" + clean_hex
            try:
                needle = bytes.fromhex(clean_hex)
            except ValueError:
                needle = b""
        elif value_raw:
            try:
                needle = int(value_raw).to_bytes(size, "little")
            except (ValueError, OverflowError):
                needle = b""
        if not pid:
            messagebox.showinfo("nanobi - memory scan", "Pick a process first.")
            return
        if not needle:
            messagebox.showinfo("nanobi - memory scan", "Enter a valid value or hex pattern.")
            return
        pattern = needle.hex().upper()
        self.status_var.set("Scanning memory of PID " + str(pid) + " (read-only)...")
        self.mem_scan_btn.configure(state="disabled")

        def work() -> None:
            try:
                matches = memscan.scan_memory(pid, pattern, start=0)
                self.queue.put(("devil_first_result", {"pid": pid, "pattern": pattern, "matches": matches}))
            except Exception as exc:
                self.queue.put(("mem_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _devil_next_scan(self) -> None:
        selected = self.mem_process_box.get() if getattr(self, "mem_process_box", None) else ""
        pid = 0
        match = re.search("PID [0-9]+", selected or "")
        if match is not None:
            digits = "".join(ch for ch in match.group() if ch.isdigit())
            pid = int(digits) if digits else 0
        pattern = self.mem_pattern_var.get().strip() if getattr(self, "mem_pattern_var", None) is not None else ""
        start = 0
        scan_type = str(self.devil_scan_type_var.get() or "Exact Value")
        if not self.devil_results or not pid:
            self.status_var.set("No previous scan results to continue from.")
            return
        last = self.devil_results[-1] or {}
        last_address = int(last.get("address") or 0)
        last_size = int(last.get("size") or 4)
        if scan_type == "Increasing Value":
            last_value = memscan.read_value(pid, last_address, last_size)
            start = last_address + last_size
            try:
                needle = (int(last_value) + 1).to_bytes(last_size, "little")
            except (ValueError, OverflowError):
                self.status_var.set("Increasing scan exhausted - no higher values to find.")
                return
            pattern = needle.hex().upper()
        elif scan_type == "Decreasing Value":
            last_value = memscan.read_value(pid, last_address, last_size)
            start = last_address + last_size
            try:
                needle = (int(last_value) - 1).to_bytes(max(last_size, 1), "little")
            except (ValueError, OverflowError):
                self.status_var.set("Decreasing scan exhausted - no lower values to find.")
                return
            pattern = needle.hex().upper()
        else:
            start = last_address + last_size
        self.status_var.set("Scanning memory of PID " + str(pid) + " (read-only) - continuing at 0x" + format(start, "X") + "...")
        self.mem_scan_btn.configure(state="disabled")

        def work() -> None:
            try:
                matches = memscan.scan_memory(pid, pattern, start=start)
                self.queue.put(("devil_next_result", {"pid": pid, "pattern": pattern, "matches": matches, "start": start}))
            except Exception as exc:
                self.queue.put(("mem_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _devil_undo_scan(self) -> None:
        self.devil_results = []
        results_tree = getattr(self, "devil_results_tree", None)
        if results_tree is not None:
            results_tree.delete("all")
        self._write_mem_output("Scan cleared - previous results were discarded.\n")
        self.status_var.set("Scan cleared")

    def _devil_memory_view(self) -> None:
        selected = self.mem_process_box.get() if getattr(self, "mem_process_box", None) else ""
        pid = 0
        match = re.search("PID [0-9]+", selected or "")
        if match is not None:
            digits = "".join(ch for ch in match.group() if ch.isdigit())
            pid = int(digits) if digits else 0
        if not pid:
            messagebox.showinfo("nanobi - memory scan", "Pick a process first.")
            return
        raw = str(self.devil_value_var.get() or "")
        clean_hex = re.sub("[^0-9A-Fa-f]", "", raw)
        address = 0
        if clean_hex:
            try:
                address = int(clean_hex, 16)
            except ValueError:
                address = 0
        text = memscan.hex_dump(pid, address, 256) if address else ""
        if not text:
            messagebox.showinfo("nanobi - memory scan", "Nothing to view at that address.")
            return
        self._write_mem_output(text)

    def _devil_add_address(self) -> None:
        address = simpledialog.askstring("Devil Engine", "Address (hex, e.g. 0x12345678):", parent=self)
        description = simpledialog.askstring("Devil Engine", "Description:", parent=self)
        if not address:
            return
        clean = re.sub("[^0-9A-Fa-f]", "", str(address))
        numeric = 0
        if clean:
            try:
                numeric = int(clean, 16)
            except ValueError:
                numeric = 0
        saved_tree = getattr(self, "devil_saved_tree", None)
        values = ("yes", str(description or "manual"), hex(numeric)[2:].upper(), str(self.devil_value_type_var.get() or "4 Bytes"), str(self.devil_value_var.get() or ""))
        if saved_tree is not None:
            saved_tree.insert("", "end", values=values)
        self.status_var.set("Address 0x" + hex(numeric)[2:].upper() + " added to the address list (read-only).")

    def _devil_launch_external(self) -> None:
        external = "D:/programs/Devil_Engine_666/Devil Engine.exe"
        if os.path.exists(external):
            try:
                os.startfile(external)
                self.status_var.set("Devil Engine tool launched: " + external)
                self._log("Devil Engine tool launched: " + external)
            except OSError as exc:
                messagebox.showerror("nanobi - Devil Engine", "Could not launch the external Devil Engine tool:\n" + str(exc))
        else:
            messagebox.showinfo("nanobi - Devil Engine", "External Devil Engine tool not found:\n" + external + "\n\nPlace Devil Engine.exe at that path to launch it from the Devil Engine tab.")

    def _get_camera_server(self) -> camera.SelfTestServer:
        if getattr(self, "camera_server", None) is None:
            self.camera_server = camera.SelfTestServer()
        return self.camera_server

    def start_camera_test(self) -> None:
        try:
            url = self._get_camera_server().start()
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not start the local self-test: {exc}")
            return
        self.camera_open_btn.configure(state="normal")
        self.camera_stop_btn.configure(state="normal")
        self.status_var.set("Camera self-test running on 127.0.0.1")
        self._log("Camera self-test started at " + url)
        webbrowser.open(url)

    def open_camera_test(self) -> None:
        server = self._get_camera_server()
        if not server.running:
            self.start_camera_test()
            return
        webbrowser.open(server.url)

    def stop_camera_test(self) -> None:
        server = self._get_camera_server()
        was_running = server.running
        server.stop()
        for name in ("camera_open_btn", "camera_stop_btn"):
            button = getattr(self, name, None)
            if button is not None:
                button.configure(state="disabled")
        if was_running:
            self.status_var.set("Camera self-test stopped - page closed")
            self._log("Camera self-test stopped; the page no longer exists")

    def _build_hash_tab(self) -> None:
        notice = (
            "Identification and command templates only. nanobi does not bundle hashcat, "
            "wordlists or hash files, and never runs a cracking attack. Use only data you "
            "are authorised to test."
        )
        ttk.Label(self.hash_tab, text=notice, style="Muted.TLabel",
                  wraplength=1020, justify="left").pack(anchor="w", padx=16, pady=(12, 4))

        controls = ttk.Frame(self.hash_tab, padding=(12, 8))
        controls.pack(fill="x")
        self._help_button(controls, "Hash ID").pack(side="right")
        ttk.Label(controls, text="HASH").pack(side="left")
        self.hash_input = ttk.Entry(controls, width=70)
        self.hash_input.pack(side="left", padx=(8, 10))
        ttk.Button(controls, text="Identify", style="Accent.TButton",
                   command=self.identify_hash).pack(side="left")

        options = ttk.Frame(self.hash_tab, padding=(12, 0))
        options.pack(fill="x")
        ttk.Label(options, text="ATTACK TEMPLATE").pack(side="left")
        self.hash_attack = ttk.Combobox(options, state="readonly", width=4,
                                        values=list(toolbox.HASHCAT_ATTACKS))
        self.hash_attack.current(0)
        self.hash_attack.pack(side="left", padx=(8, 6))
        ttk.Button(options, text="Copy command",
                   command=self.copy_hash_command).pack(side="left", padx=6)
        ttk.Button(options, text="Hashcat docs", command=lambda: webbrowser.open(
            "https://hashcat.net/wiki/doku.php?id=hashcat")).pack(side="left")
        ttk.Label(options, text="Place your own hashes.txt and wordlist.txt beside hashcat.",
                  style="Muted.TLabel").pack(side="right")

        self.hash_output = tk.Text(self.hash_tab, bg="#000000", fg="#FFFFFF",
                                   relief="flat", wrap="word", font=("Consolas", 10),
                                   padx=14, pady=12)
        self.hash_output.tag_configure("head", foreground="#FFFFFF",
                                       font=("Consolas", 10, "bold"))
        self.hash_output.tag_configure("dim", foreground="#BBBBBB")
        scroll = ttk.Scrollbar(self.hash_tab, orient="vertical",
                               command=self.hash_output.yview)
        self.hash_output.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.hash_output.pack(fill="both", expand=True, padx=12, pady=(8, 12))
        self.hash_output.insert(
            "1.0",
            "Paste a hash above, choose an attack template, then press Identify.\n"
            "Modes are heuristics - confirm against hashcat's official example hashes.",
            "dim")

    def identify_hash(self) -> None:
        value = self.hash_input.get().strip()
        if not value:
            messagebox.showinfo("nanobi", "Paste a hash to identify.")
            return
        result = toolbox.hashcat_guide(value, self.hash_attack.get())
        self.hash_output.delete("1.0", "end")
        if "error" in result:
            self.hash_output.insert("1.0", "ERROR: " + result["error"], "head")
            self.hash_command_text = ""
            return
        self.hash_output.insert("end", "HASH\n", "head")
        self.hash_output.insert("end", f"  {result['hash']}  ({result['length']} chars)\n\n")
        self.hash_output.insert("end", "LIKELY MATCHES\n", "head")
        if result["candidates"]:
            for item in result["candidates"]:
                self.hash_output.insert(
                    "end", f"  mode {item['mode']:<6} {item['name']} - {item['note']}\n")
                self.hash_output.insert("end", f"      detail : {item.get('detail', '')}\n")
                if item.get("example"):
                    self.hash_output.insert("end", f"      example: {item['example']}\n")
                if item.get("hint"):
                    self.hash_output.insert("end", f"      hint   : {item['hint']}\n")
        else:
            self.hash_output.insert("end", "  No known format matched.\n", "dim")
        self.hash_output.insert("end", "\nCOMMAND TEMPLATE\n", "head")
        self.hash_output.insert("end", f"  ({result['attack']})\n")
        self.hash_command_text = result["command"]
        if self.hash_command_text:
            self.hash_output.insert("end", "  " + self.hash_command_text + "\n")
        else:
            self.hash_output.insert("end", "  (identify a supported hash first)\n", "dim")
        self.hash_output.insert("end", "\nNOTICE\n", "head")
        self.hash_output.insert("end", "  " + result["notice"] + "\n", "dim")
        self.status_var.set("Hash identification finished")

    def copy_hash_command(self) -> None:
        if not self.hash_command_text:
            messagebox.showinfo("nanobi", "Identify a supported hash first.")
            return
        self.clipboard_clear()
        self.clipboard_append(self.hash_command_text)

    def _build_wifi(self) -> None:
        controls = ttk.Frame(self.wifi_tab, padding=(12, 10))
        controls.pack(fill="x")
        self.wifi_scan_btn = ttk.Button(controls, text="Scan nearby Wi-Fi",
                                        style="Accent.TButton", command=self.scan_wifi,
                                        state="disabled")
        self.wifi_scan_btn.pack(side="left")
        ttk.Button(controls, text="Check connection",
                   command=self.refresh_wifi_status).pack(side="left", padx=6)
        ttk.Button(controls, text="Copy", command=self.copy_wifi).pack(side="left", padx=6)
        ttk.Button(controls, text="Save...", command=self.save_wifi).pack(side="left")
        self.wifi_count = tk.StringVar(value="0 networks")
        ttk.Label(controls, textvariable=self.wifi_count,
                  style="Muted.TLabel").pack(side="right")

        status_row = ttk.Frame(self.wifi_tab, padding=(12, 0))
        status_row.pack(fill="x")
        self.wifi_conn_var = tk.StringVar(value="Wi-Fi: checking connection...")
        self._help_button(status_row, "Wi-Fi Recon").pack(side="right")
        ttk.Label(status_row, textvariable=self.wifi_conn_var,
                  style="Muted.TLabel").pack(side="left")
        self.wifi_auto = tk.BooleanVar(value=bool(self.cfg.get("wifi_auto_scan", True)))
        ttk.Checkbutton(status_row, text="Auto-scan when connected",
                        variable=self.wifi_auto,
                        command=self._save_wifi_auto).pack(side="right")
        ttk.Label(self.wifi_tab,
                  text="A Wi-Fi connection is required. Scanning is read-only: no "
                       "deauthentication, injection, evil-twin or password recovery.",
                  style="Muted.TLabel").pack(anchor="w", padx=18, pady=(4, 6))

        self.wifi_table = tk.Text(
            self.wifi_tab, bg="#000000", fg="#FFFFFF", relief="flat", wrap="none",
            height=12, font=("Consolas", 10), padx=10, pady=8,
            tabs=(215, 305, 445, 575, 745, 815))
        self.wifi_table.tag_configure("head", foreground="#FFFFFF",
                                      font=("Consolas", 10, "bold"))
        self.wifi_table.tag_configure("ssid", foreground="#FFFFFF")
        self.wifi_table.tag_configure("signal", foreground="#3DA5FF")
        self.wifi_table.tag_configure("other", foreground="#FF4D4D")
        sb = ttk.Scrollbar(self.wifi_tab, orient="vertical",
                           command=self.wifi_table.yview)
        self.wifi_table.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.wifi_table.pack(fill="both", expand=True, padx=12)
        self._render_wifi_header()
        ttk.Label(self.wifi_tab, text="RAW NETSH OUTPUT",
                  style="Muted.TLabel").pack(anchor="w", padx=14, pady=(8, 2))
        self.wifi_raw = tk.Text(self.wifi_tab, bg="#000000", fg="#FFFFFF", relief="flat",
                                wrap="none", height=8, font=("Consolas", 10), padx=10, pady=8)
        self.wifi_raw.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    def _save_wifi_auto(self) -> None:
        self.cfg["wifi_auto_scan"] = bool(self.wifi_auto.get())
        save_config(self.cfg)

    def _on_tab_changed(self, _event=None) -> None:
        selected = self.nb.select()
        for label, frame in self._tab_frames.items():
            if str(frame) == selected:
                self._ensure_tab_built(label)
                break
        if selected == str(self.wifi_tab):
            self.refresh_wifi_status()
        elif selected == str(self.temp_tab):
            if (self.tm_sid and not self.tm_rows and not self.tm_busy
                    and not getattr(self, "tm_loaded_once", False)):
                self.tm_loaded_once = True
                self.refresh_temp_mail(auto=True)
        elif selected == str(self.bt_tab):
            self.after_idle(self._set_bt_sash)
        elif selected == str(self.droid_tab) and not self.adb_checked:
            self.refresh_adb()
        elif selected == str(self.privacy_tab) and not self.privacy_checked:
            self.refresh_privacy()
        elif selected == str(self.ip_tab) and not self.ip_checked and not self.ip_busy:
            self.refresh_ip()

    def _render_wifi_header(self) -> None:
        table = self.wifi_table
        table.configure(state="normal")
        table.delete("1.0", "end")
        for heading in ("SSID", "Signal", "Authentication", "Encryption",
                        "BSSID", "Channel", "Band"):
            table.insert("end", heading + "\t", "head")
        table.insert("end", "\n")
        table.configure(state="disabled")

    def _render_wifi_rows(self, networks: list[dict]) -> None:
        table = self.wifi_table
        table.configure(state="normal")
        table.delete("1.0", "end")
        for heading in ("SSID", "Signal", "Authentication", "Encryption",
                        "BSSID", "Channel", "Band"):
            table.insert("end", heading + "\t", "head")
        table.insert("end", "\n")
        fields = (("ssid", "ssid"), ("signal", "signal"), ("auth", "other"),
                  ("encryption", "other"), ("bssid", "other"),
                  ("channel", "other"), ("band", "other"))
        for net in networks:
            for key, tag in fields:
                table.insert("end", str(net.get(key, "")) + "\t", tag)
            table.insert("end", "\n")
        table.configure(state="disabled")

    def refresh_wifi_status(self) -> None:
        if self.wifi_status_busy:
            return
        self.wifi_status_busy = True
        self.wifi_conn_var.set("Wi-Fi: checking connection...")

        def work() -> None:
            try:
                status = toolbox.wifi_status()
            except Exception as exc:  # noqa: BLE001
                status = {"connected": False, "ssid": "", "interface": "",
                          "error": str(exc), "raw": ""}
            self.queue.put(("wifi_status", status))

        threading.Thread(target=work, daemon=True).start()

    def _handle_wifi_status(self, status: dict) -> None:
        self.wifi_status_busy = False
        self.wifi_connected = bool(status.get("connected"))
        if status.get("error"):
            first = str(status["error"]).splitlines()[0]
            self.wifi_conn_var.set("Wi-Fi: " + first[:80])
        elif self.wifi_connected:
            self.wifi_conn_var.set(
                f'Wi-Fi: connected to "{status.get("ssid", "")}" '
                f'({status.get("interface", "")})')
        else:
            self.wifi_conn_var.set("Wi-Fi: not connected - connect to scan")
        self.wifi_scan_btn.configure(
            state="normal" if self.wifi_connected and not self.wifi_busy else "disabled")
        if not self.wifi_connected:
            self.wifi_auto_started = False
        elif self.wifi_auto.get() and not self.wifi_auto_started and not self.wifi_busy:
            self.wifi_auto_started = True
            self.scan_wifi()

    def scan_wifi(self) -> None:
        if not self.wifi_connected:
            messagebox.showinfo(
                "nanobi", "Connect this PC to a Wi-Fi network before scanning.")
            self.refresh_wifi_status()
            return
        self.wifi_busy = True
        self.wifi_scan_btn.configure(state="disabled")
        self.wifi_count.set("scanning...")
        self.status_var.set("Scanning nearby Wi-Fi networks ...")
        self.wifi_raw.delete("1.0", "end")
        self._render_wifi_header()

        def work() -> None:
            result = toolbox.wifi_scan()
            self.queue.put(("wifi_result", result))

        threading.Thread(target=work, daemon=True).start()

    def copy_wifi(self) -> None:
        text = self.wifi_raw.get("1.0", "end").strip()
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)

    def save_wifi(self) -> None:
        text = self.wifi_raw.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("nanobi", "Run a Wi-Fi scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt")],
                                            initialfile="nanobi_wifi_scan.txt")
        if path:
            Path(path).write_text(text, encoding="utf-8")

    # -------------------------------------------------------------- droid tab
    def _build_droid(self) -> None:
        ttk.Label(
            self.droid_tab,
            text="Android analysis only. nanobi lists devices through adb (read-only) "
                 "and inspects APK files statically. It does not build payloads, inject "
                 "code, bypass security or control a phone.",
            style="Muted.TLabel", wraplength=1020, justify="left").pack(
                anchor="w", padx=16, pady=(12, 4))

        body = ttk.PanedWindow(self.droid_tab, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=(0, 6))

        device = ttk.Frame(body, style="Panel.TFrame")
        body.add(device, weight=1)
        head = ttk.Frame(device, style="Panel.TFrame")
        head.pack(fill="x", padx=12, pady=(12, 2))
        ttk.Label(head, text="ANDROID DEVICES", style="Header.TLabel").pack(side="left")
        self._help_button(head, "Droid").pack(side="right")
        self.adb_status_var = tk.StringVar(value="ADB: checking...")
        ttk.Label(device, textvariable=self.adb_status_var, style="Panel.Muted.TLabel",
                  wraplength=430, justify="left").pack(anchor="w", padx=12)
        adb_row = ttk.Frame(device, style="Panel.TFrame")
        adb_row.pack(fill="x", padx=12, pady=6)
        ttk.Button(adb_row, text="Refresh devices (read-only)",
                   command=self.refresh_adb).pack(side="left")
        ttk.Button(adb_row, text="Get platform-tools", command=lambda: webbrowser.open(
            droid.ADB_DOWNLOAD)).pack(side="left", padx=6)
        self.adb_tree = ttk.Treeview(device, columns=("serial", "state", "model"),
                                     show="headings", height=8)
        for col, text, width in (("serial", "Serial", 150),
                                 ("state", "State", 80),
                                 ("model", "Model", 180)):
            self.adb_tree.heading(col, text=text, anchor="w")
            self.adb_tree.column(col, width=width, anchor="w")
        self.adb_tree.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        ttk.Label(device, text="Only devices you own. Authorise the USB debugging "
                               "prompt on the phone first.",
                  style="Panel.Muted.TLabel", wraplength=430, justify="left").pack(
                      anchor="w", padx=12, pady=(0, 12))

        apk = ttk.Frame(body, style="Panel.TFrame")
        body.add(apk, weight=2)
        ttk.Label(apk, text="APK ANALYZER", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(12, 2))
        pick = ttk.Frame(apk, style="Panel.TFrame")
        pick.pack(fill="x", padx=12, pady=4)
        self.apk_path_var = tk.StringVar(value="")
        ttk.Entry(pick, textvariable=self.apk_path_var).pack(
            side="left", fill="x", expand=True)
        ttk.Button(pick, text="Browse...", command=self.pick_apk).pack(side="left", padx=4)
        ttk.Button(pick, text="Analyse", style="Accent.TButton",
                   command=self.analyse_apk).pack(side="left")
        self.apk_text = tk.Text(apk, bg="#000000", fg="#FFFFFF", relief="flat",
                                wrap="word", font=("Consolas", 10), padx=12, pady=10)
        self.apk_text.tag_configure("head", foreground="#FFFFFF",
                                    font=("Consolas", 10, "bold"))
        self.apk_text.tag_configure("dim", foreground="#BBBBBB")
        self.apk_text.insert(
            "1.0",
            "Pick an APK to see its package name, versions, signature type, native "
            "libraries and every declared permission (sensitive ones are marked !).\n"
            "Package details need aapt from Android build-tools; without it the file "
            "hashes, archive contents and signing block are still shown.", "dim")
        apk_scroll = ttk.Scrollbar(apk, orient="vertical", command=self.apk_text.yview)
        self.apk_text.configure(yscrollcommand=apk_scroll.set)
        apk_scroll.pack(side="right", fill="y", pady=(0, 10))
        self.apk_text.pack(fill="both", expand=True, padx=(12, 0), pady=(0, 10))

        msf = ttk.Frame(self.droid_tab, style="Panel.TFrame")
        msf.pack(fill="x", padx=12, pady=(0, 12))
        ttk.Label(msf, text="METASPLOIT", style="Header.TLabel").pack(
            side="left", padx=(12, 8), pady=8)
        self.msf_status_var = tk.StringVar(value=droid.msf_text(droid.msf_status()))
        ttk.Label(msf, textvariable=self.msf_status_var, style="Panel.Muted.TLabel",
                  justify="left").pack(side="left", padx=6)
        ttk.Button(msf, text="Docs", command=lambda: webbrowser.open(
            droid.MSF_DOCS)).pack(side="right", padx=(4, 12))
        ttk.Button(msf, text="Official download", command=lambda: webbrowser.open(
            droid.MSF_DOWNLOAD)).pack(side="right", padx=4)

    def refresh_adb(self) -> None:
        self.adb_status_var.set("ADB: checking...")

        def work() -> None:
            self.queue.put(("adb_result", droid.adb_devices()))

        threading.Thread(target=work, daemon=True).start()

    def _handle_adb_result(self, report: dict) -> None:
        self.adb_checked = True
        for item in self.adb_tree.get_children():
            self.adb_tree.delete(item)
        if not report.get("available"):
            self.adb_status_var.set("ADB: not installed - use Get platform-tools.")
        elif report.get("error"):
            self.adb_status_var.set("ADB error: " + str(report["error"])[:160])
        else:
            self.adb_status_var.set(
                f"ADB: {report.get('path', '')}  |  "
                f"{len(report.get('devices', []))} device(s)")
        for device in report.get("devices", []):
            self.adb_tree.insert("", "end", values=(
                device.get("serial", ""), device.get("state", ""),
                device.get("model", "")))

    def pick_apk(self) -> None:
        path = filedialog.askopenfilename(
            filetypes=[("Android packages", "*.apk"), ("All files", "*.*")])
        if path:
            self.apk_path_var.set(path)

    def analyse_apk(self) -> None:
        path = self.apk_path_var.get().strip()
        if not path:
            messagebox.showinfo("nanobi", "Choose an APK file first.")
            return
        self.apk_text.delete("1.0", "end")
        self.apk_text.insert("1.0", "Analysing...\n", "dim")
        self.status_var.set("Analysing APK...")

        def work() -> None:
            self.queue.put(("apk_result", droid.apk_report(path)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_apk_result(self, report: dict) -> None:
        self.apk_text.delete("1.0", "end")
        if "error" in report and "sha256" not in report:
            self.apk_text.insert("1.0", "ERROR: " + report["error"], "head")
            self.status_var.set("APK analysis failed")
            return
        self.apk_text.insert("1.0", droid.apk_text(report))
        self.status_var.set("APK analysed: " + Path(report.get("file", "")).name)

    # ------------------------------------------------------------ console tab
    def _build_console(self) -> None:
        head = ttk.Frame(self.console_tab, padding=(12, 8))
        head.pack(fill="x")
        ttk.Label(head, text="LOCAL CONSOLE", style="Header.TLabel").pack(side="left")
        ttk.Label(head, text="runs commands on this PC with your user rights",
                  style="Muted.TLabel").pack(side="left", padx=10)
        self._help_button(head, "Console").pack(side="right")

        self.console_text = tk.Text(self.console_tab, bg="#000000", fg="#FFFFFF",
                                    relief="flat", wrap="word", font=("Consolas", 10),
                                    padx=12, pady=10, state="disabled")
        self.console_text.tag_configure("cmd", foreground=MINT,
                                        font=("Consolas", 10, "bold"))
        self.console_text.tag_configure("err", foreground=RED)
        self.console_text.tag_configure("dim", foreground="#BBBBBB")
        scroll = ttk.Scrollbar(self.console_tab, orient="vertical",
                               command=self.console_text.yview)
        self.console_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.console_text.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        self._console_write(
            "Local shell. Type a command and press Enter. Up/Down recalls history.\n"
            "nanobi does not include payload generators; use only systems you own.\n\n",
            "dim")

        row = ttk.Frame(self.console_tab, padding=(12, 0, 12, 12))
        row.pack(fill="x")
        ttk.Label(row, text=">").pack(side="left")
        self.console_input = ttk.Entry(row, font=("Consolas", 10))
        self.console_input.pack(side="left", fill="x", expand=True, padx=6)
        self.console_input.bind("<Return>", lambda _e: self.run_console())
        self.console_input.bind("<Up>", lambda _e: self._console_history(-1))
        self.console_input.bind("<Down>", lambda _e: self._console_history(1))
        ttk.Button(row, text="Run", style="Accent.TButton",
                   command=self.run_console).pack(side="left")
        ttk.Button(row, text="Clear", command=self.clear_console).pack(side="left", padx=6)
        self.console_history: list[str] = []
        self.console_hist_pos = 0
        self.console_busy = False

    def _console_write(self, text: str, tag: str | None = None) -> None:
        self.console_text.configure(state="normal")
        self.console_text.insert("end", text, tag)
        self.console_text.see("end")
        self.console_text.configure(state="disabled")

    def _console_log(self, text: str, tag: str | None = None) -> None:
        """Mirror tool details into the Console tab, building it on first use."""
        if not text:
            return
        try:
            self._ensure_tab_built("Console")
            if not text.endswith("\n"):
                text += "\n"
            self._console_write(text, tag or "dim")
        except (tk.TclError, AttributeError):
            pass

    def _console_history(self, step: int) -> str:
        if not self.console_history:
            return "break"
        self.console_hist_pos = max(
            0, min(len(self.console_history), self.console_hist_pos + step))
        self.console_input.delete(0, "end")
        if self.console_hist_pos < len(self.console_history):
            self.console_input.insert(0, self.console_history[self.console_hist_pos])
        return "break"

    def run_console(self) -> None:
        command = self.console_input.get().strip()
        if not command or self.console_busy:
            return
        self.console_input.delete(0, "end")
        self.console_history.append(command)
        self.console_hist_pos = len(self.console_history)
        self.console_busy = True
        self._console_write("> " + command + "\n", "cmd")
        self.status_var.set("Console: running...")

        def work() -> None:
            self.queue.put(("console_result", droid.run_command(command)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_console_result(self, result: dict) -> None:
        self.console_busy = False
        if result.get("error"):
            self._console_write(result["error"] + "\n\n", "err")
        else:
            if result.get("stdout"):
                self._console_write(result["stdout"])
                if not result["stdout"].endswith("\n"):
                    self._console_write("\n")
            if result.get("stderr"):
                self._console_write(result["stderr"], "err")
                if not result["stderr"].endswith("\n"):
                    self._console_write("\n")
            self._console_write(f"[exit {result.get('code')}]\n\n", "dim")
        self.status_var.set("Ready")

    def clear_console(self) -> None:
        self.console_text.configure(state="normal")
        self.console_text.delete("1.0", "end")
        self.console_text.configure(state="disabled")

    # ------------------------------------------------------------ bluetooth tab
    def _build_bt(self) -> None:
        ttk.Label(
            self.bt_tab,
            text="Read-only Bluetooth inventory from Windows. Nothing is paired, "
                 "connected, controlled or recorded.",
            style="Muted.TLabel", wraplength=1000, justify="left").pack(
                anchor="w", padx=16, pady=(12, 4))
        controls = ttk.Frame(self.bt_tab, padding=(12, 8))
        controls.pack(fill="x")
        self._help_button(controls, "Bluetooth").pack(side="right")
        ttk.Button(controls, text="Scan devices", style="Accent.TButton",
                   command=self.scan_bluetooth).pack(side="left")
        ttk.Button(controls, text="Copy report",
                   command=self.copy_bt_report).pack(side="left", padx=4)
        ttk.Button(controls, text="Save report...",
                   command=self.save_bt_report).pack(side="left", padx=4)
        self.bt_status_var = tk.StringVar(value="Not scanned yet")
        ttk.Label(controls, textvariable=self.bt_status_var,
                  style="Muted.TLabel").pack(side="right", padx=10)

        # Two resizable panes: the device report stays visible when Scan is
        # pressed, and the ping scanner can be resized or collapsed by dragging.
        panes = ttk.PanedWindow(self.bt_tab, orient="vertical")
        panes.pack(fill="both", expand=True, padx=12, pady=(6, 12))
        report_pane = ttk.Frame(panes, style="Panel.TFrame")
        scan = ttk.Frame(panes, style="Panel.TFrame")
        panes.add(report_pane, weight=1)
        panes.add(scan, weight=1)
        self.bt_panes = panes
        self.bt_min_report = 170
        self.bt_min_scan = 230
        self.bt_sash_set = False
        panes.bind("<Map>", lambda _e: self.after_idle(self._set_bt_sash), add="+")
        panes.bind("<Configure>", lambda _e: self._clamp_bt_sash(), add="+")

        report_head = ttk.Frame(report_pane, style="Panel.TFrame")
        report_head.pack(fill="x", padx=10, pady=(6, 0))
        ttk.Label(report_head, text="BLUETOOTH DEVICE REPORT",
                  style="Header.TLabel").pack(side="left")
        ttk.Label(report_head, textvariable=self.bt_status_var,
                  style="Panel.Muted.TLabel").pack(side="right")
        self.bt_text = tk.Text(report_pane, bg="#000000", fg="#FFFFFF",
                               relief="flat", wrap="word", font=("Consolas", 10),
                               height=6, padx=14, pady=12, state="disabled")
        self.bt_text.tag_configure("dev", foreground="#00FF66")
        self.bt_text.tag_configure("dim", foreground="#BBBBBB")
        scroll = ttk.Scrollbar(report_pane, orient="vertical",
                               command=self.bt_text.yview)
        self.bt_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y", pady=(0, 8))
        self.bt_text.pack(side="left", fill="both", expand=True,
                          padx=(10, 0), pady=(4, 8))
        self.bt_text.configure(state="normal")
        self.bt_text.insert(
            "1.0",
            "Press Scan devices to list the Bluetooth radios and devices present "
            "on this PC. The report is grouped and plain text so it is easy to read "
            "and copy.\n\n"
            "If the list is empty, this PC may have no Bluetooth radio or Windows "
            "may not report one to the Bluetooth device class.", "dim")
        self.bt_text.configure(state="disabled")
        self.bt_report: dict = {}

        scan_head = ttk.Frame(scan, style="Panel.TFrame")
        scan_head.pack(fill="x", padx=10, pady=(8, 2))
        ttk.Label(scan_head, text="PING SCANNER",
                  style="Header.TLabel").pack(side="left")
        ttk.Label(scan_head,
                  text="ICMP sweep - no raw sockets, root or packet driver needed",
                  style="Panel.Muted.TLabel").pack(side="left", padx=10)
        self.scan_status_var = tk.StringVar(value="Idle - no scan started")
        ttk.Label(scan_head, textvariable=self.scan_status_var,
                  style="Panel.Muted.TLabel").pack(side="right")

        target_row = ttk.Frame(scan, style="Panel.TFrame")
        target_row.pack(fill="x", padx=10, pady=3)
        ttk.Label(target_row, text="TARGETS").pack(side="left")
        self.scan_target = ttk.Entry(target_row, width=58)
        self.scan_target.pack(side="left", padx=(6, 8))
        self.scan_target.bind("<Return>", lambda _e: self.start_ping_scan())
        ttk.Label(target_row,
                  text="IP, host, CIDR /24, range 1-50, wildcard 192.168.1.* "
                       "or a comma-separated list",
                  style="Panel.Muted.TLabel").pack(side="left")

        mac_row = ttk.Frame(scan, style="Panel.TFrame")
        mac_row.pack(fill="x", padx=10, pady=3)
        ttk.Label(mac_row, text="MAC ADDRESS").pack(side="left")
        self.mac_target = ttk.Entry(mac_row, width=20)
        self.mac_target.pack(side="left", padx=(6, 4))
        self.mac_target.bind("<Return>", lambda _e: self.ping_mac_address())
        ttk.Button(mac_row, text="Ping MAC address", style="Accent.TButton",
                   command=self.ping_mac_address).pack(side="left", padx=2)
        ttk.Button(mac_row, text="Use report addr",
                   command=self.use_report_mac).pack(side="left", padx=2)
        ttk.Button(mac_row, text="Show ping scan",
                   command=self.show_ping_scan).pack(side="left", padx=2)
        ttk.Label(mac_row,
                  text="MAC -> IP from ARP, then ICMP ping. A Bluetooth BD "
                       "address is not a LAN MAC.",
                  style="Panel.Muted.TLabel").pack(side="left", padx=8)

        options = ttk.Frame(scan, style="Panel.TFrame")
        options.pack(fill="x", padx=10, pady=3)
        ttk.Label(options, text="Count").pack(side="left")
        self.scan_count = tk.StringVar(value="1")
        ttk.Spinbox(options, from_=1, to=10, width=4,
                    textvariable=self.scan_count).pack(side="left", padx=(4, 10))
        ttk.Label(options, text="Bytes").pack(side="left")
        self.scan_size = tk.StringVar(value="32")
        ttk.Spinbox(options, from_=16, to=1472, width=6,
                    textvariable=self.scan_size).pack(side="left", padx=(4, 10))
        ttk.Label(options, text="Timeout ms").pack(side="left")
        self.scan_timeout = tk.StringVar(value="1000")
        ttk.Spinbox(options, from_=100, to=5000, increment=100, width=6,
                    textvariable=self.scan_timeout).pack(side="left", padx=(4, 10))
        ttk.Label(options, text="Workers").pack(side="left")
        self.scan_workers = tk.StringVar(value="16")
        ttk.Spinbox(options, from_=1, to=64, width=5,
                    textvariable=self.scan_workers).pack(side="left", padx=(4, 10))
        self.scan_resolve = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Resolve hostname",
                        variable=self.scan_resolve).pack(side="left", padx=4)
        self.scan_offline = tk.BooleanVar(value=True)
        ttk.Checkbutton(options, text="Show offline",
                        variable=self.scan_offline,
                        command=self.refresh_scan_tree).pack(side="left", padx=4)

        buttons = ttk.Frame(scan, style="Panel.TFrame")
        buttons.pack(fill="x", padx=10, pady=4)
        self.ping_start_btn = ttk.Button(buttons, text="Start scan",
                                         style="Accent.TButton",
                                         command=self.start_ping_scan)
        self.ping_start_btn.pack(side="left", padx=(0, 6))
        self.ping_stop_btn = ttk.Button(buttons, text="Stop",
                                        style="Danger.TButton",
                                        command=self.stop_ping_scan,
                                        state="disabled")
        self.ping_stop_btn.pack(side="left", padx=4)
        ttk.Button(buttons, text="Clear",
                   command=self.clear_ping_scan).pack(side="left", padx=4)
        ttk.Button(buttons, text="LAN MACs (ARP)",
                   command=self.show_lan_macs).pack(side="left", padx=4)
        ttk.Button(buttons, text="Resolve MAC",
                   command=self.resolve_bt_mac).pack(side="left", padx=4)

        progress_row = ttk.Frame(scan, style="Panel.TFrame")
        progress_row.pack(fill="x", padx=10, pady=3)
        self.scan_pb = ttk.Progressbar(progress_row, mode="determinate",
                                       maximum=100, value=0)
        self.scan_pb.pack(side="left", fill="x", expand=True, padx=(0, 10))
        ttk.Button(progress_row, text="Copy results",
                   command=self.copy_scan_results).pack(side="left", padx=4)
        ttk.Button(progress_row, text="Save results...",
                   command=self.save_scan_results).pack(side="left", padx=4)

        # Pack the detail text first so the expanding results tree cannot
        # squeeze it down to a single hidden line.
        self.ping_text = tk.Text(scan, bg="#000000", fg="#FFFFFF",
                                 relief="flat", wrap="word", font=("Consolas", 10),
                                 height=3, padx=10, pady=8, state="disabled")
        self.ping_text.tag_configure("dim", foreground="#BBBBBB")
        self.ping_text.tag_configure("err", foreground=RED)
        ping_scroll = ttk.Scrollbar(scan, orient="vertical",
                                    command=self.ping_text.yview)
        self.ping_text.configure(yscrollcommand=ping_scroll.set)
        ping_scroll.pack(side="right", fill="y", pady=(0, 8))
        self.ping_text.pack(fill="x", padx=(10, 0), pady=(0, 8))

        results = ttk.Frame(scan, style="Panel.TFrame")
        results.pack(fill="both", expand=True, padx=10, pady=(4, 2))
        columns = ("ip", "status", "hostname", "mac", "rcv", "loss",
                   "min", "avg", "max", "ttl")
        self.scan_tree = ttk.Treeview(results, columns=columns,
                                      show="headings", height=4)
        headings = (
            ("ip", "IP", 140), ("status", "STATUS", 80),
            ("hostname", "HOSTNAME", 190), ("mac", "MAC (ARP)", 155),
            ("rcv", "RCV/SNT", 85), ("loss", "LOSS", 70),
            ("min", "MIN ms", 75), ("avg", "AVG ms", 75),
            ("max", "MAX ms", 75), ("ttl", "TTL", 60),
        )
        for key, label, width in headings:
            self.scan_tree.heading(key, text=label)
            self.scan_tree.column(key, width=width, anchor="w")
        self.scan_tree.tag_configure("offline", foreground=MUTED)
        self.scan_tree.bind("<<TreeviewSelect>>", self._on_scan_row_select)
        tree_scroll = ttk.Scrollbar(results, orient="vertical",
                                    command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=tree_scroll.set)
        self.scan_tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")
        self.scan_running = False
        self.scan_stop_event: threading.Event | None = None
        self.scan_results: dict[str, dict] = {}
        self.last_scan_result: dict = {}
        self.mac_note = ""
        self._ping_write(
            "Enter targets and press Start scan. Select any row below for full "
            "per-host details: every reply with bytes, time and TTL, plus "
            "statistics and the MAC Windows learned from ARP.\n", "dim")
        self.after(80, self._set_bt_sash)

    def _bt_sash_limits(self, height: int) -> tuple[int, int]:
        """Keep both panes usable even in a small window."""
        low = min(self.bt_min_report, max(80, height // 2))
        high = max(low, height - min(self.bt_min_scan,
                                     max(80, height // 2)))
        return low, high

    def _clamp_bt_sash(self) -> None:
        try:
            height = self.bt_panes.winfo_height()
            if height < 1:
                return
            low, high = self._bt_sash_limits(height)
            current = self.bt_panes.sashpos(0)
            clamped = max(low, min(high, current))
            if clamped != current:
                self.bt_panes.sashpos(0, clamped)
        except (tk.TclError, ValueError):
            pass

    def _set_bt_sash(self) -> None:
        """Give the device report a usable height on first display."""
        if getattr(self, "bt_sash_set", False):
            return
        try:
            height = self.bt_panes.winfo_height()
            if height > 220:
                low, high = self._bt_sash_limits(height)
                desired = int(height * 0.36)
                self.bt_panes.sashpos(0, max(low, min(high, desired)))
                self.bt_sash_set = True
        except (tk.TclError, ValueError):
            pass

    def _ensure_bt_report_visible(self) -> None:
        try:
            height = self.bt_panes.winfo_height()
            low, high = self._bt_sash_limits(height)
            current = self.bt_panes.sashpos(0)
            desired = max(low, min(high, int(height * 0.36)))
            if current < low:
                self.bt_panes.sashpos(0, desired)
            else:
                self.bt_panes.sashpos(0, max(low, min(high, current)))
        except (tk.TclError, ValueError):
            pass

    def show_ping_scan(self) -> None:
        """Give the ping scanner enough room and scroll to its latest output."""
        try:
            self.nb.select(self.bt_tab)
            height = self.bt_panes.winfo_height()
            low, high = self._bt_sash_limits(height)
            wanted_scan = min(self.bt_min_scan, max(120, height // 2))
            self.bt_panes.sashpos(0, max(low, min(high, height - wanted_scan)))
        except (tk.TclError, ValueError):
            pass
        self.ping_text.see("end")
        self.status_var.set("Ping scanner visible")

    def _ping_write(self, text: str, tag: str | None = None,
                    clear: bool = False) -> None:
        self.ping_text.configure(state="normal")
        if clear:
            self.ping_text.delete("1.0", "end")
        self.ping_text.insert("end", text, tag)
        self.ping_text.see("end")
        self.ping_text.configure(state="disabled")

    def clear_ping_scan(self) -> None:
        self._ping_write("", clear=True)
        for row in self.scan_tree.get_children():
            self.scan_tree.delete(row)
        self.scan_results = {}
        self.last_scan_result = {}
        self.mac_note = ""
        self.scan_pb.configure(value=0)
        self.scan_status_var.set("Idle - no scan started")
        self.status_var.set("Ping scanner cleared")

    def start_ping_scan(self) -> None:
        if self.scan_running:
            return
        spec = self.scan_target.get().strip()
        if not spec:
            messagebox.showinfo(
                "nanobi", "Enter IPs, a hostname, CIDR (192.168.1.0/24), "
                          "a range (192.168.1.1-50) or a wildcard.")
            return
        try:
            count = int(self.scan_count.get())
            size = int(self.scan_size.get())
            timeout = int(self.scan_timeout.get())
            workers = int(self.scan_workers.get())
        except ValueError:
            messagebox.showinfo(
                "nanobi", "Count, bytes, timeout and workers must be numbers.")
            return
        resolve = bool(self.scan_resolve.get())
        self._ping_write("", clear=True)
        for row in self.scan_tree.get_children():
            self.scan_tree.delete(row)
        self.scan_results = {}
        self.last_scan_result = {}
        self.scan_running = True
        self.scan_stop_event = threading.Event()
        self.ping_start_btn.configure(state="disabled")
        self.ping_stop_btn.configure(state="normal")
        self.scan_pb.configure(value=0)
        self.scan_status_var.set("Starting scan...")
        self.status_var.set("Ping scanner running...")

        def work() -> None:
            result = toolbox.ping_sweep(
                spec, count=count, size=size, timeout_ms=timeout,
                workers=workers, resolve_names=resolve,
                stop=self.scan_stop_event,
                progress=lambda done, total, ip: self.queue.put(
                    ("bt_scan_progress", (done, total, ip))))
            self.queue.put(("bt_scan_result", result))

        threading.Thread(target=work, daemon=True).start()

    def stop_ping_scan(self) -> None:
        if self.scan_stop_event is not None:
            self.scan_stop_event.set()
        self.scan_status_var.set("Stopping after the current replies...")
        self.status_var.set("Stopping ping scan...")

    def _handle_bt_scan_progress(self, data: tuple[int, int, str]) -> None:
        done, total, current = data
        if total > 0:
            self.scan_pb.configure(maximum=total, value=done)
        self.scan_status_var.set(f"Scanning {done}/{total} - {current}")

    def refresh_scan_tree(self) -> None:
        """Rebuild the result table from the last sweep and current options."""
        for row in self.scan_tree.get_children():
            self.scan_tree.delete(row)
        result = getattr(self, "last_scan_result", {})
        if not result or "error" in result:
            return
        for index, item in enumerate(result.get("hosts", [])):
            if not self.scan_offline.get() and not item.get("reachable"):
                continue
            replies = item.get("replies") or [{}]
            status = "ONLINE" if item.get("reachable") else "OFFLINE"
            self.scan_tree.insert(
                "", "end", iid=f"row{index}",
                values=(item.get("ip", ""), status,
                        item.get("hostname") or "-", item.get("mac") or "-",
                        f"{item.get('received', 0)}/{item.get('sent', 0)}",
                        f"{item.get('loss_pct', 0)}%",
                        item.get("min_ms", 0), item.get("avg_ms", 0),
                        item.get("max_ms", 0), replies[0].get("ttl", 0)),
                tags=("online" if item.get("reachable") else "offline",))

    def _handle_bt_scan_result(self, result: dict) -> None:
        self.scan_running = False
        self.ping_start_btn.configure(state="normal")
        self.ping_stop_btn.configure(state="disabled")
        self.last_scan_result = result
        if "error" in result:
            self._ping_write(toolbox.ping_sweep_text(result), "err", clear=True)
            self.scan_status_var.set("Scan failed: " + str(result["error"])[:80])
            self.status_var.set("Ping scan failed")
            return
        self.scan_results = {
            str(item.get("ip", "")): item for item in result.get("hosts", [])}
        self.refresh_scan_tree()
        report_text = toolbox.ping_sweep_text(result)
        if getattr(self, "mac_note", ""):
            report_text = self.mac_note + "\n" + report_text
            self.mac_note = ""
        self._ping_write(report_text, clear=True)
        self._console_log("[PING SCAN]\n" + report_text)
        summary = result.get("summary", {})
        total = max(1, int(summary.get("targets", 1)))
        self.scan_pb.configure(maximum=total,
                               value=int(summary.get("scanned", 0)))
        self.scan_status_var.set(
            f"{summary.get('online', 0)} online / {summary.get('scanned', 0)} "
            f"scanned in {summary.get('elapsed_sec', 0)}s")
        self.status_var.set("Ping scan finished")

    def _on_scan_row_select(self, _event=None) -> None:
        selected = self.scan_tree.selection()
        if not selected:
            return
        values = self.scan_tree.item(selected[0], "values")
        if not values:
            return
        item = self.scan_results.get(str(values[0]))
        if item:
            self._ping_write(toolbox.ping_report_text(item), clear=True)

    def copy_scan_results(self) -> None:
        if not self.last_scan_result or "error" in self.last_scan_result:
            messagebox.showinfo("nanobi", "Run a ping scan first.")
            return
        self.clipboard_clear()
        self.clipboard_append(toolbox.ping_sweep_text(self.last_scan_result).strip())
        self.status_var.set("Ping scan results copied")

    def save_scan_results(self) -> None:
        if not self.last_scan_result or "error" in self.last_scan_result:
            messagebox.showinfo("nanobi", "Run a ping scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile="nanobi_ping_scan.txt")
        if path:
            Path(path).write_text(
                toolbox.ping_sweep_text(self.last_scan_result).strip(),
                encoding="utf-8")
            self.status_var.set("Ping scan results saved")

    def show_lan_macs(self) -> None:
        self._ping_write("\n> reading Windows ARP cache...\n", "dim")

        def work() -> None:
            self.queue.put(("bt_arp_result", toolbox.arp_table()))

        threading.Thread(target=work, daemon=True).start()

    def _handle_bt_ping_result(self, report: dict) -> None:
        text = toolbox.ping_report_text(report)
        self._ping_write(text, "err" if "error" in report else None)
        self.status_var.set(
            "Ping failed" if "error" in report else
            f"Ping {report.get('host', '')}: "
            f"{report.get('received', 0)}/{report.get('sent', 0)} replies, "
            f"{report.get('loss_pct', 0)}% loss")

    def resolve_bt_mac(self) -> None:
        spec = self.scan_target.get().strip()
        target = re.split(r"[\s,;]+", spec)[0] if spec else ""
        if not target or "/" in target or "*" in target or (
                "-" in target and re.match(r"^\d+\.", target)):
            messagebox.showinfo(
                "nanobi", "Enter one LAN IP address for Resolve MAC, "
                          "for example 192.168.1.1.")
            return
        self._ping_write(f"\n> resolving MAC for {target}...\n", "dim")

        def work() -> None:
            self.queue.put(("bt_mac_result", toolbox.resolve_mac(target)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_bt_mac_result(self, result: dict) -> None:
        text = toolbox.mac_resolve_text(result)
        self._ping_write(text, "err" if "error" in result else None)
        self.status_var.set(
            "MAC resolve failed" if "error" in result else
            ("MAC: " + (result.get("mac") or "not resolved")))

    def use_report_mac(self) -> None:
        """Copy the first Bluetooth address from the report into the MAC field."""
        text = self.bt_text.get("1.0", "end")
        match = re.search(r"addr\s*:\s*([0-9A-Fa-f:\-]{11,17})", text)
        if not match:
            messagebox.showinfo(
                "nanobi", "Run Scan devices first. Bluetooth addresses appear "
                          "after 'addr :' in the report.")
            return
        normalized = toolbox.normalize_mac(match.group(1))
        if not normalized:
            messagebox.showinfo("nanobi", "That report address could not be read.")
            return
        self.mac_target.delete(0, "end")
        self.mac_target.insert(0, normalized)
        self.status_var.set(
            "Bluetooth address copied. Note: a Bluetooth BD address is not a "
            "LAN MAC and usually has no ARP entry.")

    def ping_mac_address(self) -> None:
        """Find a LAN MAC's IP in ARP, then ping that IP with visible output."""
        raw = self.mac_target.get().strip()
        mac = toolbox.normalize_mac(raw)
        if not mac:
            messagebox.showinfo(
                "nanobi", "Enter a LAN MAC address such as "
                          "AA:BB:CC:DD:EE:FF. A MAC alone cannot be pinged; "
                          "nanobi finds its IP from ARP first.")
            return
        self.show_ping_scan()
        self.mac_note = f"> MAC {mac}: finding its LAN IP in Windows ARP...\n"
        self._ping_write(self.mac_note, "dim", clear=True)
        self.scan_status_var.set(f"Finding IP for MAC {mac}...")
        self.status_var.set("MAC address search running...")

        def work() -> None:
            result = toolbox.find_mac_ip(mac, discover=True, count=1,
                                         size=32, timeout_ms=400, workers=32)
            self.queue.put(("bt_mac_lookup", result))

        threading.Thread(target=work, daemon=True).start()

    def _handle_bt_mac_lookup(self, result: dict) -> None:
        if "error" in result:
            self.mac_note = ""
            self._ping_write(toolbox.mac_lookup_text(result), "err", clear=True)
            self.scan_status_var.set("MAC not found in ARP cache")
            self.status_var.set("MAC address search failed")
            return
        mac = result.get("mac", "")
        ip = result.get("ip", "")
        self.scan_target.delete(0, "end")
        self.scan_target.insert(0, ip)
        self.mac_note = (
            f"> MAC {mac} -> IP {ip} "
            f"({result.get('method', 'ARP cache')}); pinging the IP...\n")
        self.scan_status_var.set(f"MAC {mac} -> {ip}; starting ping")
        self.start_ping_scan()

    def _handle_bt_arp_result(self, entries: list[dict]) -> None:
        self._ping_write(toolbox.arp_table_text(entries))
        self.status_var.set(f"ARP cache: {len(entries)} entry(ies)")

    def scan_bluetooth(self) -> None:
        self.bt_checked = True
        self._ensure_bt_report_visible()
        self.bt_status_var.set("Scanning present Bluetooth devices...")
        self.status_var.set("Bluetooth scan running...")

        def work() -> None:
            self.queue.put(("bt_result", toolbox.bluetooth_devices()))

        threading.Thread(target=work, daemon=True).start()

    def _handle_bt_result(self, report: dict) -> None:
        self.bt_report = report
        text = toolbox.bluetooth_text(report)
        self.bt_text.configure(state="normal")
        self.bt_text.delete("1.0", "end")
        for line in text.splitlines():
            # Device-name and ADDRESSES rows start with exactly two spaces and
            # contain no "field: value" colon; those are shown in green.
            tag = ("dev" if line.startswith("  ") and not line.startswith("   ")
                   and line.strip() and ":" not in line else None)
            self.bt_text.insert("end", line + "\n", tag)
        self.bt_text.configure(state="disabled")
        self.bt_text.see("1.0")
        self._console_log("[BLUETOOTH]\n" + text)
        if "error" in report:
            self.bt_status_var.set("Scan failed: " + str(report["error"])[:90])
            self.status_var.set("Bluetooth scan failed")
        else:
            self.bt_status_var.set(f"{report.get('count', 0)} device(s) found")
            self.status_var.set("Bluetooth scan finished")

    def copy_bt_report(self) -> None:
        text = toolbox.bluetooth_text(self.bt_report).strip()
        if not text or "ERROR:" in text:
            messagebox.showinfo("nanobi", "Run a Bluetooth scan first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("Bluetooth report copied")

    def save_bt_report(self) -> None:
        text = toolbox.bluetooth_text(self.bt_report).strip()
        if not text or "ERROR:" in text:
            messagebox.showinfo("nanobi", "Run a Bluetooth scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile="nanobi_bluetooth.txt")
        if path:
            Path(path).write_text(text, encoding="utf-8")
            self.status_var.set("Bluetooth report saved")

    # ----------------------------------------------------------- privacy tab
    def _build_privacy(self) -> None:
        ttk.Label(
            self.privacy_tab,
            text="Local Tor / I2P status only. nanobi does not change your proxy, "
                 "firewall or routing. AnonSurf's system-wide iptables tunnelling "
                 "is Linux-only and cannot run inside this Windows app.",
            style="Muted.TLabel", wraplength=1000, justify="left").pack(
                anchor="w", padx=16, pady=(12, 4))
        controls = ttk.Frame(self.privacy_tab, padding=(12, 8))
        controls.pack(fill="x")
        self._help_button(controls, "Privacy").pack(side="right")
        ttk.Button(controls, text="Refresh / auto-find", style="Accent.TButton",
                   command=self.refresh_privacy).pack(side="left")
        ttk.Button(controls, text="Open My IP / VPN",
                   command=lambda: (self.nb.select(self.ip_tab),
                                    self.refresh_ip())).pack(side="left", padx=4)
        ttk.Button(controls, text="Copy report",
                   command=self.copy_privacy_report).pack(side="left", padx=4)
        self.privacy_status_var = tk.StringVar(value="Not checked yet")
        ttk.Label(controls, textvariable=self.privacy_status_var,
                  style="Muted.TLabel").pack(side="right", padx=10)

        cards = ttk.Frame(self.privacy_tab, padding=(12, 0))
        cards.pack(fill="x")
        tor = ttk.Frame(cards, style="Panel.TFrame")
        tor.pack(side="left", fill="both", expand=True, padx=(0, 6))
        ttk.Label(tor, text="TOR", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(10, 2))
        self.tor_state_var = tk.StringVar(value="Tor: checking...")
        ttk.Label(tor, textvariable=self.tor_state_var,
                  style="Panel.Muted.TLabel", wraplength=430,
                  justify="left").pack(anchor="w", padx=12)
        tor_row = ttk.Frame(tor, style="Panel.TFrame")
        tor_row.pack(fill="x", padx=12, pady=8)
        self.tor_launch_btn = ttk.Button(tor_row, text="Launch Tor Browser",
                                         command=self.launch_tor,
                                         state="disabled")
        self.tor_launch_btn.pack(side="left")
        ttk.Button(tor_row, text="Download", command=lambda: webbrowser.open(
            privacy.TOR_DOWNLOAD)).pack(side="left", padx=4)
        ttk.Button(tor_row, text="About Tor", command=lambda: webbrowser.open(
            privacy.TOR_ABOUT)).pack(side="left", padx=4)

        i2p = ttk.Frame(cards, style="Panel.TFrame")
        i2p.pack(side="left", fill="both", expand=True, padx=(6, 0))
        ttk.Label(i2p, text="I2P", style="Header.TLabel").pack(
            anchor="w", padx=12, pady=(10, 2))
        self.i2p_state_var = tk.StringVar(value="I2P: checking...")
        ttk.Label(i2p, textvariable=self.i2p_state_var,
                  style="Panel.Muted.TLabel", wraplength=430,
                  justify="left").pack(anchor="w", padx=12)
        i2p_row = ttk.Frame(i2p, style="Panel.TFrame")
        i2p_row.pack(fill="x", padx=12, pady=8)
        self.i2p_launch_btn = ttk.Button(i2p_row, text="Launch I2P",
                                         command=self.launch_i2p,
                                         state="disabled")
        self.i2p_launch_btn.pack(side="left")
        ttk.Button(i2p_row, text="Download", command=lambda: webbrowser.open(
            privacy.I2P_DOWNLOAD)).pack(side="left", padx=4)
        ttk.Button(i2p_row, text="About I2P", command=lambda: webbrowser.open(
            privacy.I2P_ABOUT)).pack(side="left", padx=4)

        self.privacy_text = tk.Text(self.privacy_tab, bg="#000000", fg="#FFFFFF",
                                    relief="flat", wrap="word",
                                    font=("Consolas", 10), padx=14, pady=12)
        scroll = ttk.Scrollbar(self.privacy_tab, orient="vertical",
                               command=self.privacy_text.yview)
        self.privacy_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.privacy_text.pack(fill="both", expand=True, padx=12, pady=(6, 12))
        self.privacy_text.insert(
            "1.0",
            "Press Refresh status to check the local Tor and I2P ports. Use My "
            "IP for the public IP, VPN/proxy and Tor-exit check.\n", "dim")
        self.privacy_report: dict = {}

    def refresh_privacy(self) -> None:
        self.privacy_checked = True
        self.privacy_status_var.set("Checking local Tor / I2P ports...")

        def work() -> None:
            self.queue.put(("privacy_result", privacy.status_report()))

        threading.Thread(target=work, daemon=True).start()

    def _handle_privacy_result(self, report: dict) -> None:
        self.privacy_report = report
        tor, i2p = report.get("tor", {}), report.get("i2p", {})
        tor_browser = tor.get("browser") or tor.get("app") or "not found"
        i2p_browser = i2p.get("browser") or i2p.get("app") or "not found"
        self.tor_state_var.set(
            f"Tor: {'running locally' if tor.get('running') else 'not running'}\n"
            f"Browser exe: {tor_browser}\n"
            f"Service: {tor.get('service') or '-'}")
        self.i2p_state_var.set(
            f"I2P: {'running locally' if i2p.get('running') else 'not running'}\n"
            f"Browser exe: {i2p_browser}\n"
            f"Router: {i2p.get('router') or '-'}")
        self.tor_launch_btn.configure(
            state="normal" if (tor.get("browser") or tor.get("app")) else "disabled")
        self.i2p_launch_btn.configure(
            state="normal" if (i2p.get("browser") or i2p.get("app")) else "disabled")
        self.privacy_text.delete("1.0", "end")
        self.privacy_text.insert("1.0", privacy.status_text(report))
        self.privacy_status_var.set("Local status checked")
        self.status_var.set("Tor / I2P status checked")

    def launch_tor(self) -> None:
        data = self.privacy_report.get("tor", {})
        path = data.get("browser") or data.get("app", "")
        if not path:
            messagebox.showinfo("nanobi", "Tor Browser is not installed here.")
            return
        try:
            subprocess.Popen([path], cwd=str(Path(path).parent))
            self.status_var.set("Tor Browser started from " + path)
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not start Tor Browser: {exc}")

    def launch_i2p(self) -> None:
        data = self.privacy_report.get("i2p", {})
        path = data.get("browser") or data.get("app", "")
        if not path:
            messagebox.showinfo("nanobi", "I2P browser/router is not installed here.")
            return
        try:
            subprocess.Popen([path], cwd=str(Path(path).parent))
            self.status_var.set("I2P started from " + path)
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not start I2P: {exc}")

    def copy_privacy_report(self) -> None:
        text = privacy.status_text(self.privacy_report).strip()
        if not self.privacy_report:
            messagebox.showinfo("nanobi", "Refresh the status first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("Privacy report copied")

    def _build_about(self) -> None:
        frame = ttk.Frame(self.about_tab)
        frame.pack(expand=True)
        tk.Label(frame, image=self.logo, bg=BG).pack(pady=(24, 6))
        ttk.Label(frame, text="Ghostfly Edition - network scanning, live My IP / VPN status, "
                              "link intelligence, toolbox, hash ID guide, passive Wi-Fi "
                              "recon, read-only Android analysis, a local camera/mic "
                              "self-test, a Bluetooth scan page, privacy status "
                              "and a local console in one place.",
                  style="Muted.TLabel", wraplength=600,
                  justify="center").pack()
        ttk.Label(frame, text="Portable Nmap is bundled and ready - no install or UAC.",
                  foreground=MINT).pack(pady=(18, 4))
        ttk.Label(frame, text="Link intelligence shows a consent notice before logging anything, "
                              "and only records data a normal web server receives. Hash ID gives "
                              "templates only - no hashcat engine, wordlists or attack execution. "
                              "Only scan systems you own or have permission to test.",
                  style="Muted.TLabel", wraplength=560, justify="center").pack(pady=(8, 18))
        links = ttk.Frame(frame)
        links.pack(pady=(0, 20))
        ttk.Button(links, text="Open brand sheet",
                   command=lambda: webbrowser.open((ASSETS / "logo_preview.html").as_uri())
                   ).pack(side="left", padx=4)
        ttk.Button(links, text="GitHub: saberssr114",
                   command=lambda: webbrowser.open("https://github.com/saberssr114")
                   ).pack(side="left", padx=4)

    # ---------------------------------------------------------------- dashboard
    def _log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.activity.configure(state="normal")
        self.activity.insert("end", f"[{stamp}] {message}\n")
        self.activity.see("end")
        self.activity.configure(state="disabled")

    def _refresh_cards(self) -> None:
        self.card_vars["nmap"].set(nmap_label(self.nmap_path))
        self.card_vars["link"].set("online" if self.link_server and self.link_server.running else "offline")
        self.card_vars["lan"].set(linkintel.lan_ip())
        self.card_vars["events"].set(str(len(self.events)))
        self.card_vars["update"].set(self.update_summary)

    def _update_badges(self) -> None:
        self.nmap_badge.configure(
            text="nmap: " + nmap_label(self.nmap_path),
            foreground=MUTED if self.nmap_path else RED)
        if hasattr(self, "zenmap_badge"):
            self.zenmap_badge.configure(
                text="Zenmap: " + zenmap_label(self.zenmap_path),
                foreground=MINT if self.zenmap_path else MUTED)
        if hasattr(self, "tracker_badge"):
            online = bool(self.link_server and self.link_server.running)
            self.tracker_badge.configure(
                text="Link server: " + ("online" if online else "offline"),
                foreground=MINT if online else MUTED)
        if hasattr(self, "card_vars"):
            self._refresh_cards()

    def _quick_scan(self) -> None:
        self.nb.select(self.scan_tab)
        self.target.set("127.0.0.1")
        self.profile_box.set("Quick scan")
        self._show_profile_info()
        self.start_scan()

    # ------------------------------------------------------------------ profile
    def _pick_profile(self, _event=None) -> None:
        selected = self.profile_list.curselection()
        if selected:
            name = self.profile_list.get(selected[0])
            self.profile_box.set(name)
            self._show_profile_info()

    def _show_profile_info(self) -> None:
        name = self.profile_box.get()
        flags, description = PROFILES.get(name, ("", ""))
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", f"{description}\n\nFlags:\n{flags or '(defaults)'}")
        self.detail.configure(state="disabled")
        if name in PROFILES:
            index = list(PROFILES).index(name)
            self.profile_list.selection_clear(0, "end")
            self.profile_list.selection_set(index)
            self.profile_list.see(index)

    # ------------------------------------------------------------- link server
    def start_link_server(self) -> None:
        if self.link_server and self.link_server.running:
            self.status_var.set("Link server already running")
            return
        try:
            port = int(self.port_var.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showwarning("nanobi", "Enter a port number between 1 and 65535.")
            return
        self.link_token = self.token_var.get().strip() or secrets.token_hex(4)
        self.token_var.set(self.link_token)
        campaign = self.campaign_var.get().strip() or "nanobi campaign"
        self.campaign_var.set(campaign)
        if self.link_server:
            self.link_server.stop()
        self.link_server = linkintel.LinkIntelServer(port, campaign, self.queue)
        try:
            self.link_server.start()
        except OSError as exc:
            self.link_server = None
            messagebox.showerror("nanobi", f"Could not start the server on port {port}:\n{exc}")
            return
        local, network = self.link_server.urls(self.link_token)
        self.local_link_var.set(local)
        self.lan_link_var.set(network)
        self.link_start_btn.configure(state="disabled")
        self.link_stop_btn.configure(state="normal")
        self._update_badges()
        self.status_var.set(f"Link server listening on port {port}")
        self._log(f"Link server started on port {port}; campaign '{campaign}'")
        self.nb.select(self.intel_tab)

    def stop_link_server(self) -> None:
        if self.link_server:
            self.link_server.stop()
            self.link_server = None
            self.local_link_var.set("(server offline)")
            self.lan_link_var.set("(server offline)")
            self.link_start_btn.configure(state="normal")
            self.link_stop_btn.configure(state="disabled")
            self._update_badges()
            self.status_var.set("Link server stopped")
            self._log("Link server stopped")

    def _current_link(self) -> str:
        if not self.link_server or not self.link_server.running:
            return ""
        return self.link_server.urls(self.token_var.get().strip() or self.link_token)[1]

    def copy_link(self) -> None:
        link = self._current_link()
        if not link:
            messagebox.showinfo("nanobi", "Start the link server first.")
            return
        self.clipboard_clear()
        self.clipboard_append(link)
        self.status_var.set("Link copied to clipboard")

    def open_link(self) -> None:
        link = self._current_link()
        if link:
            webbrowser.open(link)

    def _refresh_event_tree(self) -> None:
        for item in self.events_tree.get_children():
            self.events_tree.delete(item)
        for index, event in enumerate(self.events):
            geo = ", ".join(x for x in (event.get("city"), event.get("country")) if x)
            flag = event.get("country_flag", "")
            if flag:
                geo = f"{flag} {geo}"
            phone = event.get("phone_os", "")
            os_label = phone or event.get("os", "")
            ms = event.get("collect_ms", "")
            click_ms = event.get("click_delay_ms", "")
            self.events_tree.insert("", "end", iid=str(index), values=(
                event.get("time", "")[:19].replace("T", " "),
                event.get("campaign", ""), event.get("ip", ""), geo,
                os_label, event.get("cpu_cores", ""),
                event.get("ram_gb", ""), event.get("gpu", "")[:48],
                f"{click_ms} ms" if click_ms else "",
                f"{ms} ms" if ms else "",
            ))
        self.event_count_var.set(f"{len(self.events)} events")
        self._refresh_cards()

    def _show_event_detail(self, _event=None) -> None:
        selected = self.events_tree.selection()
        if not selected:
            return
        event = self.events[int(selected[0])]
        lines = [f"{key:18}: {event.get(key, '')}" for key in EVENT_FIELDS]
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", "\n".join(lines))

    def export_csv(self) -> None:
        if not self.events:
            messagebox.showinfo("nanobi", "No link events to export yet.")
            return
        path = filedialog.asksaveasfilename(
            title="Export link events", defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")], initialfile="nanobi_link_events.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=EVENT_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(self.events)
        self.status_var.set(f"Exported {len(self.events)} events to {path}")

    def delete_history(self) -> None:
        if not self.events:
            return
        if not messagebox.askyesno("nanobi", "Delete all saved link events? This cannot be undone."):
            return
        self.events = []
        try:
            HISTORY.unlink(missing_ok=True)
        except OSError:
            pass
        self._refresh_event_tree()
        self.detail_text.delete("1.0", "end")
        self._log("Link event history deleted")

    def open_data_folder(self) -> None:
        try:
            os.startfile(str(DATA_DIR))  # noqa: S606 - Windows shell open
        except OSError:
            messagebox.showinfo("nanobi", str(DATA_DIR))

    def open_country_codes(self) -> None:
        """Searchable list of all ISO country codes, numeric codes and dialing codes."""
        records = ipinfo.country_records()
        if not records:
            messagebox.showinfo("nanobi", "Country code data is not available.")
            return
        win = tk.Toplevel(self)
        win.title("Country codes - nanobi")
        win.geometry("700x540")
        win.configure(bg=BG)
        win.transient(self)

        top = ttk.Frame(win, style="Panel.TFrame")
        top.pack(fill="x", padx=12, pady=(12, 6))
        ttk.Label(top, text="SEARCH", style="Panel.Muted.TLabel").pack(side="left")
        search = ttk.Entry(top, width=40)
        search.pack(side="left", padx=(8, 10), fill="x", expand=True)
        ttk.Label(top, text=f"{len(records)} countries",
                  style="Panel.Muted.TLabel").pack(side="right")

        columns = ("code", "name", "numeric", "calling")
        table = ttk.Treeview(win, columns=columns, show="headings", height=18)
        for col, text, width in zip(columns, ("ISO code", "Country", "ISO numeric",
                                              "Dialing code"), (90, 330, 110, 120)):
            table.heading(col, text=text, anchor="w")
            table.column(col, width=width, anchor="w")
        scroll = ttk.Scrollbar(win, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y", padx=(0, 12))
        table.pack(fill="both", expand=True, padx=(12, 0), pady=6)

        def populate(query: str = "") -> None:
            for item in table.get_children():
                table.delete(item)
            needle = query.strip().lower()
            for record in records:
                if needle and not any(needle in str(record.get(k, "")).lower()
                                      for k in columns):
                    continue
                table.insert("", "end", values=tuple(record.get(k, "") for k in columns))

        search.bind("<KeyRelease>", lambda _e: populate(search.get()))
        populate()

        actions = ttk.Frame(win, style="Panel.TFrame")
        actions.pack(fill="x", padx=12, pady=(0, 12))

        def copy_selected() -> None:
            selected = table.selection()
            if not selected:
                return
            values = table.item(selected[0], "values")
            self.clipboard_clear()
            self.clipboard_append("\t".join(str(v) for v in values))

        ttk.Button(actions, text="Copy selected", command=copy_selected).pack(side="left")
        ttk.Button(actions, text="Close", command=win.destroy).pack(side="right")
        search.focus_set()

    def run_phone_osint(self) -> None:
        if self.osint_busy:
            return
        number = self.phone_number.get().strip()
        if not number:
            messagebox.showinfo("nanobi", "Enter a phone number.")
            return
        self.osint_busy = True
        self.phone_run_btn.configure(state="disabled")
        self.status_var.set("Analysing phone number...")
        self.progress.start(12)
        self.nb.select(self.osint_tab)
        user_id = self.cfg.get("neutrino_id", "")
        api_key = self.cfg.get("neutrino_key", "")
        selected = self.phone_country.get().strip().split(" - ")[0].upper()
        wanted_type = self.phone_type.get()

        def work() -> None:
            try:
                self.queue.put(("phone_result", phoneintel.run(
                    number, user_id, api_key, selected, wanted_type)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("phone_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def run_phone_batch(self) -> None:
        path = filedialog.askopenfilename(
            title="Phone numbers file", filetypes=[("Text files", "*.txt"),
                                                    ("All files", "*.*")])
        if not path:
            return
        try:
            numbers = phoneintel.batch_numbers(path)
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not read file: {exc}")
            return
        if not numbers:
            messagebox.showinfo("nanobi", "No phone numbers found in that file.")
            return
        if self.osint_busy:
            return
        self.osint_busy = True
        self.phone_run_btn.configure(state="disabled")
        self.status_var.set(f"Analysing {len(numbers)} phone numbers...")
        self.nb.select(self.osint_tab)
        user_id = self.cfg.get("neutrino_id", "")
        api_key = self.cfg.get("neutrino_key", "")
        selected = self.phone_country.get().strip().split(" - ")[0].upper()
        wanted_type = self.phone_type.get()

        def work() -> None:
            reports = []
            for number in numbers[:200]:
                try:
                    reports.append(phoneintel.run(
                        number, user_id, api_key, selected, wanted_type))
                except Exception as exc:  # noqa: BLE001
                    reports.append({"number": number, "errors": [str(exc)[:160]]})
            self.queue.put(("phone_batch_result", reports))

        threading.Thread(target=work, daemon=True).start()

    def _handle_phone_result(self, report: dict) -> None:
        self.osint_busy = False
        self.phone_mode = True
        self.phone_run_btn.configure(state="normal")
        self.progress.stop()
        self.phone_report = report
        self.osint_text.configure(state="normal")
        self.osint_text.delete("1.0", "end")
        self.osint_text.insert("1.0", phoneintel.as_text(report))
        self.osint_text.configure(state="disabled")
        self.phone_map_btn.configure(state="normal" if report.get("map_url") else "disabled")
        self.status_var.set(f"Phone analysis finished for {report.get('number', '')}")
        self._log(f"Phone OSINT {report.get('number', '')}: "
                  f"{report.get('country') or 'unknown country'}")
        self._console_log(f"[PHONE] {report.get('number', '')}\n"
                          f"{phoneintel.as_text(report)}")

    def open_phone_link(self, key: str) -> None:
        if key == "map":
            url = self.phone_report.get("map_url", "")
        else:
            url = self.phone_report.get("links", {}).get(key, "")
        if not url:
            messagebox.showinfo("nanobi", "Analyse a phone number first.")
            return
        webbrowser.open(url)

    def run_osint(self) -> None:
        """Start passive OSINT checks in the background."""
        self._start_osint(self.osint_target.get().strip())

    def run_email_osint(self) -> None:
        """Check an email address with real public sources."""
        entry = getattr(self, "email_target", None)
        self._start_osint(entry.get().strip() if entry is not None else "")

    def _start_osint(self, target: str) -> None:
        if self.osint_busy:
            return
        if not target:
            messagebox.showinfo("nanobi",
                                "Enter a domain, IP address, URL or email.")
            return
        self.osint_busy = True
        self.osint_run_btn.configure(state="disabled")
        if getattr(self, "email_run_btn", None) is not None:
            self.email_run_btn.configure(state="disabled")
        self.status_var.set("Running passive OSINT checks...")
        self.progress.start(12)
        self.nb.select(self.osint_tab)

        def work() -> None:
            try:
                self.queue.put(("osint_result", osint.run(target)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("osint_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_osint_result(self, report: dict) -> None:
        self.osint_busy = False
        self.osint_report = report
        self.osint_run_btn.configure(state="normal")
        if getattr(self, "email_run_btn", None) is not None:
            self.email_run_btn.configure(state="normal")
        self.progress.stop()
        self.osint_text.configure(state="normal")
        self.osint_text.delete("1.0", "end")
        self.osint_text.insert("1.0", osint.as_text(report))
        self.osint_text.configure(state="disabled")
        self.status_var.set(f"OSINT finished for {report.get('target', '')}")
        self._log(f"OSINT report for {report.get('target', '')}: "
                  f"grade {report.get('grade', '-')}, "
                  f"{len(report.get('errors', []))} errors")
        self._console_log(f"[OSINT] {report.get('target', '')}\n"
                          f"{osint.as_text(report)}")

    def run_social(self) -> None:
        """Build public profile links from a username or profile URL."""
        target = self.social_target.get().strip()
        if not target:
            messagebox.showinfo("nanobi", "Enter a username or a profile link.")
            return
        handle = social.extract_handle(target)
        if not handle:
            messagebox.showinfo(
                "nanobi",
                "Could not read a username. Try 'name' or a link like "
                "instagram.com/name or t.me/name.")
            return
        self.social_handle = handle
        self.social_rows = social.profiles(handle)
        self._render_social()
        self.social_check_btn.configure(state="normal")
        self.status_var.set(
            f"{len(self.social_rows)} social profiles prepared for @{handle}")
        self._log(f"Social profiles for @{handle}: {len(self.social_rows)} links")
        self._console_log(social.as_text(handle, self.social_rows))

    def _render_social(self) -> None:
        tree = getattr(self, "social_tree", None)
        if tree is None:
            return
        tree.delete(*tree.get_children())
        for index, row in enumerate(getattr(self, "social_rows", [])):
            status = str(row.get("status", ""))
            if status == "reachable":
                tag = "ok"
            elif "not found" in status or "unreachable" in status:
                tag = "bad"
            else:
                tag = "dim"
            tree.insert("", "end", iid=str(index),
                        values=(row["platform"], row["url"], status),
                        tags=(tag,))

    def check_social(self) -> None:
        rows = [dict(row) for row in getattr(self, "social_rows", [])]
        if not rows:
            messagebox.showinfo("nanobi", "Find profiles first.")
            return
        self.social_check_btn.configure(state="disabled")
        self.status_var.set("Checking public social pages...")

        def work() -> None:
            self.queue.put(("social_checked", social.check_all(rows)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_social_checked(self, rows: list[dict]) -> None:
        self.social_rows = rows
        self._render_social()
        self.social_check_btn.configure(state="normal")
        self.status_var.set("Social page check finished")
        self._log(f"Social page check finished for @{self.social_handle}")
        self._console_log(social.as_text(self.social_handle, rows))

    def open_social_selected(self) -> None:
        tree = getattr(self, "social_tree", None)
        if tree is None:
            return
        selection = tree.selection()
        if not selection:
            return
        rows = getattr(self, "social_rows", [])
        index = int(selection[0])
        if 0 <= index < len(rows):
            webbrowser.open(rows[index]["url"])

    def open_all_social(self) -> None:
        rows = getattr(self, "social_rows", [])
        if not rows:
            messagebox.showinfo("nanobi", "Find profiles first.")
            return
        for row in rows:
            webbrowser.open(row["url"])
        self.status_var.set(f"Opened {len(rows)} social profile pages")
        self._console_log(f"Opened {len(rows)} social pages for @{self.social_handle}")

    def copy_social_selected(self) -> None:
        tree = getattr(self, "social_tree", None)
        rows = getattr(self, "social_rows", [])
        if tree is None or not rows:
            messagebox.showinfo("nanobi", "Find profiles first.")
            return
        selection = tree.selection()
        if not selection:
            messagebox.showinfo("nanobi", "Select a row, then press Ctrl+C.")
            return
        index = int(selection[0])
        if 0 <= index < len(rows):
            url = rows[index]["url"]
            self.clipboard_clear()
            self.clipboard_append(url)
            self.status_var.set(f"Copied {url}")
            self._log(f"Copied social link: {url}")

    def _copy_social_event(self, _event=None) -> str:
        self.copy_social_selected()
        return "break"

    def _popup_social_menu(self, event) -> None:
        tree = getattr(self, "social_tree", None)
        menu = getattr(self, "social_menu", None)
        if tree is None or menu is None:
            return
        row = tree.identify_row(event.y)
        if row:
            tree.selection_set(row)
            menu.tk_popup(event.x_root, event.y_root)

    def copy_social_links(self) -> None:
        rows = getattr(self, "social_rows", [])
        if not rows:
            messagebox.showinfo("nanobi", "Find profiles first.")
            return
        self.clipboard_clear()
        self.clipboard_append("\n".join(row["url"] for row in rows))
        self.status_var.set("Social profile links copied")

    def search_social(self) -> None:
        handle = (getattr(self, "social_handle", "")
                  or social.extract_handle(self.social_target.get().strip()))
        if not handle:
            messagebox.showinfo("nanobi", "Enter a username first.")
            return
        webbrowser.open(social.search_url(handle))

    def copy_osint_report(self) -> None:
        report = self.phone_report if self.phone_mode else self.osint_report
        text = (phoneintel.as_text(report) if self.phone_mode else osint.as_text(report)) if report else ""
        if not text:
            messagebox.showinfo("nanobi", "Run an OSINT check first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("OSINT report copied to clipboard")

    def save_osint_report(self) -> None:
        report = self.phone_report if self.phone_mode else self.osint_report
        if not report:
            messagebox.showinfo("nanobi", "Run an OSINT check first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save OSINT report", defaultextension=".txt",
            filetypes=[("Text files", "*.txt")], initialfile="nanobi_osint_report.txt")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(phoneintel.as_text(report) if self.phone_mode
                             else osint.as_text(report))
            self.status_var.set(f"OSINT report saved to {path}")
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not save report: {exc}")

    def test_ip_speed(self) -> None:
        """Measure real download/upload speed in the background."""
        self.speed_var.set("testing...")

        def work() -> None:
            try:
                self.queue.put(("ip_speed_result", ipinfo.speed_test()))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("ip_speed_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def open_ip_map(self) -> None:
        url = self.ip_report.get("maps_url", "")
        if not url:
            messagebox.showinfo("nanobi", "Run an IP check with a known location first.")
            return
        webbrowser.open(url)

    def refresh_ip(self) -> None:
        """Start a live IP / VPN lookup in the background."""
        if self.ip_busy:
            return
        self.ip_busy = True
        self.vpn_status_var.set("checking...")
        self.ip_detail_var.set("Contacting public IP services...")
        self.status_var.set("Looking up public IP and VPN status...")
        self.progress.start(12)
        self.nb.select(self.ip_tab)

        def work() -> None:
            try:
                self.queue.put(("ip_result", ipinfo.collect()))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("ip_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_ip_result(self, report: dict) -> None:
        self.ip_busy = False
        self.ip_checked = True
        self.ip_report = report
        self.progress.stop()
        status = report.get("vpn_status", "unknown")
        self.vpn_status_var.set(status)
        # VPN on -> green; VPN off (or unknown) -> red.
        vpn_active = status in ("VPN / PROXY DETECTED", "TOR EXIT NODE",
                                "POSSIBLE VPN / HOSTING")
        self.vpn_status_label.configure(
            foreground=("#39FF88" if vpn_active else "#FF4D4D"))
        self.public_ip_var.set(report.get("public_ip") or "-")
        code = str(report.get("country_code", "") or "").upper()
        country = report.get("country_name") or report.get("country", "")
        self.country_var.set(country or "-")
        gateway = report.get("gateway", "")
        adapter = report.get("adapter", "")
        self.modem_var.set(f"{adapter} | {gateway}" if adapter and gateway
                           else (gateway or adapter or "-"))
        self.ip_map_btn.configure(state="normal" if report.get("maps_url") else "disabled")
        image_path = ASSETS / "flags" / f"{code}.png"
        if code and image_path.is_file():
            try:
                self.country_flag_img = tk.PhotoImage(file=str(image_path))
                self.flag_label.configure(image=self.country_flag_img)
            except tk.TclError:
                self.flag_label.configure(image="")
        else:
            self.flag_label.configure(image="")
        place = ", ".join(x for x in (report.get("city"), country) if x)
        if report.get("country_flag"):
            place = f"{report['country_flag']} {place}"
        self.ip_detail_var.set(
            f"{place or 'location unavailable'} | {report.get('isp') or 'ISP unknown'}"
        )
        combined = report.get("local_mac_ip") or " | ".join(
            x for x in (report.get("adapter_ip") or report.get("local_ip"),
                        report.get("mac")) if x)
        self.local_mac_var.set("LOCAL IP / MAC: " + (combined or "-"))
        self.screen_var.set("SCREEN: " + ipinfo.screen_text(report))
        self.ip_text.configure(state="normal")
        self.ip_text.delete("1.0", "end")
        self.ip_text.insert("1.0", ipinfo.as_text(report))
        self.ip_text.configure(state="disabled")
        self.status_var.set(f"IP check finished: {status}")
        self._log(f"My IP {report.get('public_ip') or '?'} - {status}")
        self._console_log("[MY IP]\n" + ipinfo.as_text(report))

    def copy_ip_report(self) -> None:
        text = ipinfo.as_text(self.ip_report) if self.ip_report else ""
        if not text:
            messagebox.showinfo("nanobi", "Run an IP check first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("IP report copied to clipboard")

    def save_ip_report(self) -> None:
        if not self.ip_report:
            messagebox.showinfo("nanobi", "Run an IP check first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save IP report", defaultextension=".txt",
            filetypes=[("Text files", "*.txt")], initialfile="nanobi_ip_report.txt")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(ipinfo.as_text(self.ip_report))
            self.status_var.set(f"IP report saved to {path}")
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not save report: {exc}")

    def _write_mem_output(self, text: str) -> None:
        output = getattr(self, "mem_output", None)
        if output is None:
            return
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", text)
        output.configure(state="disabled")

    def copy_mem_output(self) -> None:
        text = self.mem_output.get("1.0", "end").strip()
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)

    def save_mem_output(self) -> None:
        text = self.mem_output.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("nanobi", "Run a memory scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt")])
        if path:
            Path(path).write_text(text, encoding="utf-8")

    def scan_mem_all(self) -> None:
        pattern = (self.mem_pattern_var.get().strip()
                   if getattr(self, "mem_pattern_var", None) is not None else "")
        processes = memscan.list_processes()

        def work() -> None:
            sections: list[str] = []
            for item in processes:
                pid = int(item.get("pid") or 0)
                name = str(item.get("name") or "")
                if pid <= 1000 or "python" not in name.lower():
                    continue
                try:
                    matches = memscan.scan_memory(pid, pattern)
                except Exception:  # noqa: BLE001
                    continue
                sections.append(memscan.matches_text(pid, pattern, matches))
            self.queue.put(("mem_all_result", "\n\n".join(sections)))

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ nmap installer
    def _refresh_zenmap(self) -> None:
        """Re-detect Zenmap and enable the launch button after installation."""
        self.zenmap_path = find_zenmap(self.cfg)
        if self.zenmap_path:
            self.cfg["zenmap_path"] = self.zenmap_path
            save_config(self.cfg)
        if hasattr(self, "zenmap_status_var"):
            self.zenmap_status_var.set("Zenmap: " + zenmap_label(self.zenmap_path))
        if hasattr(self, "zenmap_open_btn"):
            self.zenmap_open_btn.configure(state="normal" if self.zenmap_path else "disabled")
        self._update_badges()

    def install_zenmap(self) -> None:
        if find_zenmap(self.cfg):
            self._refresh_zenmap()
            messagebox.showinfo(
                "nanobi", f"Zenmap is already installed:\n\n{self.zenmap_path}")
            return
        self.zenmap_pending = True
        messagebox.showinfo(
            "nanobi",
            "Zenmap is included in the official Nmap installer from nmap.org.\n\n"
            "nanobi will download and run it. Approve the Windows administrator "
            "prompt, then nanobi will detect Zenmap and enable the Open button.")
        self.install_nmap()

    def open_zenmap(self) -> None:
        if not self.zenmap_path:
            self._refresh_zenmap()
        if not self.zenmap_path:
            messagebox.showinfo("nanobi", "Zenmap is not installed yet.")
            return
        try:
            subprocess.Popen([self.zenmap_path])
            self.status_var.set("Zenmap started")
            self._log("Zenmap started from " + self.zenmap_path)
        except OSError as exc:
            messagebox.showerror("nanobi", f"Could not start Zenmap: {exc}")

    def install_nmap(self) -> None:
        if self.installing:
            return
        portable = bundled_portable_nmap()
        ready = (f"Nmap is already ready inside nanobi (portable "
                 f"{portable.parent.name}) - you only need this for the optional "
                 f"Npcap-based raw/UDP scans.\n\n" if portable else "")
        offline = bundled_nmap_installer()
        detail = (
            f"nanobi will use the bundled offline installer ({offline.name}, "
            f"{offline.stat().st_size / 1_048_576:.0f} MB) if the download fails.\n\n"
            if offline.is_file() else
            "No bundled offline installer was found; the download must succeed.\n\n"
        )
        if not messagebox.askyesno(
            "Install full Nmap (optional)",
            ready
            + "nanobi will get the official Nmap installer from nmap.org.\n\n"
            + detail
            + "Windows will show an administrator permission prompt - please approve it.\n\n"
            "Continue?",
        ):
            return
        self.installing = True
        self.install_cancel = threading.Event()
        win = tk.Toplevel(self)
        win.title("nanobi - Installing Nmap")
        win.transient(self)
        win.resizable(False, False)
        win.configure(bg=BG)
        self.install_win = win
        status_var = tk.StringVar(value="Contacting nmap.org ...")
        ttk.Label(win, textvariable=status_var, width=58).grid(
            row=0, column=0, columnspan=2, padx=18, pady=(18, 10))
        pb = ttk.Progressbar(win, mode="indeterminate", length=420)
        pb.grid(row=1, column=0, columnspan=2, padx=18)
        self.install_status_var = status_var
        self.install_pb = pb
        self.install_cancel_btn = ttk.Button(
            win, text="Cancel download", command=lambda: self.install_cancel.set())
        self.install_cancel_btn.grid(row=2, column=0, columnspan=2, pady=18)
        try:
            self.install_hwnd = int(self.winfo_toplevel().frame(), 16)
        except (AttributeError, ValueError, tk.TclError):
            self.install_hwnd = 0
        pb.start(12)
        threading.Thread(target=self._install_worker, daemon=True).start()

    def _prepare_installer(self) -> Path:
        """Download the official installer, or use the bundled offline copy."""
        dest = Path()
        try:
            url = latest_installer_url()
            name = url.rsplit("/", 1)[-1]
            dest = Path(tempfile.gettempdir()) / name
            self.queue.put(("install_status", f"Downloading {name} from nmap.org ..."))
            request = urllib.request.Request(url, headers={"User-Agent": "nanobi/1.0"})
            with urllib.request.urlopen(request, timeout=30) as response, open(dest, "wb") as out:
                total = int(response.headers.get("Content-Length") or 0)
                done = 0
                while True:
                    if self.install_cancel.is_set():
                        raise RuntimeError("Download cancelled")
                    chunk = response.read(262_144)
                    if not chunk:
                        break
                    out.write(chunk)
                    done += len(chunk)
                    self.queue.put(("install_progress", done / total if total else 0.0))
            with open(dest, "rb") as check:
                if check.read(2) != b"MZ" or dest.stat().st_size < 5_000_000:
                    raise RuntimeError("The downloaded file is not a valid Windows installer")
            return dest
        except Exception as exc:  # noqa: BLE001 - fall back to the shipped installer
            dest.unlink(missing_ok=True)
            bundled = bundled_nmap_installer()
            if not bundled.is_file():
                raise RuntimeError(
                    f"Download failed ({exc}) and no bundled installer was found. "
                    "Place nmap-*-setup.exe in the app's vendor\\nmap folder and retry."
                ) from exc
            self.queue.put(("install_status",
                            f"Download failed - using bundled {bundled.name}"))
            self.queue.put(("install_mode", None))
            return bundled

    def _run_installer(self, installer: Path) -> None:
        """Launch with UAC elevation and wait for the actual installer process."""
        self.queue.put(("install_status",
                        "Installing - APPROVE the Windows security prompt now ..."))
        self.queue.put(("install_mode", None))
        if is_admin():
            subprocess.run(
                [str(installer), "/S"], check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return

        # Use the owner window captured on the GUI thread so UAC appears in front.
        result = ctypes.windll.shell32.ShellExecuteW(
            getattr(self, "install_hwnd", 0), "runas", str(installer),
            "/S", str(installer.parent), 1)
        if int(result) <= 32:
            raise RuntimeError(f"Windows refused to start the installer (code {result})")

        name = installer.name.lower()

        def running() -> bool:
            listing = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {installer.name}", "/NH"],
                capture_output=True, text=True, timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.lower()
            return name in listing

        started = False
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if running():
                started = True
                break
            time.sleep(0.7)
        if not started:
            raise RuntimeError(
                "The Windows permission prompt was cancelled, or the installer did "
                "not start. Press Install again and approve the prompt.")

        deadline = time.monotonic() + 480
        while time.monotonic() < deadline:
            if not running():
                return
            time.sleep(1.5)

    def _install_worker(self) -> None:
        try:
            installer = self._prepare_installer()
            self._run_installer(installer)
            self.queue.put(("install_status", "Checking Nmap installation ..."))
            deadline = time.monotonic() + 180
            found = ""
            while time.monotonic() < deadline:
                found = find_nmap({})
                if found:
                    break
                time.sleep(1.5)
            if not found:
                raise RuntimeError(
                    "Installer finished but nmap.exe was not found. Restart nanobi "
                    "or set the path in File > Settings.")
            self.nmap_path = found
            self.cfg["nmap_path"] = found
            save_config(self.cfg)
            self.queue.put(("install_done", found, ""))
        except Exception as exc:  # noqa: BLE001
            self.queue.put(("install_done", "", str(exc)))

    # ------------------------------------------------------------------ scanning
    def start_scan(self) -> None:
        if self.proc and self.proc.poll() is None:
            return
        target = self.target.get().strip()
        if not target:
            messagebox.showwarning("nanobi", "Enter a target host, IP or network.")
            return
        if not self.nmap_path or not Path(self.nmap_path).is_file():
            if messagebox.askyesno(
                "Nmap not found",
                "nanobi could not find nmap.exe (the bundled portable copy is "
                "missing).\n\nYES - install the full Nmap; NO - set the path manually.",
            ):
                self.install_nmap()
            else:
                self.open_settings()
            return
        self.clear_results()
        self.current_target = target
        flags, _ = PROFILES.get(self.profile_box.get(), ("", ""))
        extra_text = ""
        if getattr(self, "custom_flags", None) is not None:
            extra_text = self.custom_flags.get().strip()
        try:
            extra_flags = shlex.split(extra_text) if extra_text else []
        except ValueError as exc:
            messagebox.showerror("nanobi", f"Bad custom Nmap flags: {exc}")
            return
        args = [self.nmap_path, *shlex.split(flags), *extra_flags]
        self.xml_path = Path(tempfile.gettempdir()) / f"nanobi_{os.getpid()}.xml"
        try:
            self.xml_path.unlink(missing_ok=True)
        except OSError:
            pass
        args += ["-oX", str(self.xml_path), target]
        self.stop_event.clear()
        self.proc = None
        self.scan_start = time.monotonic()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_var.set(f"Scanning {target} ...")
        self.progress.start(12)
        self._log(f"Nmap scan started: {target} ({self.profile_box.get()})")
        threading.Thread(target=self._worker, args=(args,), daemon=True).start()

    def _worker(self, args: list[str]) -> None:
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", bufsize=1, creationflags=flags)
            self.proc = proc
            self.queue.put(("info", f"$ {' '.join(args)}\n"))
            assert proc.stdout is not None
            for line in proc.stdout:
                if self.stop_event.is_set():
                    break
                self.queue.put(("line", line.rstrip("\r\n")))
            proc.wait()
            if self.stop_event.is_set():
                self.queue.put(("done", None, None, -1, True))
            else:
                hosts, ports = self._parse_xml()
                self.queue.put(("done", hosts, ports, proc.returncode, False))
        except Exception as exc:  # noqa: BLE001
            self.queue.put(("error", str(exc)))

    def _parse_xml(self) -> tuple[list[tuple], list[tuple]]:
        hosts: list[tuple] = []
        ports: list[tuple] = []
        path = getattr(self, "xml_path", None)
        if not path or not Path(path).is_file():
            return hosts, ports
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            return hosts, ports
        for host in root.findall("host"):
            address = host.find("address[@addrtype='ipv4']")
            if address is None:
                address = host.find("address")
            ip = address.get("addr", "") if address is not None else ""
            status_el = host.find("status")
            state = status_el.get("state", "") if status_el is not None else ""
            names = host.findall("hostnames/hostname")
            name = names[0].get("name", "") if names else ""
            osmatch = host.find("os/osmatch")
            os_name = osmatch.get("name", "") if osmatch is not None else ""
            hosts.append((ip, name, state, os_name))
            for port in host.findall("ports/port"):
                pid, proto = port.get("portid", ""), port.get("protocol", "")
                state_el = port.find("state")
                pstate = state_el.get("state", "") if state_el is not None else ""
                service = port.find("service")
                svc = service.get("name", "") if service is not None else ""
                parts = [service.get(k, "") for k in ("product", "version", "extrainfo")] if service is not None else []
                ports.append((ip, pid, proto, pstate, svc, " ".join(x for x in parts if x)))
        return hosts, ports

    def stop_scan(self) -> None:
        if not self.proc or self.proc.poll() is not None:
            return
        self.stop_event.set()
        self.status_var.set("Stopping scan ...")
        try:
            self.proc.terminate()
        except OSError:
            pass

    def clear_results(self) -> None:
        for tree in (self.hosts, self.ports):
            for item in tree.get_children():
                tree.delete(item)
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self.last_output = ""
        self.clock_var.set("00:00")

    def _append_output(self, text: str, is_error: bool = False) -> None:
        self.output.configure(state="normal")
        tag = "err" if is_error or re.search(r"(?i)^(#|warning|error)", text) else None
        self.output.insert("end", text + "\n", tag)
        self.output.see("end")
        self.output.configure(state="disabled")
        self.last_output += text + "\n"

    # --------------------------------------------------------------- event pump
    def _tick_queue(self) -> None:
        try:
            while True:
                item = self.queue.get_nowait()
                kind = item[0]
                if kind in ("line", "info"):
                    self._append_output(item[1])
                    self._console_log("[nmap] " + str(item[1]))
                elif kind == "error":
                    self._append_output("Error: " + item[1], True)
                    self._finish_scan("Failed")
                elif kind == "install_status":
                    self.install_status_var.set(item[1])
                elif kind == "install_progress":
                    self.install_pb.configure(mode="determinate", value=item[1] * 100)
                elif kind == "install_mode":
                    self.install_cancel_btn.configure(state="disabled")
                    self.install_pb.configure(mode="indeterminate")
                    self.install_pb.start(12)
                elif kind == "install_done":
                    self._finish_install(item[1], item[2])
                elif kind == "adb_result":
                    self._handle_adb_result(item[1])
                elif kind == "apk_result":
                    self._handle_apk_result(item[1])
                elif kind == "console_result":
                    self._handle_console_result(item[1])
                elif kind == "bt_result":
                    self._handle_bt_result(item[1])
                elif kind == "bt_ping_result":
                    self._handle_bt_ping_result(item[1])
                elif kind == "bt_scan_progress":
                    self._handle_bt_scan_progress(item[1])
                elif kind == "bt_scan_result":
                    self._handle_bt_scan_result(item[1])
                elif kind == "bt_arp_result":
                    self._handle_bt_arp_result(item[1])
                elif kind == "bt_mac_result":
                    self._handle_bt_mac_result(item[1])
                elif kind == "bt_mac_lookup":
                    self._handle_bt_mac_lookup(item[1])
                elif kind == "privacy_result":
                    self._handle_privacy_result(item[1])
                elif kind == "phone_result":
                    self._handle_phone_result(item[1])
                elif kind == "phone_batch_result":
                    self.osint_busy = False
                    self.phone_run_btn.configure(state="normal")
                    self.progress.stop()
                    self.phone_mode = True
                    reports = item[1]
                    text = "\n\n".join(phoneintel.as_text(r) for r in reports)
                    self.phone_report = reports[0] if reports else {}
                    self.osint_text.configure(state="normal")
                    self.osint_text.delete("1.0", "end")
                    self.osint_text.insert("1.0", text)
                    self.osint_text.configure(state="disabled")
                    self.status_var.set(f"Phone batch finished: {len(reports)} numbers")
                    self._console_log("[PHONE BATCH]\n" + text)
                elif kind == "phone_error":
                    self.osint_busy = False
                    self.phone_run_btn.configure(state="normal")
                    self.progress.stop()
                    self.status_var.set("Phone analysis failed: " + str(item[1])[:100])
                elif kind == "tm_account":
                    self.tm_busy = False
                    self.progress.stop()
                    data = item[1]
                    self.tm_sid = str(data.get("sid") or "")
                    address = str(data.get("address") or "")
                    self.tm_address_var.set(address)
                    self.tm_loaded_once = True
                    self._tm_persist()
                    self._tm_status("Address ready: " + (address or "(none)"))
                    self._console_log("[TEMP MAIL] new address " + address)
                    self._tm_update_buttons()
                    self.refresh_temp_mail(auto=True)
                elif kind == "tm_alias":
                    self.tm_busy = False
                    data = item[1]
                    address = str(data.get("address") or "")
                    if address:
                        self.tm_address_var.set(address)
                    self._tm_persist()
                    self._tm_status("Address updated: " + (address or "(none)"))
                    self._console_log("[TEMP MAIL] renamed address to " + address)
                    self._tm_update_buttons()
                    self.refresh_temp_mail(auto=True)
                elif kind == "tm_inbox":
                    self.tm_busy = False
                    self.progress.stop()
                    self._tm_render_inbox(item[1])
                    self._tm_schedule_auto()
                elif kind == "tm_message":
                    self.tm_busy = False
                    self._tm_show_message(item[1])
                    self._tm_schedule_auto()
                elif kind == "tm_deleted":
                    self.tm_busy = False
                    self.tm_message = {}
                    self.tm_message_text.configure(state="normal")
                    self.tm_message_text.delete("1.0", "end")
                    self.tm_message_text.insert(
                        "1.0", "Select a message to read it here.")
                    self.tm_message_text.configure(state="disabled")
                    self._tm_status("Message deleted.")
                    self._console_log("[TEMP MAIL] message deleted")
                    self._tm_update_buttons()
                    self.refresh_temp_mail(auto=True)
                elif kind == "tm_forgotten":
                    self.tm_busy = False
                    self._tm_clear_mailbox()
                    self._tm_status(
                        "Mailbox deleted. Press New address for a fresh inbox.")
                    self._console_log("[TEMP MAIL] mailbox deleted")
                elif kind == "tm_error":
                    self.tm_busy = False
                    self.progress.stop()
                    message = str(item[1])[:300]
                    action = item[2] if len(item) > 2 else ""
                    hint = ""
                    lowered = message.lower()
                    if ("sid" in lowered or "session" in lowered
                            or "token" in lowered):
                        hint = " Press New address to start a fresh inbox."
                    self._tm_status("Temp mail error: " + message + hint)
                    self._console_log("[TEMP MAIL] error: " + message, "err")
                    if action in ("new", "alias", "delete"):
                        messagebox.showinfo("nanobi - temp mail",
                                            message + hint)
                    self._tm_update_buttons()
                    self._tm_schedule_auto()
                elif kind == "osint_result":
                    self.phone_mode = False
                    self._handle_osint_result(item[1])
                elif kind == "social_checked":
                    self._handle_social_checked(item[1])
                elif kind == "osint_error":
                    self.osint_busy = False
                    self.osint_run_btn.configure(state="normal")
                    if getattr(self, "email_run_btn", None) is not None:
                        self.email_run_btn.configure(state="normal")
                    self.progress.stop()
                    self.status_var.set("OSINT check failed: " + str(item[1])[:100])
                elif kind == "ip_speed_result":
                    result = item[1]
                    down = result.get("download_mbps", "")
                    up = result.get("upload_mbps", "")
                    text = f"down {down} Mbps | up {up} Mbps" if down or up else "unavailable"
                    if result.get("error"):
                        text += f" ({result['error'][:80]})"
                    self.speed_var.set(text)
                    self.ip_report.update(result)
                    self.status_var.set("Network speed test finished")
                elif kind == "ip_speed_error":
                    self.speed_var.set("test failed: " + str(item[1])[:100])
                elif kind == "ip_result":
                    self._handle_ip_result(item[1])
                elif kind == "ip_error":
                    self.ip_busy = False
                    self.progress.stop()
                    self.vpn_status_var.set("UNKNOWN - lookup failed")
                    self.vpn_status_label.configure(foreground="#FF4D4D")
                    self.ip_detail_var.set(str(item[1])[:200])
                elif kind == "link_event":
                    self._save_event(item[1])
                    self._refresh_event_tree()
                    self._log(f"Link visit from {item[1].get('ip')} "
                              f"({item[1].get('device')} / {item[1].get('os')})")
                elif kind == "link_log":
                    self._log(str(item[1])[:160])
                elif kind == "update_result":
                    self._handle_update_result(item[1], item[2], item[3])
                elif kind == "update_error":
                    self.update_busy = False
                    self.update_summary = "check failed"
                    self._refresh_cards()
                    self._log("Update check failed: " + str(item[1])[:120])
                elif kind == "mem_processes":
                    lines = [line for line in str(item[1]).splitlines() if line.strip()]
                    box = getattr(self, "mem_process_box", None)
                    if box is not None:
                        box.configure(values=lines)
                        box.current(0)
                    self.status_var.set(f"Memory tool: {len(lines)} process(es) listed")
                elif kind == "mem_result":
                    self._write_mem_output(str(item[1]))
                    self.mem_scan_btn.configure(state="normal")
                    self.status_var.set("Memory scan finished")
                elif kind == "mem_all_result":
                    self._write_mem_output(str(item[1]))
                    self.mem_scan_btn.configure(state="normal")
                    self.status_var.set("Memory scan finished (all processes)")
                elif kind == "mem_error":
                    self._write_mem_output("Error: " + str(item[1]))
                    self.mem_scan_btn.configure(state="normal")
                    self.status_var.set("Memory scan failed")
                elif kind in ("devil_first_result", "devil_next_result"):
                    result = item[1] or {}
                    matches = list(result.get("matches") or [])
                    self.devil_results = matches
                    results_tree = getattr(self, "devil_results_tree", None)
                    if results_tree is not None:
                        results_tree.delete("all")
                        for match in matches[:500]:
                            results_tree.insert("", "end", values=(
                                "0x" + format(int(match.get("base") or 0), "X"),
                                "+0x" + format(int(match.get("offset") or 0), "X"),
                                "0x" + format(int(match.get("address") or 0), "X")))
                    self.mem_scan_btn.configure(state="normal")
                    self.status_var.set("Memory scan finished - " + str(len(matches)) + " match(s)")

                elif kind == "wifi_status":
                    self._handle_wifi_status(item[1])
                elif kind == "wifi_result":
                    self.wifi_busy = False
                    self.wifi_scan_btn.configure(
                        state="normal" if self.wifi_connected else "disabled")
                    result = item[1]
                    if "error" in result:
                        self.wifi_count.set("0 networks")
                        self.status_var.set("Wi-Fi scan unavailable")
                        self._render_wifi_header()
                        self.wifi_raw.insert("1.0", result["error"] + "\n")
                        self._log("Wi-Fi scan: " + result["error"][:120])
                    else:
                        self._render_wifi_rows(result["networks"])
                        self.wifi_count.set(f"{result['count']} networks")
                        self.status_var.set(f"Wi-Fi scan complete: {result['count']} networks")
                        self._log(self.status_var.get())
                    self.wifi_raw.insert("1.0", result.get("raw", ""))
                elif kind == "done":
                    _hosts, _ports, code, stopped = item[1:]
                    for row in _hosts or []:
                        self.hosts.insert("", "end", values=row)
                    for row in _ports or []:
                        self.ports.insert("", "end", values=row)
                    if stopped:
                        self._append_output("\n[scan stopped]")
                        self._finish_scan("Stopped")
                    else:
                        self._append_output(f"\n[complete - exit code {code}]")
                        self._finish_scan(f"Complete - {len(_ports or [])} port(s) found")
                    self._log(self.status_var.get())
        except queue.Empty:
            pass
        self.after(90, self._tick_queue)

    def _finish_scan(self, message: str) -> None:
        self.progress.stop()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_var.set(message)

    def _finish_install(self, path: str, error: str) -> None:
        self.install_pb.stop()
        if self.install_win is not None and self.install_win.winfo_exists():
            self.install_win.destroy()
        self.install_win = None
        self.installing = False
        self._refresh_zenmap()
        if self.zenmap_pending:
            self.zenmap_pending = False
            self._refresh_zenmap()
            found = self.zenmap_path
            self.status_var.set("Zenmap: " + (found or "not found after install"))
            messagebox.showinfo(
                "nanobi", "Zenmap install finished.\n\n" +
                (f"Zenmap is ready at:\n{found}\nUse Open Zenmap to launch it."
                 if found else
                 "Zenmap was not found automatically. Check C:\\Program Files\\Nmap "
                 "and set the path in File > Settings."))
        if path:
            self.status_var.set("Nmap installed: " + path)
            messagebox.showinfo("nanobi", f"Nmap installed successfully.\n\n{path}")
        elif error == "Download cancelled":
            self.status_var.set("Nmap installation cancelled")
        else:
            self.status_var.set("Nmap installation failed")
            hint = ("\n\nIf Windows showed an administrator prompt, approve it and "
                    "press Install again." if ("prompt" in error.lower()
                                               or "cancel" in error.lower()) else "")
            messagebox.showerror(
                "nanobi", "Could not install Nmap automatically.\n\n" + error + hint +
                "\n\nDownload from https://nmap.org/download.html and use File > Settings.")

    def _tick_clock(self) -> None:
        if self.proc and self.proc.poll() is None:
            elapsed = int(time.monotonic() - self.scan_start)
            self.clock_var.set(f"{elapsed // 60:02d}:{elapsed % 60:02d}")
        self.after(500, self._tick_clock)

    # ------------------------------------------------------------- dialogs etc
    # ------------------------------------------------------------------ updates
    def check_updates(self, startup: bool = False) -> None:
        if getattr(self, "update_busy", False):
            return
        self.update_busy = True
        if not startup:
            self.update_summary = "checking..."
            self._refresh_cards()
            self.status_var.set("Checking for updates online ...")

        def work() -> None:
            try:
                engine = updates.check_engine(self.nmap_path)
                manifest = updates.check_manifest(self.cfg.get("update_url", ""))
                self.queue.put(("update_result", engine, manifest, startup))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("update_error", str(exc)))

        threading.Thread(target=work, daemon=True).start()

    def _handle_update_result(self, engine: dict, manifest: dict, startup: bool) -> None:
        self.update_busy = False
        self.update_info = engine
        self.update_summary = updates.summary(engine, manifest)
        self._refresh_cards()
        self.status_var.set("Update check: " + self.update_summary)
        self._log(
            f"Update check: Nmap {engine['current']} installed, "
            f"{engine['latest']} latest, Zenmap {engine['zenmap']}"
        )

        if startup:
            today = time.strftime("%Y-%m-%d")
            if engine["newer"] and self.cfg.get("last_update_prompt") != today:
                self.cfg["last_update_prompt"] = today
                save_config(self.cfg)
                if messagebox.askyesno(
                    "nanobi updates",
                    f"The bundled Nmap is ready to use ({engine['current']}). "
                    f"{engine['latest']} is available online.\n\n"
                    "Scanning works now - installing the full newer version is optional "
                    "and needs administrator approval. Download and install it now?",
                ):
                    self.install_nmap()
            elif manifest.get("newer") and manifest.get("download"):
                if messagebox.askyesno(
                    "nanobi updates",
                    f"nanobi {manifest['version']} is available.\n\n{manifest.get('notes', '')}\n\n"
                    "Open the download page?",
                ):
                    webbrowser.open(manifest["download"])
            return

        lines = [
            f"Nmap installed : {engine['current']}",
            f"Nmap latest    : {engine['latest']}",
            f"Zenmap         : {engine['zenmap']}",
            f"Installer      : {engine['installer'] or 'unknown'}",
        ]
        if manifest.get("enabled"):
            lines += [
                f"nanobi manifest: {manifest.get('version', 'unknown')}",
                f"nanobi status  : {manifest.get('notes') or ('newer' if manifest.get('newer') else 'up to date')}",
            ]
        if engine.get("error"):
            lines.append("Note: " + engine["error"])
        messagebox.showinfo("nanobi - update check", "\n".join(lines))

    def _nmap_missing_prompt(self) -> None:
        answer = messagebox.askyesnocancel(
            "Welcome to nanobi-scan",
            "The bundled portable Nmap was not found. Reinstall nanobi to restore "
            "it, or point nanobi at an existing nmap.exe.\n\n"
            "YES - download and install the full Nmap (optional).\n"
            "NO - choose an existing nmap.exe.\nCANCEL - set it up later.")
        if answer is True:
            self.install_nmap()
        elif answer is False:
            self.open_settings()
        else:
            self.status_var.set("Nmap not installed - use Help > Install Nmap")

    def open_settings(self) -> None:
        dialog = tk.Toplevel(self)
        dialog.title("nanobi - Settings")
        dialog.transient(self)
        dialog.configure(bg=BG)
        dialog.grab_set()

        def section(title: str) -> ttk.Frame:
            frame = ttk.Frame(dialog, style="Panel.TFrame")
            frame.pack(fill="x", padx=14, pady=(12, 0))
            ttk.Label(frame, text=title, style="Header.TLabel").pack(
                anchor="w", padx=12, pady=(10, 4))
            return frame

        # ---------------------------------------------------------- Nmap engine
        engine = section("NMAP ENGINE")
        path_row = ttk.Frame(engine, style="Panel.TFrame")
        path_row.pack(fill="x", padx=12, pady=4)
        ttk.Label(path_row, text="nmap.exe").pack(side="left")
        path_var = tk.StringVar(value=self.nmap_path)
        entry = ttk.Entry(path_row, textvariable=path_var, width=50)
        entry.pack(side="left", padx=8, fill="x", expand=True)

        def browse() -> None:
            chosen = filedialog.askopenfilename(
                parent=dialog, title="Select nmap.exe",
                filetypes=[("Nmap executable", "nmap.exe"), ("All files", "*.*")])
            if chosen:
                path_var.set(chosen)

        ttk.Button(path_row, text="Browse...", command=browse).pack(side="right")
        tip = ("Tip: portable Nmap in vendor\\nmap-portable is used automatically."
               if bundled_portable_nmap() else
               "Tip: C:\\Program Files\\Nmap\\nmap.exe")
        ttk.Label(engine, text=tip, style="Panel.Muted.TLabel").pack(
            anchor="w", padx=12, pady=(0, 8))
        update_var = tk.BooleanVar(value=bool(self.cfg.get("check_updates", True)))
        ttk.Checkbutton(engine, text="Check Nmap / Zenmap updates on startup",
                        variable=update_var).pack(anchor="w", padx=12, pady=4)
        manifest_row = ttk.Frame(engine, style="Panel.TFrame")
        manifest_row.pack(fill="x", padx=12, pady=(4, 10))
        ttk.Label(manifest_row, text="Update manifest URL").pack(side="left")
        manifest_var = tk.StringVar(value=self.cfg.get("update_url", ""))
        ttk.Entry(manifest_row, textvariable=manifest_var, width=48).pack(
            side="left", padx=8, fill="x", expand=True)

        # ------------------------------------------------------- OSINT API keys
        keys = section("OSINT API KEYS (OPTIONAL)")
        key_row = ttk.Frame(keys, style="Panel.TFrame")
        key_row.pack(fill="x", padx=12, pady=4)
        ttk.Label(key_row, text="Neutrino ID").pack(side="left")
        neutrino_id_var = tk.StringVar(value=self.cfg.get("neutrino_id", ""))
        ttk.Entry(key_row, textvariable=neutrino_id_var, width=22).pack(side="left", padx=(6, 14))
        ttk.Label(key_row, text="API key").pack(side="left")
        neutrino_key_var = tk.StringVar(value=self.cfg.get("neutrino_key", ""))
        ttk.Entry(key_row, textvariable=neutrino_key_var, width=28,
                  show="*").pack(side="left", padx=6)
        ttk.Label(keys, text="Enables carrier / line-type checks in OSINT > Phone number. "
                             "Get credentials at neutrinoapi.com.",
                  style="Panel.Muted.TLabel", wraplength=580,
                  justify="left").pack(anchor="w", padx=12, pady=(0, 8))

        # ------------------------------------------------------------ appearance
        look = section("APPEARANCE / COLOURS")
        theme_row = ttk.Frame(look, style="Panel.TFrame")
        theme_row.pack(fill="x", padx=12, pady=4)
        ttk.Label(theme_row, text="Theme").pack(side="left")
        theme_var = tk.StringVar(value=ACTIVE_THEME)
        ttk.Combobox(theme_row, textvariable=theme_var, state="readonly",
                     values=list(THEMES), width=18).pack(side="left", padx=8)
        accent_var = tk.StringVar(value=self.cfg.get("accent", ""))
        ttk.Entry(theme_row, textvariable=accent_var, width=12).pack(side="left")

        def pick_accent() -> None:
            chosen = colorchooser.askcolor(
                color=accent_var.get() or CYAN, parent=dialog,
                title="Choose accent colour")
            if chosen and chosen[1]:
                accent_var.set(chosen[1])

        ttk.Button(theme_row, text="Pick accent...", command=pick_accent).pack(
            side="left", padx=6)
        font_row = ttk.Frame(look, style="Panel.TFrame")
        font_row.pack(fill="x", padx=12, pady=(4, 10))
        ttk.Label(font_row, text="UI font size").pack(side="left")
        font_var = tk.StringVar(value=str(FONT_SIZE))
        tk.Spinbox(font_row, from_=8, to=18, width=6, textvariable=font_var,
                   bg=BG_3, fg=FG, relief="flat").pack(side="left", padx=8)
        ttk.Label(look, text="Clear the accent box to use the theme colour. "
                            "Midnight is the original strict black/white look.",
                  style="Panel.Muted.TLabel", wraplength=580,
                  justify="left").pack(anchor="w", padx=12, pady=(0, 8))

        # ---------------------------------------------------------- window size
        window = section("WINDOW")
        size_row = ttk.Frame(window, style="Panel.TFrame")
        size_row.pack(fill="x", padx=12, pady=4)
        match = re.match(r"(\d+)x(\d+)", self.geometry())
        current_w, current_h = ((int(match.group(1)), int(match.group(2)))
                                if match else (1280, 840))
        width_var = tk.StringVar(value=str(current_w))
        height_var = tk.StringVar(value=str(current_h))
        ttk.Label(size_row, text="Width").pack(side="left")
        tk.Spinbox(size_row, from_=900, to=3840, width=7, textvariable=width_var,
                   bg=BG_3, fg=FG, relief="flat").pack(side="left", padx=(6, 14))
        ttk.Label(size_row, text="Height").pack(side="left")
        tk.Spinbox(size_row, from_=600, to=2160, width=7, textvariable=height_var,
                   bg=BG_3, fg=FG, relief="flat").pack(side="left", padx=6)
        max_var = tk.BooleanVar(value=bool(self.cfg.get("start_maximized", False)))
        ttk.Checkbutton(window, text="Start maximized",
                        variable=max_var).pack(anchor="w", padx=12, pady=4)

        def apply(close: bool = True) -> None:
            global FONT_SIZE
            value = path_var.get().strip().strip('"')
            if value and not Path(value).is_file():
                messagebox.showerror("nanobi", "That file does not exist.", parent=dialog)
                return
            accent = accent_var.get().strip()
            if accent and not re.fullmatch(r"#[0-9A-Fa-f]{6}", accent):
                messagebox.showerror(
                    "nanobi", "Accent must be a hex colour such as #FF8800.",
                    parent=dialog)
                return
            try:
                font_size = max(8, min(18, int(font_var.get())))
                width = max(900, min(3840, int(width_var.get())))
                height = max(600, min(2160, int(height_var.get())))
            except ValueError:
                messagebox.showerror("nanobi", "Size and font must be numbers.",
                                     parent=dialog)
                return
            FONT_SIZE = font_size
            self.nmap_path = value
            self.cfg.update({
                "nmap_path": value,
                "check_updates": bool(update_var.get()),
                "update_url": manifest_var.get().strip(),
                "theme": theme_var.get(),
                "accent": accent,
                "font_size": font_size,
                "neutrino_id": neutrino_id_var.get().strip(),
                "neutrino_key": neutrino_key_var.get().strip(),
                "start_maximized": bool(max_var.get()),
                "geometry": f"{width}x{height}",
            })
            self._apply_theme_runtime(theme_var.get(), accent)
            self.geometry(self.cfg["geometry"])
            if self.cfg["start_maximized"]:
                self.state("zoomed")
            save_config(self.cfg)
            self._update_badges()
            self.status_var.set("Settings saved")
            if close:
                dialog.destroy()

        def reset_defaults() -> None:
            theme_var.set("Midnight")
            accent_var.set("")
            font_var.set("10")
            width_var.set("1280")
            height_var.set("840")
            max_var.set(False)

        def install_and_close() -> None:
            dialog.destroy()
            self.install_nmap()

        actions = ttk.Frame(dialog, style="Panel.TFrame")
        actions.pack(fill="x", padx=14, pady=(14, 16))
        ttk.Button(actions, text="Install full Nmap (optional)...",
                   command=install_and_close).pack(side="left", padx=(12, 6))
        ttk.Button(actions, text="Reset defaults", command=reset_defaults).pack(
            side="left", padx=6)
        ttk.Button(actions, text="Apply size", command=lambda: apply(False)).pack(
            side="left", padx=6)
        ttk.Button(actions, text="Save", style="Accent.TButton",
                   command=lambda: apply(True)).pack(side="right", padx=6)
        ttk.Button(actions, text="Cancel", command=dialog.destroy).pack(
            side="right", padx=6)
        entry.focus_set()

    def save_output(self) -> None:
        if not self.last_output:
            messagebox.showinfo("nanobi", "No output to save yet.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile=f"nanobi_{self.current_target or 'scan'}.txt".replace("/", "_"))
        if path:
            Path(path).write_text(self.last_output, encoding="utf-8")

    def _show_selected_tool_help(self) -> None:
        selected = self.tools_tree.selection()
        if not selected:
            messagebox.showinfo("nanobi", "Select a tool in the list first.")
            return
        name = str(self.tools_tree.item(selected[0], "values")[0])
        description = toolbox.TOOLS.get(name, ("", "", "No details available."))[2]
        messagebox.showinfo("nanobi - tool details", f"{name}\n\n{description}")

    def _help_button(self, parent, key: str) -> ttk.Button:
        return ttk.Button(parent, text="?", width=2,
                          command=lambda: self.show_tab_help(key))

    def show_tab_help(self, key: str | None = None) -> None:
        if key is None:
            current = self.nb.tab(self.nb.select(), "text")
            key = str(current)
        text = HELP_TEXTS.get(key, "No help is available for this tool.")
        messagebox.showinfo("nanobi - help: " + str(key), text)

    def show_about(self) -> None:
        messagebox.showinfo(
            "About nanobi-scan",
            "nanobi-scan - Multi-Tool Security Workspace\n\n"
            "Includes Nmap scanning, consent-based link intelligence, a network "
            "reconnaissance toolbox, hash ID guidance and passive Wi-Fi recon.\n\n"
            "A portable Nmap is bundled and ready to use - no install, no admin "
            "rights and no Windows permission prompt. Raw/UDP probes and Npcap "
            "scan types need the optional full Npcap install from nmap.org.\n\n"
            "Hashcat is not bundled or executed; only identification and command "
            "templates are provided.\n\n"
            "Use only on systems you are authorised to test.")

    def on_close(self) -> None:
        """Close cleanly; one failing cleanup step must never trap the window."""
        try:
            self.cfg["geometry"] = self.geometry()
            save_config(self.cfg)
        except Exception:  # noqa: BLE001 - closing must always continue
            pass
        for stopper in (self.stop_camera_test, self.stop_link_server):
            try:
                stopper()
            except Exception:  # noqa: BLE001
                pass
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
        except Exception:  # noqa: BLE001
            pass
        try:
            for script in self.tk.call("after", "info"):
                self.tk.call("after", "cancel", script)
        except tk.TclError:
            pass
        try:
            self.destroy()
        except tk.TclError:
            pass


def main() -> None:
    splash_message("Starting nanobi-scan...")
    try:
        app = NanobiApp()
    except Exception:  # noqa: BLE001
        close_splash()
        detail = traceback.format_exc()
        log = writable_dir() / "nanobi_error.log"
        try:
            log.write_text(detail, encoding="utf-8")
        except OSError:
            log = Path("nanobi_error.log")
            try:
                log.write_text(detail, encoding="utf-8")
            except OSError:
                pass
        try:
            tk.Tk().withdraw()
            messagebox.showerror(
                "nanobi - startup error",
                "nanobi could not start. The details were saved to:\n\n"
                f"{log}\n\n{detail[-1200:]}")
        except Exception:  # noqa: BLE001
            pass
        raise
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.after(120, close_splash)
    app.mainloop()


if __name__ == "__main__":
    main()
