"""Real public-IP intelligence and VPN/proxy status for nanobi.

Uses live public services (ip-api.com, ipinfo.io and the Tor Project API) to
report the machine's public IP, geography, ISP/ASN and whether the traffic
appears to come from a VPN, proxy, hosting provider or Tor exit node. Every
lookup is read-only and only runs when the user asks for it.
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from nanobi_linkintel import country_flag, lan_ip

COUNTRY_FILE = Path(__file__).resolve().parent / "assets" / "countries.json"
CODES_FILE = Path(__file__).resolve().parent / "assets" / "country_codes.json"
_COUNTRY_NAMES: dict[str, str] = {}
_COUNTRY_RECORDS: list[dict] = []


def country_name(code: str) -> str:
    """Look up a full country name from the bundled country-flags dataset."""
    global _COUNTRY_NAMES
    if not _COUNTRY_NAMES:
        try:
            _COUNTRY_NAMES = json.loads(COUNTRY_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _COUNTRY_NAMES = {}
    return _COUNTRY_NAMES.get(str(code or "").upper(), "")


def country_records() -> list[dict]:
    """All countries: ISO code, name, ISO numeric code and dialing code."""
    global _COUNTRY_RECORDS
    if not _COUNTRY_RECORDS:
        try:
            records = json.loads(CODES_FILE.read_text(encoding="utf-8"))
            _COUNTRY_RECORDS = records if isinstance(records, list) else []
        except (OSError, ValueError):
            _COUNTRY_RECORDS = []
    return _COUNTRY_RECORDS


def country_details(code: str) -> dict:
    wanted = str(code or "").upper()
    for record in country_records():
        if record.get("code") == wanted:
            return record
    return {}


USER_AGENT = {"User-Agent": "nanobi-scan/1.0 (IP intelligence)"}

IPAPI_FIELDS = (
    "status,message,country,countryCode,region,regionName,city,zip,lat,lon,"
    "timezone,isp,org,as,asname,query,proxy,hosting,mobile"
)

# Known VPN / proxy / datacentre providers in ISP or ASN names.
VPN_KEYWORDS = (
    "vpn", "proxy", "tor exit", "nordvpn", "expressvpn", "mullvad", "protonvpn",
    "surfshark", "cyberghost", "private internet access", "windscribe",
    "hide.me", "tunnelbear", "purevpn", "ipvanish", "ivpn", "strongvpn",
    "safervpn", "hotspot shield", "digitalocean", "linode", "vultr",
    "hetzner", "ovh", "contabo", "leaseweb", "datacamp", "aramiska",
    "amazon aws", "amazon.com", "google cloud", "microsoft azure",
    "oracle cloud", "cloudflare", "hosting", "datacenter", "data center",
    "vps", "colocation", "virtual private server",
)


def _fetch(url: str, timeout: float = 6.0) -> dict:
    """Fetch one JSON endpoint, returning an error dict instead of raising."""
    try:
        request = urllib.request.Request(url, headers=USER_AGENT)
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(200_000).decode("utf-8", "ignore"))
        if not isinstance(data, dict):
            raise ValueError("response is not a JSON object")
        return data
    except Exception as exc:  # noqa: BLE001 - network errors vary by platform
        return {"error": str(exc)[:200]}


def _from_ipapi() -> dict:
    url = "http://ip-api.com/json/?" + urllib.parse.urlencode({"fields": IPAPI_FIELDS})
    return _fetch(url)


def _from_ipwhois() -> dict:
    """Second HTTPS source: no key, no rate limit for normal use."""
    return _fetch("https://ipwho.is/")


def _from_ipinfo() -> dict:
    return _fetch("https://ipinfo.io/json")


def _from_torproject() -> dict:
    return _fetch("https://check.torproject.org/api/ip")


def _canonical(name: str, data: dict) -> dict:
    """Map a provider's JSON to the ip-api field names used by this module."""
    if not isinstance(data, dict) or data.get("error"):
        return {"error": str((data or {}).get("error", "no data"))[:200]}

    if name == "ip-api":
        if data.get("status") != "success":
            return {"error": str(data.get("message") or "lookup failed")[:200]}
        return data

    if name == "ipwho.is":
        if data.get("success") is False:
            return {"error": str(data.get("message") or "lookup failed")[:200]}
        connection = data.get("connection") if isinstance(
            data.get("connection"), dict) else {}
        timezone = data.get("timezone") if isinstance(
            data.get("timezone"), dict) else {}
        asn = connection.get("asn", data.get("asn", ""))
        org = connection.get("org", data.get("org", ""))
        return {
            "status": "success",
            "query": str(data.get("ip", "") or ""),
            "country": str(data.get("country", "") or ""),
            "countryCode": str(data.get("country_code", "") or "").upper(),
            "regionName": str(data.get("region", "") or ""),
            "city": str(data.get("city", "") or ""),
            "zip": str(data.get("postal", "") or ""),
            "lat": data.get("latitude", ""),
            "lon": data.get("longitude", ""),
            "timezone": str(timezone.get("id", data.get("timezone", "")) or ""),
            "isp": str(connection.get("isp", data.get("isp", "")) or ""),
            "org": str(org or ""),
            "as": (f"AS{asn} {org}".strip() if asn else ""),
            "asname": "",
            "proxy": data.get("security", {}).get("proxy", False)
                     if isinstance(data.get("security"), dict) else False,
            "hosting": data.get("security", {}).get("hosting", False)
                       if isinstance(data.get("security"), dict) else False,
        }

    if name == "ipinfo.io":
        if not data.get("ip"):
            return {"error": "lookup failed"}
        code = str(data.get("country", "") or "").upper()
        location = str(data.get("loc", "") or "")
        lat, _, lon = location.partition(",")
        return {
            "status": "success",
            "query": str(data.get("ip", "") or ""),
            "country": country_name(code) or code,
            "countryCode": code,
            "regionName": str(data.get("region", "") or ""),
            "city": str(data.get("city", "") or ""),
            "zip": str(data.get("postal", "") or ""),
            "lat": lat,
            "lon": lon.strip(),
            "timezone": str(data.get("timezone", "") or ""),
            "isp": "",
            "org": str(data.get("org", "") or ""),
            "as": str(data.get("org", "") or ""),
            "asname": "",
        }

    return {"error": "unknown provider"}


def _merge_sources(
        candidates: list[tuple[str, dict]]) -> tuple[dict, list[str]]:
    """Merge successful provider results, first source wins per field."""
    fields = ("query", "country", "countryCode", "regionName", "city", "zip",
              "lat", "lon", "timezone", "isp", "org", "as", "asname",
              "mobile", "proxy", "hosting")
    merged: dict = {}
    used: list[str] = []
    for name, data in candidates:
        if not data or data.get("error") or data.get("status") != "success":
            continue
        used.append(name)
        for key in fields:
            value = data.get(key)
            if key not in merged and value not in (None, ""):
                merged[key] = value
    if used:
        merged["status"] = "success"
    return merged, used


def _detect_vpn(primary: dict, extra: dict, tor: dict) -> tuple[str, str]:
    """Return a short status label and the reasons behind it."""
    reasons: list[str] = []
    vpn = False
    hosting = False

    if primary.get("proxy"):
        vpn = True
        reasons.append("ip-api flags this IP as a proxy or VPN")
    if primary.get("hosting"):
        hosting = True
        reasons.append("ip-api flags this IP as hosting / datacentre")
    if tor.get("IsTor"):
        vpn = True
        reasons.append("Tor Project reports this IP as a Tor exit node")

    privacy = extra.get("privacy") if isinstance(extra.get("privacy"), dict) else {}
    for key, label in (("vpn", "VPN"), ("proxy", "proxy"),
                       ("tor", "Tor"), ("hosting", "hosting")):
        if privacy.get(key):
            reasons.append(f"ipinfo reports {label}")
            if key in ("vpn", "proxy", "tor"):
                vpn = True
            else:
                hosting = True

    provider = " ".join(str(primary.get(k, "") or "") for k in
                        ("isp", "org", "as", "asname"))
    provider += " " + str(extra.get("org", "") or "")
    low = provider.lower()
    for keyword in VPN_KEYWORDS:
        if keyword in low:
            reasons.append(f"provider name contains '{keyword}'")
            if keyword in ("hosting", "datacenter", "data center", "vps",
                           "colocation", "virtual private server"):
                hosting = True
            else:
                vpn = True
            break

    if not primary or primary.get("status") != "success" or primary.get("error"):
        status = "UNKNOWN - lookup failed"
        if not reasons:
            reasons.append("primary IP lookup did not return data")
    elif tor.get("IsTor"):
        status = "TOR EXIT NODE"
    elif vpn:
        status = "VPN / PROXY DETECTED"
    elif hosting:
        status = "POSSIBLE VPN / HOSTING"
    else:
        status = "NO VPN DETECTED"
        reasons.append("no VPN, proxy or hosting indicators found")
    return status, "; ".join(reasons)


def local_network_info() -> dict:
    """Read the real Windows adapter / gateway details used by this PC."""
    info = {"adapter": "", "mac": "", "gateway": "", "dhcp": "", "dns": "",
            "adapter_ip": ""}
    try:
        result = subprocess.run(["ipconfig", "/all"], capture_output=True,
                                text=True, timeout=8, errors="ignore")
        text = result.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return info

    blocks = re.split(r"\n\s*\n", text)
    for block in blocks:
        gateway = ""
        adapter = ""
        mac = ""
        dhcp = ""
        dns = []
        ipv4 = ""
        for line in block.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key.startswith("description"):
                adapter = value
            elif key.startswith("physical address"):
                mac = value
            elif key.startswith("ipv4 address") or key.startswith("ip address"):
                if not ipv4:
                    ipv4 = re.sub(r"\s*\([^)]*\)", "", value.split(",")[0]).strip()
            elif key.startswith("default gateway") and value and value != "":
                gateway = value.split(",")[0].strip()
            elif key.startswith("dhcp server"):
                dhcp = value
            elif key.startswith("dns servers"):
                dns.append(value)
        if gateway:
            info.update({"adapter": adapter, "mac": mac, "gateway": gateway,
                         "dhcp": dhcp, "dns": ", ".join(dns),
                         "adapter_ip": ipv4})
            break
    return info


def pc_specs() -> dict:
    """Real hardware and OS details for this PC (registry + Win32, no network)."""
    info = {"cpu": "", "cpu_cores": "", "ram_gb": "", "gpu": "", "os": "",
            "architecture": "", "disks": "", "computer": ""}
    try:
        import winreg  # type: ignore[import-not-found]

        with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            info["cpu"] = str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        base = (r"SYSTEM\CurrentControlSet\Control\Class"
                r"\{4d36e968-e325-11ce-bfc1-08002be10318}")
        gpus: list[str] = []
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                if not name.isdigit():
                    continue
                try:
                    with winreg.OpenKey(root, name) as sub:
                        desc = str(winreg.QueryValueEx(sub, "DriverDesc")[0]).strip()
                except OSError:
                    continue
                if desc and desc not in gpus:
                    gpus.append(desc)
        info["gpu"] = ", ".join(gpus)
    except Exception:  # noqa: BLE001 - specs are best-effort
        pass

    try:
        class _MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        memory = _MemoryStatus()
        memory.dwLength = ctypes.sizeof(_MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
            info["ram_gb"] = f"{memory.ullTotalPhys / 2**30:.1f}"
    except Exception:  # noqa: BLE001
        pass

    info["cpu_cores"] = str(os.cpu_count() or "")
    info["os"] = f"{platform.system()} {platform.release()} (build {platform.version()})"
    info["architecture"] = platform.machine()
    info["computer"] = socket.gethostname()
    disks = []
    for letter in "CDEFGH":
        try:
            usage = shutil.disk_usage(f"{letter}:\\")
        except OSError:
            continue
        disks.append(f"{letter}: {usage.total / 2**30:.0f} GB "
                     f"({usage.free / 2**30:.0f} GB free)")
    info["disks"] = "; ".join(disks)
    return info


def pc_specs_text(specs: dict) -> str:
    """Readable green-on-black block for the My IP screen."""
    rows = (
        ("Computer", specs.get("computer", "")),
        ("CPU", specs.get("cpu", "")),
        ("CPU cores", f"{specs.get('cpu_cores', '')} logical" if specs.get("cpu_cores") else ""),
        ("RAM", f"{specs.get('ram_gb', '')} GB" if specs.get("ram_gb") else ""),
        ("GPU", specs.get("gpu", "")),
        ("OS", specs.get("os", "")),
        ("Architecture", specs.get("architecture", "")),
        ("Disks", specs.get("disks", "")),
    )
    return "\n".join(f"{label:<13}: {value or '-'}" for label, value in rows)


def screen_info() -> dict:
    """Real primary-monitor size from Windows GDI (physical pixels and mm)."""
    info = {
        "screen_px": "", "screen_width_px": "", "screen_height_px": "",
        "screen_virtual_px": "", "screen_size_in": "", "screen_width_mm": "",
        "screen_height_mm": "", "screen_ppi": "", "screen_dpi": "",
        "screen_scaling": "", "screen_error": "",
    }
    try:
        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        user32.GetDC.restype = ctypes.c_void_p
        gdi32.GetDeviceCaps.argtypes = [ctypes.c_void_p, ctypes.c_int]
        gdi32.GetDeviceCaps.restype = ctypes.c_int
        user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        hdc = user32.GetDC(0)
        if not hdc:
            info["screen_error"] = "Could not open a display context."
            return info

        def caps(index: int) -> int:
            return int(gdi32.GetDeviceCaps(hdc, index))

        logical_w = int(user32.GetSystemMetrics(0))
        logical_h = int(user32.GetSystemMetrics(1))
        width = caps(118) or logical_w  # DESKTOPHORZRES: physical pixels
        height = caps(117) or logical_h  # DESKTOPVERTRES
        mm_w = caps(4)   # HORZSIZE
        mm_h = caps(6)   # VERTSIZE
        dpi = caps(88)   # LOGPIXELSX
        virtual_w = int(user32.GetSystemMetrics(78))
        virtual_h = int(user32.GetSystemMetrics(79))
        user32.ReleaseDC(0, hdc)

        info.update({
            "screen_px": f"{width}x{height}",
            "screen_width_px": width,
            "screen_height_px": height,
            "screen_virtual_px": f"{virtual_w}x{virtual_h}" if virtual_w else "",
            "screen_width_mm": mm_w,
            "screen_height_mm": mm_h,
            "screen_dpi": dpi,
        })
        if mm_w and mm_h:
            diagonal = math.hypot(mm_w, mm_h) / 25.4
            info["screen_size_in"] = f"{diagonal:.1f}"
            info["screen_ppi"] = str(round(width / (mm_w / 25.4)))
        if logical_w and width:
            info["screen_scaling"] = f"{round(width / logical_w * 100)}%"
    except Exception as exc:  # noqa: BLE001
        info["screen_error"] = str(exc)[:120]
    return info


def screen_text(info: dict) -> str:
    parts = []
    if info.get("screen_px"):
        parts.append(str(info["screen_px"]))
    if info.get("screen_size_in"):
        parts.append(f"{info['screen_size_in']} in")
    if info.get("screen_ppi"):
        parts.append(f"{info['screen_ppi']} PPI")
    if info.get("screen_scaling"):
        parts.append(f"scale {info['screen_scaling']}")
    if info.get("screen_virtual_px") and info["screen_virtual_px"] != info.get("screen_px"):
        parts.append(f"desktop {info['screen_virtual_px']}")
    return " | ".join(parts) if parts else (info.get("screen_error") or "-")


def speed_test(download_bytes: int = 5_000_000,
               upload_bytes: int = 1_000_000) -> dict:
    """Real network speed measurement using Cloudflare's public speed endpoint."""
    result: dict = {"download_mbps": "", "upload_mbps": "", "error": ""}

    def measure(url: str, payload: bytes | None = None) -> float:
        request = urllib.request.Request(url, data=payload,
                                         headers={"User-Agent": "nanobi-scan/1.0"})
        started = time.monotonic()
        with urllib.request.urlopen(request, timeout=30) as response:
            transferred = len(response.read()) if payload is None else len(payload)
        seconds = max(0.001, time.monotonic() - started)
        return transferred * 8 / seconds / 1_000_000

    try:
        result["download_mbps"] = f"{measure('https://speed.cloudflare.com/__down?bytes=' + str(download_bytes)):.2f}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"download: {str(exc)[:120]}"
    try:
        payload = b"nanobi-speed-test" * (upload_bytes // 17)
        result["upload_mbps"] = f"{measure('https://speed.cloudflare.com/__up', payload):.2f}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = (result["error"] + "; " if result["error"] else "") + \
            f"upload: {str(exc)[:120]}"
    return result


REPORT_FIELDS = (
    ("checked_at", "Checked at"),
    ("public_ip", "Public IP"),
    ("vpn_status", "VPN status"),
    ("country_flag", "Country flag"),
    ("country_name", "Country name"),
    ("country_numeric", "ISO numeric code"),
    ("country_calling", "Dialing code"),
    ("flag_file", "Country flag image"),
    ("country", "Country (IP source)"),
    ("country_code", "Country code"),
    ("region", "Region"),
    ("city", "City"),
    ("postal", "Postal code"),
    ("lat", "Latitude"),
    ("lon", "Longitude"),
    ("maps_url", "Map link"),
    ("timezone", "Time zone"),
    ("isp", "ISP"),
    ("org", "Organisation"),
    ("asn", "ASN"),
    ("as_name", "AS name"),
    ("mobile", "Mobile connection"),
    ("proxy_flag", "Proxy flag"),
    ("hosting_flag", "Hosting flag"),
    ("tor_flag", "Tor exit flag"),
    ("local_ip", "Local IP"),
    ("adapter_ip", "Adapter IP"),
    ("local_mac_ip", "Local IP / MAC"),
    ("gateway", "Modem / gateway"),
    ("adapter", "Network adapter"),
    ("mac", "Adapter MAC"),
    ("screen_px", "Screen resolution"),
    ("screen_size_in", "Screen diagonal (in)"),
    ("screen_ppi", "Screen PPI"),
    ("screen_virtual_px", "Desktop (all monitors)"),
    ("dhcp", "DHCP server"),
    ("dns", "DNS servers"),
    ("hostname", "Computer name"),
    ("download_mbps", "Download (Mbps)"),
    ("upload_mbps", "Upload (Mbps)"),
    ("secondary_ip", "Second source IP"),
    ("sources", "Sources"),
    ("vpn_details", "Detection details"),
    ("errors", "Lookup errors"),
)


def as_text(report: dict) -> str:
    """Format a report as a readable, copyable block."""
    lines = ["MY IP / VPN INTELLIGENCE", "=" * 48]
    for key, label in REPORT_FIELDS:
        value = report.get(key, "")
        lines.append(f"{label:20}: {value if value else '-'}")
    return "\n".join(lines)


def collect() -> dict:
    """Run every lookup in parallel and merge the first real answers.

    Four independent sources are used, so one blocked or rate-limited endpoint
    can never turn the whole panel into "UNKNOWN - lookup failed".
    """
    providers = (
        ("ip-api", _from_ipapi),
        ("ipwho.is", _from_ipwhois),
        ("ipinfo.io", _from_ipinfo),
    )
    pool = ThreadPoolExecutor(max_workers=6)
    try:
        futures = {name: pool.submit(fetch) for name, fetch in providers}
        tor_future = pool.submit(_from_torproject)
        network_future = pool.submit(local_network_info)
        screen_future = pool.submit(screen_info)

        raw: dict[str, dict] = {}
        for name, _fetch_fn in providers:
            try:
                raw[name] = futures[name].result(timeout=8)
            except Exception as exc:  # noqa: BLE001
                raw[name] = {"error": str(exc)[:200]}
        try:
            tor = tor_future.result(timeout=8)
        except Exception as exc:  # noqa: BLE001
            tor = {"error": str(exc)[:200]}
        try:
            network = network_future.result(timeout=8)
        except Exception:  # noqa: BLE001
            network = {}
        try:
            screen = screen_future.result(timeout=8)
        except Exception:  # noqa: BLE001
            screen = {}
    finally:
        # Never keep the panel waiting for a slow source; stragglers finish on
        # their own short socket timeout.
        pool.shutdown(wait=False)

    candidates = [(name, _canonical(name, raw.get(name, {})))
                  for name in ("ip-api", "ipwho.is", "ipinfo.io")]
    primary, used = _merge_sources(candidates)
    status, reasons = _detect_vpn(primary, raw.get("ipinfo.io", {}), tor)
    if used:
        reasons = "; ".join(part for part in (
            reasons, "verified with " + ", ".join(used)) if part)

    code = str(primary.get("countryCode", "") or "").upper()
    public_ip = str(primary.get("query", "") or "")
    secondary_ip = ""
    for name, data in candidates:
        other = str(data.get("query", "") or "")
        if other and other != public_ip:
            secondary_ip = other
            break
    lat = str(primary.get("lat", "") or "")
    lon = str(primary.get("lon", "") or "")

    local_ip = str(network.get("adapter_ip", "") or "")
    if not local_ip:
        local_ip = lan_ip()
    if not local_ip or local_ip.startswith("127."):
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            local_ip = ""
    combined = (f"{network.get('adapter_ip') or local_ip} | {network['mac']}"
                if network.get("mac") else "")

    errors = "; ".join(
        f"{name}: {data['error']}" for name, data in
        [(name, raw.get(name, {})) for name in ("ip-api", "ipwho.is", "ipinfo.io")]
        if data.get("error"))
    if isinstance(tor, dict) and tor.get("error"):
        errors = "; ".join(part for part in (errors, "tor: " + tor["error"]) if part)

    return {
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "public_ip": public_ip,
        "country": str(primary.get("country", "") or ""),
        "country_code": code,
        "country_flag": country_flag(code),
        "country_name": country_name(code) or str(primary.get("country", "") or ""),
        "country_numeric": country_details(code).get("numeric", ""),
        "country_calling": country_details(code).get("calling", ""),
        "flag_file": f"flags/{code}.png" if code else "",
        "region": str(primary.get("regionName", "") or ""),
        "city": str(primary.get("city", "") or ""),
        "postal": str(primary.get("zip", "") or ""),
        "lat": lat,
        "lon": lon,
        "timezone": str(primary.get("timezone", "") or ""),
        "isp": str(primary.get("isp", "") or ""),
        "org": str(primary.get("org", "") or ""),
        "asn": str(primary.get("as", "") or ""),
        "as_name": str(primary.get("asname", "") or ""),
        "maps_url": (f"https://www.google.com/maps/search/?api=1&query={lat},{lon}"
                     if lat and lon else ""),
        "mobile": "yes" if primary.get("mobile") else "no",
        "proxy_flag": "yes" if primary.get("proxy") else "no",
        "hosting_flag": "yes" if primary.get("hosting") else "no",
        "tor_flag": "yes" if isinstance(tor, dict) and tor.get("IsTor") else "no",
        "vpn_status": status,
        "vpn_details": reasons,
        "local_ip": local_ip,
        "hostname": socket.gethostname(),
        **network,
        "local_mac_ip": combined,
        **screen,
        "download_mbps": "",
        "upload_mbps": "",
        "secondary_ip": secondary_ip,
        "sources": ", ".join(used + (["check.torproject.org"]
                                     if isinstance(tor, dict)
                                     and not tor.get("error") else [])),
        "errors": errors,
    }
