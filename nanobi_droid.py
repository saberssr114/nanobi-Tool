"""Droid: Android device inventory, APK static analysis, Metasploit detection.

Everything here is read-only or analytical:
  * ``adb_devices`` lists devices through the official Android platform tools
  * ``apk_report`` hashes an APK and reads its declared permissions / SDK level
  * ``msf_status`` only reports whether Metasploit is installed locally
  * ``run_command`` runs a normal command in the local console tab

nanobi does not build payloads, inject code into APKs, generate malicious
applications, or run exploits against devices you do not own.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

ADB_DOCS = "https://developer.android.com/tools/adb"
ADB_DOWNLOAD = "https://developer.android.com/tools/releases/platform-tools"
MSF_DOCS = "https://docs.metasploit.com/"
MSF_DOWNLOAD = "https://www.metasploit.com/download"

# Permissions that grant access to sensitive data or device control.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "reads text messages",
    "android.permission.SEND_SMS": "sends text messages",
    "android.permission.RECEIVE_SMS": "intercepts text messages",
    "android.permission.READ_CALL_LOG": "reads call history",
    "android.permission.WRITE_CALL_LOG": "edits call history",
    "android.permission.CALL_PHONE": "places phone calls",
    "android.permission.PROCESS_OUTGOING_CALLS": "monitors outgoing calls",
    "android.permission.ANSWER_PHONE_CALLS": "answers incoming calls",
    "android.permission.READ_CONTACTS": "reads contacts",
    "android.permission.WRITE_CONTACTS": "edits contacts",
    "android.permission.READ_PHONE_STATE": "reads phone identity and state",
    "android.permission.READ_PHONE_NUMBERS": "reads the phone number",
    "android.permission.RECORD_AUDIO": "records the microphone",
    "android.permission.CAMERA": "uses the camera",
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.ACCESS_COARSE_LOCATION": "approximate location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "location in the background",
    "android.permission.READ_EXTERNAL_STORAGE": "reads shared storage",
    "android.permission.WRITE_EXTERNAL_STORAGE": "writes shared storage",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "full storage access",
    "android.permission.REQUEST_INSTALL_PACKAGES": "installs other apps",
    "android.permission.SYSTEM_ALERT_WINDOW": "draws over other apps",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility control",
    "android.permission.BIND_DEVICE_ADMIN": "device administrator rights",
    "android.permission.RECEIVE_BOOT_COMPLETED": "starts at boot",
    "android.permission.QUERY_ALL_PACKAGES": "lists every installed app",
    "android.permission.PACKAGE_USAGE_STATS": "reads app usage history",
    "android.permission.BODY_SENSORS": "reads body sensors",
    "android.permission.GET_ACCOUNTS": "reads device accounts",
}


def _run(args, timeout: int = 25) -> tuple[int, str, str]:
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                errors="replace", timeout=timeout,
                                creationflags=CREATE_NO_WINDOW)
        return result.returncode, result.stdout or "", result.stderr or ""
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return 1, "", str(exc)


def adb_path() -> str:
    """Return the adb executable path if the platform tools are installed."""
    found = shutil.which("adb")
    if found:
        return found
    for candidate in (
        Path.home() / "AppData/Local/Android/Sdk/platform-tools/adb.exe",
        Path("C:/Android/platform-tools/adb.exe"),
        Path("C:/platform-tools/adb.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return ""


def adb_devices() -> dict:
    """List connected Android devices in read-only mode."""
    exe = adb_path()
    if not exe:
        return {"available": False, "devices": [],
                "note": "adb was not found. Install Android platform-tools to list "
                        "devices; nanobi does not download it automatically."}
    code, out, err = _run([exe, "devices", "-l"])
    if code != 0:
        return {"available": True, "path": exe, "devices": [],
                "error": (err or out).strip()[:400] or "adb failed"}
    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or line.startswith("*"):
            continue
        parts = line.split()
        serial = parts[0]
        state = parts[1] if len(parts) > 1 else ""
        props = {}
        for part in parts[2:]:
            if ":" in part:
                key, _, value = part.partition(":")
                props[key] = value
        devices.append({
            "serial": serial,
            "state": state,
            "model": props.get("model", ""),
            "device": props.get("device", ""),
            "product": props.get("product", ""),
            "transport": props.get("transport_id", ""),
            "authorised": state == "device",
        })
    return {"available": True, "path": exe, "devices": devices,
            "note": "Read-only listing. Authorise the USB debugging prompt on the "
                    "phone; nanobi sends no shell or control commands."}


def _permission_reason(permission: str) -> str:
    return DANGEROUS_PERMISSIONS.get(permission, "")


def _parse_badging(text: str) -> dict:
    info: dict = {"permissions": [], "label": "", "launchable": ""}
    package = re.search(r"package: name='([^']*)' versionCode='([^']*)' "
                        r"versionName='([^']*)'", text)
    if package:
        info["package"] = package.group(1)
        info["version_code"] = package.group(2)
        info["version_name"] = package.group(3)
    for key in ("sdkVersion", "targetSdkVersion", "minSdkVersion"):
        found = re.search(rf"{key}:'([^']*)'", text)
        if found:
            info[key] = found.group(1)
    label = re.search(r"application-label:'([^']*)'", text)
    if label:
        info["label"] = label.group(1)
    launch = re.search(r"launchable-activity: name='([^']*)'", text)
    if launch:
        info["launchable"] = launch.group(1)
    for name in re.findall(r"uses-permission(?:-sdk-23)?: name='([^']*)'", text):
        info["permissions"].append(name)
    return info


def apk_report(path: str) -> dict:
    """Static, offline analysis of one APK file."""
    apk = Path(path)
    if not apk.is_file():
        return {"error": f"APK not found: {path}"}
    try:
        data = apk.read_bytes()
    except OSError as exc:
        return {"error": f"Could not read the APK: {exc}"}

    report: dict = {
        "file": str(apk),
        "name": apk.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }
    try:
        with zipfile.ZipFile(apk) as archive:
            names = archive.namelist()
    except zipfile.BadZipFile:
        report["error"] = "Not a valid APK/ZIP archive."
        return report

    report["entries"] = len(names)
    report["has_manifest"] = "AndroidManifest.xml" in names
    report["has_dex"] = any(n.endswith(".dex") for n in names)
    report["native_libs"] = sorted({n.split("/")[1] for n in names
                                    if n.startswith("lib/") and n.count("/") >= 2})
    report["signature_files"] = [n for n in names
                                 if n.upper().startswith("META-INF/")
                                 and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))]
    report["v2_signing"] = b"APK Sig Block 42" in data[-2_000_000:]
    report["debuggable_hint"] = b"debuggable" in data[:4_000_000]

    aapt = shutil.which("aapt") or shutil.which("aapt2")
    if aapt:
        code, out, err = _run([aapt, "dump", "badging", str(apk)], timeout=40)
        if code == 0 and out:
            info = _parse_badging(out)
            report.update({k: v for k, v in info.items() if k != "permissions"})
            permissions = []
            for name in info["permissions"]:
                permissions.append({
                    "name": name,
                    "dangerous": name in DANGEROUS_PERMISSIONS,
                    "reason": _permission_reason(name),
                })
            report["permissions"] = permissions
            report["dangerous_count"] = sum(1 for p in permissions if p["dangerous"])
        else:
            report["aapt_error"] = (err or out).strip()[:300]
    else:
        report["aapt_error"] = ("aapt not found, so package name and permissions "
                                "were not decoded. Install Android build-tools or "
                                "use apkanalyzer for the full manifest.")
    return report


def msf_status() -> dict:
    """Report whether Metasploit tools exist locally. Detection only."""
    console = shutil.which("msfconsole") or ""
    venom = shutil.which("msfvenom") or ""
    if not console:
        for candidate in (
            Path("C:/metasploit-framework/bin/msfconsole.bat"),
            Path.home() / "metasploit-framework/bin/msfconsole",
        ):
            if candidate.is_file():
                console = str(candidate)
                break
    return {
        "msfconsole": console,
        "msfvenom": venom,
        "installed": bool(console),
        "docs": MSF_DOCS,
        "download": MSF_DOWNLOAD,
        "note": "nanobi only detects an existing install and links to the official "
                "documentation. It does not download Metasploit, build payloads or "
                "run exploits.",
    }


def run_command(command: str, cwd: str | None = None,
                timeout: int = 120) -> dict:
    """Run one local console command and capture its output."""
    if not command.strip():
        return {"error": "Empty command"}
    try:
        result = subprocess.run(command, shell=True, capture_output=True,
                                text=True, errors="replace",
                                cwd=cwd or str(Path.home()), timeout=timeout,
                                creationflags=CREATE_NO_WINDOW)
        return {"command": command, "code": result.returncode,
                "stdout": result.stdout or "", "stderr": result.stderr or ""}
    except subprocess.TimeoutExpired:
        return {"command": command, "error": f"Timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return {"command": command, "error": str(exc)}


def devices_text(report: dict) -> str:
    lines = []
    if not report.get("available"):
        lines.append("ADB: not installed")
        lines.append(report.get("note", ""))
        return "\n".join(lines)
    lines.append("ADB: " + report.get("path", ""))
    devices = report.get("devices", [])
    lines.append(f"Devices: {len(devices)}")
    for device in devices:
        label = device.get("model") or device.get("device") or "unknown"
        lines.append(f"  {device['serial']}  {device['state']}  {label}")
    if report.get("note"):
        lines.append("")
        lines.append(report["note"])
    return "\n".join(lines)


def apk_text(report: dict) -> str:
    if "error" in report and "sha256" not in report:
        return "ERROR: " + report["error"]
    lines = [
        f"FILE     {report.get('file', '')}",
        f"NAME     {report.get('name', '')}",
        f"SIZE     {report.get('size', 0):,} bytes",
        f"SHA-256  {report.get('sha256', '')}",
        f"MD5      {report.get('md5', '')}",
        "",
    ]
    if report.get("package"):
        lines.append(f"PACKAGE  {report['package']}  "
                     f"v{report.get('version_name', '')} "
                     f"({report.get('version_code', '')})")
    if report.get("label"):
        lines.append(f"LABEL    {report['label']}")
    if report.get("sdkVersion") or report.get("targetSdkVersion"):
        lines.append(f"SDK      min {report.get('sdkVersion', '?')}  "
                     f"target {report.get('targetSdkVersion', '?')}")
    if report.get("launchable"):
        lines.append(f"ACTIVITY {report['launchable']}")
    lines.append(f"ENTRIES  {report.get('entries', 0)}  "
                 f"dex={report.get('has_dex')}  manifest={report.get('has_manifest')}")
    if report.get("native_libs"):
        lines.append("LIBS     " + ", ".join(report["native_libs"]))
    signing = []
    if report.get("signature_files"):
        signing.append("v1")
    if report.get("v2_signing"):
        signing.append("v2/v3")
    lines.append("SIGNING  " + (", ".join(signing) if signing else "no signature found"))
    if report.get("debuggable_hint"):
        lines.append("DEBUG    'debuggable' string present (heuristic)")

    permissions = report.get("permissions", [])
    lines.append("")
    if permissions:
        lines.append(f"PERMISSIONS  {len(permissions)} declared, "
                     f"{report.get('dangerous_count', 0)} sensitive")
        for item in permissions:
            flag = "!" if item["dangerous"] else " "
            reason = f"  ({item['reason']})" if item.get("reason") else ""
            lines.append(f" {flag} {item['name']}{reason}")
    elif report.get("aapt_error"):
        lines.append("PERMISSIONS  not decoded: " + report["aapt_error"])
    return "\n".join(lines)


def msf_text(status: dict) -> str:
    lines = [
        "msfconsole: " + (status.get("msfconsole") or "not installed"),
        "msfvenom  : " + (status.get("msfvenom") or "not installed"),
        "",
        status.get("note", ""),
    ]
    return "\n".join(lines)
