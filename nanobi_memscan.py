"""Read-only process memory inspection for nanobi-scan.

Lists running processes and their memory regions, and scans a chosen
process's readable memory for a hex byte pattern. The tool is strictly
read-only: nanobi never writes, executes or modifies anything inside the
target process - it only lists regions and searches bytes the user chose.

Use it for debugging your own games/tools. Scanning other people's
processes or using the results offensively is outside scope.
"""

from __future__ import annotations

import re
import subprocess
import sys
from typing import Any

import ctypes
from ctypes import POINTER, byref, c_int, c_size_t, c_uint32, c_void_p

PROCESS_QUERY_INFORMATION = 0x0410
PROCESS_VIRTUAL_MEMORY_READ = 0x0010
MEM_COMMIT = 0x1000
REGION_LIMIT = 0x100000  # scan in 1 MB chunks
HEX_PATTERN = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", c_uint32),
        ("RegionSize", c_size_t),
        ("State", c_uint32),
        ("Protect", c_uint32),
        ("Type", c_uint32),
    ]


def _kernel32() -> Any:
    return ctypes.windll.kernel32


def list_processes() -> list[dict]:
    """Public, read-only process list: pid, name and resident memory."""
    if str(sys.platform).startswith("win"):
        out = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True,
            timeout=12, check=False).stdout
        processes: list[dict] = []
        for line in out.splitlines():
            fields = re.findall(r'"([^"]*)"', line.strip())
            if len(fields) < 5:
                continue
            try:
                pid = int(fields[1])
            except ValueError:
                continue
            if pid <= 0:
                continue
            if str(fields[0]).lower().startswith("system idle"):
                continue
            if str(fields[0]).lower() == "system":
                continue
            mem_raw = str(fields[4]).replace(",", "").replace(" ", "").upper()
            try:
                memory_kb = int(mem_raw.rstrip("K")) if mem_raw.rstrip("K").isdigit() else 0
            except ValueError:
                memory_kb = 0
            processes.append({"pid": pid, "name": fields[0],
                              "memory_kb": memory_kb})
        return processes
    out = subprocess.run(["ps", "-eo", "pid,rss,comm"], capture_output=True,
                          text=True, timeout=12, check=False).stdout
    processes = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            processes.append({
                "pid": int(parts[0]), "name": parts[2],
                "memory_kb": int(parts[1]) if parts[1].isdigit() else 0})
        except ValueError:
            continue
    return processes


def memory_regions(pid: int) -> list[dict]:
    """Readable memory regions of one process via VirtualQueryEx (Windows)."""
    if not str(sys.platform).startswith("win"):
        return []
    kernel32 = _kernel32()
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    kernel32.VirtualQueryEx.restype = ctypes.c_int
    kernel32.VirtualQueryEx.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t]
    handle = kernel32.OpenProcess(
        ctypes.c_void_p(PROCESS_QUERY_INFORMATION | PROCESS_VIRTUAL_MEMORY_READ),
        ctypes.c_int(0), ctypes.c_int(pid))
    handle_id = int(handle or 0)
    if not handle_id:
        raise RuntimeError(f"cannot open process {pid} for reading")
    buffer = MEMORY_BASIC_INFORMATION()
    size = ctypes.sizeof(buffer)
    regions: list[dict] = []
    address = ctypes.c_void_p(0)
    while True:
        result = kernel32.VirtualQueryEx(
            handle_id, address, byref(buffer), size)
        if result == 0:
            break
        base = int(ctypes.cast(buffer.BaseAddress, ctypes.c_void_p).value or 0)
        region_size = int(buffer.RegionSize)
        regions.append({
            "base": base, "size": region_size, "state": int(buffer.State),
            "protect": int(buffer.Protect), "type": int(buffer.Type)})
        if region_size <= 0 or base + region_size > 0x7FFF00000000:
            break
        address = ctypes.c_void_p(base + region_size)
    return regions


def scan_memory(pid: int, pattern: str, start: int = 0) -> list[dict]:
    """Search readable, committed memory of one process for a hex pattern.

    ``start`` is an optional base address to continue scanning from (used by
    the Next Scan button after the previous hit).
    """
    clean = re.sub(r"[^0-9A-Fa-f]", "", str(pattern or ""))
    if not HEX_PATTERN.match(clean):
        raise ValueError("pattern must be hex bytes, e.g. 4D5A or DEADBEEF")
    needle = bytes.fromhex(clean)
    handle = int(ctypes.windll.kernel32.OpenProcess(
        ctypes.c_void_p(PROCESS_QUERY_INFORMATION | PROCESS_VIRTUAL_MEMORY_READ),
        ctypes.c_int(0), ctypes.c_int(pid)) or 0)
    if not handle:
        raise RuntimeError(f"cannot open process {pid} for reading")
    kernel32 = _kernel32()
    kernel32.ReadProcessMemory.restype = ctypes.c_int
    kernel32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        POINTER(ctypes.c_size_t)]
    matches: list[dict] = []
    for region in memory_regions(pid):
        if int(region.get("state") or 0) != MEM_COMMIT:
            continue
        base = int(region.get("base") or 0)
        size = int(region.get("size") or 0)
        if size <= 0:
            continue
        chunk = min(size, REGION_LIMIT)
        buffer = ctypes.create_string_buffer(chunk)
        read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
                handle, base, buffer, chunk, byref(read)):
            continue
        data = bytes(buffer.raw[:chunk])
        offset = max(int(start or 0) - base, 0)
        window = data[offset:]
        cursor = 0
        while True:
            index = window.find(needle, cursor)
            if index < 0:
                break
            matches.append({
                "base": base, "offset": offset + index,
                "address": base + offset + index, "size": len(needle)})
            cursor = index + 1
    return matches


def matches_text(pid: int, pattern: str, matches: list[dict]) -> str:
    """Readable, copy/paste friendly text of a memory scan result."""
    lines = [
        "PROCESS MEMORY SCAN (READ-ONLY)",
        "=============================",
        f"PID      : {pid}",
        f"PATTERN  : {(str(pattern or '')).upper()}",
        f"RESULTS  : {len(matches)} match(s)",
        "",
    ]
    for match in matches[:500]:
        lines.append(
            f"  0x{int(match.get('base') or 0):X}  +0x{int(match.get('offset') or 0):X}  "
            f"(0x{int(match.get('address') or 0):X})  len {int(match.get('size') or 0)}")
    if not matches:
        lines.append("No matches found in readable memory.")
    return "\n".join(lines) + "\n"


def hex_dump(pid: int, address: int, length: int = 256) -> str:
    """Readable hex dump of one process address range (read-only)."""
    if not str(sys.platform).startswith("win"):
        return ""
    kernel32 = _kernel32()
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    kernel32.ReadProcessMemory.restype = ctypes.c_int
    kernel32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        POINTER(ctypes.c_size_t)]
    handle = int(kernel32.OpenProcess(
        ctypes.c_void_p(PROCESS_QUERY_INFORMATION | PROCESS_VIRTUAL_MEMORY_READ),
        ctypes.c_int(0), ctypes.c_int(pid)) or 0)
    if not handle:
        raise RuntimeError("cannot open process " + str(pid) + " for reading")
    size = min(max(int(length) or 256, 16), 4096)
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(int(address) or 0), buffer, size, byref(read)):
        return ""
    data = bytes(buffer.raw[: int(read.value or 0)])
    lines = []
    for i in range(0, len(data), 16):
        chunk_data = data[i:i + 16]
        hex_part = " ".join("{:02X}".format(b) for b in chunk_data)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk_data)
        lines.append("  " + format(int(address) + i, "08X") + "   " + hex_part + "  " + asc)
    return "\n".join(lines)


def read_value(pid: int, address: int, size: int = 4) -> int:
    """Read one little-endian integer value from a readable process address."""
    if not str(sys.platform).startswith("win"):
        return 0
    kernel32 = _kernel32()
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    kernel32.ReadProcessMemory.restype = ctypes.c_int
    kernel32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        POINTER(ctypes.c_size_t)]
    handle = int(kernel32.OpenProcess(
        ctypes.c_void_p(PROCESS_QUERY_INFORMATION | PROCESS_VIRTUAL_MEMORY_READ),
        ctypes.c_int(0), ctypes.c_int(pid)) or 0)
    if not handle:
        raise RuntimeError("cannot open process " + str(pid) + " for reading")
    size = max(int(size) or 4, 1)
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(int(address) or 0), buffer, size, byref(read)):
        return 0
    data = bytes(buffer.raw[: int(read.value or 0)])
    return int.from_bytes(data[:size], "little")
