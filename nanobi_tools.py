"""Small self-contained reconnaissance utilities used by the nanobi Toolbox.

Every function returns plain text or a simple dict so the GUI can display it.
All network calls have short timeouts; nothing runs without the user pressing Run.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from nanobi_linkintel import geo_lookup, lan_ip, parse_user_agent


def geo_ip(value: str) -> dict:
    value = value.strip()
    if not value:
        return {"error": "Enter an IP address."}
    try:
        socket.inet_aton(value)
    except OSError:
        return {"error": f"'{value}' is not an IPv4 address."}
    data = geo_lookup(value)
    if not data:
        return {"error": "No geolocation data returned (offline or rate-limited)."}
    return data


def rdap(target: str, base: str = "https://rdap.org/") -> dict:
    target = target.strip().lstrip(".")
    if not target:
        return {"error": "Enter a domain or IP address."}
    url = base + urllib.parse.quote(target)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "nanobi/1.0"})
        with urllib.request.urlopen(req, timeout=8) as response:
            data = json.loads(response.read(2_000_000).decode("utf-8", "ignore"))
    except (OSError, ValueError) as exc:
        return {"error": f"RDAP lookup failed: {exc}"}

    events = {e.get("eventAction", "?"): e.get("eventDate", "") for e in data.get("events", [])}
    nameservers = [n.get("ldhName", "") for n in data.get("nameservers", [])]
    contacts = []
    for entity in data.get("entities", []):
        for item in entity.get("vcardArray", [None, []])[1]:
            if item[0] in ("fn", "org") and len(item) > 3 and item[3]:
                contacts.append(str(item[3]))
    return {
        "object": data.get("ldhName", target),
        "type": ", ".join(data.get("objectTagName") or []) or "domain/ip",
        "registrar": ", ".join(
            str(v) for v in (data.get("port43") or []) if v
        ) or (contacts[0] if contacts else ""),
        "created": events.get("registration", ""),
        "updated": events.get("last changed", ""),
        "expires": events.get("expiration", ""),
        "nameservers": ", ".join(nameservers),
        "status": ", ".join(data.get("status", [])),
        "abuse_contact": contacts[0] if contacts else "",
    }


def dns_lookup(target: str) -> dict:
    target = target.strip()
    if not target:
        return {"error": "Enter a hostname or IP address."}
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror as exc:
        return {"error": f"Resolution failed: {exc}"}
    addresses = sorted({info[4][0] for info in infos})
    reverse = []
    for address in addresses:
        try:
            reverse.append(f"{address} -> {socket.gethostbyaddr(address)[0]}")
        except (socket.herror, OSError):
            pass
    return {
        "query": target,
        "canonical": infos[0][3] if infos else "",
        "addresses": ", ".join(addresses),
        "reverse": "\n".join(reverse) or "(no reverse DNS)",
    }


def http_headers(url: str) -> dict:
    url = url.strip()
    if not url:
        return {"error": "Enter a URL."}
    if not urllib.parse.urlparse(url).scheme:
        url = "https://" + url
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "nanobi/1.0"}, method="HEAD")
        with urllib.request.urlopen(req, timeout=8) as response:
            status, headers, final = response.status, dict(response.headers), response.geturl()
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        return {"error": f"Request failed: {exc}"}
    server = headers.get("Server", "")
    stack = headers.get("X-Powered-By", "") or headers.get("X-AspNet-Version", "")
    ua_hint = parse_user_agent(server)
    return {
        "url": url,
        "final_url": final,
        "status": str(status),
        "server": server,
        "stack_hint": stack,
        "server_family": ua_hint["os"] if ua_hint["os"] != "Unknown" else "",
        "headers": "\n".join(f"{k}: {v}" for k, v in headers.items()),
    }


def local_info() -> dict:
    info: dict = {"hostname": socket.gethostname(), "lan_ip": lan_ip()}
    try:
        names = socket.getaddrinfo(info["hostname"], None, socket.AF_INET)
        info["local_addresses"] = ", ".join(sorted({n[4][0] for n in names}))
    except socket.gaierror:
        info["local_addresses"] = ""
    gateway = ""
    try:
        output = subprocess.run(
            ["ipconfig"], capture_output=True, text=True, timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        match = re.search(r"Default Gateway[^\n]*?:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", output)
        if match:
            gateway = match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    info["gateway"] = gateway or "(not detected)"
    return info


def ping(host: str, count: int = 2) -> dict:
    host = host.strip()
    if not host:
        return {"error": "Enter a host to ping."}
    try:
        result = subprocess.run(
            ["ping", "-n", str(count), "-w", "800", host],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"Ping failed: {exc}"}
    text = result.stdout or result.stderr
    times = re.findall(r"time[=<>](\d+)ms", text, re.IGNORECASE)
    return {
        "host": host,
        "reachable": "TTL=" in text.upper(),
        "round_trip_ms": ", ".join(times) or "-",
        "output": text.strip(),
    }


MAX_SCAN_TARGETS = 4096


def _parse_ping_output(text: str, host: str, count: int, size: int) -> dict:
    """Parse Windows ICMP echo output into reply rows and statistics."""
    replies = []
    for line in text.splitlines():
        if "reply from" not in line.lower() and "from " not in line.lower():
            continue
        source = re.search(r"from\s+([^\s:]+):", line, re.IGNORECASE)
        amount = re.search(r"bytes\s*=\s*(\d+)", line, re.IGNORECASE)
        timing = re.search(r"time\s*([<>=]?)\s*(\d+)\s*ms", line, re.IGNORECASE)
        ttl = re.search(r"TTL\s*=\s*(\d+)", line, re.IGNORECASE)
        if not timing and not amount:
            continue
        replies.append({
            "from": source.group(1) if source else host,
            "bytes": int(amount.group(1)) if amount else size,
            "time_ms": int(timing.group(2)) if timing else 0,
            "under_1ms": bool(timing and timing.group(1) == "<"),
            "ttl": int(ttl.group(1)) if ttl else 0,
        })

    stats = re.search(
        r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+),\s*Lost\s*=\s*(\d+)\s*"
        r"\((?:\d+)%\s*loss\)", text, re.IGNORECASE)
    if stats:
        sent, received, lost = (int(value) for value in stats.groups())
    else:
        sent, received, lost = count, len(replies), count - len(replies)
    loss_pct = round(lost / sent * 100) if sent else 0
    rtts = [item["time_ms"] for item in replies]
    return {
        "host": host, "count": count, "size": size,
        "replies": replies, "sent": sent, "received": received, "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": min(rtts) if rtts else 0,
        "max_ms": max(rtts) if rtts else 0,
        "avg_ms": round(sum(rtts) / len(rtts)) if rtts else 0,
        "reachable": received > 0,
        "output": text.strip(),
    }


def _ping_command(host: str, count: int, size: int, timeout_ms: int) -> dict:
    """Run one Windows ping and parse it (no ARP lookup)."""
    command = ["ping", "-n", str(count), "-l", str(size),
               "-w", str(timeout_ms), host]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, errors="replace",
            timeout=max(15, count * timeout_ms / 1000 + 8),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"Ping failed: {exc}", "host": host}
    return _parse_ping_output((result.stdout or "") + (result.stderr or ""),
                              host, count, size)


def ping_report(host: str, count: int = 4, size: int = 32,
                timeout_ms: int = 1000) -> dict:
    """ICMP echo with reply details and statistics (Windows ping)."""
    host = host.strip()
    if not host:
        return {"error": "Enter a hostname or IP address to ping."}
    try:
        count = max(1, min(int(count), 20))
        size = max(16, min(int(size), 1472))
        timeout_ms = max(100, min(int(timeout_ms), 5000))
    except (TypeError, ValueError):
        return {"error": "Count, bytes and timeout must be whole numbers."}
    report = _ping_command(host, count, size, timeout_ms)
    if "error" in report:
        return report
    report["timeout_ms"] = timeout_ms
    report["mac"] = arp_mac(report["replies"][0]["from"] if report["replies"]
                            else host)
    return report


def parse_scan_targets(spec: str, limit: int = MAX_SCAN_TARGETS) -> tuple[list[str], str]:
    """Expand IPs, hostnames, CIDR, ranges and wildcards into a target list."""
    tokens = re.split(r"[\s,;]+", spec.strip()) if spec.strip() else []
    hosts: list[str] = []
    errors: list[str] = []

    def add_ip(number: int) -> None:
        if len(hosts) >= limit:
            raise ValueError(f"target list exceeds the {limit}-host scanner limit")
        if 0 <= number <= 0xFFFFFFFF:
            hosts.append(str(ipaddress.IPv4Address(number)))

    for token in tokens:
        if not token:
            continue
        try:
            if "/" in token:  # CIDR, e.g. 192.168.1.0/24
                network = ipaddress.ip_network(token, strict=False)
                if network.version != 4:
                    raise ValueError("only IPv4 networks can be pinged")
                for addr in network.hosts():
                    add_ip(int(addr))
            elif "*" in token:  # wildcard, e.g. 192.168.1.*
                parts = token.split(".")
                if len(parts) != 4 or parts.count("*") != 1:
                    raise ValueError("wildcard must be one full IPv4 octet")
                index = parts.index("*")
                if any(not part.isdigit() for i, part in enumerate(parts)
                       if i != index):
                    raise ValueError("wildcard IPs must contain numeric octets")
                octets = list(parts)
                for last in range(1, 255):
                    octets[index] = str(last)
                    add_ip(int(ipaddress.IPv4Address(".".join(octets))))
            elif re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}|"
                              r"\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}", token):
                left, _, right = token.partition("-")
                if "." not in right:
                    right = left.rsplit(".", 1)[0] + "." + right
                start = int(ipaddress.IPv4Address(left))
                end = int(ipaddress.IPv4Address(right))
                if end < start:
                    raise ValueError("range ends before it starts")
                for number in range(start, end + 1):
                    add_ip(number)
            elif re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", token):
                hosts.append(str(ipaddress.IPv4Address(token)))
            elif re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", token):
                hosts.append(token)
            else:
                raise ValueError(f"unrecognised target '{token}'")
        except ValueError as exc:
            errors.append(str(exc))

    unique = list(dict.fromkeys(hosts))
    if len(unique) > limit:
        errors.append(f"{len(unique)} targets exceeds the {limit}-host scanner limit")
        unique = unique[:limit]
    return unique, "; ".join(errors)


def reverse_name(ip: str, timeout: float = 1.5) -> str:
    """Best-effort reverse DNS; returns empty string when it cannot resolve."""
    result: dict[str, str] = {"name": ""}

    def work() -> None:
        try:
            result["name"] = socket.gethostbyaddr(ip)[0]
        except (OSError, ValueError):
            pass

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    return result["name"]


def ping_sweep(targets: str | list[str], count: int = 1, size: int = 32,
               timeout_ms: int = 1000, workers: int = 16,
               resolve_names: bool = False,
               stop: threading.Event | None = None,
               progress=None) -> dict:
    """Ping every target concurrently and return full per-host details.

    Uses ordinary Windows ICMP echo, so no root, raw socket or packet driver is
    needed. MAC addresses are read from the live ARP cache for reachable hosts.
    """
    if isinstance(targets, str):
        targets, error = parse_scan_targets(targets)
        if error:
            return {"error": error, "summary": {}, "hosts": [], "cancelled": False}
    hosts = list(dict.fromkeys(str(item).strip() for item in targets
                               if str(item).strip()))
    if not hosts:
        return {"error": "Enter at least one IP, hostname, CIDR or range.",
                "summary": {}, "hosts": [], "cancelled": False}
    if len(hosts) > MAX_SCAN_TARGETS:
        return {"error": f"Too many targets ({len(hosts)}). Limit is "
                         f"{MAX_SCAN_TARGETS}.", "summary": {}, "hosts": [],
                "cancelled": False}
    try:
        count = max(1, min(int(count), 10))
        size = max(16, min(int(size), 1472))
        timeout_ms = max(100, min(int(timeout_ms), 5000))
        workers = max(1, min(int(workers), 64))
    except (TypeError, ValueError):
        return {"error": "Count, bytes, timeout and workers must be whole "
                         "numbers.", "summary": {}, "hosts": [], "cancelled": False}

    started = time.monotonic()
    results: list[dict] = []

    def scan_one(host: str) -> dict:
        report = _ping_command(host, count, size, timeout_ms)
        if "error" not in report:
            report["ip"] = host
            report["hostname"] = ""
            report["timeout_ms"] = timeout_ms
        return report

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scan_one, host) for host in hosts]
        for future in as_completed(futures):
            if stop is not None and stop.is_set():
                for pending in futures:
                    pending.cancel()
                break
            report = future.result()
            if "error" in report:
                report.setdefault("ip", "")
                report.setdefault("hostname", "")
            else:
                report["mac"] = arp_mac(report["ip"]) if report["reachable"] else ""
                if resolve_names and report["reachable"]:
                    report["hostname"] = reverse_name(report["ip"])
            results.append(report)
            if progress is not None:
                progress(len(results), len(hosts), report.get("ip", ""))

    def sort_key(item: dict) -> tuple[int, object]:
        try:
            return (0, int(ipaddress.IPv4Address(item.get("ip", ""))))
        except ValueError:
            return (1, item.get("ip", ""))

    results.sort(key=sort_key)
    elapsed = round(time.monotonic() - started, 2)
    online = sum(1 for item in results if item.get("reachable"))
    return {
        "summary": {
            "targets": len(hosts), "scanned": len(results), "online": online,
            "offline": len(results) - online, "elapsed_sec": elapsed,
            "count": count, "size": size, "timeout_ms": timeout_ms,
            "workers": workers, "resolve_names": bool(resolve_names),
        },
        "hosts": results,
        "cancelled": bool(stop is not None and stop.is_set()),
    }


def ping_sweep_text(report: dict) -> str:
    """Readable full report: summary, every host and every ICMP reply."""
    if "error" in report:
        return "PING SCANNER ERROR\n==================\n" + str(report["error"]) + "\n"
    summary = report.get("summary", {})
    lines = [
        "PING SCANNER REPORT",
        "===================",
        f"  Targets       : {summary.get('targets', 0)}",
        f"  Scanned       : {summary.get('scanned', 0)}",
        f"  Online        : {summary.get('online', 0)}",
        f"  Offline       : {summary.get('offline', 0)}",
        f"  Elapsed       : {summary.get('elapsed_sec', 0)} s",
        f"  Options       : count={summary.get('count', 0)} "
        f"bytes={summary.get('size', 0)} timeout={summary.get('timeout_ms', 0)}ms "
        f"workers={summary.get('workers', 0)} "
        f"hostname_lookup={'on' if summary.get('resolve_names') else 'off'}",
        "",
        f"{'IP':<17} {'STATUS':<8} {'HOSTNAME':<24} {'MAC':<18} "
        f"{'RCV/SNT':<8} {'LOSS':<6} {'MIN/AVG/MAX ms':<16} TTL",
        "-" * 110,
    ]
    for item in report.get("hosts", []):
        timing = (f"{item.get('min_ms', 0)}/{item.get('avg_ms', 0)}/"
                  f"{item.get('max_ms', 0)}")
        lines.append(
            f"{str(item.get('ip', '')):<17} "
            f"{('ONLINE' if item.get('reachable') else 'OFFLINE'):<8} "
            f"{str(item.get('hostname', '') or '-'):<24} "
            f"{str(item.get('mac', '') or '-'):<18} "
            f"{str(item.get('received', 0)) + '/' + str(item.get('sent', 0)):<8} "
            f"{str(item.get('loss_pct', 0)) + '%':<6} {timing:<16} "
            f"{item.get('replies', [{}])[0].get('ttl', 0) if item.get('replies') else 0}"
        )
    if report.get("cancelled"):
        lines.extend(["", "  Scan stopped early by user."])
    lines.extend(["", "REPLIES / FULL DETAIL", "---------------------"])
    for index, item in enumerate(report.get("hosts", []), start=1):
        lines.append(
            f"[{index}] {item.get('ip', '')} "
            f"{'online' if item.get('reachable') else 'offline'}"
        )
        if item.get("hostname"):
            lines.append(f"      Hostname : {item['hostname']}")
        lines.append(
            f"      Sent={item.get('sent', 0)}  Received={item.get('received', 0)}  "
            f"Lost={item.get('lost', 0)} ({item.get('loss_pct', 0)}% loss)"
        )
        lines.append(
            f"      RTT      : min {item.get('min_ms', 0)} ms, "
            f"avg {item.get('avg_ms', 0)} ms, max {item.get('max_ms', 0)} ms"
        )
        lines.append(
            f"      MAC      : {item.get('mac') or 'not in ARP cache (off-LAN or unseen)'}"
        )
        for number, reply in enumerate(item.get("replies", []), start=1):
            prefix = "<" if reply.get("under_1ms") else ""
            lines.append(
                f"      Reply {number}: from {reply.get('from', '')}  "
                f"bytes={reply.get('bytes', 0)}  "
                f"time={prefix}{reply.get('time_ms', 0)}ms  "
                f"ttl={reply.get('ttl', 0)}"
            )
        if not item.get("replies"):
            lines.append("      No replies received.")
    return "\n".join(lines) + "\n"


def _mac_pattern() -> str:
    return r"([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})"


def arp_mac(host: str) -> str:
    """Return the MAC address for a local IP from the Windows ARP cache."""
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return ""
    try:
        result = subprocess.run(["arp", "-a", host], capture_output=True,
                                text=True, errors="replace", timeout=8,
                                creationflags=getattr(
                                    subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(re.escape(host) + r"\s+" + _mac_pattern(),
                      result.stdout or "")
    return match.group(1).replace("-", ":").upper() if match else ""


def arp_table() -> list[dict]:
    """Read the local ARP cache (no packets are sent by this function)."""
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True,
                                text=True, errors="replace", timeout=10,
                                creationflags=getattr(
                                    subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return []
    entries = []
    for line in (result.stdout or "").splitlines():
        match = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+" + _mac_pattern() + r"\s+(\w+)",
            line)
        if match:
            entries.append({"ip": match.group(1),
                            "mac": match.group(2).replace("-", ":").upper(),
                            "type": match.group(3)})
    return entries


def normalize_mac(value: str) -> str:
    """Accept common MAC/BD address formats and return AA:BB:CC:DD:EE:FF."""
    digits = re.sub(r"[^0-9A-Fa-f]", "", str(value or "")).upper()
    if len(digits) != 12:
        return ""
    return ":".join(digits[index:index + 2] for index in range(0, 12, 2))


def find_mac_ip(mac: str, discover: bool = True, count: int = 1,
                size: int = 32, timeout_ms: int = 400,
                workers: int = 32) -> dict:
    """Find the LAN IP for a real MAC address using Windows' live ARP cache.

    A MAC cannot be pinged directly: ARP maps IP -> MAC. If the MAC is not in
    the cache yet, an optional short ICMP sweep of the local /24 populates it.
    No raw ARP frames are injected and no pairing/control commands are sent.
    Bluetooth BD addresses are shown separately and are not LAN MACs.
    """
    normalized = normalize_mac(mac)
    if not normalized:
        return {"error": "Enter a 6-octet MAC address, for example "
                         "AA:BB:CC:DD:EE:FF or aa-bb-cc-dd-ee-ff.",
                "mac": str(mac or "")}

    def matches(entries: list[dict]) -> list[dict]:
        return [item for item in entries
                if normalize_mac(item.get("mac", "")) == normalized]

    entries = arp_table()
    found = matches(entries)
    method = "live Windows ARP cache"
    swept = 0
    network = ""
    if not found and discover:
        address = lan_ip()
        if address and not address.startswith("127."):
            try:
                network = str(ipaddress.IPv4Network(f"{address}/24",
                                                    strict=False))
            except ValueError:
                network = ""
        if network:
            sweep = ping_sweep(network, count=count, size=size,
                               timeout_ms=timeout_ms, workers=workers,
                               resolve_names=False)
            swept = int(sweep.get("summary", {}).get("scanned", 0))
            entries = arp_table()
            found = matches(entries)
            if found:
                method = f"ARP cache after LAN ping sweep ({network})"
    if not found:
        return {
            "error": "MAC not found in the live ARP cache. It must be a LAN "
                     "device MAC, not a Bluetooth BD address. Ping its IP first "
                     "or run LAN MACs (ARP).",
            "mac": normalized, "arp_entries": len(entries),
            "swept": swept, "network": network,
        }
    return {
        "mac": normalized, "ip": found[0]["ip"], "method": method,
        "arp_entries": len(entries), "swept": swept, "network": network,
        "note": "MAC -> IP comes from Windows ARP. The IP is then pinged with "
                "ordinary ICMP; no MAC is pinged directly.",
    }


def mac_lookup_text(result: dict) -> str:
    if "error" in result:
        return ("MAC ADDRESS SEARCH ERROR\n========================\n"
                + str(result["error"]) + "\n")
    lines = [
        "MAC ADDRESS -> IP",
        "=================",
        f"  MAC     : {result.get('mac', '')}",
        f"  IP      : {result.get('ip') or 'not found'}",
        f"  Method  : {result.get('method') or 'unknown'}",
        f"  ARP     : {result.get('arp_entries', 0)} entry(ies)",
        f"  Swept   : {result.get('swept', 0)} host(s)"
        + (f" on {result['network']}" if result.get("network") else ""),
        "",
        "  " + result.get("note", ""),
    ]
    return "\n".join(lines) + "\n"


def ping_report_text(report: dict) -> str:
    if "error" in report:
        return "PING ERROR\n==========\n" + str(report["error"]) + "\n"
    lines = [
        f"PING {report.get('host', '')}  "
        f"count={report.get('count', 0)}  bytes={report.get('size', 0)}  "
        f"timeout={report.get('timeout_ms', 0)}ms",
        "",
        f"  Sent     : {report.get('sent', 0)}",
        f"  Received : {report.get('received', 0)}",
        f"  Lost     : {report.get('lost', 0)}  ({report.get('loss_pct', 0)}% loss)",
        f"  Time min : {report.get('min_ms', 0)} ms",
        f"  Time max : {report.get('max_ms', 0)} ms",
        f"  Time avg : {report.get('avg_ms', 0)} ms",
        f"  MAC (ARP): {report.get('mac') or 'not in ARP cache (off-LAN or unseen)'}",
        "",
        f"REPLIES ({len(report.get('replies', []))})",
    ]
    for index, item in enumerate(report.get("replies", []), start=1):
        timing = ("<" if item.get("under_1ms") else "") + str(item.get("time_ms", 0))
        lines.append(
            f"  {index:>2}. from {item.get('from', '')}  "
            f"bytes={item.get('bytes', 0)}  time={timing}ms  "
            f"ttl={item.get('ttl', 0)}")
    if not report.get("replies"):
        lines.append("  No replies received.")
    return "\n".join(lines) + "\n"


def resolve_mac(host: str) -> dict:
    """Resolve a real MAC for a LAN IP using Windows' own ARP behaviour.

    Kali's ``arping`` injects raw ARP frames. Windows has no raw ARP socket, so
    this sends a normal ICMP echo and, if needed, short TCP connects to make
    Windows resolve the address, then reads the resulting ARP cache entry.
    """
    host = host.strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return {"error": "Enter an IPv4 address on your LAN. A MAC alone cannot "
                         "be pinged; ARP resolves MAC from IP.", "ip": host}
    probe = ping_report(host, 1, 32, 700)
    reachable = bool(probe.get("reachable"))
    mac = probe.get("mac") or arp_mac(host)
    method = "ARP cache after ICMP ping" if mac else ""
    tried = []
    if not mac:
        for port in (80, 443, 445, 22, 135, 139):
            tried.append(port)
            try:
                with socket.create_connection((host, port), timeout=0.25):
                    reachable = True
                    break
            except OSError:
                continue
        mac = arp_mac(host)
        if mac:
            method = "ARP cache after TCP probe"
    return {
        "ip": host, "mac": mac, "reachable": reachable,
        "method": method, "ports_tried": tried,
        "ping_ms": probe.get("avg_ms", 0),
        "note": "MAC comes from the live Windows ARP cache, not a guess. Raw "
                "ARP frame injection (Kali arping) needs a packet driver that "
                "nanobi does not bundle.",
    }


def mac_resolve_text(result: dict) -> str:
    if "error" in result:
        return "MAC RESOLVE ERROR\n==================\n" + str(result["error"]) + "\n"
    lines = [
        "MAC RESOLVE (LAN IP -> real MAC)",
        "================================",
        f"  IP        : {result.get('ip', '')}",
        f"  MAC       : {result.get('mac') or 'not resolved'}",
        f"  Reachable : {'yes' if result.get('reachable') else 'no'}",
        f"  Ping time : {result.get('ping_ms', 0)} ms",
        f"  Method    : {result.get('method') or 'none (no ARP entry created)'}",
        f"  TCP probe : {', '.join(str(p) for p in result.get('ports_tried', [])) or 'not needed'}",
        "",
        "  " + result.get("note", ""),
    ]
    return "\n".join(lines) + "\n"


def arp_table_text(entries: list[dict]) -> str:
    if not entries:
        return ("ARP CACHE\n=========\nNo entries. Ping a device on your LAN "
                "first, then try again.\n")
    width = max(len(item["ip"]) for item in entries)
    lines = [f"ARP CACHE ({len(entries)} entries)", "==========================", ""]
    for item in entries:
        lines.append(f"  {item['ip']:<{width}}  {item['mac']}  {item['type']}")
    return "\n".join(lines) + "\n"


def _parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            if start.isdigit() and end.isdigit():
                ports.update(range(int(start), min(int(end), 65535) + 1))
        elif chunk.isdigit():
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p < 65536)[:2000]


def _probe(host: str, port: int) -> tuple[int, str]:
    try:
        with socket.create_connection((host, port), timeout=0.9) as sock:
            sock.settimeout(0.5)
            try:
                banner = sock.recv(96).decode("utf-8", "ignore").strip().splitlines()
                text = banner[0] if banner else ""
            except OSError:
                text = ""
            return port, text[:60]
    except OSError:
        return 0, ""


def port_scan(host: str, spec: str, workers: int = 40) -> dict:
    host = host.strip()
    ports = _parse_ports(spec)
    if not host:
        return {"error": "Enter a host to scan."}
    if not ports:
        return {"error": "Enter ports like 22,80,443 or 1-1024."}
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_probe, host, port) for port in ports]
        for future in as_completed(futures):
            port, banner = future.result()
            if port:
                open_ports.append((port, banner))
    open_ports.sort()
    return {
        "host": host,
        "scanned": len(ports),
        "open": len(open_ports),
        "results": "\n".join(f"{p}/tcp  open  {b}" for p, b in open_ports) or "(no open ports)",
    }


def wifi_status() -> dict:
    """Check whether this PC is actively connected to a Wi-Fi network.

    Uses Windows' read-only `netsh wlan show interfaces`. Returns a dict with
    `connected`, `ssid`, `interface`, `state`, `raw` and `error`.
    """
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as exc:
        return {"connected": False, "ssid": "", "interface": "", "state": "",
                "raw": "", "error": f"netsh query failed: {exc}"}
    raw = result.stdout or result.stderr or ""
    if result.returncode != 0 or "no wireless interface" in raw.lower():
        return {"connected": False, "ssid": "", "interface": "", "state": "",
                "raw": raw, "error": raw.strip() or "No wireless interface found."}

    interfaces: list[dict] = []
    current: dict = {}
    for line in raw.splitlines():
        found = re.match(r"^\s*Name\s*:\s*(.*)$", line)
        if found:
            current = {"interface": found.group(1).strip(), "state": "", "ssid": ""}
            interfaces.append(current)
            continue
        if not current:
            continue
        found = re.match(r"^\s*State\s*:\s*(.*)$", line)
        if found:
            current["state"] = found.group(1).strip()
        found = re.match(r"^\s*SSID\s*:\s*(.*)$", line)
        if found:
            current["ssid"] = found.group(1).strip()
    active = next((item for item in interfaces
                   if item["state"].lower() == "connected"), None)
    return {
        "connected": active is not None,
        "ssid": active["ssid"] if active else "",
        "interface": active["interface"] if active else "",
        "state": active["state"] if active else "",
        "raw": raw,
        "error": "",
    }


def wifi_scan() -> dict:
    """Read-only nearby Wi-Fi inventory using Windows' own netsh command."""
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=Bssid"],
            capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"netsh query failed: {exc}", "raw": "", "networks": []}
    raw = result.stdout or result.stderr or ""
    if result.returncode != 0 or "no wireless interface" in raw.lower():
        return {"error": raw.strip() or "No wireless interface found.",
                "raw": raw, "networks": []}

    networks: list[dict] = []
    current: dict = {}
    for line in raw.splitlines():
        match = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if match:
            current = {"ssid": match.group(1).strip(), "auth": "", "encryption": "",
                       "bssid": "", "signal": "", "channel": "", "band": ""}
            networks.append(current)
            continue
        if not current:
            continue
        for key, pattern in (
            ("auth", r"^\s*Authentication\s*:\s*(.*)$"),
            ("encryption", r"^\s*Encryption\s*:\s*(.*)$"),
            ("signal", r"^\s*Signal\s*:\s*(.*)$"),
            ("band", r"^\s*Radio type\s*:\s*(.*)$"),
            ("channel", r"^\s*Channel\s*:\s*(.*)$"),
        ):
            found = re.match(pattern, line)
            if found:
                current.setdefault(key, found.group(1).strip())
                continue
        found = re.match(r"^\s*BSSID\s+\d+\s*:\s*(.*)$", line)
        if found:
            value = found.group(1).strip()
            if current["bssid"]:
                clone = dict(current)
                clone.update(bssid=value, signal="", band="", channel="")
                networks.append(clone)
                current = clone
            else:
                current["bssid"] = value
    return {"count": len(networks), "networks": networks, "raw": raw}


# --------------------------------------------------------- hash ID + guide only
# These signatures are heuristics for identification and command templates.
# nanobi never bundles hashcat, wordlists or hashes, and never runs a crack.
HASH_SIGNATURES = (
    {"name": "md5crypt", "mode": 500, "pattern": re.compile(r"^\$1\$[^$\s]+\$[./A-Za-z0-9]{22}$"),
     "note": "Classic Unix crypt using MD5."},
    {"name": "sha256crypt", "mode": 7400, "pattern": re.compile(r"^\$5\$[^$\s]+\$[./A-Za-z0-9]+$"),
     "note": "Unix crypt using SHA-256."},
    {"name": "sha512crypt", "mode": 1800, "pattern": re.compile(r"^\$6\$[^$\s]+\$[./A-Za-z0-9]+$"),
     "note": "Unix /etc/shadow SHA-512 crypt."},
    {"name": "bcrypt", "mode": 3200, "pattern": re.compile(r"^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$"),
     "note": "Blowfish-based password hash."},
    {"name": "WordPress (phpass)", "mode": 400, "pattern": re.compile(r"^\$P\$[./A-Za-z0-9]{31}$"),
     "note": "phpass portable hash used by WordPress."},
    {"name": "Drupal 7", "mode": 7900, "pattern": re.compile(r"^\$S\$D[./A-Za-z0-9]{52}$"),
     "note": "Drupal 7 SHA-512 phpass variant."},
    {"name": "Kerberos 5 TGS-REP", "mode": 13100, "pattern": re.compile(r"^\$krb5tgs\$23\$"),
     "note": "ETYPE 23 ticket hash. Capture must be authorised."},
    {"name": "MySQL 4.1+", "mode": 300, "pattern": re.compile(r"^\*[0-9A-Fa-f]{40}$"),
     "note": "MySQL / MariaDB password hash."},
    {"name": "MD5", "mode": 0, "pattern": re.compile(r"^[0-9A-Fa-f]{32}$"),
     "note": "Raw 128-bit MD5 digest."},
    {"name": "NTLM", "mode": 1000, "pattern": re.compile(r"^[0-9A-Fa-f]{32}$"),
     "note": "Windows NT hash."},
    {"name": "LM", "mode": 3000, "pattern": re.compile(r"^[0-9A-Fa-f]{32}$"),
     "note": "Legacy Windows LAN Manager hash."},
    {"name": "MSSQL (SHA1)", "mode": 131, "pattern": re.compile(r"^[0-9A-F]{40}$"),
     "note": "Microsoft SQL Server password hash."},
    {"name": "SHA-1", "mode": 100, "pattern": re.compile(r"^[0-9A-Fa-f]{40}$"),
     "note": "Raw 160-bit SHA-1 digest."},
    {"name": "SHA-224", "mode": 1300, "pattern": re.compile(r"^[0-9A-Fa-f]{56}$"),
     "note": "Raw 224-bit SHA-2 digest."},
    {"name": "SHA-256", "mode": 1400, "pattern": re.compile(r"^[0-9A-Fa-f]{64}$"),
     "note": "Raw 256-bit SHA-2 digest."},
    {"name": "SHA-384", "mode": 10800, "pattern": re.compile(r"^[0-9A-Fa-f]{96}$"),
     "note": "Raw 384-bit SHA-2 digest."},
    {"name": "SHA-512", "mode": 1700, "pattern": re.compile(r"^[0-9A-Fa-f]{128}$"),
     "note": "Raw 512-bit SHA-2 digest."},
    {"name": "MD4", "mode": 900, "pattern": re.compile(r"^[0-9A-Fa-f]{32}$"),
     "note": "Legacy 128-bit MD4 digest; same shape as MD5/NTLM/LM."},
    {"name": "NetNTLMv1", "mode": 5500,
     "pattern": re.compile(r"^[^:$]+:[^:]*:[^:]+:[0-9A-Fa-f]{32}:[0-9A-Fa-f]{32}"),
     "note": "Windows network challenge/response. Capture must be authorised."},
    {"name": "NetNTLMv2", "mode": 5600,
     "pattern": re.compile(r"^[^:$]+:[^:]*:[^:]+:[0-9A-Fa-f]{16}:"),
     "note": "Modern Windows network response; hashcat expects the full capture line."},
    {"name": "Kerberos AS-REP", "mode": 18200,
     "pattern": re.compile(r"^\$krb5asrep\$"),
     "note": "Kerberos AS-REP (etype 23) ticket. Capture must be authorised."},
    {"name": "SHA-3 / Keccak-256", "mode": 22300,
     "pattern": re.compile(r"^[0-9A-Fa-f]{64}$"),
     "note": "Same length as SHA-256; verify against a known example hash."},
    {"name": "WPA / WPA2 PSK", "mode": 2500,
     "pattern": re.compile(r"^(WPA|PMKID|ROUTE)[^:]*:"),
     "note": "Wi-Fi handshake or PMKID. Capture must be authorised."},
    {"name": "Cisco ASA / PIX", "mode": 2400,
     "pattern": re.compile(r"^[0-9A-Fa-f]{32}$"),
     "note": "Cisco type-5 style hash; heuristics only."},
)

HASH_DETAILS = {
    "md5crypt": ("Salted, slow-ish Unix scheme", "$1$salt$Nh1E11d/kdM..." , "Dictionary attacks are usually more effective than mask attacks."),
    "sha256crypt": ("Configurable rounds SHA-256 Unix crypt", "$5$salt$...", "Rounds are stored in the hash; check with hashcat example hashes."),
    "sha512crypt": ("Default on many Linux systems", "$6$salt$...", "Salt and rounds are embedded in the hash."),
    "bcrypt": ("Blowfish, cost factor embedded", "$2b$12$...", "Cost factor makes it deliberately slow."),
    "WordPress (phpass)": ("Portable phpass used by WordPress", "$P$B...", "Site-specific; only test hashes you own."),
    "Drupal 7": ("SHA-512 based phpass", "$S$D...", "Iterated salted hash."),
    "Kerberos 5 TGS-REP": ("AD service ticket hash", "$krb5tgs$23$...", "Requires an authorised ticket capture."),
    "Kerberos AS-REP": ("AD AS-REP hash", "$krb5asrep$23$...", "Requires an authorised capture."),
    "MySQL 4.1+": ("Double SHA-1 of the password", "*2470C0C06DEE42FD...", "Uppercase hex with a leading *."),
    "MD5": ("Fast unsalted digest", "5d41402abc4b2a76b9719d911017c592", "Often collision-safe uses are not password hashing."),
    "NTLM": ("Windows NT password hash", "8846f7eaee8fb117ad06bdd830b7586c", "Fast; identical shape to MD5."),
    "LM": ("Legacy Windows hash, MAX 14 chars", "aad3b435b51404eeaad3b435b51404ee", "Usually disabled on modern Windows."),
    "MSSQL (SHA1)": ("SQL Server password hash", "0x0100...", "Legacy format; verify the exact prefix."),
    "SHA-1": ("Fast 160-bit digest", "a9993e364706816aba3e25717850c26c9cd0d89d", "Unsalted generic digest."),
    "SHA-224": ("SHA-2, 224-bit", "", "Less common in password storage."),
    "SHA-256": ("Fast 256-bit digest", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "Unsalted generic digest."),
    "SHA-384": ("SHA-2, 384-bit", "", "Unsalted generic digest."),
    "SHA-512": ("SHA-2, 512-bit", "", "Unsalted generic digest."),
    "MD4": ("Legacy fast digest", "31d6cfe0d16ae931b73c59d7e0c089c0", "Same shape as MD5; check a known example."),
    "NetNTLMv1": ("Windows challenge/response", "user::DOMAIN:lm:nt:challenge", "Offline capture required."),
    "NetNTLMv2": ("Windows challenge/response v2", "user::DOMAIN:challenge:ntlmv2", "Offline capture required."),
    "SHA-3 / Keccak-256": ("Modern 256-bit digest", "", "Length alone cannot distinguish it from SHA-256."),
    "WPA / WPA2 PSK": ("Wi-Fi handshake / PMKID", "WPA*...", "Authorised capture only."),
    "Cisco ASA / PIX": ("Network device hash", "", "Heuristic only; verify the format."),
}

HASHCAT_ATTACKS = {
    "0": ("Straight (wordlist)", "hashcat -m {mode} -a 0 {hashes} {wordlist}"),
    "1": ("Combinator", "hashcat -m {mode} -a 1 {hashes} {wordlist_a} {wordlist_b}"),
    "3": ("Brute-force (mask)", "hashcat -m {mode} -a 3 {hashes} '?a?a?a?a?a?a?a?a'"),
    "6": ("Hybrid wordlist + mask", "hashcat -m {mode} -a 6 {hashes} {wordlist} '?a?a?a?a'"),
}


def identify_hash(value: str) -> list[dict]:
    """Return likely hashcat hash modes based on length/shape (heuristic)."""
    text = value.strip()
    if not text:
        return []
    results = []
    for item in HASH_SIGNATURES:
        if not item["pattern"].match(text):
            continue
        detail, example, hint = HASH_DETAILS.get(
            item["name"], ("Heuristic match; verify against hashcat examples.", "", ""))
        results.append({"name": item["name"], "mode": item["mode"],
                        "note": item["note"], "detail": detail,
                        "example": example, "hint": hint})
    return results


def hashcat_command(mode: int, attack: str = "0") -> str:
    """Build a placeholder-only hashcat command line (never executed)."""
    template = HASHCAT_ATTACKS.get(str(attack), HASHCAT_ATTACKS["0"])[1]
    return template.format(mode=mode, hashes="hashes.txt", wordlist="wordlist.txt",
                           wordlist_a="wordlist_a.txt", wordlist_b="wordlist_b.txt")


def hashcat_guide(value: str, attack: str = "0") -> dict:
    """Identify a pasted hash and produce a command template for the user."""
    text = value.strip()
    if not text:
        return {"error": "Paste a hash to identify."}
    if len(text) > 4096:
        return {"error": "Hash is too long (limit 4096 characters)."}
    candidates = identify_hash(text)
    return {
        "hash": text if len(text) <= 88 else text[:85] + "...",
        "length": len(text),
        "candidates": candidates,
        "command": hashcat_command(candidates[0]["mode"], attack) if candidates else "",
        "attack": HASHCAT_ATTACKS.get(str(attack), HASHCAT_ATTACKS["0"])[0],
        "notice": "Only use hashes you are authorised to test. nanobi does not "
                  "bundle hashcat, wordlists or hash files and does not run cracks.",
    }


def _bluetooth_kind(instance_id: str) -> str:
    upper = instance_id.upper()
    if upper.startswith("USB\\") or upper.startswith("BTH\\MS_"):
        return "radio"
    if "BTHENUM\\{" in upper:
        return "service"
    if upper.startswith("BTHENUM\\DEV_"):
        return "paired"
    return "other"


def _bluetooth_address(instance_id: str) -> str:
    """Return the Bluetooth address Windows reports for a device.

    Windows stores it as a 12-digit hex string (for example
    BTHENUM\\DEV_41420F27A68E). It is shown in the same order Windows uses,
    grouped into pairs. LE devices may use a private/random address.
    """
    match = re.search(r"DEV_([0-9A-Fa-f]{12})", instance_id)
    if not match:
        match = re.search(r"&0&([0-9A-Fa-f]{12})(?:_|$)", instance_id)
    if not match:
        return ""
    raw = match.group(1).upper()
    return ":".join(raw[index:index + 2] for index in range(0, 12, 2))


def bluetooth_devices() -> dict:
    """Read-only inventory of Windows Bluetooth devices (no control commands)."""
    command = (
        "Get-PnpDevice -Class Bluetooth -PresentOnly -ErrorAction SilentlyContinue | "
        "Select-Object FriendlyName,Status,InstanceId | ConvertTo-Json -Depth 2"
    )
    try:
        result = subprocess.run(["powershell", "-NoProfile", "-Command", command],
                                capture_output=True, text=True, timeout=20)
        raw = (result.stdout or "").strip()
        data = json.loads(raw) if raw else []
        if isinstance(data, dict):
            data = [data]
        devices = []
        for item in data:
            instance_id = str(item.get("InstanceId", "") or "")
            devices.append({
                "name": str(item.get("FriendlyName", "") or "unnamed device"),
                "status": str(item.get("Status", "") or "unknown"),
                "id": instance_id,
                "address": _bluetooth_address(instance_id),
                "kind": _bluetooth_kind(instance_id),
            })
        devices.sort(key=lambda item: (item["kind"], item["name"].lower()))
        counts = {kind: sum(1 for item in devices if item["kind"] == kind)
                  for kind in ("radio", "paired", "service", "other")}
        return {
            "count": len(devices), "devices": devices, "counts": counts,
            "scanned": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": "Read-only Windows device inventory. Addresses are the values "
                    "Windows reports for each device and may be private/random for "
                    "LE devices. No HCI commands, pairing, control, vehicle access "
                    "or phone access.",
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Bluetooth inventory failed: {exc}", "devices": [],
                "count": 0, "scanned": time.strftime("%Y-%m-%d %H:%M:%S")}


def bluetooth_text(report: dict) -> str:
    """Plain text report that is easy to read in a text box."""
    if "error" in report:
        return ("BLUETOOTH SCAN\n"
                "==============\n"
                "ERROR: " + str(report["error"]) + "\n")
    counts = report.get("counts", {})
    lines = [
        "BLUETOOTH SCAN (read only)",
        "==========================",
        f"Scanned : {report.get('scanned', '')} (this PC)",
        f"Source  : Windows device inventory, present devices only",
        "",
        "SUMMARY",
        f"  Devices found      : {report.get('count', 0)}",
        f"  Radios / adapters  : {counts.get('radio', 0)}",
        f"  Paired devices     : {counts.get('paired', 0)}",
        f"  Device services    : {counts.get('service', 0)}",
        "",
    ]
    sections = (
        ("RADIOS / ADAPTERS", "radio"),
        ("PAIRED DEVICES", "paired"),
        ("DEVICE SERVICES", "service"),
        ("OTHER ENTRIES", "other"),
    )
    devices = report.get("devices", [])
    for title, kind in sections:
        group = [item for item in devices if item.get("kind") == kind]
        if not group:
            continue
        lines.append(f"{title} ({len(group)})")
        for item in group:
            lines.append(f"  {item.get('name', 'unnamed device')}")
            if item.get("address"):
                lines.append(f"      addr  : {item['address']}")
            lines.append(f"      state : {item.get('status', 'unknown')}")
            lines.append(f"      id    : {item.get('id', '')}")
        lines.append("")
    if not devices:
        lines.append("No present Bluetooth devices were reported by Windows.")
        lines.append("")
    addressed = []
    seen_addresses = set()
    for item in devices:
        address = item.get("address")
        if address and address not in seen_addresses:
            seen_addresses.add(address)
            addressed.append(item)
    if addressed:
        lines.append(f"ADDRESSES ({len(addressed)})")
        width = max(len(item.get("name", "")) for item in addressed)
        for item in addressed:
            lines.append(f"  {item.get('name', ''):<{width}}  {item['address']}")
        lines.append("")
    lines.append(report.get("note", ""))
    return "\n".join(lines) + "\n"


TOOLS: dict[str, tuple[str, str, str]] = {
    "IP geolocation": ("IP address or domain", geo_ip, "Approximate country/city, ISP and coordinates from public IP data."),
    "RDAP / WHOIS": ("Domain or IP", rdap, "Registration data, registrar, dates, nameservers and status from RDAP."),
    "DNS lookup": ("Hostname or IP", dns_lookup, "Forward DNS, canonical name and reverse DNS."),
    "HTTP headers": ("URL", http_headers, "Server, stack hints and response headers from a website."),
    "Local network info": ("(none)", lambda _x: local_info(), "This PC's hostname, LAN IP and default gateway."),
    "Ping host": ("Host", ping, "Quick reachability check and round-trip times."),
    "Quick port scan": ("host|ports", lambda value: _scan_from_text(value), "Connect-scan a port list or range (stdlib fallback when Nmap is absent)."),
}


def _scan_from_text(value: str) -> dict:
    if "|" not in value:
        return {"error": "Use the format  host|ports  e.g.  192.168.1.1|22,80,443"}
    host, _, spec = value.partition("|")
    return port_scan(host, spec)


def as_text(title: str, data: dict) -> str:
    if "error" in data:
        return f"{title}\n{'=' * len(title)}\nERROR: {data['error']}\n"
    lines = [title, "=" * len(title)]
    for key, value in data.items():
        lines.append(f"{key.replace('_', ' ').title():20}: {value}")
    return "\n".join(lines) + "\n"
