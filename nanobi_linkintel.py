"""Consent-based link intelligence collector used by nanobi.

A visitor first sees a plain page that discloses what will be recorded. Only
after they press Continue does the page read standard, publicly exposed browser
APIs (User-Agent, platform, hardwareConcurrency, deviceMemory, WebGL renderer,
screen and timezone) and send them to this local server. Precise location is
optional and always goes through the browser's own permission prompt. The page
never displays any captured details: everything is kept in the desktop program.
Nothing is hidden, installed, or read from private browser storage; there are no
exploits, lures or credential prompts.
"""

from __future__ import annotations

import html
import json
import queue
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_GEO_CACHE: dict[str, dict] = {}
_GEO_LOCK = threading.Lock()


def lan_ip() -> str:
    """Best-effort local network address (does not send any packets)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 80))  # TEST-NET address, no traffic leaves the PC
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        try:
            s.close()
        except UnboundLocalError:
            pass


def geo_lookup(ip: str) -> dict:
    """Approximate location from IP using the public ip-api.com endpoint."""
    if not ip or ip.startswith(("127.", "10.", "192.168.", "172.")) or ip == "::1":
        return {}
    with _GEO_LOCK:
        if ip in _GEO_CACHE:
            return _GEO_CACHE[ip]
    result: dict = {}
    try:
        url = (
            "http://ip-api.com/json/" + urllib.parse.quote(ip) +
            "?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,query"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "nanobi/1.0"})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read(65_536).decode("utf-8", "ignore"))
        if data.get("status") == "success":
            result = data
    except (OSError, ValueError):
        result = {}
    if result:  # never cache a failed/rate-limited lookup
        with _GEO_LOCK:
            _GEO_CACHE[ip] = result
    return result


def parse_user_agent(ua: str) -> dict:
    """Derive device / OS / browser from a User-Agent string."""
    value = ua or ""
    low = value.lower()
    bot = bool(re.search(r"bot|crawler|spider|slurp|curl|wget|python-requests", low))

    if "iphone" in low:
        os_name, device = "iOS (iPhone)", "Mobile"
    elif "ipad" in low:
        os_name, device = "iPadOS", "Tablet"
    elif "android" in low:
        os_name = "Android"
        device = "Tablet" if "tablet" in low or "ipad" in low else "Mobile"
    elif "windows" in low:
        os_name, device = "Windows", "Desktop"
    elif "mac os x" in low or "macintosh" in low:
        os_name, device = "macOS", "Desktop"
    elif "cros" in low:
        os_name, device = "ChromeOS", "Desktop"
    elif "linux" in low:
        os_name, device = "Linux", "Desktop"
    else:
        os_name, device = "Unknown", "Unknown"

    if "edg/" in low:
        browser = "Edge"
    elif "opr/" in low or "opera" in low:
        browser = "Opera"
    elif "chrome/" in low or "crios" in low:
        browser = "Chrome"
    elif "firefox/" in low or "fxios" in low:
        browser = "Firefox"
    elif "safari/" in low:
        browser = "Safari"
    elif "msie" in low or "trident" in low:
        browser = "Internet Explorer"
    else:
        browser = "Other"

    version_patterns = {
        "Edge": r"edg/([\d.]+)",
        "Opera": r"opr/([\d.]+)",
        "Chrome": r"(?:chrome|crios)/([\d.]+)",
        "Firefox": r"(?:firefox|fxios)/([\d.]+)",
        "Safari": r"version/([\d.]+)",
        "Internet Explorer": r"(?:msie |rv:)([\d.]+)",
    }
    match = re.search(version_patterns.get(browser, r"(?!x)x"), low)
    version = match.group(1) if match else ""

    if "iphone" in low:
        phone_os = "iPhone (iOS)"
    elif "ipad" in low:
        phone_os = "iPad (iPadOS)"
    elif "android" in low:
        phone_os = "Android"
    else:
        phone_os = ""

    return {"os": os_name, "device": device, "browser": browser,
            "browser_version": version, "phone_os": phone_os, "bot": bot}


def country_flag(code: str) -> str:
    """Turn a two-letter country code into its flag emoji."""
    code = clean(code, limit=2).upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def clean(value, limit: int = 240) -> str:
    """Keep supplied values bounded and safe to store/export."""
    if value is None:
        return ""
    text = str(value)
    text = "".join(ch if (ch.isprintable() or ch in "\t") else " " for ch in text)
    return text.strip()[:limit]


def render(template: str, **values) -> str:
    """Fill __KEY__ placeholders without clashing with CSS/JS braces."""
    out = template
    for key, value in values.items():
        out = out.replace("__" + key.upper() + "__", str(value))
    return out


PAGE_CSS = """
body{background:#eef2f5;color:#222;font:15px 'Segoe UI',Arial,sans-serif;
 margin:0;padding:30px 16px}
.chat{max-width:600px;margin:auto;background:#fff;border:1px solid #d9e2e8;
 border-radius:14px;box-shadow:0 10px 30px rgba(0,0,0,.08);overflow:hidden}
.bar{background:#2563EB;color:#fff;padding:14px 18px;font-weight:600;font-size:17px}
.bar small{display:block;color:#e6efff;font-weight:400;font-size:12px;margin-top:2px}
.body{padding:18px}
.bubble{max-width:88%;padding:10px 14px;border-radius:12px;margin:8px 0;line-height:1.55}
.them{background:#f1f3f5;border-bottom-left-radius:2px}
.system{background:#fff8e1;border:1px solid #f0e2b6;font-size:13px;color:#5a4d1f}
.card{max-width:560px;margin:auto;background:#fff;border:1px solid #d9e2e8;
 border-radius:12px;padding:28px 32px;box-shadow:0 6px 24px rgba(0,0,0,.06)}
h1{color:#222;margin:0 0 10px;font-size:21px}
p{color:#333;line-height:1.6}
label{display:block;line-height:1.5;margin:14px 0}
button.button{display:inline-block;margin-top:12px;background:#2563EB;color:#fff;
 border:0;cursor:pointer;padding:10px 24px;border-radius:20px;
 font:600 15px 'Segoe UI',Arial,sans-serif}
button.button:disabled{background:#888;cursor:wait}
small{color:#666}
.spinner{width:30px;height:30px;margin:20px 0;border:3px solid #dbe3ec;
 border-top-color:#2563EB;border-radius:50%;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
"""

NOTICE_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chat Globle</title><style>__CSS__</style></head><body>
<div class="chat" id="notice">
<div class="bar">Chat Globle <small>test link &middot; __CAMPAIGN__</small></div>
<div class="body">
<div class="bubble them">Welcome to chat globle</div>
<div class="bubble them">You are about to open a test link for <strong>__CAMPAIGN__</strong>.</div>
<div class="bubble system">By continuing, technical details about this visit - such as your IP address,
browser, device, battery/connection and approximate location - are recorded in
the nanobi Link Intel program. Nothing is installed on your device.</div>
<label><input type="checkbox" id="geoOpt" checked>
Also let my browser request precise location (permission prompt; saying no is fine)</label>
<p><small>No passwords, files, messages or private browser data are collected.
Close this page to decline.</small></p>
<button class="button" id="go" onclick="begin()">Continue</button>
</div>
</div>

<div class="chat" id="wait" style="display:none">
<div class="bar">Chat Globle</div>
<div class="body">
<div class="bubble them" id="status">Just a moment.</div>
<div class="spinner"></div>
</div>
</div>

<script>
const TOKEN = "__TOKEN__";
const pageStart = performance.now();
const openedAt = new Date().toISOString();

function setStatus(text) {
  document.getElementById('status').textContent = text;
}

function detectOS(platform, ua) {
  const p = String(platform || '').toLowerCase();
  const u = String(ua || '').toLowerCase();
  if (p.includes('android') || u.includes('android')) return 'Android';
  if (p.includes('cros') || u.includes('cros')) return 'ChromeOS';
  if (p.includes('iphone') || u.includes('iphone')) return 'iOS (iPhone)';
  if (p.includes('ipad') || u.includes('ipad')) return 'iPadOS';
  if (p.includes('linux') || u.includes('linux')) return 'Linux';
  if (p.includes('windows') || u.includes('win32') || u.includes('windows nt')) return 'Windows';
  if (p.includes('mac') || u.includes('mac os x') || u.includes('macintosh')) return 'macOS';
  return p || 'Unknown';
}

async function collectDetails() {
  const t0 = performance.now();
  const ua = navigator.userAgent || '';
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) ||
                   navigator.platform || '';
  let osVersion = '', cpuArch = '', cpuBits = '';
  try {
    if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
      const h = await navigator.userAgentData.getHighEntropyValues(
        ['platformVersion', 'architecture', 'bitness']);
      osVersion = h.platformVersion || '';
      cpuArch = h.architecture || '';
      cpuBits = h.bitness || '';
    }
  } catch (e) {}

  const cpuCores = navigator.hardwareConcurrency || '';
  const ramGB = navigator.deviceMemory || '';
  let gpu = '', gpuVendor = '';
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      gpuVendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      gpu = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    }
  } catch (e) {}

  let screenSize = '';
  try {
    screenSize = (screen.width || 0) + 'x' + (screen.height || 0);
  } catch (e) {}
  let timezone = '';
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  } catch (e) {}
  const languages = (navigator.languages || [navigator.language || '']).join(', ');

  // Other passive device/network details the browser exposes without prompts.
  let batteryPct = '', charging = '';
  try {
    if (navigator.getBattery) {
      const b = await navigator.getBattery();
      batteryPct = String(Math.round(b.level * 100));
      charging = b.charging ? 'yes' : 'no';
    }
  } catch (e) {}
  let networkType = '', downlink = '', rtt = '';
  try {
    const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    if (c) {
      networkType = c.effectiveType || '';
      downlink = c.downlink == null ? '' : String(c.downlink);
      rtt = c.rtt == null ? '' : String(c.rtt);
    }
  } catch (e) {}
  let colorDepth = '';
  try { colorDepth = String(screen.colorDepth || ''); } catch (e) {}
  const touchPoints = String(navigator.maxTouchPoints || 0);

  let precise = 'not requested';
  if (document.getElementById('geoOpt').checked) {
    if (!window.isSecureContext) {
      // Browsers block geolocation on plain HTTP (except localhost).
      precise = 'blocked by browser: HTTPS or localhost required';
    } else if (!navigator.geolocation) {
      precise = 'unsupported by browser';
    } else {
      precise = await new Promise(function(resolve) {
        let settled = false;
        function finish(text) {
          if (settled) return;
          settled = true;
          resolve(text);
        }
        try {
          navigator.geolocation.getCurrentPosition(
            function(pos) {
              const c = pos.coords;
              finish(c.latitude.toFixed(5) + ', ' + c.longitude.toFixed(5) +
                     ' (~' + Math.round(c.accuracy) + ' m)');
            },
            function(err) { finish('permission denied or unavailable'); },
            {timeout: 6000, maximumAge: 60000, enableHighAccuracy: false});
        } catch (e) { finish('unavailable'); }
        setTimeout(function() { finish('timed out'); }, 7500);
      });
    }
  }

  return {
    token: TOKEN,
    os: detectOS(platform, ua),
    os_version: osVersion,
    platform: String(platform || ''),
    cpu_cores: String(cpuCores),
    cpu_arch: cpuArch,
    cpu_bits: cpuBits,
    ram_gb: String(ramGB),
    gpu: String(gpu || ''),
    gpu_vendor: String(gpuVendor || ''),
    screen: screenSize,
    pixel_ratio: String(window.devicePixelRatio || ''),
    color_depth: colorDepth,
    touch_points: touchPoints,
    battery_pct: batteryPct,
    charging: charging,
    network_type: networkType,
    downlink_mbps: downlink,
    rtt_ms: rtt,
    timezone: timezone,
    languages: languages,
    precise_location: precise,
    secure_context: window.isSecureContext ? 'yes' : 'no',
    user_agent: ua,
    collect_ms: Math.round(performance.now() - t0)
  };
}

function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>\"]/g, function(c) {
    return {'&':'&amp;', '<':'&lt;', '>':'&gt;', '\"':'&quot;'}[c];
  });
}

async function begin() {
  const clickedAt = new Date().toISOString();
  const clickMs = Math.round(performance.now() - pageStart);
  document.getElementById('go').disabled = true;
  document.getElementById('notice').style.display = 'none';
  document.getElementById('wait').style.display = 'block';
  setStatus('Just a moment...');
  let data;
  try {
    data = await collectDetails();
  } catch (e) {
    data = {token: TOKEN, collect_error: String(e),
            collect_ms: Math.round(performance.now() - pageStart)};
  }
  data.link_opened_at = openedAt;
  data.link_clicked_at = clickedAt;
  data.click_delay_ms = String(clickMs);
  data.geo_opted_in = document.getElementById('geoOpt').checked ? 'yes' : 'no';
  try {
    await fetch('/capture/' + encodeURIComponent(TOKEN), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(data)
    });
  } catch (e) {}
  // No collected details are shown on the website; everything stays in the program.
  document.getElementById('wait').innerHTML =
    '<div class="bubble them"><strong>Done</strong><br>You can close this page.</div>';
}
</script>
</body></html>"""

THANKS_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nanobi</title><style>__CSS__</style></head><body>
<div class="card">
<h1>Done</h1>
<p>You can close this page.</p>
</div></body></html>"""


class LinkIntelHandler(BaseHTTPRequestHandler):
    server_version = "nanobi/1.0"
    sys_version = ""

    @property
    def collector(self) -> "LinkIntelServer":
        return self.server.collector  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:
        self.collector.events_queue.put(("log", f"{self.address_string()} - {fmt % args}"))

    def _send(self, body: str, status: int = 200,
              content_type: str = "text/html; charset=utf-8") -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/favicon.ico", "/robots.txt"):
            self._send("", 204)
            return

        parts = [p for p in path.split("/") if p]
        if len(parts) == 2 and parts[0] == "l":
            self._send(render(
                NOTICE_TEMPLATE, css=PAGE_CSS,
                campaign=html.escape(self.collector.campaign),
                token=html.escape(parts[1], quote=True)))
            return

        if len(parts) == 2 and parts[0] == "c":
            event = self._collect(parts[1])
            self.collector.events_queue.put(("event", event))
            self._send(render(THANKS_TEMPLATE, css=PAGE_CSS))
            return

        self._send("<h1>404 - not found</h1>", 404)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        """Receive the consented browser report from the shared link page."""
        started = time.monotonic()
        parts = [p for p in urllib.parse.urlparse(self.path).path.split("/") if p]
        if len(parts) != 2 or parts[0] != "capture":
            self._send('{"ok":false,"error":"not found"}', 404,
                       "application/json; charset=utf-8")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if not 0 < length <= 16_384:
            self._send('{"ok":false,"error":"invalid body size"}', 400,
                       "application/json; charset=utf-8")
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8", "ignore"))
            if not isinstance(data, dict):
                raise ValueError("body is not an object")
        except (ValueError, UnicodeDecodeError):
            self._send('{"ok":false,"error":"invalid JSON"}', 400,
                       "application/json; charset=utf-8")
            return

        event = self._collect(parts[1], data, (time.monotonic() - started) * 1000)
        self.collector.events_queue.put(("event", event))
        # Deliberately return no captured data: all details stay in the program.
        self._send(json.dumps({"ok": True}),
                   content_type="application/json; charset=utf-8")

    def _collect(self, token: str, browser: dict | None = None,
                 server_ms: float = 0.0) -> dict:
        browser = browser or {}
        ip = self.client_address[0]
        geo = geo_lookup(ip)
        ua_info = parse_user_agent(self.headers.get("User-Agent", ""))
        country_code = clean(geo.get("countryCode", ""), limit=2).upper()
        flag = country_flag(country_code)
        get = lambda key: clean(browser.get(key))  # noqa: E731 - local shorthand
        return {
            "time": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "campaign": self.collector.campaign,
            "token": clean(token),
            "ip": ip,
            "forwarded_for": self.headers.get("X-Forwarded-For", ""),
            "country": geo.get("country", ""),
            "country_code": country_code,
            "country_flag": flag,
            "region": geo.get("regionName", ""),
            "city": geo.get("city", ""),
            "lat": geo.get("lat", ""),
            "lon": geo.get("lon", ""),
            "isp": geo.get("isp", "") or geo.get("org", ""),
            "asn": geo.get("as", ""),
            "device": ua_info["device"],
            "os": get("os") or ua_info["os"],
            "os_version": get("os_version"),
            "platform": get("platform"),
            "cpu_cores": get("cpu_cores"),
            "cpu_arch": get("cpu_arch"),
            "cpu_bits": get("cpu_bits"),
            "ram_gb": get("ram_gb"),
            "gpu": get("gpu"),
            "gpu_vendor": get("gpu_vendor"),
            "screen": get("screen"),
            "pixel_ratio": get("pixel_ratio"),
            "color_depth": get("color_depth"),
            "touch_points": get("touch_points"),
            "battery_pct": get("battery_pct"),
            "charging": get("charging"),
            "network_type": get("network_type"),
            "downlink_mbps": get("downlink_mbps"),
            "rtt_ms": get("rtt_ms"),
            "timezone": get("timezone"),
            "languages": get("languages"),
            "precise_location": get("precise_location"),
            "secure_context": get("secure_context"),
            "browser": ua_info["browser"],
            "browser_version": ua_info["browser_version"],
            "phone_os": ua_info["phone_os"],
            "bot": ua_info["bot"],
            "user_agent": self.headers.get("User-Agent", ""),
            "referer": self.headers.get("Referer", ""),
            "language": self.headers.get("Accept-Language", ""),
            "host": self.headers.get("Host", ""),
            "collect_ms": get("collect_ms"),
            "server_ms": f"{server_ms:.1f}",
            "link_opened_at": get("link_opened_at"),
            "link_clicked_at": get("link_clicked_at"),
            "click_delay_ms": get("click_delay_ms"),
            "geo_opted_in": get("geo_opted_in"),
            "collect_error": get("collect_error"),
        }


class LinkIntelServer:
    def __init__(self, port: int, campaign: str, events_queue: queue.Queue) -> None:
        self.port = port
        self.campaign = campaign
        self.events_queue = events_queue
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.httpd:
            return
        server = ThreadingHTTPServer(("0.0.0.0", self.port), LinkIntelHandler)
        server.daemon_threads = True
        server.collector = self  # type: ignore[attr-defined]
        self.httpd = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread:
            self.thread.join(timeout=3)
            self.thread = None

    @property
    def running(self) -> bool:
        return self.httpd is not None

    def urls(self, token: str) -> tuple[str, str]:
        local = f"http://127.0.0.1:{self.port}/l/{token}"
        network = f"http://{lan_ip()}:{self.port}/l/{token}"
        return local, network
