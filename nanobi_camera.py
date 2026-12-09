"""Local camera and microphone self-test.

Serves one page on 127.0.0.1 only. The person using this PC clicks Start, the
browser shows its own camera/mic permission prompt, and the preview stays in
that tab. There is no recording, no file, no upload and no shareable link; the
page is unregistered the moment the server stops.

This exists so you can check whether your own camera/microphone and browser
permissions work. It is not a remote capture tool.
"""

from __future__ import annotations

import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'none'; media-src 'none'; connect-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nanobi - camera and microphone self-test</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin:0; background:#000; color:#fff;
         font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif; }
  main { max-width: 840px; margin: 0 auto; padding: 28px 20px 48px; }
  h1 { font-size: 19px; letter-spacing:.14em; text-transform:uppercase; margin:0 0 6px; }
  .sub { color:#bdbdbd; margin:0 0 14px; }
  code { color:#fff; }
  .badge { display:inline-block; border:1px solid #3a3a3a; border-radius:999px;
           padding:3px 10px; font-size:11px; letter-spacing:.09em;
           text-transform:uppercase; color:#bdbdbd; margin:0 6px 6px 0; }
  .card { border:1px solid #262626; border-radius:12px; padding:16px;
          background:#0a0a0a; margin:14px 0; }
  video { width:100%; max-height:430px; background:#000; border:1px solid #262626;
          border-radius:10px; display:block; }
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-top:12px; }
  button { background:#fff; color:#000; border:0; border-radius:8px;
           padding:10px 16px; font-weight:600; cursor:pointer; }
  button.ghost { background:transparent; color:#fff; border:1px solid #555; }
  button:disabled { opacity:.45; cursor:not-allowed; }
  label { color:#d8d8d8; }
  #status { margin-top:12px; color:#cfcfcf; min-height:1.5em; }
  #status.err { color:#ff6b6b; }
  ul { margin:8px 0 0; padding-left:18px; color:#d8d8d8; }
  li { margin:2px 0; }
  .meter { height:8px; background:#1b1b1b; border-radius:4px;
           overflow:hidden; margin-top:10px; }
  .meter > i { display:block; height:100%; width:0%; background:#fff; }
  small { color:#9a9a9a; }
</style>
</head>
<body>
<main>
  <h1>Camera &amp; microphone self-test</h1>
  <p class="sub">This page runs only on this PC at <code>127.0.0.1</code>. Your browser
  asks for permission, the preview stays in this tab, and nothing is recorded,
  saved or uploaded.</p>
  <span class="badge">local only</span>
  <span class="badge">no recording</span>
  <span class="badge">no upload</span>

  <div class="card">
    <video id="preview" autoplay playsinline muted></video>
    <div class="row">
      <button id="start">Start test</button>
      <button id="stop" class="ghost" disabled>Stop and release</button>
      <label><input type="checkbox" id="mic"> test microphone level (no playback)</label>
    </div>
    <div class="meter" id="meter" hidden><i></i></div>
    <div id="status">Camera is off until you press Start.</div>
  </div>

  <div class="card">
    <strong>Devices reported by this browser</strong>
    <ul id="devices"><li>Press Start to allow access, then device names appear here.</li></ul>
    <small>There is no link to share. The page exists only while nanobi's self-test
    server is running and stops when you press Stop or close nanobi.</small>
  </div>
</main>
<script>
(function () {
  "use strict";
  var video = document.getElementById("preview");
  var startBtn = document.getElementById("start");
  var stopBtn = document.getElementById("stop");
  var micBox = document.getElementById("mic");
  var statusEl = document.getElementById("status");
  var devicesEl = document.getElementById("devices");
  var meter = document.getElementById("meter");
  var meterBar = meter.firstElementChild;
  var stream = null, audioCtx = null, raf = 0;

  function setStatus(text, bad) {
    statusEl.textContent = text;
    statusEl.className = bad ? "err" : "";
  }

  function supported() {
    if (!window.isSecureContext) {
      setStatus("This page is not a secure context, so the browser will refuse camera access.", true);
      return false;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setStatus("This browser does not support getUserMedia.", true);
      return false;
    }
    return true;
  }

  function renderDevices() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return;
    navigator.mediaDevices.enumerateDevices().then(function (list) {
      var items = list.filter(function (d) {
        return d.kind === "videoinput" || d.kind === "audioinput";
      });
      if (!items.length) {
        devicesEl.innerHTML = "<li>No camera or microphone reported.</li>";
        return;
      }
      devicesEl.innerHTML = "";
      items.forEach(function (d) {
        var li = document.createElement("li");
        var kind = d.kind === "videoinput" ? "camera" : "microphone";
        li.textContent = kind + ": " + (d.label || "name hidden until permission is granted");
        devicesEl.appendChild(li);
      });
    }).catch(function () {});
  }

  function release() {
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    if (stream) {
      stream.getTracks().forEach(function (track) { track.stop(); });
      stream = null;
    }
    if (audioCtx) { audioCtx.close().catch(function () {}); audioCtx = null; }
    video.srcObject = null;
    meter.hidden = true;
    meterBar.style.width = "0%";
    stopBtn.disabled = true;
    startBtn.disabled = false;
  }

  function meterLoop() {
    if (!audioCtx) return;
    var analyser = audioCtx.__analyser;
    var buffer = new Uint8Array(analyser.fftSize);
    function frame() {
      analyser.getByteTimeDomainData(buffer);
      var sum = 0;
      for (var i = 0; i < buffer.length; i++) {
        var v = (buffer[i] - 128) / 128;
        sum += v * v;
      }
      var rms = Math.sqrt(sum / buffer.length);
      meterBar.style.width = Math.min(100, Math.round(rms * 320)) + "%";
      raf = requestAnimationFrame(frame);
    }
    frame();
  }

  function start() {
    if (!supported()) return;
    release();
    startBtn.disabled = true;
    setStatus("Waiting for the browser permission prompt...");
    navigator.mediaDevices.getUserMedia({ video: true, audio: micBox.checked })
      .then(function (s) {
        stream = s;
        video.srcObject = s;
        var track = s.getVideoTracks()[0];
        var settings = track && track.getSettings ? track.getSettings() : {};
        var parts = [];
        if (settings.width && settings.height) parts.push(settings.width + "x" + settings.height);
        if (settings.frameRate) parts.push(Math.round(settings.frameRate) + " fps");
        if (track && track.label) parts.push(track.label);
        setStatus("Live preview running locally" +
          (parts.length ? " (" + parts.join(", ") + ")" : "") +
          ". Nothing is recorded.");
        stopBtn.disabled = false;
        renderDevices();
        if (micBox.checked) {
          var Ctx = window.AudioContext || window.webkitAudioContext;
          if (Ctx) {
            audioCtx = new Ctx();
            var source = audioCtx.createMediaStreamSource(s);
            var analyser = audioCtx.createAnalyser();
            analyser.fftSize = 1024;
            source.connect(analyser);
            audioCtx.__analyser = analyser;
            meter.hidden = false;
            meterLoop();
          }
        }
      })
      .catch(function (err) {
        var name = err && err.name ? err.name : "Error";
        var why = name === "NotAllowedError"
          ? "Permission was denied. Allow the camera in the browser site settings and try again."
          : name === "NotFoundError"
          ? "No camera was found on this PC."
          : name === "NotReadableError"
          ? "The camera is busy in another app."
          : (err && err.message) || name;
        setStatus(why, true);
        startBtn.disabled = false;
      });
  }

  startBtn.addEventListener("click", start);
  stopBtn.addEventListener("click", function () {
    release();
    setStatus("Camera and microphone released. You can close this tab.");
  });
  window.addEventListener("pagehide", release);
  supported();
  renderDevices();
})();
</script>
</body>
</html>
"""


class SelfTestServer:
    """Single-page HTTP server bound to the loopback interface."""

    def __init__(self) -> None:
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.token = secrets.token_urlsafe(18)
        self.port = 0

    @property
    def running(self) -> bool:
        return self.httpd is not None

    @property
    def url(self) -> str:
        if not self.port:
            return ""
        return f"http://127.0.0.1:{self.port}/{self.token}/"

    def start(self) -> str:
        if self.httpd is not None:
            return self.url
        handler = _make_handler(self.token)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       kwargs={"poll_interval": 0.2},
                                       daemon=True)
        self.thread.start()
        return self.url

    def stop(self) -> None:
        server, self.httpd = self.httpd, None
        if server is not None:
            try:
                server.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                server.server_close()
            except Exception:  # noqa: BLE001
                pass
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None
        self.port = 0


def _make_handler(token: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "nanobi-selftest"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:  # no request logging
            return

        def _send(self, code: int, body: bytes = b"",
                  ctype: str = "text/html; charset=utf-8") -> None:
            self.send_response(code)
            if code != 204:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(self), microphone=(self)")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _local_host(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0].strip("[]").lower()
            return host in ("127.0.0.1", "localhost", "::1")

        def do_GET(self) -> None:
            if not self._local_host():
                self._send(403, b"Local access only")
                return
            path = urllib.parse.urlsplit(self.path).path
            if path in (f"/{token}", f"/{token}/"):
                self._send(200, PAGE.encode("utf-8"))
            elif path == "/favicon.ico":
                self._send(204)
            else:
                self._send(404, b"Not found")

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_POST(self) -> None:
            self._send(405, b"This self-test is read-only.")

        def do_PUT(self) -> None:
            self._send(405, b"This self-test is read-only.")

    return Handler
