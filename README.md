# nanobi-scan

<img width="512" height="512" alt="nanobi_icon_512" src="https://github.com/user-attachments/assets/91da7de0-1e3b-4253-a75b-22ad6e6445ea" />


A pure black / white, all-in-one Windows security workspace: **Nmap scanning**,
**live public-IP / VPN intelligence**, **consent-based link intelligence**, a
**network reconnaissance toolbox**, a **hash ID + hashcat command guide**,
**passive Wi-Fi recon**, **read-only Android analysis** and a **local console** —
with a flying-ghost "Ghostfly Edition" logo and a `setup.exe` installer. All UI
text is white on black; the logo artwork is strictly black and white, with colour
used only in the Wi-Fi results table.

> Use only on systems and networks you own or are authorised to test.

<img width="800" height="500" alt="nanobi_splash" src="https://github.com/user-attachments/assets/5f7f6002-2315-41f2-b5d5-d1e6dc53cff0" />


## Quick start (installer)

```bat
dist\setup.exe
```

The wizard has a **Browse...** button so you can choose the destination folder
(default: `%LOCALAPPDATA%\nanobi-scan`). It creates desktop and Start menu
shortcuts, registers an uninstall entry, and writes `uninstall.bat` into the
install folder. No administrator rights are required.

## Build from source

```bat
python build_setup.py
```

Outputs:

| File | Purpose |
| --- | --- |
| `dist\nanobi-scan.exe` | Fast-launch application (EXE plus support files beside it; no archive extraction) |
| `dist\setup.exe` | Installer with folder chooser, shortcuts and uninstaller |
| `dist\vendor\nmap-portable\nmap.exe` | **Ready-to-run Nmap 7.993** — used automatically, no install or admin rights |
| `dist\vendor\nmap\nmap-7.993-setup.exe` | Ready-downloaded official installer (optional full install / offline fallback) |

`setup.exe` copies both folders into `<install folder>\vendor`, so scanning works
immediately after installation. Installing Nmap is now optional — only needed
for the Npcap-based raw/UDP scan types.

Requirements: Python 3 and PyInstaller (`build_setup.py` installs it if missing).

To run without building: `python nanobi.py` or `run_nanobi.bat`.

## What's inside

**Dashboard** — status cards for the Nmap engine, link server, LAN address,
captured events and **engine updates**, plus quick actions, an activity log and a
**TOOLS / DETAILS** list showing every tool with its purpose and a "Tool help"
button. Help is also available from the Help menu or F1 on any tab.

**Online update checker** — contacts nmap.org on every startup (and on demand
from the Dashboard button or Help menu) to compare the installed Nmap version
with the latest stable release and report Zenmap availability. If a newer
release exists it offers the existing official download/install flow; prompts
are limited to once per day. Settings can disable startup checks and accept an
optional JSON manifest URL for nanobi self-update notifications
(`{"version": "1.1.0", "notes": "...", "download": "https://..."}`).

**My IP** — a real, live public-IP panel (like a small showmyip.com inside the
app). One click runs read-only lookups in parallel and shows:
- Public IP, country + **real flag image** (255 public-domain PNG flags bundled
  from the country-flags dataset in `assets\flags`, selected by ISO country code
  from `assets\countries.json`), region, city, postal code, latitude/longitude
  and time zone
- ISP, organisation, ASN/AS name, mobile connection and the local LAN IP/hostname
- A **LOCAL IP / MAC** line pairing the active adapter's IPv4 address with its
  real hardware MAC address
- A **SCREEN** line with the primary monitor's **real physical resolution**
  (width x height), diagonal size in inches, PPI and Windows scaling, read from
  Windows GDI/EDID. A multi-monitor desktop size is included when different;
  the diagonal is the value your display reports and can differ from the
  manufacturer's rounded specification
- A **VPN status** panel: `NO VPN DETECTED`, `POSSIBLE VPN / HOSTING`,
  `VPN / PROXY DETECTED`, `TOR EXIT NODE`, or `UNKNOWN` — with the reasons listed
  in the full report
- Detection merges four independent live sources in parallel: ip-api.com
  (proxy/hosting flags), ipwho.is, ipinfo.io, and the Tor Project API. If one
  service is blocked or rate-limited the others still fill the panel, so the
  status does not drop to `UNKNOWN` because of a single failure. Provider names
  are also checked for known VPN/datacentre keywords. The VPN status text turns
  **green when a VPN/proxy/Tor is detected** and **red when no VPN is enabled**
  (or every source fails). The country flag is shown at the top of the panel
- The left column scrolls with the mouse wheel and a scrollbar, so **Refresh
  now**, Copy and Save stay reachable in small windows
- The panel also shows the real local **modem/gateway** details from Windows
  (network adapter description, gateway IP, MAC, DHCP server and DNS servers),
  a **Test network speed** button that measures real download/upload Mbps via
  Cloudflare's public speed endpoint, and **Open IP location in Maps** which
  opens the detected IP coordinates in Google Maps
- The detected country's **ISO numeric code and international dialing code** are
  included in the report, and **Country codes...** opens a searchable table of
  all 255 countries with code, name, numeric code and dialing code
- A **PC REQUIREMENTS (THIS PC)** block in green shows real hardware read from
  Windows: computer name, CPU model, logical cores, installed RAM, GPU
  adapter(s), OS version/build, architecture and disk total/free space
- Sources: ip-api.com, ipinfo.io and check.torproject.org. The tab refreshes on
  first open; the My IP menu can refresh, copy, save, or list all country codes
- All lookups are on demand, read-only and do not change any system settings

**Settings** — File > Settings now controls much more than the Nmap path:
- **Appearance / colours**: six themes (Midnight, Graphite, Ocean, Forest,
  Crimson, Light), a custom accent colour picker, and a UI font-size selector
  (8–18). Changes apply live; Midnight keeps the original strict black/white look.
- **Window**: set exact width/height, apply it immediately, or start maximized.
  The size is remembered between runs. "Reset defaults" restores the original
  look and 1280×840 window.
- Nmap path, update checks, manifest URL and the optional full install remain here.

**OSINT** — a native passive OSINT panel inspired by the attached OpenOSINT
project (its full AI/MCP stack and external binaries are not bundled). Enter a
domain, IP or URL and it runs no-key, public-source checks with a source on
every finding:
- DNS records (A, AAAA, MX, NS, TXT, CNAME) via Cloudflare DNS-over-HTTPS
- TLS certificate history via crt.sh and RDAP registration data, IP geolocation / ASN and country flag
- A passive exposure grade (SPF, DMARC and DMARC report address) with findings
- Recent public news mentions from GDELT and generated Google/Bing/GitHub/
  DuckDuckGo dork URLs (built locally, never fetched)
- Copy / Save report, and a prominent authorised-use notice. Active scanning,
  credential checks, account enumeration and API-key services are excluded

**OSINT > Social media** — a public-profile resolver:
- Enter a username or any profile link (for example `name`,
  `instagram.com/name` or `https://t.me/name`) and it builds the public profile
  address for Facebook, Instagram, Telegram, YouTube, TikTok, Snapchat,
  X/Twitter, LinkedIn, GitHub, Pinterest, Reddit, Twitch, Threads, Bluesky,
  Tumblr and Mastodon
- A table lists every platform, URL and status; double-click a row to open it,
  or use **Open all**, **Copy links** or **Google search**
- **Check public pages** reports HTTP reachability in parallel. Status is only
  a hint: sites often answer 200 with a login page, and login-walled details
  stay hidden. nanobi never logs in, scrapes private data, enumerates accounts
  or bypasses privacy settings

**OSINT > Email** — real email-adjacent checks without breaching anything:
- Reads the mailbox domain and runs live DNS (A/AAAA/MX/SPF/DMARC/TXT), so you
  can see the real mail provider and domain security posture
- Checks for a public **Gravatar** (404 means none), RDAP registration, the
  resolved IP with geo/ISP/ASN, and generated search dorks
- No breach databases, password data, inbox access or account takeover

**Temp Mail** — a real, receive-only temporary inbox in its own tab right after
OSINT (the OSINT > Email panel also has an **Open Temp Mail inbox** button):
- **New address** creates a working throw-away mailbox through the Guerrilla
  Mail public API; real mail sent to it appears in the inbox. **Copy address**
  puts it on the clipboard for sign-ups that demand an email
- **Custom name** changes the part before `@` (3–24 letters, digits, dot, dash
  or underscore) and updates the address immediately
- **Refresh inbox** checks for new mail; **Auto-refresh (20 s)** keeps checking
  while the tab is open. Double-click a message (or press Enter) to read it as
  safe plain text — HTML is converted, never rendered
- **Copy/Save inbox**, **Copy/Save message**, **Delete message** and
  **Delete mailbox** cover the usual inbox actions. Only the provider session id
  and the address are stored locally, so the inbox can be reopened after a
  restart (sessions and messages still expire provider-side)
- Deliberately **receive-only**: there is no send function, so the tool cannot
  be used for spam or mail bombing. The provider can see your connection IP —
  never use a temporary inbox for banking, passwords, identity documents or
  anything private

**OSINT > URL** — full URLs are fetched (read-only) for the real HTTP status,
page title, server header and final URL after redirects, in addition to DNS,
RDAP, geo and dorks

**OSINT > Phone number** — a passive PhoneIntel-style panel:
- Country, flag, calling code, national number and area/state prefix from the
  bundled dialing-code dataset (with a small NANP area-code map)
- Carrier, line type, international/local formats and a country-level location
  when Neutrino credentials are entered in Settings (optional)
- Community links and read-only summaries from Tellows and SpamCalls.net, plus
  a c-qui.fr search link and a country-level OpenStreetMap link/button
- Country-code and phone-type selectors (the selected country code is passed to
  Neutrino for local-format numbers)
- Category-based URL-encoded Google dorks (social networks, forums,
  classifieds, news, reputation, phone directories, etc.)
- Batch processing from a text file (one number per line, max 200 per run)
- Map location is country/area-level only — no precise device tracking, no
  account enumeration, no SMS/calls and no credential collection

**Network Scan** — a full Nmap front-end:
- 9 Zenmap-style profiles (Intense, Quick, Ping, UDP, comprehensive, etc.)
- **EXTRA NMAP FLAGS** field appends any Nmap option to the selected profile
  (for example `-p 1-1024 -sV --script safe`); bad quoting is reported instead
  of starting a broken scan
- Live raw output, parsed host table and open-port/service table; every line is
  also mirrored into the Console
- Start/Stop (F5/F6), elapsed timer, save output
- **Nmap is already inside the program**: a portable Nmap 7.993 runtime in
  `vendor\nmap-portable` is found automatically on startup — no installation,
  no administrator rights and no Windows permission prompt. Scans use Nmap's
  connect() mode, which works without a driver. A small "Npcap unavailable"
  warning in the output is expected and harmless for these profiles
- **Download & install Zenmap** in Network Scan runs the same official installer
  flow (Zenmap ships inside the Nmap package). On completion nanobi detects
  `zenmap.exe`, updates the header/status badge and enables **Open Zenmap** to
  launch the GUI. The Zenmap path is saved and re-detected on startup
- Installing the full Nmap is optional (Help > Install full Nmap). It tries the
  official download from nmap.org, then falls back to the bundled installer in
  `vendor\nmap` if the network is unavailable. The Windows administrator prompt
  is linked to the app window and the installer is tracked to completion
- Npcap is an optional add-on for raw SYN/UDP scans (`-sS`, `-sU`); those two
  profiles are labelled accordingly. Manual `nmap.exe` path selection is also
  available in Settings

**Link Intel** — a local HTTP server that generates a link:
- Visitors first see a **chat-style page** headed "Welcome to chat globle", with
  a short, clear disclosure bubble and a Continue button; no technical results
  are shown to them. Nothing on this page claims the visit is hidden or secure -
  the browser's own address-bar security indicator is controlled by the browser
  and cannot be changed by a webpage
- After they press Continue, a **waiting screen** appears while the browser
  reports real details using standard, publicly exposed APIs: operating system
  (**including Linux**), phone OS (**Android / iPhone / iPad**), CPU logical cores
  and architecture, approximate RAM, GPU/renderer, screen size, pixel ratio,
  colour depth, touch points, battery level/charging, network type/downlink/RTT,
  time zone and languages
- The exact **browser and version** (Edge, Chrome, Firefox, Safari, Opera) is
  parsed from the User-Agent and saved with each visit
- Precise location is optional: the visitor can untick it, and the browser's own
  permission prompt always applies. Coarse city/country and the matching country
  **flag** come from the IP.
- The website only ever shows "Done - you can close this page"; **all captured
  details stay in this program**. The exact link-open time, the Continue-click
  time, the delay between them, browser time and server time are saved with every
  visit, along with whether location permission was requested
- Live event table (flag, OS/phone OS, CPU, RAM, GPU, elapsed ms) with a full
  per-event detail view, JSONL history and CSV export containing every field
- No browser exploits, no hidden fingerprinting before consent, no private
  browser storage, no credential or file collection, no camera or microphone
  access. CamPhish-style fake lures are deliberately not included.
- Local `http://127.0.0.1:<port>/l/<token>` and LAN URL are displayed; allow the
  app through Windows Firewall, or forward the port / use your own tunnel for
  internet access
- Browsers label plain `http://<LAN-IP>` links "Not secure" and block geolocation
  (and camera/mic) on them. On the same PC use the displayed **Local** link
  (`http://127.0.0.1:<port>/...`), which browsers treat as a secure context. For
  visitors on other devices you need HTTPS (a valid certificate or a TLS tunnel).
  No webpage can change the browser's address-bar label or grant those permissions
  itself. Each captured visit records a `secure_context` field so you can see
  whether the browser considered the page secure

**Wi-Fi Recon** — read-only nearby network inventory using Windows `netsh`
(SSID, signal, authentication, encryption, BSSID, channel, band), with raw output
and save/copy. Scanning requires an active Wi-Fi connection: the Scan button is
disabled until `netsh wlan show interfaces` reports `State : connected`, and a
scan starts automatically on launch and when you open the tab (toggleable with
"Auto-scan when connected"). Results are colour-coded: **SSID white**, **Signal
blue**, all other columns red. No deauthentication, packet injection, evil-twin
or password recovery — full airgeddon-style attacks belong on an authorised
Linux test rig, not in this Windows app.

**Hash ID** — paste a hash to identify likely formats by length/shape (MD5,
NTLM, SHA-1/224/256/384/512, bcrypt, md5/sha256/sha512-crypt, WordPress,
Drupal, MySQL, MSSQL, Kerberos, MD4, NetNTLMv1/v2, Kerberos AS-REP, WPA/PMKID,
Cisco) and generate a hashcat **command template** for straight, combinator,
brute-force mask or hybrid attacks. Each match now shows a detail line, an
example shape and a hint. Identification is heuristic — verify modes against
hashcat's example hashes. This is guidance only: nanobi does **not** bundle
hashcat, wordlists or hash files, and never executes a cracking attack. Use only
data you are authorised to test.

**Devil Engine** — the standalone memory tool tab (the old generic **Toolbox** tab was
removed and folded into it):
- **Process Memory Scanner (read-only)** — lists running processes (pid, name,
  memory) and scans a chosen process's readable memory for a hex byte pattern
  (e.g. `4D5A` or `DEADBEEF`). Strictly read-only: nanobi never writes or
  manipulates another process; it is a viewer/scanner for your own tools and
  games. Results appear in the scanner pane and can be copied/saved.
- **Scan all processes (read-only)** — scans the chosen hex pattern across the
  listed processes.
- **Camera & mic self-test** — a page served only on `127.0.0.1` with a random
  path. Your own browser shows its normal permission prompt, the live preview
  stays in that tab, and a mic level meter (no playback) is optional. Nothing is
  recorded, saved or uploaded: the page has no recorder, no canvas export, no
  network calls (CSP `connect-src 'none'`), and it disappears when you press
  Stop or close nanobi. There is no link to share and no remote capture.

**Droid** — Android analysis, read-only by design:
- **Android Devices** lists attached phones with the official `adb devices -l`
  (serial, state, model). Authorise the USB debugging prompt on the phone first.
  nanobi does not download adb; a **Get platform-tools** button opens the official
  Android page. No shell commands are sent to the device.
- **APK Analyzer** hashes a chosen APK (SHA-256 + MD5) and reports package name,
  version, min/target SDK, launchable activity, archive entries, DEX presence,
  native libraries, v1/v2-v3 signing, and every declared permission — sensitive
  permissions (SMS, calls, contacts, camera, mic, location, storage, install
  packages, accessibility, device admin, boot, …) are marked `!` with a reason.
  Package details require `aapt` from Android build-tools; without it the hashes,
  archive contents and signing block are still shown.
- **Metasploit** is detection only: nanobi reports whether `msfconsole`/`msfvenom`
  already exist and links to the official docs and download page.

nanobi does **not** include msfvenom/Evil-Droid style payload generation, APK
injection, malicious app building, exploit execution, or phone/vehicle control.
Those are attack capabilities, not analysis.

**Console** — a local shell on this PC running with your user rights, with output,
exit codes, command history (Up/Down) and Clear. The console starts with the app
and shows a session banner (host, user, time). Tool output is mirrored into the
console automatically: My IP reports, OSINT (domain/IP, URL, email, phone,
social media), Temp Mail inbox/messages, Nmap scan lines, ping-sweep reports
and Bluetooth inventories.
Commands are your responsibility and are not logged by nanobi.

**Bluetooth** — its own tab (not buried in the Toolbox). Press **Scan devices**
to get a plain-text report that is easy to read: a scan time, a summary count,
then grouped sections for **Radios / adapters**, **Paired devices**, **Device
services** and other entries. Each device shows its name, Windows state, device
ID and the Bluetooth address Windows reports (also listed once per unique
address for easy copying; LE devices may use a private/random address). Device
names and address rows are shown in **green**; the same report is mirrored to
the Console. Copy and Save buttons export it. Opening the tab never starts a scan. It uses Windows'
present-device inventory only — no pairing, connecting, HCI commands, vehicle
access, phone control or password recovery.

The same tab now has a **PING SCANNER** instead of a single-host ping. Enter
single IPs/hostnames, CIDR (`192.168.1.0/24`), ranges (`192.168.1.1-50` or
`192.168.1.8-192.168.1.20`), wildcards (`192.168.1.*`) or a comma-separated
list. All options are visible: **Count** (1–10), **Bytes** (16–1472),
**Timeout ms** (100–5000), **Workers** (1–64 parallel hosts), **Resolve
hostname** and **Show offline**. **Start scan** runs a concurrent Windows ICMP
sweep (no root, raw socket or packet driver, unlike Linux `pingscan`/`arping`);
**Stop** halts it and **Clear** empties the results. A sortable results table
shows IP, status, hostname, MAC, received/sent, % loss, min/avg/max RTT and TTL.
Select a row for full per-host details: every reply with source, bytes, time and
TTL, plus statistics and the MAC Windows learned from ARP. **Copy results** and
**Save results** export the whole report. **LAN MACs (ARP)** reads your local
ARP cache. **Resolve MAC** pings a LAN IP and, if needed, briefly probes common
ports so Windows performs real ARP resolution. A MAC by itself cannot be
pinged: IP comes first, MAC is resolved from it; off-LAN hosts have no ARP MAC.

The **MAC ADDRESS** row adds the reverse path: enter a real LAN MAC and press
**Ping MAC address**. nanobi matches it against the live Windows ARP cache; if
it is not there yet, it runs a short ICMP sweep of your local `/24` to populate
ARP, fills **TARGETS** with the matched IP and starts the ping scan. The result
is shown in the ping report and results table with the ARP MAC. **Use report
addr** copies the first address from the Bluetooth report, but a Bluetooth BD
address is not a LAN MAC and normally has no ARP entry. **Show ping scan**
enlarges the ping pane and scrolls to the newest output. No raw ARP frames are
injected and no Bluetooth device is paired or controlled.

**Privacy** — its own tab (not in the Toolbox). **Refresh / auto-find** checks
local Tor ports (9050 / 9150 / 9051) and I2P ports (4444 / 4445 / 4446 / 7657),
then automatically finds the real **Tor Browser** and **I2P browser**
executables. It looks in the usual Windows locations (LocalAppData, AppData,
Program Files, Desktop, Downloads) and reads registry `InstallLocation` entries
for Tor Browser and I2P. The report shows the **Browser exe** separately from
the **Service / router** exe; **Launch** starts the browser when present, or the
router when no separate browser is installed. Download and About open the
official pages; **Open My IP / VPN** runs the live public IP / VPN / Tor-exit
check. Nothing is tunnelled, and no proxy, firewall or routing setting is
changed. AnonSurf's `start`, `stop`, `change`, `restart` and I2P service commands
rewrite Linux iptables and need a Linux kernel plus systemd, so they cannot be
implemented in this Windows app.

**About** — branding, logo preview (the brand sheet button), a **GitHub:
saberssr114** link button (https://github.com/saberssr114), and the
authorised-use notice.

## Logo assets

| File | Purpose |
| --- | --- |
| `assets/nanobi_logo_source.webp` | Your supplied flying-ghost artwork (black on light paper) |
| `assets/nanobi_ghost.png` | Your ghost with the background removed: white on transparency |
| `assets/nanobi_logo.png` | Wordmark used in the app and installer (ghost + "nanobi"), transparent |
| `assets/nanobi_logo.svg` | Vector companion ghostfly emblem (strict black/white) |
| `assets/nanobi_icon.ico` | Windows icon, 16–256 px, built from your ghost |
| `assets/logo_preview.html` | Brand sheet |
| `assets/countries.json` | ISO country-code to country-name map used by My IP |
| `assets/country_codes.json` | All countries with ISO numeric and international dialing codes |
| `assets/flags/*.png` | 255 country flag images shown at the top of My IP |
| `tools/make_logo.py` | Regenerates all assets from `nanobi_logo_source.webp` (needs Pillow) |
| `tools/fetch_flags.py` | Downloads the flag PNG set for every code in `countries.json` |
| `tools/fetch_country_codes.py` | Builds `country_codes.json` with numeric + dialing codes |

The artwork is cropped to the drawing, its off-white paper is turned alpha 0,
and the black strokes become white so the ghost is visible on the black UI.
The wordmark keeps the same 1280×380 shape, so the app and installer display it
at the previously tuned 320×95 size without any layout changes.

## Troubleshooting: Windows blocks the EXE

The executables are unsigned, and PyInstaller builds are often flagged by
SmartScreen or Defender even though the app is harmless. Options, easiest first:

1. When SmartScreen shows **Windows protected your PC**, click **More info** →
   **Run anyway**.
2. Right-click `dist\nanobi-scan.exe` → **Properties** → tick **Unblock** at the
   bottom, then Apply. Do the same for `dist\setup.exe`.
3. If Windows Security quarantined the file, open **Virus & threat protection →
   Protection history**, find the nanobi file and choose **Allow on device**, then
   restore it.
4. Add an exclusion: **Virus & threat protection → Manage settings → Exclusions →
   Add or remove exclusions → Add folder** → `F:\bm-build\dist` (admin needed).
5. Skip the EXE entirely: double-click **`run_nanobi_source.bat`** in this folder.
   It starts `nanobi.py` directly with Python, which SmartScreen does not block.

If nanobi still fails to start, an error dialog now shows the reason and the full
traceback is written to `%LOCALAPPDATA%\nanobi\nanobi_error.log`.

## Tests

```bat
python tools/smoke_test.py
python tools/test_linkintel.py
python tools/test_updates.py
```

These cover UI startup, XML result parsing, the mocked Nmap install flow, the
portable Nmap being discovered/labelled and actually running, the hash guide UI,
Wi-Fi connection gating/auto-scan/coloured rows, the consent page + collector,
device detection, toolbox helpers, Wi-Fi recon, hash identification, update
version comparison, Zenmap detection, and the Droid read-only device list, APK
report, Metasploit detection and local console (offline, with stubs).
