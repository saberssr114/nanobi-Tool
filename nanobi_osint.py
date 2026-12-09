"""Passive OSINT checks for nanobi, inspired by the OpenOSINT project.

Only public, no-key sources are used: DNS-over-HTTPS (Cloudflare), RDAP,
IP geolocation, GDELT news and generated search-dork URLs. Every result records
its source. Active scanning, credential collection and per-platform account
lookups are deliberately not included.

Use only on systems and subjects you own or are authorised to investigate.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from nanobi_linkintel import country_flag, geo_lookup
from nanobi_tools import rdap

DOH_URL = "https://cloudflare-dns.com/dns-query"
GDELT_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
CERT_URL = "https://crt.sh/json/v1/?q="
HEADERS = {"User-Agent": "nanobi-scan/1.0 (OSINT)", "Accept": "application/dns-json"}
DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


def _json(url: str, timeout: float = 8.0) -> dict:
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read(2_000_000).decode("utf-8", "ignore"))


def is_email(target: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", target.strip()))


def domain_of(target: str) -> str:
    value = target.strip().lower()
    if "@" in value and "://" not in value:
        value = value.rsplit("@", 1)[-1]
    value = re.sub(r"^https?://", "", value).split("/")[0].split(":")[0]
    return value.rstrip(".")


def dns_record(target: str, record_type: str) -> list[str]:
    """Query one DNS record type through Cloudflare's public DoH endpoint."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": target, "type": record_type})
    data = _json(url)
    answers = []
    for item in data.get("Answer", []) or []:
        value = str(item.get("data", "")).strip('"')
        if value:
            answers.append(value)
    return sorted(set(answers))


def dns_records(target: str) -> dict[str, list[str]]:
    """Collect the common DNS record types in parallel."""
    out: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=len(DNS_TYPES)) as pool:
        futures = {rtype: pool.submit(dns_record, target, rtype) for rtype in DNS_TYPES}
        for rtype, future in futures.items():
            try:
                out[rtype] = future.result(timeout=12)
            except Exception as exc:  # noqa: BLE001
                out[rtype] = []
                out[rtype + "_error"] = [str(exc)[:120]]
    return out


def gdelt_news(target: str, limit: int = 8) -> list[dict]:
    """Recent public news mentions from GDELT (no API key)."""
    url = GDELT_URL + "?" + urllib.parse.urlencode({
        "query": f'"{target}"', "mode": "artlist", "maxrecords": limit,
        "format": "json", "sort": "datedesc",
    })
    data = _json(url, timeout=10)
    articles = []
    for item in data.get("articles", []) or []:
        articles.append({
            "title": str(item.get("title", ""))[:180],
            "date": str(item.get("seendate", "")),
            "source": str(item.get("sourcecountry", "")),
            "url": str(item.get("url", "")),
        })
    return articles


def exposure_grade(domain: str, dns: dict[str, list[str]]) -> dict:
    """Passive email/DNS hygiene grade (SPF, DMARC, DMARC report address)."""
    txt = dns.get("TXT", []) or []
    spf = any(v.lower().startswith("v=spf1") for v in txt)
    dmarc_records = dns_record(f"_dmarc.{domain}", "TXT") if domain else []
    dmarc = any(v.lower().startswith("v=dmarc1") for v in dmarc_records)
    rua = any("rua=" in v.lower() for v in dmarc_records)
    score = (35 if spf else 0) + (40 if dmarc else 0) + (25 if rua else 0)
    grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else \
            "D" if score >= 25 else "F"
    findings = []
    if not spf:
        findings.append("[MEDIUM] No SPF TXT record found")
    if not dmarc:
        findings.append("[HIGH] No DMARC record found at _dmarc." + domain)
    elif not rua:
        findings.append("[LOW] DMARC has no aggregate report address (rua)")
    return {
        "grade": grade, "score": score, "spf": spf, "dmarc": dmarc,
        "rua": rua, "findings": findings,
        "source": "DNS-over-HTTPS (Cloudflare)",
    }


def geo_details(ip: str) -> dict:
    """Geo/ISP lookup with a second HTTPS source when the first is rate-limited."""
    geo = geo_lookup(ip)
    if geo:
        return geo
    try:
        url = f"https://ipapi.co/{urllib.parse.quote(ip)}/json/"
        request = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.loads(response.read(65_536).decode("utf-8", "ignore"))
        if data.get("country_code"):
            return {
                "status": "success",
                "country": data.get("country_name", ""),
                "countryCode": data.get("country_code", ""),
                "regionName": data.get("region", ""),
                "city": data.get("city", ""),
                "isp": data.get("org", ""),
                "org": data.get("org", ""),
                "as": (f"AS{data['asn']}" if data.get("asn") else ""),
                "query": ip,
            }
    except Exception:  # noqa: BLE001 - fallback is best-effort
        pass
    return {}


def gravatar_status(email: str) -> str:
    """Check whether the email has a public Gravatar (no login, no data leak)."""
    digest = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404&s=64"
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=6) as response:
            return ("public Gravatar profile found" if response.status == 200
                    else f"HTTP {response.status}")
    except urllib.error.HTTPError as exc:
        return "no public Gravatar (404)" if exc.code == 404 else f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return "check failed: " + str(exc)[:80]


def http_probe(url: str) -> dict:
    """Fetch a public URL and return its real status, title and server."""
    request = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) nanobi-scan",
        "Accept": "text/html,*/*",
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        body = response.read(300_000).decode(
            response.headers.get_content_charset() or "utf-8", "ignore")
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = re.sub(r"\s+", " ", match.group(1)).strip()[:160] if match else ""
        return {
            "http_status": str(response.status),
            "http_title": title,
            "http_server": response.headers.get("Server", ""),
            "http_final": response.geturl(),
        }


def generate_dorks(target: str) -> list[tuple[str, str]]:
    """Search URLs only - nothing is fetched from the search engines."""
    quoted = urllib.parse.quote(f'"{target}"')
    return [
        ("Google", "https://www.google.com/search?q=" + quoted),
        ("Bing", "https://www.bing.com/search?q=" + quoted),
        ("GitHub code", "https://github.com/search?q=" + quoted + "&type=code"),
        ("DuckDuckGo", "https://duckduckgo.com/?q=" + quoted),
    ]


def certificate_transparency(domain: str) -> list[dict]:
    """Public TLS certificate history via crt.sh (passive, no key needed)."""
    data = _json(CERT_URL + urllib.parse.quote(domain, safe="*"))
    certs: list[dict] = []
    for item in data or []:
        if not isinstance(item, dict):
            continue
        certs.append({
            "name_value": str(item.get("name_value") or ""),
            "issuer": str(item.get("issuer_name") or ""),
            "not_before": str(item.get("not_before") or ""),
            "not_after": str(item.get("not_after") or ""),
        })
    return certs


REPORT_SECTIONS = (
    ("target", "Target"), ("target_type", "Target type"), ("checked_at", "Checked at"),
    ("domain", "Domain"), ("email", "Email"), ("email_domain", "Email domain"),
    ("gravatar", "Gravatar"), ("grade", "Exposure grade"), ("score", "Score"),
    ("spf", "SPF record"), ("dmarc", "DMARC record"), ("rua", "DMARC rua"),
    ("findings", "Findings"), ("public_ip", "Resolved IP"),
    ("country_flag", "Country flag"), ("country", "Country"),
    ("city", "City"), ("isp", "ISP"), ("asn", "ASN"),
    ("registration", "RDAP registration"),
    ("http_status", "HTTP status"), ("http_title", "Page title"),
    ("http_server", "HTTP server"), ("http_final", "Final URL"),
    ("dns", "DNS records"),
    ("dorks", "Generated dorks"), ("news", "Recent news"), ("errors", "Errors"),
    ("certs", "TLS certificates"),
)


def as_text(report: dict) -> str:
    lines = ["PASSIVE OSINT REPORT", "=" * 60]
    for key, label in REPORT_SECTIONS:
        value = report.get(key, "")
        if isinstance(value, list):
            text = "\n".join("    " + str(v) for v in value) if value else "-"
        elif isinstance(value, dict):
            text = "\n".join(f"    {k}: {v}" for k, v in value.items()) if value else "-"
        else:
            text = str(value) if value else "-"
        lines.append(f"{label}: {text}")
    return "\n".join(lines)


def run(target: str) -> dict:
    """Run every no-key passive check for a domain, IP or email address."""
    raw = target.strip()
    domain = domain_of(raw)
    email = is_email(raw)
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain))
    is_url = raw.lower().startswith(("http://", "https://"))
    result: dict = {
        "target": raw, "domain": domain,
        "target_type": ("email" if email else "url" if is_url
                        else "ip" if is_ip else "domain"),
        "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "errors": [],
    }
    if not domain:
        result["errors"].append("Enter a domain, IP address, URL or email.")
        return result
    if email:
        result["email"] = raw
        result["email_domain"] = domain
        try:
            result["gravatar"] = gravatar_status(raw)
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"Gravatar: {exc}"[:160])
    if is_url:
        try:
            result.update(http_probe(raw))
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"HTTP: {exc}"[:160])

    dns: dict[str, list[str]] = {}
    try:
        dns = dns_records(domain)
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"DNS: {exc}"[:160])
    result["dns"] = dns

    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        try:
            exposure = exposure_grade(domain, dns)
            result.update({k: exposure[k] for k in
                           ("grade", "score", "spf", "dmarc", "rua", "findings")})
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"Exposure: {exc}"[:160])

    try:
        registration = rdap(domain)
        if "error" in registration and domain.endswith((".com", ".net")):
            tld = domain.rsplit(".", 1)[-1]
            registration = rdap(domain, base=f"https://rdap.verisign.com/{tld}/v1/domain/")
        result["registration"] = (
            {k: v for k, v in registration.items() if k != "error" and v}
            if "error" not in registration else {})
        if "error" in registration:
            result["errors"].append("RDAP: " + registration["error"][:120])
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"RDAP: {exc}"[:160])

    addresses = dns.get("A", []) or ([domain] if
                                     re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) else [])
    if addresses:
        try:
            geo = geo_details(addresses[0])
            result["public_ip"] = addresses[0]
            if geo:
                result["country"] = geo.get("country", "")
                result["country_flag"] = country_flag(geo.get("countryCode", ""))
                result["city"] = geo.get("city", "")
                result["isp"] = geo.get("isp", "") or geo.get("org", "")
                result["asn"] = geo.get("as", "")
            else:
                result["errors"].append(
                    "GeoIP: both public geo sources failed or are rate-limited")
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"GeoIP: {exc}"[:160])

    result["dorks"] = [f"{name}: {url}" for name, url in generate_dorks(domain)]
    try:
        result["news"] = [f"{a['date']} {a['title']} - {a['url']}"
                          for a in gdelt_news(domain)]
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"GDELT: {exc}"[:160])
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        try:
            result["certs"] = certificate_transparency(domain)
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"TLS certs: {exc}"[:160])
    return result
