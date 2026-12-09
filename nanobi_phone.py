"""Passive phone-number OSINT for nanobi, inspired by PhoneIntel.

Country / area-code parsing uses the bundled country dialing-code dataset.
Public community sources (Tellows, SpamCalls.net, c-qui.fr) and OpenStreetMap
are linked or fetched read-only. Google dorks are generated locally. An optional
Neutrino API key enables authoritative line-type / carrier lookups.

Use only for numbers you own or are authorised to investigate.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime

from nanobi_ipinfo import country_flag, country_records

USER_AGENT = {"User-Agent": "nanobi-scan/1.0 (phone OSINT)"}
NEUTRINO_URL = "https://neutrinoapi.net/phone-validate"

# A small built-in area-code map for NANP numbers; other countries show the
# national prefix without claiming a state/region.
NANP_AREAS = {
    "201": "New Jersey", "212": "New York", "213": "California",
    "310": "California", "312": "Illinois", "314": "Missouri",
    "305": "Florida", "323": "California", "347": "New York",
    "404": "Georgia", "415": "California", "416": "Ontario, Canada",
    "425": "Washington", "512": "Texas", "602": "Arizona",
    "604": "British Columbia, Canada", "613": "Ontario, Canada",
    "617": "Massachusetts", "631": "New York", "650": "California",
    "702": "Nevada", "703": "Virginia", "713": "Texas",
    "714": "California", "718": "New York", "720": "Colorado",
    "727": "Florida", "760": "California", "773": "Illinois",
    "781": "Massachusetts", "800": "Toll-free", "818": "California",
    "832": "Texas", "858": "California", "866": "Toll-free",
    "877": "Toll-free", "888": "Toll-free", "914": "New York",
    "916": "California", "917": "New York", "929": "New York",
}

DORK_TYPES = (
    "social_networks", "forums", "classifieds", "ecommerce", "news",
    "blogs", "job_sites", "pastes", "reputation", "phone_directories",
    "people_search",
)
DORK_SITES = {
    "social_networks": "site:facebook.com OR site:instagram.com OR site:twitter.com",
    "forums": "site:reddit.com OR site:forum.*",
    "classifieds": "site:craigslist.org OR site:olx.* OR site:leboncoin.fr",
    "ecommerce": "site:ebay.* OR site:amazon.*",
    "news": "site:news.*",
    "blogs": "site:blogspot.com OR site:wordpress.com",
    "job_sites": "site:indeed.com OR site:linkedin.com",
    "pastes": "site:pastebin.com OR site:paste.org",
    "reputation": "scam OR spam OR review",
    "phone_directories": "site:whitepages.com OR site:truecaller.com OR site:tellows.com",
    "people_search": "\"phone number\" OR \"caller\"",
}


def _fetch(url: str, timeout: float = 8.0) -> str:
    request = urllib.request.Request(url, headers=USER_AGENT)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(400_000).decode("utf-8", "ignore")
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", raw,
                  flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()[:1500]


def normalize(value: str) -> str:
    text = str(value or "").strip()
    plus = text.startswith("+")
    digits = re.sub(r"\D", "", text)
    return ("+" + digits) if plus and digits else digits


def digits_only(number: str) -> str:
    return re.sub(r"\D", "", str(number or ""))


def country_from_number(number: str) -> tuple[dict, str]:
    """Match the longest dialing code from the bundled country dataset."""
    digits = digits_only(number).lstrip("00")
    records = [r for r in country_records() if r.get("calling")]
    records.sort(key=lambda r: len(digits_only(r["calling"])), reverse=True)
    for record in records:
        code = digits_only(record["calling"])
        if code and digits.startswith(code):
            national = digits[len(code):]
            # US and Canada share calling code +1; use the area code to pick.
            if code == "1":
                canadian = {"416", "438", "450", "506", "514", "579", "581",
                            "584", "587", "600", "604", "613", "647", "705",
                            "778", "819", "867", "902", "289", "343", "365",
                            "709"}
                wanted = "CA" if national[:3] in canadian else "US"
                for candidate in records:
                    if candidate.get("code") == wanted and digits_only(
                            candidate.get("calling", "")) == "1":
                        return candidate, national
            return record, national
    return {}, digits


def area_info(code: str, national: str) -> str:
    if code == "1" and len(national) >= 3:
        area = national[:3]
        return f"{area} ({NANP_AREAS.get(area, 'area code')})"
    if len(national) >= 3:
        return national[:3] + " (national prefix)"
    return ""


def google_dorks(number: str, types: tuple[str, ...] = DORK_TYPES) -> list[str]:
    queries = [f'"{number}"']
    if types == ("all",):
        types = DORK_TYPES
    for kind in types:
        site = DORK_SITES.get(kind, "")
        if site:
            queries.append(f'"{number}" {site}')
    return [f"{kind}: https://www.google.com/search?q=" + urllib.parse.quote(q)
            for kind, q in zip(("number",) + tuple(types), queries)]


def service_links(number: str) -> dict[str, str]:
    digits = digits_only(number)
    quoted = urllib.parse.quote(number)
    return {
        "tellows": f"https://www.tellows.com/num/{digits}",
        "spamcalls": f"https://spamcalls.net/en/num/{digits}",
        "c_qui_fr": "https://www.google.com/search?q=" + urllib.parse.quote(f"site:c-qui.fr {quoted}"),
        "openstreetmap": "https://www.openstreetmap.org/search?query=" + quoted,
        "google": "https://www.google.com/search?q=" + quoted,
    }


def osm_country(country_name: str) -> dict:
    """Country-level coordinates from Nominatim (not the phone's exact location)."""
    if not country_name:
        return {}
    url = "https://nominatim.openstreetmap.org/search?" + urllib.parse.urlencode(
        {"country": country_name, "format": "json", "limit": 1})
    data = json.loads(_fetch(url, timeout=8) or "[]")
    if isinstance(data, list) and data:
        item = data[0]
        return {"lat": str(item.get("lat", "")), "lon": str(item.get("lon", "")),
                "display": str(item.get("display_name", ""))[:180]}
    return {}


def neutrino_lookup(number: str, user_id: str, api_key: str,
                    country_code: str = "") -> dict:
    """Authoritative validation / line type / carrier when credentials are set."""
    if not (user_id and api_key):
        return {}
    params = {"number": number}
    if country_code:
        params["country-code"] = country_code
    url = NEUTRINO_URL + "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={
        **USER_AGENT, "User-ID": user_id, "API-Key": api_key})
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.loads(response.read(100_000).decode("utf-8", "ignore"))
    return {
        "valid": str(data.get("valid", "")),
        "type": str(data.get("type", "")),
        "carrier": str(data.get("prefix-network", "")),
        "location": str(data.get("location", "")),
        "country": str(data.get("country", "")),
        "international": str(data.get("international-number", "")),
        "local": str(data.get("local-number", "")),
    }


def community_snippet(name: str, url: str) -> dict:
    """Best-effort public page summary; the link is always provided."""
    try:
        text = _fetch(url)
        return {"source": name, "url": url, "summary": text[:700], "error": ""}
    except Exception as exc:  # noqa: BLE001
        return {"source": name, "url": url, "summary": "", "error": str(exc)[:140]}


REPORT_FIELDS = (
    ("number", "Number"), ("normalized", "Normalized"),
    ("country", "Country"), ("country_flag", "Flag"),
    ("calling_code", "Calling code"), ("national", "National number"),
    ("area", "Area / state"), ("country_code_selected", "Selected country"),
    ("requested_type", "Requested type"), ("line_type", "Line type"),
    ("carrier", "Carrier"), ("location", "Location"),
    ("e164", "International format"), ("local", "Local format"),
    ("coordinates", "Map coordinates"), ("map_url", "OpenStreetMap link"),
    ("links", "Community links"), ("dorks", "Google dorks"),
    ("tellows", "Tellows"), ("spamcalls", "SpamCalls.net"),
    ("c_qui", "c-qui.fr"), ("errors", "Errors"),
)


def as_text(report: dict) -> str:
    lines = ["PHONE NUMBER OSINT", "=" * 56]
    for key, label in REPORT_FIELDS:
        value = report.get(key, "")
        if isinstance(value, dict):
            text = "\n".join(f"    {k}: {v}" for k, v in value.items() if v) or "-"
        elif isinstance(value, list):
            text = "\n".join("    " + str(v) for v in value) or "-"
        else:
            text = str(value) if value else "-"
        lines.append(f"{label}: {text}")
    return "\n".join(lines)


def run(number: str, neutrino_id: str = "", neutrino_key: str = "",
        country_code: str = "", requested_type: str = "") -> dict:
    """Run all available passive phone checks for one number."""
    normalized = normalize(number)
    if country_code and not normalized.startswith("+"):
        normalized = "+" + digits_only(normalized)
    record, national = country_from_number(normalized)
    if country_code and not record:
        for candidate in country_records():
            if candidate.get("code") == country_code.upper():
                record = candidate
                national = digits_only(normalized).lstrip("00")
                break
    code = digits_only(record.get("calling", ""))
    result: dict = {
        "number": number, "normalized": normalized,
        "country": record.get("name", ""),
        "country_flag": country_flag(record.get("code", "")),
        "calling_code": record.get("calling", ""),
        "national": national, "area": area_info(code, national),
        "country_code_selected": country_code.upper(),
        "requested_type": requested_type or "any",
        "errors": [],
    }
    links = service_links(normalized)
    result["links"] = links

    if neutrino_id and neutrino_key:
        try:
            data = neutrino_lookup(normalized, neutrino_id, neutrino_key,
                                   country_code.upper())
            result["line_type"] = data.get("type", "")
            result["carrier"] = data.get("carrier", "")
            result["location"] = data.get("location", "")
            result["e164"] = data.get("international", "")
            result["local"] = data.get("local", "")
            if data.get("country"):
                result["country"] = data["country"]
            if data.get("type") == "mobile" and not data.get("carrier"):
                result["carrier"] = "mobile (carrier not reported for this prefix)"
        except Exception as exc:  # noqa: BLE001
            result["errors"].append("Neutrino: " + str(exc)[:140])
    else:
        result["errors"].append("Carrier/line type needs Neutrino credentials in Settings.")

    try:
        coords = osm_country(result["country"])
        if coords:
            result["coordinates"] = f"{coords['lat']}, {coords['lon']} (country-level)"
            result["map_url"] = (
                "https://www.openstreetmap.org/?mlat=" + coords["lat"] +
                "&mlon=" + coords["lon"] + "#map=6/" + coords["lat"] + "/" + coords["lon"])
        else:
            result["map_url"] = links["openstreetmap"]
    except Exception as exc:  # noqa: BLE001
        result["errors"].append("OpenStreetMap: " + str(exc)[:140])
        result["map_url"] = links["openstreetmap"]

    for key, name in (("tellows", "tellows"), ("spamcalls", "SpamCalls.net")):
        try:
            result[key] = community_snippet(name, links[key])
        except Exception as exc:  # noqa: BLE001
            result[key] = {"url": links[key], "summary": "", "error": str(exc)[:120]}
    result["c_qui"] = links["c_qui_fr"]
    result["dorks"] = google_dorks(normalized)
    return result


def batch_numbers(path: str) -> list[str]:
    """Read one phone number per line (blank lines and # comments ignored)."""
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        return [line.strip() for line in handle
                if line.strip() and not line.lstrip().startswith("#")]
