"""Public social-profile resolver for the OSINT tab.

Given a username or any public profile link, build the public profile address
for the common social platforms. It never logs in, never bypasses a login wall
and never scrapes private data: it only opens public pages and reports basic
HTTP reachability.

Run: imported by nanobi.py
"""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

# platform, public profile URL template, short note about what is public
PLATFORMS: list[tuple[str, str, str]] = [
    ("Facebook", "https://www.facebook.com/{u}", "public page if the owner allows it"),
    ("Instagram", "https://www.instagram.com/{u}/", "login wall for most details"),
    ("Telegram", "https://t.me/{u}", "public username/channel page"),
    ("YouTube", "https://www.youtube.com/@{u}", "channel page"),
    ("TikTok", "https://www.tiktok.com/@{u}", "public profile"),
    ("Snapchat", "https://www.snapchat.com/add/{u}", "add-profile page"),
    ("X / Twitter", "https://x.com/{u}", "public profile"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}", "login wall for details"),
    ("GitHub", "https://github.com/{u}", "public profile and API"),
    ("Pinterest", "https://www.pinterest.com/{u}/", "public profile"),
    ("Reddit", "https://www.reddit.com/user/{u}/", "public profile"),
    ("Twitch", "https://www.twitch.tv/{u}", "public channel"),
    ("Threads", "https://www.threads.net/@{u}", "public profile"),
    ("Bluesky", "https://bsky.app/profile/{u}.bsky.social", "public profile"),
    ("Tumblr", "https://{u}.tumblr.com/", "public blog"),
    ("Mastodon", "https://mastodon.social/@{u}", "public profile"),
]

_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BLUESKY_SUFFIX = ".bsky.social"


def extract_handle(target: str) -> str:
    """Return a clean handle from a username or a profile URL.

    Examples:
        "@name"                        -> "name"
        "instagram.com/name/"          -> "name"
        "https://t.me/name?x=1"        -> "name"
        "https://youtube.com/@name"    -> "name"
        "name.bsky.social"             -> "name"
    """
    value = (target or "").strip()
    if not value:
        return ""
    if value.startswith("@"):
        value = value[1:]
    if "://" not in value and "/" in value:
        value = "https://" + value
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        path = parsed.path.strip("/")
        if not path:
            return ""
        value = path.split("/")[-1]
        if value.lower().startswith("profile.php"):
            return ""
    value = value.split("?")[0].split("#")[0].strip().strip("/").lstrip("@")
    if value.lower().endswith(_BLUESKY_SUFFIX):
        value = value[: -len(_BLUESKY_SUFFIX)]
    return value if _HANDLE_RE.match(value) else ""


def profiles(handle: str) -> list[dict]:
    """Build one public profile row per platform."""
    return [
        {
            "platform": name,
            "url": template.format(u=handle),
            "note": note,
            "status": "not checked",
        }
        for name, template, note in PLATFORMS
    ]


def search_url(handle: str) -> str:
    """Google query that looks for the handle across social sites."""
    sites = " OR ".join(
        f"site:{domain}"
        for domain in (
            "facebook.com", "instagram.com", "t.me", "youtube.com",
            "tiktok.com", "snapchat.com", "x.com", "linkedin.com",
            "github.com", "reddit.com",
        )
    )
    return "https://www.google.com/search?q=" + urllib.parse.quote(
        f'"{handle}" ({sites})'
    )


def check(url: str, timeout: float = 5.0) -> str:
    """Return a plain HTTP reachability label for a public URL.

    This is only a hint: many sites answer 200 with a login page or an empty
    app shell, and others block automated requests. It never signs in.
    """
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            code = response.status
            return "reachable" if code == 200 else f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "not found (404)"
        if exc.code in (401, 403, 429):
            return f"blocked/login wall ({exc.code})"
        return f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001 - network errors are data here
        return "unreachable (" + str(exc)[:60] + ")"


def check_all(rows: list[dict], workers: int = 8) -> list[dict]:
    """Check every row in parallel and return the updated rows."""
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        statuses = list(pool.map(lambda row: check(row["url"]), rows))
    for row, status in zip(rows, statuses):
        row["status"] = status
    return rows


def as_text(handle: str, rows: list[dict]) -> str:
    """Plain-text report used by the OSINT report pane and the Console."""
    lines = [f"SOCIAL MEDIA PROFILES for @{handle}", ""]
    for row in rows:
        lines.append(f"{row['platform']:<12} {row['url']}")
        lines.append(f"{'':<12} {row['note']} | status: {row['status']}")
    lines.append("")
    lines.append("Public pages only. nanobi does not log in, scrape private data")
    lines.append("or bypass privacy settings. Login-walled details stay hidden.")
    return "\n".join(lines)
