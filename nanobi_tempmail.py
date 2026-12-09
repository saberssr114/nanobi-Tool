"""Temporary (disposable) inbox client for nanobi.

Uses Guerrilla Mail's public API to create a real mailbox that can receive
ordinary email for a short time. It is receive-only: there is no send function,
so it cannot be used for spam or mail bombing. Nothing is uploaded from this PC;
the only thing saved locally is the provider session id needed to reopen the
same inbox.

Use it for throw-away sign-ups you do not want linked to your real address.
Never use a temporary inbox for banking, passwords, identity documents or
anything private, and remember the provider can see your connection IP.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime

BASE = "https://api.guerrillamail.com/ajax.php"
TIMEOUT = 15.0
HEADERS = {
    "User-Agent": "nanobi-scan/1.0 (temp mail)",
    "Accept": "application/json",
}
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,23}$")


class TempMailError(Exception):
    """Raised when the temporary-mail provider cannot satisfy a request."""


def valid_alias(alias: str) -> bool:
    """A custom local part: 3-24 letters, digits, dot, dash or underscore."""
    return bool(ALIAS_RE.fullmatch(str(alias or "").strip().lower()))


def _api(function: str, sid: str = "", *, _allow_non_dict: bool = False,
         _allow_empty: bool = False, **params) -> dict:
    query = {"f": function, "ip": "127.0.0.1", "agent": "nanobi-scan"}
    query.update(params)
    if sid:
        query["sid_token"] = sid
    url = BASE + "?" + urllib.parse.urlencode(query, doseq=True)
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            payload = response.read(1_000_000).decode("utf-8", "ignore")
    except Exception as exc:  # noqa: BLE001 - network errors vary by platform
        raise TempMailError(str(exc)[:200]) from exc
    if not payload.strip():
        # del_email answers with an empty body on success.
        if _allow_empty:
            return {"success": True}
        raise TempMailError("the provider returned an empty response")
    try:
        data = json.loads(payload)
    except ValueError as exc:
        if _allow_empty:
            return {"success": True}
        raise TempMailError("the provider returned an unexpected response") from exc
    if not isinstance(data, dict):
        # forget_me answers with a bare true/false instead of a JSON object.
        if _allow_non_dict:
            return {"success": bool(data)}
        raise TempMailError("the provider returned an unexpected response")
    if data.get("error"):
        raise TempMailError(str(data["error"])[:200])
    return data


def _timestamp(value) -> tuple[int, str]:
    """Return (unix seconds, readable local time) for the provider's field."""
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return 0, ""
    if seconds <= 0:
        return 0, ""
    try:
        local = datetime.fromtimestamp(seconds).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        local = ""
    return seconds, local


def html_to_text(value: str) -> str:
    """Convert an HTML mail body to safe, readable text (never rendered)."""
    text = re.sub(r"(?is)<(script|style)\b.*?>.*?</\1>", " ", value or "")
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6]|table)\s*>", "\n", text)
    text = re.sub(r"(?i)<li\b[^>]*>", "\n* ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text).replace("\xa0", " ")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def new_mailbox(alias: str = "") -> dict:
    """Create a real temporary address; optionally set its local part."""
    data = _api("get_email_address")
    sid = str(data.get("sid_token", "") or "")
    if not sid:
        raise TempMailError("the provider did not return a session")
    address = str(data.get("email_addr", "") or "")
    alias = str(alias or "").strip().lower()
    if alias:
        if not valid_alias(alias):
            raise TempMailError(
                "Custom name must be 3-24 characters: a-z, 0-9, dot, dash "
                "or underscore.")
        data = _api("set_email_user", sid, email_user=alias)
        address = str(data.get("email_addr", address) or address)
    return {"address": address, "sid": sid}


def set_alias(sid: str, alias: str) -> dict:
    """Change the local part of the current temporary address."""
    alias = str(alias or "").strip().lower()
    if not valid_alias(alias):
        raise TempMailError(
            "Custom name must be 3-24 characters: a-z, 0-9, dot, dash or "
            "underscore.")
    data = _api("set_email_user", sid, email_user=alias)
    return {"address": str(data.get("email_addr", "") or ""), "sid": sid}


def inbox(sid: str) -> dict:
    """Fetch the current inbox list."""
    data = _api("get_email_list", sid, offset=0)
    rows: list[dict] = []
    for item in data.get("list") or []:
        if not isinstance(item, dict):
            continue
        _seconds, date = _timestamp(item.get("mail_timestamp"))
        if not date:
            date = str(item.get("mail_date", "") or "").strip()
        rows.append({
            "id": str(item.get("mail_id", "") or ""),
            "from": str(item.get("mail_from", "") or ""),
            "subject": str(item.get("mail_subject", "") or "(no subject)"),
            "excerpt": str(item.get("mail_excerpt", "") or ""),
            "date": date,
            "read": str(item.get("mail_read", "0")) == "1",
        })
    return {"address": str(data.get("email", "") or ""), "rows": rows}


def fetch(sid: str, mail_id: str) -> dict:
    """Read one message as plain text, plus attachment names."""
    data = _api("fetch_email", sid, email_id=str(mail_id))
    body = str(data.get("mail_body", "") or "")
    content_type = str(data.get("content_type", "") or "").lower()
    if "html" in content_type or re.search(r"<[a-zA-Z!/][^>]*>", body):
        body = html_to_text(body)
    _seconds, date = _timestamp(data.get("mail_timestamp"))
    if not date:
        date = str(data.get("mail_date", "") or "").strip()
    attachments: list[str] = []
    raw_attachments = data.get("attachments")
    if raw_attachments is None:
        raw_attachments = data.get("att")
    if isinstance(raw_attachments, list):
        for item in raw_attachments:
            if isinstance(item, dict):
                name = item.get("filename") or item.get("name") or "attachment"
                size = item.get("size")
                attachments.append(
                    f"{name} ({int(size) / 1024:.0f} KB)" if size else str(name))
            elif item:
                attachments.append(str(item))
    elif isinstance(raw_attachments, int) and raw_attachments > 0:
        attachments.append(
            f"{raw_attachments} attachment(s) - download in a browser")
    return {
        "id": str(data.get("mail_id", "") or mail_id),
        "from": str(data.get("mail_from", "") or ""),
        "to": str(data.get("mail_recipient", "") or ""),
        "subject": str(data.get("mail_subject", "") or "(no subject)"),
        "date": date,
        "body": body,
        "attachments": attachments,
    }


def delete(sid: str, ids: list[str]) -> bool:
    """Delete one or more messages from the mailbox."""
    ids = [str(item) for item in ids if str(item)]
    if not ids:
        return False
    _api("del_email", sid, _allow_non_dict=True, _allow_empty=True,
         **{"email_ids[]": ids})
    return True


def forget(sid: str) -> bool:
    """Abandon the mailbox immediately (the provider removes the session)."""
    _api("forget_me", sid, _allow_non_dict=True)
    return True


def as_inbox_text(report: dict) -> str:
    """Readable inbox export used by Copy/Save and the Console."""
    rows = report.get("rows", [])
    lines = [
        "TEMP MAIL INBOX",
        "===============",
        f"Address : {report.get('address', '')}",
        f"Messages: {len(rows)}",
        "",
    ]
    for row in rows:
        flag = " " if row.get("read") else "*"
        lines.append(f"{flag} [{row.get('date', '')}] {row.get('from', '')}")
        lines.append(f"    {row.get('subject', '')}")
        if row.get("excerpt"):
            lines.append(f"    {row['excerpt']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def as_message_text(message: dict) -> str:
    """Readable single-message export used by Copy/Save and the Console."""
    lines = [
        "TEMP MAIL MESSAGE",
        "=================",
        f"From    : {message.get('from', '')}",
        f"To      : {message.get('to', '')}",
        f"Subject : {message.get('subject', '')}",
        f"Date    : {message.get('date', '')}",
    ]
    if message.get("attachments"):
        lines.append("Files   : " + ", ".join(message["attachments"]))
    lines += ["", str(message.get("body", "")).strip() or "(empty message)"]
    return "\n".join(lines) + "\n"
