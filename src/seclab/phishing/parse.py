"""Parse an RFC 5322 message into the fields the scorer needs.

This parser does not fetch URLs, open attachments, or render HTML.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

_AUTH_METHOD = re.compile(
    r"\b(?P<method>spf|dkim|dmarc)\s*=\s*"
    r"(?P<result>pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)",
    re.IGNORECASE,
)
_RECEIVED = re.compile(r"from\s+(?P<from>\S+).*?\bby\s+(?P<by>\S+)", re.IGNORECASE | re.DOTALL)
_IPV4 = re.compile(r"\[(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\]")
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_ANCHOR = re.compile(
    r"<a\s[^>]*href\s*=\s*[\"'](?P<href>[^\"']+)[\"'][^>]*>(?P<text>.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
_TAG = re.compile(r"<[^>]+>")
_TRAILING = ".,);]>'\"}"


@dataclass
class ReceivedHop:
    raw: str
    from_host: str | None
    by_host: str | None
    from_ip: str | None


@dataclass
class HtmlLink:
    href: str
    text: str


@dataclass
class ParsedMessage:
    subject: str
    from_display: str
    from_address: str
    reply_to: list[str]
    return_path: str | None
    message_id: str
    date: str
    authentication: dict[str, str]
    received: list[ReceivedHop] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    html_links: list[HtmlLink] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    body_excerpt: str = ""
    parse_notes: list[str] = field(default_factory=list)


def domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    host = address.rsplit("@", 1)[1].strip().strip(">")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.strip().lower().rstrip(".")
    return host or None


def _clean_url(value: str) -> str:
    return value.strip().strip(_TRAILING)


def _text_from_html(value: str) -> str:
    compact = _TAG.sub(" ", value)
    return re.sub(r"\s+", " ", compact).strip()


def _authentication(headers: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    # The first Authentication-Results header is the one inserted most recently.
    for header in headers:
        for match in _AUTH_METHOD.finditer(header):
            method = match.group("method").lower()
            found.setdefault(method, match.group("result").lower())
    return found


def _received(headers: list[str]) -> list[ReceivedHop]:
    hops: list[ReceivedHop] = []
    for header in headers:
        match = _RECEIVED.search(header)
        ip_match = _IPV4.search(header)
        hops.append(
            ReceivedHop(
                raw=re.sub(r"\s+", " ", header).strip()[:500],
                from_host=match.group("from").strip("();") if match else None,
                by_host=match.group("by").strip("();") if match else None,
                from_ip=ip_match.group("ip") if ip_match else None,
            )
        )
    return hops


def _walk_parts(message: object) -> tuple[list[str], list[HtmlLink], list[str], str]:
    urls: list[str] = []
    links: list[HtmlLink] = []
    attachments: list[str] = []
    excerpt = ""
    for part in message.walk():  # type: ignore[attr-defined]
        if part.get_content_maintype() == "multipart":
            continue
        filename = part.get_filename()
        if filename:
            attachments.append(str(filename).strip())
        content_type = part.get_content_type()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            payload = part.get_content()
        except (KeyError, LookupError, ValueError):
            payload = ""
        if not isinstance(payload, str):
            continue
        if content_type == "text/html":
            for match in _ANCHOR.finditer(payload):
                href = _clean_url(match.group("href"))
                text = _text_from_html(match.group("text"))
                if href:
                    links.append(HtmlLink(href=href, text=text))
                    urls.append(href)
            visible = _text_from_html(payload)
        else:
            visible = payload
        for match in _URL.findall(visible):
            urls.append(_clean_url(match))
        if not excerpt and visible.strip():
            excerpt = re.sub(r"\s+", " ", visible).strip()[:400]
    # Preserve order while dropping duplicates.
    deduped = list(dict.fromkeys(url for url in urls if url))
    return deduped, links, attachments, excerpt


def parse_eml(raw: bytes) -> ParsedMessage:
    if not raw.strip():
        raise ValueError("The file is empty.")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    from_display, from_address = parseaddr(str(message.get("From", "")))
    reply_pairs = getaddresses(message.get_all("Reply-To", []))
    reply_to = [addr for _, addr in reply_pairs if addr]
    return_display, return_addr = parseaddr(str(message.get("Return-Path", "")))
    del return_display
    notes: list[str] = []
    if message.defects:
        notes.append("The parser recorded message defects. Treat the headers with care.")
    urls, links, attachments, excerpt = _walk_parts(message)
    return ParsedMessage(
        subject=str(message.get("Subject", "")),
        from_display=from_display,
        from_address=from_address,
        reply_to=reply_to,
        return_path=return_addr or None,
        message_id=str(message.get("Message-ID", "")),
        date=str(message.get("Date", "")),
        authentication=_authentication(message.get_all("Authentication-Results", [])),
        received=_received(message.get_all("Received", [])),
        urls=urls,
        html_links=links,
        attachments=attachments,
        body_excerpt=excerpt,
        parse_notes=notes,
    )
