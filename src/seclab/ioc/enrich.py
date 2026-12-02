"""Classify indicators and decide whether an external lookup is appropriate.

External lookups are optional. RFC 1918, RFC 5737, and RFC 2606 names are
never sent to a reputation service. Email addresses are not sent either.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
from typing import Any
from urllib.parse import urlparse

from seclab.http import LookupError, get_json

_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")

_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")

_RESERVED_EXACT = {
    "example",
    "example.com",
    "example.net",
    "example.org",
    "invalid",
    "test",
    "localhost",
}
_RESERVED_SUFFIXES = (
    ".example",
    ".example.com",
    ".example.net",
    ".example.org",
    ".invalid",
    ".test",
    ".localhost",
    ".local",
)

VT_ENDPOINTS = {
    "ipv4": "https://www.virustotal.com/api/v3/ip_addresses/{value}",
    "ipv6": "https://www.virustotal.com/api/v3/ip_addresses/{value}",
    "domain": "https://www.virustotal.com/api/v3/domains/{value}",
    "md5": "https://www.virustotal.com/api/v3/files/{value}",
    "sha1": "https://www.virustotal.com/api/v3/files/{value}",
    "sha256": "https://www.virustotal.com/api/v3/files/{value}",
}


def classify(value: str) -> str:
    text = value.strip()
    if text.lower().startswith(("http://", "https://")):
        host = urlparse(text).hostname
        if host:
            return "url"
    if _EMAIL.match(text) and classify(text.rsplit("@", 1)[1]) == "domain":
        return "email"
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        return "ipv6" if ":" in text else "ipv4"
    if _SHA256.match(text):
        return "sha256"
    if _SHA1.match(text):
        return "sha1"
    if _MD5.match(text):
        return "md5"
    if _DOMAIN.match(text):
        return "domain"
    return "unknown"


def reserved_domain_reason(domain: str) -> str | None:
    name = domain.strip().lower().rstrip(".")
    if name in _RESERVED_EXACT or name.endswith(_RESERVED_SUFFIXES):
        return "RFC 2606 or local reserved name. External lookup skipped."
    return None


def external_ip_skip_reason(value: str) -> str | None:
    """Return a skip reason, or None when the address may be looked up.

    Raises ValueError when `value` is not an IP address.
    """

    addr = ipaddress.ip_address(value)
    for network in _DOC_NETWORKS:
        if addr in network:
            return "RFC 5737 or RFC 3849 documentation address. External lookup skipped."
    if addr in _CGNAT:
        return "Shared address space (RFC 6598). External lookup skipped."
    if addr.is_private:
        return "RFC 1918 or unique-local address. External lookup skipped."
    if addr.is_loopback:
        return "Loopback address. External lookup skipped."
    if addr.is_link_local:
        return "Link-local address. External lookup skipped."
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified or not addr.is_global:
        return "Non-routable or reserved address. External lookup skipped."
    return None


def _skip_reason(kind: str, value: str) -> str | None:
    if kind == "unknown":
        return "The value is not an IP, domain, URL, hash, or email."
    if kind == "email":
        return (
            "Email addresses are not sent to VirusTotal by this tool. "
            "Check breach exposure only with authorization. See docs/osint/legal-and-ethics.md."
        )
    if kind == "url":
        host = urlparse(value).hostname or ""
        try:
            reason = external_ip_skip_reason(host)
        except ValueError:
            reason = reserved_domain_reason(host)
        return reason
    if kind in {"ipv4", "ipv6"}:
        return external_ip_skip_reason(value)
    if kind == "domain":
        return reserved_domain_reason(value)
    return None


def _read_lines(text: str) -> list[str]:
    values: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 2048:
            values.append(line[:2048])
            continue
        values.append(line)
    return list(dict.fromkeys(values))


def _vt_lookup(
    kind: str, value: str, api_key: str, timeout: float, opener: Any | None
) -> dict[str, Any]:
    if kind == "url":
        url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        endpoint = VT_ENDPOINTS[kind].format(value=value)
    payload = get_json(
        endpoint,
        headers={"x-apikey": api_key},
        timeout=timeout,
        secrets=[api_key],
        opener=opener,
    )
    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats")
    return {"last_analysis_stats": stats}


def enrich_indicators(
    values: list[str],
    *,
    context: dict[str, str] | None = None,
    lookup: bool = False,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    notes = context or {}
    api_key = os.environ.get("VT_API_KEY", "")
    indicators: list[dict[str, Any]] = []
    for value in values:
        kind = classify(value)
        reason = _skip_reason(kind, value)
        entry: dict[str, Any] = {
            "value": value,
            "type": kind,
            "external_lookup": "not_requested",
            "skip_reason": "",
            "local_note": notes.get(value),
            "virustotal": None,
        }
        if reason:
            entry["external_lookup"] = "skipped"
            entry["skip_reason"] = reason
        elif not lookup:
            entry["skip_reason"] = "Lookup was not requested."
        elif kind not in VT_ENDPOINTS and kind != "url":
            entry["external_lookup"] = "skipped"
            entry["skip_reason"] = "This indicator type is not sent to VirusTotal."
        elif not api_key:
            entry["external_lookup"] = "skipped"
            entry["skip_reason"] = "VT_API_KEY is not set."
        else:
            try:
                entry["virustotal"] = _vt_lookup(kind, value, api_key, timeout, opener)
                entry["external_lookup"] = "ok"
            except LookupError as exc:
                entry["external_lookup"] = "error"
                entry["skip_reason"] = str(exc)
        indicators.append(entry)
    return {
        "schema_version": 1,
        "notice": "Classification of the indicators you supplied. A lookup stat is not a verdict.",
        "lookup_requested": lookup,
        "indicators": indicators,
    }


def enrich_text(
    text: str,
    *,
    context: dict[str, str] | None = None,
    lookup: bool = False,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    return enrich_indicators(
        _read_lines(text),
        context=context,
        lookup=lookup,
        timeout=timeout,
        opener=opener,
    )


def defang(value: str, kind: str) -> str:
    if kind == "url":
        text = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
        return text.replace(".", "[.]")
    if kind in {"domain", "email", "ipv4", "ipv6"}:
        return value.replace(".", "[.]")
    return value
