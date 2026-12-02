"""Optional VirusTotal and urlscan lookups.

Lookups are off unless the operator sets an API key and passes --enrich.
Reserved lab names and documentation addresses are not sent. urlscan is
searched, not asked to fetch the URL.
"""

from __future__ import annotations

import base64
import os
from typing import Any
from urllib.parse import quote, urlparse

from seclab.http import LookupError, get_json
from seclab.ioc.enrich import external_ip_skip_reason, reserved_domain_reason

VT_URL = "https://www.virustotal.com/api/v3/urls/{url_id}"
URLSCAN_URL = "https://urlscan.io/api/v1/search/?q={query}&size=1"


def _keys() -> tuple[str, str]:
    vt = os.environ.get("VT_API_KEY", "") or os.environ.get("PHISH_VT_API_KEY", "")
    urlscan = os.environ.get("URLSCAN_API_KEY", "")
    return vt, urlscan


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")


def _host_skip_reason(url: str) -> str | None:
    host = urlparse(url).hostname
    if not host:
        return "The URL has no host."
    host = host.lower().rstrip(".")
    try:
        ip_reason = external_ip_skip_reason(host)
    except ValueError:
        ip_reason = None
    if ip_reason:
        return ip_reason
    return reserved_domain_reason(host)


def enrich_urls(
    urls: list[str],
    *,
    enabled: bool,
    limit: int = 5,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    unique = list(dict.fromkeys(urls))[:limit]
    if not enabled:
        return {"status": "not_requested", "results": [], "reason": "Enrichment was not requested."}
    vt_key, urlscan_key = _keys()
    if not vt_key and not urlscan_key:
        return {
            "status": "skipped",
            "results": [],
            "reason": "No API key in the environment. Set VT_API_KEY or URLSCAN_API_KEY.",
        }

    results: list[dict[str, Any]] = []
    secrets = [key for key in (vt_key, urlscan_key) if key]
    for url in unique:
        entry: dict[str, Any] = {"url": url, "virustotal": None, "urlscan": None}
        reason = _host_skip_reason(url)
        if reason:
            entry["status"] = "skipped"
            entry["reason"] = reason
            results.append(entry)
            continue
        entry["status"] = "ok"
        if vt_key:
            endpoint = VT_URL.format(url_id=quote(_vt_url_id(url), safe=""))
            try:
                payload = get_json(
                    endpoint,
                    headers={"x-apikey": vt_key},
                    timeout=timeout,
                    secrets=secrets,
                    opener=opener,
                )
                stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats")
                entry["virustotal"] = {"last_analysis_stats": stats}
            except LookupError as exc:
                entry["status"] = "error"
                entry["virustotal"] = {"error": str(exc)}
        if urlscan_key:
            query = quote(f'page.url:"{url}"', safe="")
            try:
                payload = get_json(
                    URLSCAN_URL.format(query=query),
                    headers={"API-Key": urlscan_key},
                    timeout=timeout,
                    secrets=secrets,
                    opener=opener,
                )
                entry["urlscan"] = {"total": payload.get("total"), "took": payload.get("took")}
            except LookupError as exc:
                entry["status"] = "error"
                entry["urlscan"] = {"error": str(exc)}
        results.append(entry)
    return {"status": "completed", "results": results, "reason": ""}
