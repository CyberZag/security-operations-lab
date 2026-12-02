"""Small HTTP helper for optional reputation lookups.

The API key is sent as a header. It is removed from error text before that
text is stored in a report.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

USER_AGENT = "seclab-portfolio/0.1 (isolated lab; defensive lookup)"


class LookupError(Exception):
    """A lookup failed. The message must not contain an API key."""


def scrub(text: str, secrets: list[str]) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[redacted]")
    return cleaned


def get_json(
    url: str,
    headers: dict[str, str],
    timeout: float,
    secrets: list[str],
    opener: Any | None = None,
) -> dict[str, Any]:
    request_headers = {"User-Agent": USER_AGENT, **headers}
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        message = scrub(f"HTTP {exc.code}: {detail}", secrets)
        raise LookupError(message) from None
    except urllib.error.URLError as exc:
        message = scrub(f"Request failed: {exc.reason}", secrets)
        raise LookupError(message) from None
    except TimeoutError:
        raise LookupError("Request timed out.") from None

    try:
        payload = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise LookupError(f"Response was not JSON: {exc.msg}") from None
    if not isinstance(payload, dict):
        raise LookupError("Response was not a JSON object.")
    return payload
