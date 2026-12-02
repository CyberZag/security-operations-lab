"""Build the JSON document and the readable report."""

from __future__ import annotations

from typing import Any

from seclab.phishing.lookup import enrich_urls
from seclab.phishing.parse import ParsedMessage, domain_of, parse_eml
from seclab.phishing.score import ScoreResult, score_message

NOTICE = "Heuristic report from the lab parser. Not a verdict."


def defang(value: str) -> str:
    text = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return text.replace(".", "[.]")


def _identity(parsed: ParsedMessage) -> dict[str, Any]:
    return {
        "subject": parsed.subject,
        "from_display": parsed.from_display,
        "from_address": parsed.from_address,
        "from_domain": domain_of(parsed.from_address),
        "reply_to": parsed.reply_to,
        "return_path": parsed.return_path,
        "message_id": parsed.message_id,
        "date": parsed.date,
    }


def analyze_bytes(
    raw: bytes,
    watched_domains: list[str],
    *,
    enrich: bool = False,
    lookup_limit: int = 5,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    parsed = parse_eml(raw)
    scored = score_message(parsed, watched_domains)
    lookups = enrich_urls(
        parsed.urls,
        enabled=enrich,
        limit=lookup_limit,
        timeout=timeout,
        opener=opener,
    )
    return _document(parsed, scored, lookups)


def analyze_eml(
    path: str,
    watched_domains: list[str],
    *,
    enrich: bool = False,
    lookup_limit: int = 5,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    with open(path, "rb") as handle:
        raw = handle.read()
    return analyze_bytes(
        raw,
        watched_domains,
        enrich=enrich,
        lookup_limit=lookup_limit,
        timeout=timeout,
        opener=opener,
    )


def _document(
    parsed: ParsedMessage, scored: ScoreResult, lookups: dict[str, Any]
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "notice": NOTICE,
        "score": scored.score,
        "band": scored.band,
        "headers": _identity(parsed),
        "authentication": parsed.authentication,
        "received": [
            {
                "from_host": hop.from_host,
                "by_host": hop.by_host,
                "from_ip": hop.from_ip,
                "raw": hop.raw,
            }
            for hop in parsed.received
        ],
        "urls": parsed.urls,
        "attachments": parsed.attachments,
        "findings": [
            {
                "id": item.id,
                "weight": item.weight,
                "summary": item.summary,
                "detail": item.detail,
            }
            for item in scored.findings
        ],
        "notes": [*parsed.parse_notes, *scored.notes],
        "body_excerpt": parsed.body_excerpt,
        "lookups": lookups,
    }


def render_text(document: dict[str, Any], *, defanged: bool = True) -> str:
    def show(value: object) -> str:
        text = "" if value is None else str(value)
        return defang(text) if defanged and text else text

    headers = document["headers"]
    lines = [
        "Phishing indicator report",
        document["notice"],
        f"Score: {document['score']} / 100",
        f"Band: {document['band']}",
        "",
        "Identity",
        f"  Subject: {show(headers['subject'])}",
        f"  From: {show(headers['from_display'])} <{show(headers['from_address'])}>",
        f"  Reply-To: {', '.join(show(item) for item in headers['reply_to']) or '(none)'}",
        f"  Return-Path: {show(headers['return_path']) or '(none)'}",
        f"  Message-ID: {show(headers['message_id']) or '(none)'}",
        f"  Date: {headers['date'] or '(none)'}",
        "",
        "Authentication",
    ]
    if document["authentication"]:
        for method in ("spf", "dkim", "dmarc"):
            result = document["authentication"].get(method, "(not present)")
            lines.append(f"  {method.upper()}: {result}")
    else:
        lines.append("  No Authentication-Results header was present.")
    lines.append("")
    lines.append("Received hops")
    if document["received"]:
        for index, hop in enumerate(document["received"], start=1):
            lines.append(
                f"  {index}. from {show(hop['from_host'])} "
                f"[{show(hop['from_ip']) or 'no IPv4'}] by {show(hop['by_host'])}"
            )
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Findings")
    if document["findings"]:
        for item in document["findings"]:
            lines.append(f"  [{item['weight']}] {item['id']}: {item['summary']}")
            if item["detail"]:
                lines.append(f"      {show(item['detail'])}")
    else:
        lines.append("  None.")
    lines.append("")
    lines.append("URLs")
    if document["urls"]:
        lines.extend(f"  - {show(url)}" for url in document["urls"])
    else:
        lines.append("  (none)")
    if defanged:
        lines.append("  Text URLs are defanged. The JSON report keeps the original strings.")
    lines.append("")
    lines.append("Attachments")
    if document["attachments"]:
        lines.extend(f"  - {show(name)}" for name in document["attachments"])
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Lookups")
    lookups = document["lookups"]
    lines.append(f"  Status: {lookups['status']}")
    if lookups.get("reason"):
        lines.append(f"  {lookups['reason']}")
    lines.append("")
    if document["notes"]:
        lines.append("Notes")
        lines.extend(f"  - {note}" for note in document["notes"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
