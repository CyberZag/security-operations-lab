"""Triage exported lab events.

Input is JSON Lines, a JSON array, or CSV that you exported. This module
counts and groups what is in the file. A heuristic match is not a confirmed
incident, and the counts are not a baseline for any other environment.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from datetime import datetime
from typing import Any

CATALOG: dict[int, str] = {
    4625: "Windows failed logon.",
    4771: "Kerberos pre-authentication failed.",
    4720: "A user account was created.",
    4728: "A member was added to a global security-enabled group.",
    4732: "A member was added to a local security-enabled group.",
    4688: "A process was created.",
    4698: "A scheduled task was created.",
    4769: "A Kerberos service ticket was requested.",
    4104: "PowerShell script block logging.",
    1102: "The audit log was cleared.",
    7045: "A service was installed.",
}

FAILED_LOGON_IDS = {4625, 4771}
_TRAVERSAL = re.compile(r"\.\./|%2e%2e%2f|%252e%252e", re.IGNORECASE)
_SQLI = re.compile(
    r"union(?:\s+all)?\s+select|\bor\s+1=1\b|sleep\s*\(|benchmark\s*\(", re.IGNORECASE
)
_SCANNER = re.compile(
    r"nikto|sqlmap|nmap scripting engine|dirbuster|gobuster|masscan", re.IGNORECASE
)
_ENCODED = re.compile(r"-enc\b|-encodedcommand\b|frombase64string", re.IGNORECASE)

NOTICE = "Counts describe this file only. A heuristic match is not a confirmed incident."


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _event_id(value: object) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_event(raw: dict[str, Any], warnings: list[str], line_no: int) -> dict[str, Any]:
    event_id = _event_id(raw.get("event_id"))
    if "event_id" in raw and raw.get("event_id") not in (None, "") and event_id is None:
        warnings.append(f"Line {line_no}: event_id is not an integer.")
    timestamp = raw.get("timestamp")
    if timestamp and _parse_time(timestamp) is None:
        warnings.append(f"Line {line_no}: timestamp is not ISO-8601.")
    fields = raw.get("fields") if isinstance(raw.get("fields"), dict) else {}
    return {
        "timestamp": timestamp if isinstance(timestamp, str) else None,
        "host": raw.get("host") if isinstance(raw.get("host"), str) else None,
        "channel": raw.get("channel") if isinstance(raw.get("channel"), str) else None,
        "event_id": event_id,
        "user": raw.get("user") if isinstance(raw.get("user"), str) else None,
        "src_ip": raw.get("src_ip") if isinstance(raw.get("src_ip"), str) else None,
        "message": raw.get("message") if isinstance(raw.get("message"), str) else "",
        "fields": {str(key): value for key, value in fields.items()},
    }


def _load_json_value(value: object, warnings: list[str], line_no: int) -> list[dict[str, Any]]:
    if isinstance(value, list):
        events = []
        for index, item in enumerate(value, start=1):
            if isinstance(item, dict):
                events.append(_as_event(item, warnings, index))
            else:
                warnings.append(f"Item {index} is not an object.")
        return events
    if isinstance(value, dict):
        return [_as_event(value, warnings, line_no)]
    warnings.append(f"Line {line_no}: JSON value is not an object.")
    return []


def load_events(text: str, suffix: str) -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return [], warnings
    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        events = []
        for index, row in enumerate(reader, start=2):
            events.append(_as_event(dict(row), warnings, index))
        return events, warnings
    if suffix == ".json" or stripped[0] in "[{":
        try:
            return _load_json_value(json.loads(stripped), warnings, 1), warnings
        except json.JSONDecodeError:
            if suffix == ".json":
                warnings.append("The file is not valid JSON.")
                return [], warnings
    events = []
    parsed_any = False
    for index, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            warnings.append(f"Line {index}: not valid JSON.")
            continue
        parsed_any = True
        events.extend(_load_json_value(value, warnings, index))
    if text.strip() and not parsed_any and not events:
        return [], warnings
    return events, warnings


def _blob(event: dict[str, Any]) -> str:
    parts = [event.get("message") or ""]
    for value in event.get("fields", {}).values():
        if isinstance(value, str):
            parts.append(value)
    return "\n".join(parts)


def _heuristics(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[int]] = {
        "web_path_traversal": [],
        "web_sql_pattern": [],
        "web_scanner_token": [],
        "powershell_encoded": [],
    }
    patterns = {
        "web_path_traversal": _TRAVERSAL,
        "web_sql_pattern": _SQLI,
        "web_scanner_token": _SCANNER,
        "powershell_encoded": _ENCODED,
    }
    for index, event in enumerate(events, start=1):
        blob = _blob(event)
        for name, pattern in patterns.items():
            if pattern.search(blob):
                grouped[name].append(index)
    descriptions = {
        "web_path_traversal": "A log line contains a path traversal token.",
        "web_sql_pattern": "A log line contains a SQL-shaped token.",
        "web_scanner_token": "A log line contains a scanner name.",
        "powershell_encoded": "A log line contains an encoded-command token.",
    }
    hits = []
    for name, rows in grouped.items():
        if not rows:
            continue
        hits.append(
            {
                "id": name,
                "count": len(rows),
                "rows": rows,
                "description": descriptions[name],
                "confirmed": False,
            }
        )
    return hits


def summarize_events(
    events: list[dict[str, Any]], warnings: list[str] | None = None
) -> dict[str, Any]:
    warnings = list(warnings or [])
    counts: Counter[str] = Counter()
    for event in events:
        event_id = event.get("event_id")
        counts[str(event_id) if event_id is not None else "none"] += 1

    clusters: dict[tuple[str, str], dict[str, Any]] = {}
    for event in events:
        if event.get("event_id") not in FAILED_LOGON_IDS:
            continue
        host = event.get("host") or "(no host)"
        src_ip = event.get("src_ip") or "(no source)"
        bucket = clusters.setdefault(
            (host, src_ip),
            {"host": host, "src_ip": src_ip, "attempts": 0, "users": set()},
        )
        bucket["attempts"] += 1
        if event.get("user"):
            bucket["users"].add(event["user"])

    failed = []
    for bucket in clusters.values():
        failed.append(
            {
                "host": bucket["host"],
                "src_ip": bucket["src_ip"],
                "attempts": bucket["attempts"],
                "users": sorted(bucket["users"]),
            }
        )
    failed.sort(key=lambda item: (-item["attempts"], item["host"], item["src_ip"]))

    catalog_hits = []
    for event_id, description in sorted(CATALOG.items()):
        count = counts.get(str(event_id), 0)
        if count:
            catalog_hits.append({"event_id": event_id, "count": count, "description": description})

    times = sorted(
        moment for moment in (_parse_time(event.get("timestamp")) for event in events) if moment
    )
    return {
        "schema_version": 1,
        "notice": NOTICE,
        "event_count": len(events),
        "warning_count": len(warnings),
        "warnings": warnings,
        "time_start": times[0].isoformat() if times else None,
        "time_end": times[-1].isoformat() if times else None,
        "counts": dict(sorted(counts.items())),
        "catalog_hits": catalog_hits,
        "failed_logon_clusters": failed,
        "heuristics": _heuristics(events),
    }


def render_text(document: dict[str, Any]) -> str:
    lines = [
        "Log triage report",
        document["notice"],
        f"Events: {document['event_count']}",
        f"Warnings: {document['warning_count']}",
        f"Time start: {document['time_start'] or '(none)'}",
        f"Time end: {document['time_end'] or '(none)'}",
        "",
        "Counts by event id",
    ]
    if document["counts"]:
        for event_id, count in document["counts"].items():
            lines.append(f"  {event_id}: {count}")
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Catalog hits present in this file")
    if document["catalog_hits"]:
        for hit in document["catalog_hits"]:
            lines.append(f"  {hit['event_id']} x{hit['count']}: {hit['description']}")
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Failed logon clusters (4625 and 4771)")
    if document["failed_logon_clusters"]:
        for cluster in document["failed_logon_clusters"]:
            users = ", ".join(cluster["users"]) or "(no user)"
            lines.append(
                f"  {cluster['host']} from {cluster['src_ip']}: "
                f"{cluster['attempts']} attempts; users: {users}"
            )
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Heuristic matches (not confirmed)")
    if document["heuristics"]:
        for hit in document["heuristics"]:
            lines.append(f"  {hit['id']} x{hit['count']}: {hit['description']}")
    else:
        lines.append("  (none)")
    if document["warnings"]:
        lines.append("")
        lines.append("Warnings")
        lines.extend(f"  - {item}" for item in document["warnings"])
    return "\n".join(lines).rstrip() + "\n"
