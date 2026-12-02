"""Command line for lab log triage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from seclab.triage.events import load_events, render_text, summarize_events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize an exported JSON, JSON Lines, or CSV event file."
    )
    parser.add_argument("events", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--text", type=Path)
    parser.add_argument("--event-id", type=int, action="append", dest="event_ids")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.events.is_file():
        print(f"File not found: {args.events}", file=sys.stderr)
        return 1
    raw = args.events.read_text(encoding="utf-8")
    events, warnings = load_events(raw, args.events.suffix.lower())
    if raw.strip() and not events and warnings:
        print("\n".join(warnings), file=sys.stderr)
        return 2
    if args.event_ids:
        wanted = set(args.event_ids)
        events = [event for event in events if event.get("event_id") in wanted]
    document = summarize_events(events, warnings)
    payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    text = render_text(document)
    if args.json:
        args.json.write_text(payload, encoding="utf-8")
    if args.text:
        args.text.write_text(text, encoding="utf-8")
    if not args.json and not args.text:
        sys.stdout.write(text)
    return 0
