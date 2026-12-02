"""Command line for IOC classification."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from seclab.ioc.enrich import defang, enrich_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Classify indicators. External lookup is off unless you pass --lookup."
    )
    parser.add_argument("indicators", type=Path, help="Text file with one indicator per line")
    parser.add_argument("--context", type=Path, help="JSON object of indicator -> lab note")
    parser.add_argument("--json", type=Path, help="Write the JSON report to this path")
    parser.add_argument("--text", type=Path, help="Write the readable report to this path")
    parser.add_argument(
        "--lookup", action="store_true", help="Query VirusTotal when VT_API_KEY is set"
    )
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--no-defang", action="store_true")
    return parser


def render_text(document: dict[str, object], *, defanged: bool) -> str:
    lines = [
        "IOC classification report",
        str(document["notice"]),
        f"Lookup requested: {document['lookup_requested']}",
        "",
    ]
    indicators = document["indicators"]
    assert isinstance(indicators, list)
    if not indicators:
        lines.append("No indicators.")
    for item in indicators:
        assert isinstance(item, dict)
        shown = item["value"] if not defanged else defang(str(item["value"]), str(item["type"]))
        lines.append(f"- {shown}")
        lines.append(f"    type: {item['type']}")
        lines.append(f"    external_lookup: {item['external_lookup']}")
        if item.get("skip_reason"):
            lines.append(f"    note: {item['skip_reason']}")
        if item.get("local_note"):
            lines.append(f"    local_note: {item['local_note']}")
    if defanged:
        lines.append("")
        lines.append("Text values are defanged. The JSON report keeps the original strings.")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.indicators.is_file():
        print(f"File not found: {args.indicators}", file=sys.stderr)
        return 1
    context = None
    if args.context:
        if not args.context.is_file():
            print(f"File not found: {args.context}", file=sys.stderr)
            return 1
        loaded = json.loads(args.context.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict) or not all(isinstance(v, str) for v in loaded.values()):
            print("Context file must be a JSON object of strings.", file=sys.stderr)
            return 1
        context = {str(key): value for key, value in loaded.items()}
    document = enrich_text(
        args.indicators.read_text(encoding="utf-8"),
        context=context,
        lookup=args.lookup,
        timeout=args.timeout,
    )
    payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    text = render_text(document, defanged=not args.no_defang)
    if args.json:
        args.json.write_text(payload, encoding="utf-8")
    if args.text:
        args.text.write_text(text, encoding="utf-8")
    if not args.json and not args.text:
        sys.stdout.write(text)
    return 0
