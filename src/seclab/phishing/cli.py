"""Command line for the phishing indicator report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from seclab.phishing.report import analyze_eml, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Score phishing indicators in an .eml file. Does not fetch URLs."
    )
    parser.add_argument("eml", type=Path, help="Path to an .eml file")
    parser.add_argument(
        "--watch-domain",
        action="append",
        default=None,
        help="Watched domain. Repeat to add more. Default: lab.example",
    )
    parser.add_argument("--json", type=Path, help="Write the JSON report to this path")
    parser.add_argument("--text", type=Path, help="Write the readable report to this path")
    parser.add_argument(
        "--no-defang",
        action="store_true",
        help="Keep original URLs in the text report. JSON always keeps them.",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Look up URLs when VT_API_KEY or URLSCAN_API_KEY is set. Off by default.",
    )
    parser.add_argument("--lookup-limit", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--fail-over",
        type=int,
        default=None,
        help="Exit 2 when the score is greater than this value.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.eml.is_file():
        print(f"File not found: {args.eml}", file=sys.stderr)
        return 1
    watched = args.watch_domain or ["lab.example"]
    try:
        document = analyze_eml(
            str(args.eml),
            watched,
            enrich=args.enrich,
            lookup_limit=args.lookup_limit,
            timeout=args.timeout,
        )
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    text = render_text(document, defanged=not args.no_defang)
    payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        args.json.write_text(payload, encoding="utf-8")
    if args.text:
        args.text.write_text(text, encoding="utf-8")
    if not args.json and not args.text:
        sys.stdout.write(text)
    elif not args.text and args.json:
        pass
    if args.fail_over is not None and document["score"] > args.fail_over:
        return 2
    return 0
