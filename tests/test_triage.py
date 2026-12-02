"""Triage tests. The fixture counts are the length of the fixture, not a lab result."""

from __future__ import annotations

import json
from pathlib import Path

from seclab.triage.cli import main
from seclab.triage.events import NOTICE, load_events, summarize_events

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "samples" / "fixtures" / "events.jsonl"


def test_fixture_summary_matches_the_file() -> None:
    events, warnings = load_events(FIXTURE.read_text(encoding="utf-8"), FIXTURE.suffix)
    document = summarize_events(events, warnings)
    assert document["notice"] == NOTICE
    assert document["event_count"] == 8
    assert document["warning_count"] == 0
    assert document["counts"]["4625"] == 3
    assert document["counts"]["4771"] == 1
    assert document["counts"]["4624"] == 1
    assert document["counts"]["none"] == 1
    catalog_ids = {hit["event_id"] for hit in document["catalog_hits"]}
    assert 4624 not in catalog_ids
    assert 4625 in catalog_ids
    cluster = document["failed_logon_clusters"][0]
    assert cluster["attempts"] == 4
    assert cluster["users"] == ["alice", "bob", "carol"]
    assert cluster["src_ip"] == "10.10.10.10"
    heuristic_ids = {item["id"] for item in document["heuristics"]}
    assert heuristic_ids == {"web_path_traversal", "powershell_encoded"}
    assert all(item["confirmed"] is False for item in document["heuristics"])


def test_event_id_filter_and_bad_lines(tmp_path: Path) -> None:
    target = tmp_path / "slice.jsonl"
    code = main([str(FIXTURE), "--event-id", "4625", "--json", str(target)])
    assert code == 0
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["event_count"] == 3
    assert document["counts"] == {"4625": 3}

    broken = tmp_path / "broken.jsonl"
    broken.write_text(
        '{"event_id": 4625, "host": "LAB-DC01", "message": "ok"}\nnot-json\n', encoding="utf-8"
    )
    events, warnings = load_events(broken.read_text(encoding="utf-8"), ".jsonl")
    assert len(events) == 1
    assert warnings

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert main([str(empty), "--json", str(tmp_path / "empty-out.json")]) == 0

    bad = tmp_path / "bad.jsonl"
    bad.write_text("not-json\n", encoding="utf-8")
    assert main([str(bad)]) == 2
