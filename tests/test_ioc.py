"""IOC classification tests. No network."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seclab.ioc.cli import main
from seclab.ioc.enrich import classify, enrich_text, external_ip_skip_reason

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "samples" / "fixtures" / "indicators.txt"
CONTEXT = ROOT / "samples" / "fixtures" / "context.json"


def test_classify_known_shapes() -> None:
    assert classify("10.10.10.10") == "ipv4"
    assert classify("2001:db8::10") == "ipv6"
    assert classify("lab.example") == "domain"
    assert classify("https://intranet.lab.example/news") == "url"
    assert classify("0123456789abcdef0123456789abcdef") == "md5"
    assert classify("alice@lab.example") == "email"
    assert classify("not an indicator") == "unknown"


def test_documentation_and_private_addresses_are_skipped() -> None:
    assert "1918" in (external_ip_skip_reason("10.10.10.10") or "")
    assert "5737" in (external_ip_skip_reason("203.0.113.50") or "")
    assert "3849" in (external_ip_skip_reason("2001:db8::10") or "")
    assert external_ip_skip_reason("8.8.8.8") is None


def test_fixture_lookup_skips_reserved_indicators(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
    called: list[str] = []

    class _Response:
        def read(self) -> bytes:
            return b'{"data":{"attributes":{"last_analysis_stats":{"malicious":0}}}}'

        def __enter__(self) -> _Response:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def opener(request, timeout):  # noqa: ARG001
        called.append(request.full_url)
        return _Response()

    document = enrich_text(
        FIXTURE.read_text(encoding="utf-8"),
        context=json.loads(CONTEXT.read_text(encoding="utf-8")),
        lookup=True,
        opener=opener,
    )
    by_value = {item["value"]: item for item in document["indicators"]}
    assert by_value["10.10.10.10"]["external_lookup"] == "skipped"
    assert "Kali" in by_value["10.10.10.10"]["local_note"]
    assert by_value["lab.example"]["external_lookup"] == "skipped"
    assert by_value["203.0.113.50"]["external_lookup"] == "skipped"
    assert by_value["alice@lab.example"]["type"] == "email"
    assert by_value["not an indicator"]["type"] == "unknown"
    assert [item["value"] for item in document["indicators"]].count("10.10.10.10") == 1
    assert by_value["0123456789abcdef0123456789abcdef"]["external_lookup"] == "ok"
    assert called == ["https://www.virustotal.com/api/v3/files/0123456789abcdef0123456789abcdef"]
    blob = " ".join(called)
    assert "10.10.10.10" not in blob
    assert "lab.example" not in blob
    assert "203.0.113" not in blob


def test_hash_lookup_is_skipped_without_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    document = enrich_text("0123456789abcdef0123456789abcdef\n", lookup=True)
    row = document["indicators"][0]
    assert row["external_lookup"] == "skipped"
    assert "VT_API_KEY" in row["skip_reason"]


def test_hash_lookup_uses_the_injected_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
    seen: dict[str, str] = {}

    class _Response:
        def read(self) -> bytes:
            return b'{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"harmless":1}}}}'

        def __enter__(self) -> _Response:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def opener(request, timeout):  # noqa: ARG001
        seen["url"] = request.full_url
        seen["key"] = request.get_header("X-apikey")
        return _Response()

    document = enrich_text("0123456789abcdef0123456789abcdef\n", lookup=True, opener=opener)
    row = document["indicators"][0]
    assert row["external_lookup"] == "ok"
    assert row["virustotal"]["last_analysis_stats"]["harmless"] == 1
    assert seen["key"] == "test-key-not-real"
    assert "/files/0123456789abcdef0123456789abcdef" in seen["url"]
    assert "test-key-not-real" not in json.dumps(document)


def test_cli_defangs_text(tmp_path: Path) -> None:
    text_path = tmp_path / "ioc.txt"
    json_path = tmp_path / "ioc.json"
    code = main(
        [
            str(FIXTURE),
            "--context",
            str(CONTEXT),
            "--text",
            str(text_path),
            "--json",
            str(json_path),
        ]
    )
    assert code == 0
    text = text_path.read_text(encoding="utf-8")
    assert "10[.]10[.]10[.]10" in text
    assert "10.10.10.10" not in text.split("local_note")[0]
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["indicators"][0]["value"] == "10.10.10.10"
