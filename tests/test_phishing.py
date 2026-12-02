"""Tests for the phishing indicator parser. Samples are synthetic."""

from __future__ import annotations

import json
import urllib.error
from email.message import EmailMessage
from pathlib import Path

import pytest

from seclab.phishing.cli import main
from seclab.phishing.lookup import enrich_urls
from seclab.phishing.parse import parse_eml
from seclab.phishing.report import NOTICE, analyze_bytes, analyze_eml, render_text
from seclab.phishing.score import is_lookalike, score_message

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "email"
WATCHED = ["lab.example"]


def _ids(document: dict) -> set[str]:
    return {item["id"] for item in document["findings"]}


def test_benign_sample_scores_low() -> None:
    document = analyze_eml(str(SAMPLES / "benign.eml"), WATCHED)
    assert document["notice"] == NOTICE
    assert document["score"] == 0
    assert document["band"] == "low"
    assert document["findings"] == []
    assert document["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert document["received"][0]["from_host"] == "mail.lab.example"
    assert document["received"][0]["by_host"] == "mx.lab.example"
    assert document["received"][0]["from_ip"] == "10.10.10.20"
    assert document["lookups"]["status"] == "not_requested"


def test_credential_lure_scores_high_and_keeps_findings_past_the_cap() -> None:
    document = analyze_eml(str(SAMPLES / "credential-lure.eml"), WATCHED)
    assert document["score"] == 100
    assert document["band"] == "high"
    found = _ids(document)
    assert {
        "spf_fail",
        "dkim_fail",
        "dmarc_fail",
        "reply_to_mismatch",
        "return_path_mismatch",
        "lookalike_domain",
        "url_raw_ip",
        "url_http_credential_lure",
        "url_text_mismatch",
        "attachment_executable",
        "attachment_double_extension",
        "subject_urgency",
    } <= found
    text = render_text(document)
    assert "hxxp://203[.]0[.]113[.]50/login" in text
    assert "http://203.0.113.50/login" not in text
    assert "http://203.0.113.50/login" in document["urls"]


def test_lookalike_sample_can_pass_authentication() -> None:
    document = analyze_eml(str(SAMPLES / "lookalike.eml"), WATCHED)
    assert document["band"] == "medium"
    assert document["score"] == 30
    assert _ids(document) == {"lookalike_domain"}
    assert document["authentication"]["dmarc"] == "pass"


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        ("lab.example", False),
        ("mail.lab.example", False),
        ("1ab.example", True),
        ("labs.example", True),
        ("example.com", False),
        ("lab.example.evil.test", True),
        ("xn--lb-7kc.example", True),
    ],
)
def test_lookalike_cases(candidate: str, expected: bool) -> None:
    assert is_lookalike(candidate, "lab.example") is expected


def test_unicode_confusable_in_a_constructed_message() -> None:
    message = EmailMessage()
    message["From"] = "Lab <notices@l\u0430b.example>"
    message["Subject"] = "[SYNTHETIC LAB SAMPLE] constructed"
    message.set_content("This message is a fabricated lab sample. It was not sent.")
    parsed = parse_eml(message.as_bytes())
    scored = score_message(parsed, WATCHED)
    assert any(item.id == "lookalike_domain" for item in scored.findings)


def test_missing_authentication_is_low_not_high() -> None:
    message = EmailMessage()
    message["From"] = "Alice Example <alice@lab.example>"
    message["Subject"] = "[SYNTHETIC LAB SAMPLE] no auth header"
    message.set_content("This message is a fabricated lab sample. It was not sent.")
    document = analyze_bytes(message.as_bytes(), WATCHED)
    assert document["band"] == "low"
    assert {item["id"] for item in document["findings"]} == {
        "spf_absent",
        "dkim_absent",
        "dmarc_absent",
    }


def test_enrichment_is_off_by_default_and_skips_documentation_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key-not-real")

    def opener(request, timeout):  # noqa: ARG001
        raise AssertionError("documentation addresses must not be looked up")

    document = analyze_eml(
        str(SAMPLES / "credential-lure.eml"), WATCHED, enrich=True, opener=opener
    )
    assert document["lookups"]["results"][0]["status"] == "skipped"
    assert "5737" in document["lookups"]["results"][0]["reason"]


def test_public_lookup_uses_the_injected_client_and_scrubs_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
    seen: dict[str, str] = {}

    def opener(request, timeout):  # noqa: ARG001
        seen["key"] = request.get_header("X-apikey")
        raise urllib.error.URLError("boom test-key-not-real")

    result = enrich_urls(["https://www.wikipedia.org/wiki/Example"], enabled=True, opener=opener)
    assert seen["key"] == "test-key-not-real"
    encoded = json.dumps(result)
    assert "test-key-not-real" not in encoded
    assert "[redacted]" in encoded


def test_cli_writes_reports_and_fail_over(tmp_path: Path) -> None:
    json_path = tmp_path / "report.json"
    text_path = tmp_path / "report.txt"
    code = main(
        [
            str(SAMPLES / "benign.eml"),
            "--json",
            str(json_path),
            "--text",
            str(text_path),
            "--fail-over",
            "50",
        ]
    )
    assert code == 0
    assert json.loads(json_path.read_text(encoding="utf-8"))["score"] == 0
    assert "Not a verdict." in text_path.read_text(encoding="utf-8")
    assert main([str(SAMPLES / "credential-lure.eml"), "--fail-over", "50"]) == 2


def test_samples_are_marked_synthetic() -> None:
    for path in SAMPLES.glob("*.eml"):
        text = path.read_text(encoding="utf-8")
        assert "SYNTHETIC LAB SAMPLE" in text
        assert "fabricated lab sample" in text
        assert "X-Lab-Sample: synthetic" in text
