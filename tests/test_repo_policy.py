"""Guards for the portfolio rules: banner, wording, and secrets."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BANNED = (
    re.compile(r"passionate", re.IGNORECASE),
    re.compile(r"leverag", re.IGNORECASE),
    re.compile(r"synergy", re.IGNORECASE),
    re.compile(r"\bpentester\b", re.IGNORECASE),
    re.compile(r"\bSOC analyst\b", re.IGNORECASE),
    re.compile(r"security engineer(?!ing)", re.IGNORECASE),
    re.compile(r"\bseeking\b", re.IGNORECASE),
    re.compile(r"\bopen to\b", re.IGNORECASE),
    re.compile(r"\btargeting\b", re.IGNORECASE),
)

TEXT_SUFFIXES = {
    ".md",
    ".py",
    ".ps1",
    ".yml",
    ".yaml",
    ".xml",
    ".kql",
    ".rules",
    ".conf",
    ".txt",
    ".json",
    ".toml",
    ".psd1",
}


def _tracked_text_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        skipped = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
        if any(part in skipped for part in path.parts):
            continue
        if path.name == "test_repo_policy.py":
            continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"Makefile", "LICENSE"}:
            files.append(path)
    return files


def test_readme_banner() -> None:
    first = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()[0]
    assert first == "Lab environment. Isolated, not production. Authorized testing only."


def test_banned_wording_is_absent() -> None:
    offenders: list[str] = []
    for path in _tracked_text_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in BANNED:
            if pattern.search(text):
                offenders.append(f"{path.relative_to(ROOT)}: {pattern.pattern}")
    assert offenders == []


def test_no_job_language_or_emoji() -> None:
    terms = ("TMX", "internship", "candidate")
    emoji = re.compile(
        "[\U0001f1e6-\U0001f1ff\U0001f300-\U0001faff\u2600-\u27bf\u2194-\u2199\u2b00-\u2bff]",
    )
    offenders: list[str] = []
    for path in _tracked_text_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for term in terms:
            if re.search(rf"\b{term}\b", text, re.IGNORECASE):
                offenders.append(f"{path.relative_to(ROOT)}: {term}")
        if emoji.search(text):
            offenders.append(f"{path.relative_to(ROOT)}: emoji")
    assert offenders == []


def test_no_private_key_material() -> None:
    for path in _tracked_text_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        assert "BEGIN PRIVATE KEY" not in text
        assert "BEGIN RSA PRIVATE KEY" not in text
        assert "AKIA" not in text
        assert "xoxb-" not in text
