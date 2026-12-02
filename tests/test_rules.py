"""Structure checks for the lab detection content. Not a SIEM deployment."""

from __future__ import annotations

import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA = ROOT / "rules" / "sigma"
KQL = ROOT / "rules" / "kql"
WAZUH = ROOT / "rules" / "wazuh" / "local_rules.xml"

REQUIRED = {
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "references",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "tags",
}


def test_sigma_rules_are_complete_and_unique() -> None:
    ids: list[str] = []
    files = sorted(SIGMA.glob("*.yml"))
    assert len(files) >= 12
    for path in files:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        missing = REQUIRED - set(document)
        assert not missing, f"{path.name} missing {sorted(missing)}"
        parsed = uuid.UUID(str(document["id"]))
        assert str(parsed) == document["id"]
        ids.append(document["id"])
        assert document["author"] == "Zagros Saeedi"
        assert document["level"] in {"informational", "low", "medium", "high", "critical"}
        assert isinstance(document["detection"].get("condition"), str)
        assert document["detection"]["condition"].strip()
        assert document["tags"]
        assert document["falsepositives"]
        assert all(str(item).startswith("https://") for item in document["references"])
    assert len(ids) == len(set(ids))


def test_wazuh_rules_are_well_formed() -> None:
    tree = ET.parse(WAZUH)
    ids: list[int] = []
    for rule in tree.findall(".//rule"):
        rule_id = int(rule.attrib["id"])
        assert 100110 <= rule_id <= 100199
        description = rule.find("description")
        assert description is not None and (description.text or "").strip()
        ids.append(rule_id)
    assert len(ids) == len(set(ids))
    assert len(ids) >= 10


def test_kql_files_are_lab_queries() -> None:
    files = sorted(KQL.glob("*.kql"))
    assert len(files) >= 8
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert text.startswith("// Lab rule.")
        assert "|" in text
        lowered = text.lower()
        assert "password1" not in lowered
        assert "accountkey" not in lowered


def test_shipped_xml_configs_parse() -> None:
    for path in (
        ROOT / "configs" / "sysmon" / "lab-sysmon.xml",
        ROOT / "configs" / "wazuh" / "agent-client.snippet.xml",
        WAZUH,
    ):
        ET.parse(path)
