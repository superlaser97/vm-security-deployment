#!/usr/bin/env python3
"""Validate Wazuh XML syntax, unique project rule IDs and local rule references."""
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MANAGER = ROOT / "wazuh-manager"
XML_FILES = [
    MANAGER / "agent.conf",
    MANAGER / "linux_security_rules.xml",
    MANAGER / "unifi_rules.xml",
    *sorted((MANAGER / "profiles").glob("*.xml")),
]

ET.fromstring("<root>" + (MANAGER / "unifi_decoders.xml").read_text() + "</root>")

rule_ids: dict[str, Path] = {}
rule_refs: list[tuple[str, Path]] = []
rule_elements: dict[str, ET.Element] = {}

base_rules_root = ET.parse(MANAGER / "linux_security_rules.xml").getroot()
root_groups = {item for item in base_rules_root.attrib.get("name", "").split(",") if item}
if "linux_security" not in root_groups or "malware" in root_groups:
    raise SystemExit("Base rules must inherit linux_security but must not classify every child as malware")

for xml_file in XML_FILES:
    root = ET.parse(xml_file).getroot()
    for element in root.iter():
        if element.tag.split("}")[-1] != "rule":
            continue
        rule_id = element.attrib.get("id")
        if not rule_id:
            raise SystemExit(f"Rule without id in {xml_file}")
        if rule_id in rule_ids:
            raise SystemExit(
                f"Duplicate project rule ID {rule_id}: {rule_ids[rule_id]} and {xml_file}"
            )
        rule_ids[rule_id] = xml_file
        rule_elements[rule_id] = element
        parent = element.find("if_sid")
        if parent is not None and parent.text:
            rule_refs.append((parent.text.strip(), xml_file))

# Wazuh 4.x built-in Auditd and JSON parent rules.
allowed_external_parents = {"80700", "86600"}
for parent_id, source in rule_refs:
    if parent_id not in rule_ids and parent_id not in allowed_external_parents:
        raise SystemExit(f"Rule in {source} references unknown parent rule {parent_id}")

json_rule_parents = {
    "100500": "^clamav_detection$",
    "100501": "^yara_detection$",
    "100502": "^security_scan_error$",
    "100599": "^security_integration_test$",
}
for rule_id, expected_event_type in json_rule_parents.items():
    rule = rule_elements[rule_id]
    if rule.findtext("if_sid") != "86600":
        raise SystemExit(f"JSON rule {rule_id} must inherit from Wazuh JSON parent rule 86600")
    if rule.find("decoded_as") is not None:
        raise SystemExit(f"JSON rule {rule_id} must not use decoded_as directly")
    event_type = rule.find("field")
    if event_type is None or event_type.attrib.get("name") != "event_type" or (event_type.text or "").strip() != expected_event_type:
        raise SystemExit(f"JSON rule {rule_id} has an unexpected event_type condition")

# Keep the deployed severity profile aligned with the SOC classification.
expected_levels = {
    "100500": 15, "100501": 15, "100502": 11,
    "100510": 4, "100511": 7, "100512": 4, "100513": 7, "100599": 1,
    "110100": 6, "110101": 6, "110102": 5, "110103": 7, "110104": 7,
    "110105": 5, "110106": 6, "110110": 6, "110111": 7, "110112": 4,
    "110113": 5, "110114": 6, "110115": 7,
    "119000": 0, "119001": 5, "119002": 7, "119003": 11, "119004": 13,
    "119005": 7, "119006": 8, "119007": 8, "119009": 3, "119010": 3,
    "119011": 8, "119012": 10, "119013": 3, "119014": 3, "119016": 7, "119017": 8,\n    "119018": 3, "119019": 7, "119020": 11, "119021": 12,
}
for rule_id, expected_level in expected_levels.items():
    rule = rule_elements.get(rule_id)
    if rule is None:
        raise SystemExit(f"Missing SOC-tuned rule {rule_id}")
    actual_level = int(rule.attrib.get("level", "-1"))
    if actual_level != expected_level:
        raise SystemExit(
            f"SOC rule {rule_id} has level {actual_level}; expected {expected_level}"
        )

print(
    f"PASS: {len(XML_FILES)} Wazuh XML files parsed; "
    f"{len(rule_ids)} unique local rules and {len(rule_refs)} valid parent references."
)
