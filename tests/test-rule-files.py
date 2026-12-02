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
    *sorted((MANAGER / "profiles").glob("*.xml")),
]

rule_ids: dict[str, Path] = {}
rule_refs: list[tuple[str, Path]] = []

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
        parent = element.find("if_sid")
        if parent is not None and parent.text:
            rule_refs.append((parent.text.strip(), xml_file))

# 80700 is the Wazuh 4.x native Auditd grouping rule. All other parents
# referenced by these local rules must be defined by this project.
allowed_external_parents = {"80700"}
for parent_id, source in rule_refs:
    if parent_id not in rule_ids and parent_id not in allowed_external_parents:
        raise SystemExit(f"Rule in {source} references unknown parent rule {parent_id}")

print(
    f"PASS: {len(XML_FILES)} Wazuh XML files parsed; "
    f"{len(rule_ids)} unique local rules and {len(rule_refs)} valid parent references."
)
