#!/usr/bin/env python3
"""Validate local Wazuh XML syntax and ensure incoming rule IDs do not collide."""
from __future__ import annotations

import pathlib
import re
import sys
import xml.etree.ElementTree as ET

if len(sys.argv) < 3:
    raise SystemExit("Usage: validate-rule-ids.py WAZUH_HOME SOURCE_XML [SOURCE_XML ...]")

wazuh_home = pathlib.Path(sys.argv[1])
source_files = [pathlib.Path(item) for item in sys.argv[2:]]
managed_names = {
    "linux_security_rules.xml",
    "linux_security_auditd_enhanced.xml",
    "linux_security_yara_enhanced.xml",
}
rule_pattern = re.compile(r'<rule\b[^>]*\bid\s*=\s*["\'](\d+)["\']', re.IGNORECASE)

existing: dict[str, str] = {}
for directory in (
    wazuh_home / "ruleset" / "rules",
    wazuh_home / "etc" / "rules",
):
    if not directory.is_dir():
        continue
    for xml_file in directory.rglob("*.xml"):
        if directory.name == "rules" and xml_file.name in managed_names and xml_file.parent == (wazuh_home / "etc" / "rules"):
            continue
        try:
            content = xml_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule_id in rule_pattern.findall(content):
            existing.setdefault(rule_id, str(xml_file))

incoming: dict[str, str] = {}
for source in source_files:
    try:
        root = ET.parse(source).getroot()
    except (OSError, ET.ParseError) as exc:
        raise SystemExit(f"Invalid rule XML {source}: {exc}")
    for element in root.iter():
        if element.tag.split("}")[-1] != "rule":
            continue
        rule_id = element.attrib.get("id")
        if not rule_id:
            raise SystemExit(f"Rule without an id in {source}")
        if rule_id in incoming:
            raise SystemExit(
                f"Duplicate incoming rule ID {rule_id}: {incoming[rule_id]} and {source}"
            )
        if rule_id in existing:
            raise SystemExit(
                f"Rule ID collision {rule_id}: incoming {source}; existing {existing[rule_id]}"
            )
        incoming[rule_id] = str(source)

print(f"PASS: {len(incoming)} incoming rule IDs validated; no syntax errors or installed ID collisions.")
