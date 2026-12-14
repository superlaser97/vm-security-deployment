#!/usr/bin/env python3
"""Validate local Wazuh XML syntax, rule IDs, and every referenced if_sid parent."""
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
    "linux_security_authentication_overrides.xml",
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
        if (
            directory.name == "rules"
            and xml_file.name in managed_names
            and xml_file.parent == (wazuh_home / "etc" / "rules")
        ):
            continue
        try:
            content = xml_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule_id in rule_pattern.findall(content):
            existing.setdefault(rule_id, str(xml_file))

incoming: dict[str, str] = {}
parent_references: list[tuple[str, str]] = []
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
        is_login_override_source = (
            rule_id == "40101"
            and source.name == "linux_security_authentication_overrides.xml"
        )
        is_managed_login_override = False
        if is_login_override_source:
            if element.attrib.get("overwrite", "").lower() != "yes":
                raise SystemExit("The managed rule 40101 override must set overwrite=\"yes\".")
            existing_path = pathlib.Path(existing[rule_id]) if rule_id in existing else None
            if existing_path is None or not existing_path.is_relative_to(wazuh_home / "ruleset" / "rules"):
                raise SystemExit(
                    "The managed login severity override requires Wazuh's built-in rule 40101 "
                    "under ruleset/rules; the expected built-in rule was not found."
                )
            is_managed_login_override = True
        if rule_id in existing and not is_managed_login_override:
            raise SystemExit(
                f"Rule ID collision {rule_id}: incoming {source}; existing {existing[rule_id]}"
            )
        incoming[rule_id] = str(source)
        parent = element.find("if_sid")
        if parent is not None and parent.text:
            parent_references.append((parent.text.strip(), str(source)))

for parent_id, source in parent_references:
    if parent_id not in incoming and parent_id not in existing:
        raise SystemExit(
            f"Missing parent rule {parent_id} referenced by {source}; "
            "the parent must exist in the incoming rules or installed Wazuh ruleset."
        )

print(
    f"PASS: {len(incoming)} incoming rule IDs validated; "
    f"{len(parent_references)} parent references resolved; no ID collisions."
)
