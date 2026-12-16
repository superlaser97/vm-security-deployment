#!/usr/bin/env python3
"""Static contract tests for the optional UniFi Manager integration."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DEC = ROOT / "wazuh-manager" / "unifi_decoders.xml"
RULES = ROOT / "wazuh-manager" / "unifi_rules.xml"
INSTALL = ROOT / "wazuh-manager" / "install-unifi.sh"
SETUP = ROOT / "wazuh-manager" / "setup.sh"
REF = ROOT / "docs" / "rule-reference.md"
dec, rules, installer, setup, reference = (p.read_text() for p in (DEC, RULES, INSTALL, SETUP, REF))

decoder_xml = ET.fromstring("<decoders>" + dec + "</decoders>")
decoders = decoder_xml.findall("decoder")
cef_root = next(
    node for node in decoders
    if node.findtext("program_name") == "CEF"
)
assert cef_root.attrib["name"] == "unifi"
assert cef_root.find("regex") is None, "CEF header fields must be decoded by a sibling, not the root"

cef_header = next(
    node for node in decoders
    if node.findtext("parent") == "unifi"
    and node.findtext("order") == "uni_app,uni_app_version,uni_event_id,uni_event_name,uni_severity"
)
assert cef_header.attrib["name"] == "unifi"
cef_regex = cef_header.findtext("regex")
assert cef_regex == r"0\|Ubiquiti\|([^|]+)\|([^|]+)\|(\d+)\|([^|]+)\|(\d+)\|"

# Header and extension decoders must be siblings under the same root name.
category_child = next(
    node for node in decoders
    if node.findtext("parent") == "unifi"
    and node.findtext("order") == "uni_cat"
)
assert category_child.attrib["name"] == cef_header.attrib["name"] == cef_root.attrib["name"]

for event_id, event_name in (
    ("545", "Config Created"),
    ("546", "Config Changed"),
    ("549", "Config Removed"),
):
    cef_header_text = f"0|Ubiquiti|UniFi Network|11.1.61|{event_id}|{event_name}|5|"
    parsed = re.match(cef_regex, cef_header_text)
    assert parsed, f"CEF header did not parse event {event_id}"
    assert parsed.groups() == (
        "UniFi Network", "11.1.61", event_id, event_name, "5"
    )

assert '<decoder name="unifi-hostapd">' in dec
assert '<decoder name="unifi-os">' in dec
assert r'\x3C\d+\x3E\w{3}' in dec
assert '&lt;' not in dec and '&gt;' not in dec
assert r'UNIFIsettingsSection=(.+?)(?=\s+(?:UNIFI\w+=|src=|dst=|msg=))' in dec
assert r'UNIFIadmin=(.+?)(?=\s+(?:UNIFI\w+=|src=|dst=|msg=))' in dec
assert 'offset="after_parent"' not in dec
assert 'UCG-Ultra\s+UCG-Ultra\s+' in dec
assert '<order>uni_process,uni_pid,uni_message</order>' in dec

assert '<rule id="119015" level="0">' in rules
assert '<decoded_as>unifi-os</decoded_as>' in rules
assert '<field name="uni_event_id">545</field>' in rules
assert '<field name="uni_event_id">546</field>' in rules
assert '<field name="uni_event_id">549</field>' in rules
assert '<rule id="119003" level="11">' in rules
assert '<rule id="119018" level="3">' in rules
assert '<rule id="119019" level="7">' in rules
assert '<rule id="119020" level="11">' in rules
assert '<rule id="119021" level="12">' in rules
assert '<field name="uni_risk" type="pcre2">(?i)^low$</field>' in rules
assert '<field name="uni_risk" type="pcre2">(?i)^medium$</field>' in rules
assert '<field name="uni_risk" type="pcre2">(?i)^high$</field>' in rules
assert '<field name="uni_risk" type="pcre2">(?i)^very[ _-]?high$</field>' in rules
assert '<order>uni_risk</order>' in dec
risk_decoder = next(node for node in decoders
    if node.findtext("parent") == "unifi" and node.findtext("order") == "uni_risk")
risk_regex = risk_decoder.findtext("regex")
for sample, expected in (
    ("UNIFIrisk=Low src=192.0.2.1", "Low"),
    ("UNIFIrisk=Medium src=192.0.2.1", "Medium"),
    ("UNIFIrisk=High src=192.0.2.1", "High"),
    ("UNIFIrisk=Very High src=192.0.2.1", "Very High"),
):
    parsed = re.search(risk_regex, sample)
    assert parsed and parsed.group(1) == expected, f"Could not decode UniFi risk {expected}"

assert '<rule id="119016" level="7">' in rules
assert '<rule id="119017" level="8">' in rules
ids = re.findall(r'<rule\s+id="(\d+)"', rules)
assert len(ids) == len(set(ids)), "Duplicate UniFi rule IDs"
assert all(119000 <= int(i) <= 119099 for i in ids), "UniFi IDs must remain in reserved project range"

assert "--allowed-ip" in installer and "<allowed-ips>" in installer
assert "wazuh-analysisd" in installer and "systemctl restart wazuh-manager" in installer
assert "systemctl start wazuh-manager" in installer
assert "--unifi-allowed-ip" in setup and "install-unifi.sh" in setup
assert "UniFi Cloud Gateway Ultra" in reference
assert "12–15" in reference

print(f"PASS: UniFi integration static checks ({len(ids)} unique rules).")
