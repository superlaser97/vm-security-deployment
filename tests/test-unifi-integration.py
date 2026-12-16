#!/usr/bin/env python3
"""Static contract tests for the optional UniFi Manager integration."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
DEC = ROOT / "wazuh-manager" / "unifi_decoders.xml"
RULES = ROOT / "wazuh-manager" / "unifi_rules.xml"
INSTALL = ROOT / "wazuh-manager" / "install-unifi.sh"
SETUP = ROOT / "wazuh-manager" / "setup.sh"
REF = ROOT / "docs" / "rule-reference.md"
dec, rules, installer, setup, reference = (p.read_text() for p in (DEC, RULES, INSTALL, SETUP, REF))
assert '<program_name>CEF</program_name>' in dec
assert '<decoder name="unifi-hostapd">' in dec
assert '<decoder name="unifi-os">' in dec
assert r'\x3C\d+\x3E\w{3}' in dec
assert '&lt;' not in dec and '&gt;' not in dec
assert r'UNIFIsettingsSection=(.+?)(?=\s+(?:UNIFI\w+=|src=|dst=|msg=))' in dec
assert r'UNIFIadmin=(.+?)(?=\s+(?:UNIFI\w+=|src=|dst=|msg=))' in dec
assert '<order>uni_app,uni_app_version,uni_event_id,uni_event_name,uni_severity</order>' in dec
# The parent decoder matches and consumes the CEF program name. The child
# therefore starts at the remaining ':0|...' portion of the CEF header.
cef_header_match = re.search(
    r'<regex type="pcre2" offset="after_parent">([^<]+)</regex>\\s*'
    r'<order>uni_app,uni_app_version,uni_event_id,uni_event_name,uni_severity</order>',
    dec,
)
assert cef_header_match, "CEF header decoder must explicitly use after_parent offset"
cef_header_pattern = cef_header_match.group(1)
for event_id, event_name in (("545", "Config Created"), ("546", "Config Changed"), ("549", "Config Removed")):
    # Simulate the text remaining after the root program_name='CEF' match.
    cef_suffix = f":0|Ubiquiti|UniFi Network|11.1.61|{event_id}|{event_name}|5|"
    parsed = re.match(cef_header_pattern, cef_suffix)
    assert parsed, f"CEF header did not parse event {event_id}"
    assert parsed.groups() == ("UniFi Network", "11.1.61", event_id, event_name, "5")
assert 'UCG-Ultra\\s+UCG-Ultra\\s+' in dec
assert '<order>uni_process,uni_pid,uni_message</order>' in dec
assert '<rule id="119015" level="0">' in rules
assert '<decoded_as>unifi-os</decoded_as>' in rules
assert '<field name="uni_event_id">545</field>' in rules
assert '<field name="uni_event_id">546</field>' in rules
assert '<field name="uni_event_id">549</field>' in rules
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
