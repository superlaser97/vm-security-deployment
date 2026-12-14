#!/usr/bin/env python3
"""Exercise Manager rule-ID and if_sid-parent validation without a live Wazuh server."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "wazuh-manager" / "validate-rule-ids.py"

with tempfile.TemporaryDirectory(prefix="wazuh-rule-validation-") as temporary:
    base = pathlib.Path(temporary)
    manager = base / "var" / "ossec"
    bundled = manager / "ruleset" / "rules"
    local = manager / "etc" / "rules"
    bundled.mkdir(parents=True)
    local.mkdir(parents=True)

    (bundled / "wazuh-parents.xml").write_text(
        '<group name="test,">'
        '<rule id="80700" level="3"><description>Auditd parent</description></rule>'
        '<rule id="86600" level="0"><description>JSON parent</description></rule><rule id="40101" level="12"><description>Built-in system user login</description></rule>'
        '</group>\n',
        encoding="utf-8",
    )

    # The previous managed file is ignored during collision checks so it can be replaced.
    (local / "linux_security_rules.xml").write_text(
        '<group name="old,"><rule id="100500" level="1"><description>old</description></rule></group>\n',
        encoding="utf-8",
    )

    valid = base / "candidate.xml"
    valid.write_text(
        '<group name="test,">'
        '<rule id="100500" level="12"><if_sid>86600</if_sid><description>ClamAV</description></rule>'
        '<rule id="100501" level="12"><if_sid>86600</if_sid><description>YARA</description></rule>'
        '<rule id="110200" level="14"><if_sid>100501</if_sid><description>Critical YARA</description></rule>'
        '<rule id="100510" level="8"><if_sid>80700</if_sid><description>Auditd</description></rule>'
        '</group>\n',
        encoding="utf-8",
    )
    passed = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager), str(valid)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert passed.returncode == 0, passed.stdout + passed.stderr
    # Only the repository's explicit overwrite of the shipped 40101 rule is allowed.
    login_override = ROOT / "wazuh-manager" / "linux_security_authentication_overrides.xml"
    # The built-in if_group must be inherited, not repeated in an overwrite.
    import xml.etree.ElementTree as ET
    override_root = ET.parse(login_override).getroot()
    override_rule = override_root.find("rule")
    assert override_rule is not None
    assert override_rule.attrib.get("id") == "40101"
    assert override_rule.attrib.get("level") == "5"
    assert override_rule.attrib.get("overwrite") == "yes"
    assert override_rule.find("if_group") is None
    override_user = override_rule.findtext("user", "")
    assert "^user$" in override_user
    assert "$SYS_USERS" not in override_user
    passed_override = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager), str(valid), str(login_override)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert passed_override.returncode == 0, passed_override.stdout + passed_override.stderr

    # Refuse to apply the override if the expected built-in rule is absent.
    manager_without_builtin = base / "manager-without-builtin"
    (manager_without_builtin / "ruleset" / "rules").mkdir(parents=True)
    (manager_without_builtin / "etc" / "rules").mkdir(parents=True)
    missing_builtin = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager_without_builtin), str(login_override)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert missing_builtin.returncode != 0
    assert "built-in rule 40101" in missing_builtin.stderr

    invalid_override = base / "invalid-override.xml"
    invalid_override.write_text(
        '<group name="test,"><rule id="40101" level="3">'
        '<description>Missing overwrite flag</description></rule></group>\n',
        encoding="utf-8",
    )
    rejected_override = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager), str(invalid_override)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert rejected_override.returncode != 0
    assert "Rule ID collision 40101" in rejected_override.stderr
    assert "PASS:" in passed.stdout

    missing_parent = base / "missing-parent.xml"
    missing_parent.write_text(
        '<group name="test,"><rule id="120001" level="8"><if_sid>999999</if_sid></rule></group>\n',
        encoding="utf-8",
    )
    failed_parent = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager), str(missing_parent)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert failed_parent.returncode != 0
    assert "Missing parent rule 999999" in failed_parent.stderr

    (local / "local_rules.xml").write_text(
        '<group name="local,"><rule id="123456" level="5"><description>local</description></rule></group>\n',
        encoding="utf-8",
    )
    collision = base / "collision.xml"
    collision.write_text(
        '<group name="test,"><rule id="123456" level="8"><description>collision</description></rule></group>\n',
        encoding="utf-8",
    )
    failed_collision = subprocess.run(
        [sys.executable, str(VALIDATOR), str(manager), str(collision)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert failed_collision.returncode != 0
    assert "Rule ID collision 123456" in failed_collision.stderr

print("PASS: Manager validator checks parents/collisions and permits only the explicit rule 40101 overwrite.")
