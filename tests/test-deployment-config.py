#!/usr/bin/env python3
"""Guard endpoint profile switches and their scanner configuration wiring."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
config = (ROOT / "config/deployment.conf").read_text(encoding="utf-8")
deploy = (ROOT / "deploy.sh").read_text(encoding="utf-8")
scheduler = (ROOT / "config/modules/scheduler.sh").read_text(encoding="utf-8")
manager = (ROOT / "wazuh-manager/profiles.conf").read_text(encoding="utf-8")

required = ("ENABLE_AUDITD_ENHANCED_PROFILE", "ENABLE_YARA_METADATA_PROFILE")
for name in required:
    assert name in config, f"{name} missing from endpoint deployment.conf"
    assert name in deploy, f"{name} not loaded/validated by deploy.sh"
    assert name in manager, f"{name} missing from Manager profile configuration"

assert '"$ENABLE_YARA_METADATA_PROFILE"' in scheduler, (
    "scheduler must pass ENABLE_YARA_METADATA_PROFILE into the generated scanner config"
)
assert '"$YARA_INCLUDE_METADATA_PROFILE"' not in scheduler, (
    "scheduler references obsolete YARA_INCLUDE_METADATA_PROFILE variable"
)
assert '"yara_include_metadata"' in scheduler, (
    "generated scanner config must include the yara_include_metadata key"
)

print("PASS: endpoint and Manager profile switches are present and wired to scanner configuration")
