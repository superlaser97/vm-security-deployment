#!/usr/bin/env python3
"""Guard endpoint profile switches and their scanner configuration wiring."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
config = (ROOT / "config/deployment.conf").read_text(encoding="utf-8")
deploy = (ROOT / "deploy.sh").read_text(encoding="utf-8")
scheduler = (ROOT / "config/modules/scheduler.sh").read_text(encoding="utf-8")
manager = (ROOT / "wazuh-manager/profiles.conf").read_text(encoding="utf-8")
verify = (ROOT / "config/modules/verify.sh").read_text(encoding="utf-8")
bootstrap = (ROOT / "install.sh").read_text(encoding="utf-8")
common = (ROOT / "config/modules/common.sh").read_text(encoding="utf-8")
packages = (ROOT / "config/modules/packages.sh").read_text(encoding="utf-8")
wazuh = (ROOT / "config/modules/wazuh.sh").read_text(encoding="utf-8")
auditd = (ROOT / "config/modules/auditd.sh").read_text(encoding="utf-8")
clamav = (ROOT / "config/modules/clamav.sh").read_text(encoding="utf-8")
scheduler_module = (ROOT / "config/modules/scheduler.sh").read_text(encoding="utf-8")
events = (ROOT / "config/modules/events.sh").read_text(encoding="utf-8")
manager_installer = (ROOT / "wazuh-manager/apply-manager-config.sh").read_text(encoding="utf-8")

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

assert "--manager" in deploy and "--manager-address" in deploy, (
    "deploy.sh must accept an explicit Wazuh Manager address"
)
assert "/dev/tty" in deploy and "Enter the Wazuh Manager" in deploy, (
    "deploy.sh must prompt for the Manager address when the config placeholder is unchanged"
)
assert 'LOG_DIR="${DEPLOY_LOG_DIR:-${BASE_DIR}/logs}"' in deploy, (
    "deploy.sh must support a persistent log directory for bootstrap installs"
)
assert '[[ -x /var/ossec/bin/wazuh-control ]]' in verify, (
    "verification must check wazuh-control at its installed absolute path"
)
assert "for cmd in wazuh-control" not in verify, (
    "verification must not require wazuh-control to be in PATH"
)
assert "codeload.github.com" in bootstrap and "--ref" in bootstrap, (
    "bootstrap installer must download the selected repository ref"
)
assert '"${DEPLOY_ARGS[@]}"' in bootstrap, (
    "bootstrap installer must forward deploy options such as --manager"
)

assert 'SECURITY_EVENT_LOG="/var/log/linux-security/events.json"' in config
assert 'SECURITY_OPERATIONAL_LOG="/var/log/linux-security/scan.log"' in config
assert 'SECURITY_EVENT_LOG is fixed at /var/log/linux-security/events.json' in deploy
assert 'SECURITY_OPERATIONAL_LOG is fixed at /var/log/linux-security/scan.log' in deploy
assert 'install -d -o root -g wazuh -m 0750 /var/log/linux-security' in events
assert 'chmod 0750 /var/log/linux-security' in events
assert deploy.index('flock -n 9') < deploy.index('install_base_packages'), (
    "deployment lock must be held before package-manager operations"
)
assert deploy.index('install_missing_packages util-linux') < deploy.index('flock -n 9'), (
    "missing flock prerequisite must be bootstrapped before taking the deployment lock"
)
assert '-$$.log' in deploy and '-$$.txt' in deploy, (
    "deployment log/report filenames must include the process ID"
)
assert 'applied during enrollment only' in wazuh
assert 'Invalid Wazuh Agent group name' in deploy and 'WAZUH_AGENT_GROUP' in deploy, (
    "endpoint deployment must validate Wazuh group names before Agent installation"
)
assert 'apply-manager-config.sh' in wazuh and 'enrolled_id' in wazuh, (
    "existing enrollments must receive actionable group-assignment guidance"
)

print("PASS: endpoint/Manager profile wiring, Manager prompt/CLI, bootstrap flow and Wazuh control verification")

assert "every expected active key" in auditd, (
    "Auditd configuration must verify every managed key after loading"
)
assert 'mapfile -t expected_keys' in auditd and 'expected_keys[@]' in auditd, (
    "Auditd idempotency must account for the full set of configured keys"
)
