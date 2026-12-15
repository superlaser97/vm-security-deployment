#!/usr/bin/env python3
"""Static regression tests for bounded storage and retention behavior."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def read(path: str) -> str:
    file = ROOT / path
    assert file.is_file(), f"Missing file: {path}"
    return file.read_text(encoding="utf-8")

scheduler = read("config/modules/scheduler.sh")
auditd = read("config/modules/auditd.sh")
uninstall = read("uninstall.sh")
windows = read("windows/deploy.ps1")
manager_apply = read("wazuh-manager/apply-manager-config.sh")
manager_setup = read("wazuh-manager/setup.sh")
manager_retention = read("wazuh-manager/backup-retention.sh")
maintenance = read("docs/dependencies-and-maintenance.md")
windows_readme = read("windows/README.md")
manager_readme = read("wazuh-manager/README.md")

assert "/var/log/clamav/freshclam-update.log" in scheduler
assert "rotate 8" in scheduler and "rotate 12" in scheduler

for setting in ('"max_log_file": "50"', '"num_logs": "10"', '"max_log_file_action": "ROTATE"'):
    assert setting in auditd, f"Missing bounded Auditd setting: {setting}"
assert 'auditd.conf.original' in auditd
assert 'restart_auditd_service' in auditd
assert 'service auditd restart' in auditd
assert 'systemctl restart auditd' in auditd
assert 'restart_auditd_service' in uninstall
assert 'service auditd restart' in uninstall
assert 'auditd.conf.original' in uninstall
assert 'cmp -s "$original_auditd_conf" "$local_auditd_conf"' in uninstall
assert 'backup retained at $original_auditd_conf' in uninstall
assert 'Restored the original Auditd configuration and verified the service restart' in uninstall
assert 'KEEP_STATE_DIR=true' in uninstall
assert uninstall.index('if [[ -f "$STATE_DIR/auditd.conf.original" ]]') < uninstall.index('remove_tree "$STATE_DIR"')

assert 'AddDays(-90)' in windows
assert 'deploy-*.log' in windows
assert 'LastWriteTime -lt $LogRetentionCutoff' in windows

assert 'backup-retention.sh' in manager_apply and 'prune_manager_backups "$MANAGER_HOME" 10' in manager_apply
assert 'backup-retention.sh' in manager_setup and 'prune_manager_backups "$MANAGER_HOME" 10' in manager_setup
assert "^[0-9]{8}-[0-9]{6}-[0-9]+$" in manager_retention
assert 'index=keep' in manager_retention and 'rm -rf -- "$backup_root/$name"' in manager_retention

for content in (maintenance, windows_readme, manager_readme):
    assert "storage" in content.lower() or "retention" in content.lower()

print("PASS: FreshClam, Auditd, Windows deployment logs and Manager backup retention are bounded and documented.")
