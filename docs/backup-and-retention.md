# Backup and Retention

This project has three local safeguards. They are **not** a full Wazuh backup or disaster-recovery system.

![Manager backup flow](images/manager-backup-flow.png)

## 1. Wazuh Manager configuration backup

When project-managed rules or a target group's `agent.conf` need to change, the Manager setup saves existing files to:

```text
/var/ossec/etc/linux-security-backups/YYYYMMDD-HHMMSS-PID/
```

The backup can contain:

- `linux_security_rules.xml`
- `linux_security_authentication_overrides.xml`
- `linux_security_auditd_enhanced.xml` (if present)
- `linux_security_yara_enhanced.xml` (if present)
- The target group's `agent.conf`

Only files that already exist are copied. If the installed files already match the desired configuration, no backup is created.

The setup validates the new configuration and rule tests. If validation, rule tests or Manager restart fail, it restores the previous files. Files that did not exist before are removed from the managed target locations.

After setup, the project keeps the 10 newest directories matching its timestamp-PID naming format. Other files and directories are not pruned.

**This is not a full Wazuh backup.** It does not include Indexer data, alert history, agent keys, queues, vulnerability feeds, certificates or the operating system. Keep independent off-host backups for disaster recovery.

Check backups:

```bash
sudo find /var/ossec/etc/linux-security-backups -mindepth 1 -maxdepth 2 -printf '%y %p\\n'
sudo du -sh /var/ossec/etc/linux-security-backups
```

## 2. Linux Auditd configuration recovery

Before changing Auditd settings, the endpoint installer saves the original file once:

```text
/var/lib/linux-security-deployment/auditd.conf.original
```

The project changes only these retention settings:

- `max_log_file = 50` MiB
- `num_logs = 10`
- `max_log_file_action = ROTATE`

During uninstall, the original file is restored and compared with the saved copy. If Auditd was active, the uninstaller restarts it and checks that it remains active. The project state directory is removed only after successful recovery. If restoration or verification fails, the backup is retained for manual recovery.

This saves the Auditd configuration only; it does not back up Auditd event logs.

Check the saved copy before uninstall:

```bash
sudo ls -l /var/lib/linux-security-deployment/auditd.conf.original
sudo diff -u /var/lib/linux-security-deployment/auditd.conf.original /etc/audit/auditd.conf
```

After uninstall:

```bash
systemctl is-active auditd
sudo auditctl -s
```

## 3. Linux log rotation

The installer creates `/etc/logrotate.d/linux-security`.

| Logs | Policy |
|---|---|
| Linux scan/cron logs, ClamAV daily scan, FreshClam updater, YARA scan | Weekly, 8 compressed rotations |
| `/var/log/linux-security/events.json` | Weekly, 12 compressed rotations |

The policy uses `copytruncate` so the active log path remains available to Wazuh Agent. A small window in which log entries can be missed is possible with this method. Missing and empty logs are ignored.

Check the policy:

```bash
sudo cat /etc/logrotate.d/linux-security
sudo logrotate -d /etc/logrotate.conf
```

Debug mode does not rotate files. To test rotation, use a temporary log and a separate state file; do not force rotation of production logs just for testing.

## 4. Windows deployment logs

Windows deployment logs are stored in:

```text
C:\\ProgramData\\VMSecurity\\logs
```

At the start of each deployment, the installer deletes only `deploy-*.log` files older than 90 days. Recent matching logs and unrelated files are kept. This is not a scheduled cleanup task.

The Windows uninstaller removes the project state directory after confirmation.

## Validation performed

| Test | Result |
|---|---|
| Manager retention helper | Passed: retained 10 newest matching directories; unrelated entries remained. |
| Rocky Linux 10.3 Auditd restore | Passed: genuine original config restored byte-for-byte; service remained active. |
| Ubuntu 26.04.1 Auditd restore | Synthetic baseline restored and service remained active. The genuine pre-deployment backup was unavailable, so original settings were not verified. |
| Windows log retention | Passed: only the old matching deployment log was deleted. |
| FreshClam log rotation | Passed on a temporary log: compressed copy valid; active path preserved and truncated. |

These tests validate the listed behaviours, not full disaster recovery or production compliance.
