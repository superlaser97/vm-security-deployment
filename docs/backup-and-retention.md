# Backup, Recovery and Retention

This document describes the backup and retention safeguards implemented by **VM Security Deployment**. These are project-managed mechanisms built around Wazuh configuration files and operating-system tools; they are not a general Wazuh backup or disaster-recovery system.

Use these mechanisms alongside your organisation's independent backup, snapshot, change-control and audit-retention procedures. Review the defaults against local operational and compliance requirements before production use.

## 1. Scope at a glance

| Component | Project-managed data | Default policy |
|---|---|---|
| Wazuh Manager | Previous copies of this project's managed custom rules and the target endpoint group's agent.conf | Keep the latest 10 timestamped backup directories |
| Linux endpoint | Original /etc/audit/auditd.conf | Save once before the project changes it; restore during uninstall |
| Linux endpoint | Operational logs, including FreshClam fallback updater log | Weekly rotation, 8 compressed rotations |
| Linux endpoint | Structured detection event JSON | Weekly rotation, 12 compressed rotations |
| Windows endpoint | Project deployment logs in C:\ProgramData\VMSecurity\logs | Remove only deploy-*.log files older than 90 days when deployment runs |

The policies above do not set retention for Wazuh Indexer alerts, inventory, vulnerability state, FIM state or archives. See [Storage Capacity and Retention Planning](storage-capacity-and-retention.md) for central Wazuh sizing and the separate example Indexer alert policy.

## 2. Wazuh Manager configuration backups

### Purpose and ownership

The Manager backup is a **project-built configuration rollback safeguard**. Wazuh supplies and consumes the underlying Manager rules and shared Agent configuration, but this repository implements the timestamped backup, rollback and pruning workflow.

The mechanism is not a full Wazuh backup. It does not back up the Manager installation, Indexer, Dashboard, alert history, agent keys, agent databases, vulnerability feed, queues, certificates or the operating system.

### Location and naming

Backups are stored under:

    /var/ossec/etc/linux-security-backups/
    └── YYYYMMDD-HHMMSS-PID/

The timestamp and process ID make each deployment backup directory unique. The retention helper recognises only immediate child directories whose names match:

    ^[0-9]{8}-[0-9]{6}-[0-9]+$

### Files included

Before applying a changed managed configuration, the Manager setup copies existing files from the managed target locations into the new backup directory:

- linux_security_rules.xml
- linux_security_authentication_overrides.xml
- linux_security_auditd_enhanced.xml, when present
- linux_security_yara_enhanced.xml, when present
- The target group's agent.conf

Only files that already exist are copied. The optional profile rule files are included when they exist; the exact set therefore depends on the enabled profiles and previous configuration.

### When a backup is created

The setup first compares the desired managed files with the installed target files, including ownership and mode. If they already match, no new backup is created and no Manager restart is needed. If a managed file needs to be changed, the existing files are backed up before the project applies the new versions.

The setup validates the candidate shared agent.conf and Manager analysis configuration. If validation or rule assertions fail, it restores the previous managed files from the backup (and removes managed files that did not previously exist). A failed Manager restart also triggers restoration and a restart attempt using the previous configuration.

The backup is a recovery source, not an automatic long-term archive. Preserve copies independently if your change-control policy requires longer retention or off-host recovery.

### Retention policy

After setup processing, the helper retains the **10 newest** matching timestamp-PID directories. It sorts their names in reverse lexicographic order, which corresponds to newest-first for the fixed timestamp format, and removes matching directories beyond the limit.

It does not remove:
- Directories with names that do not match the timestamp-PID format.
- Files directly inside the backup root.
- Files or directories elsewhere in /var/ossec/etc.

If the backup root does not exist, pruning is skipped. If the configured retention count is invalid, pruning is skipped with a warning.

### Inspect Manager backups

Run on the Wazuh Manager master:

~~~bash
sudo find /var/ossec/etc/linux-security-backups \
  -mindepth 1 -maxdepth 2 -printf '%y %p\n' | sort

sudo du -sh /var/ossec/etc/linux-security-backups 2>/dev/null
~~~

To inspect one backup, substitute its actual directory name:

~~~bash
sudo find /var/ossec/etc/linux-security-backups/YYYYMMDD-HHMMSS-PID \
  -maxdepth 1 -type f -printf '%f\n' | sort
~~~

Do not manually delete backups while a Manager configuration deployment is running.

## 3. Linux endpoint Auditd configuration recovery

### What is backed up

Before changing Auditd retention settings, the Linux endpoint installer saves the existing file:

    /var/lib/linux-security-deployment/auditd.conf.original

The backup is created only when it does not already exist. Re-running the installer therefore does not replace the saved baseline with the project's managed configuration.

The project-managed Auditd defaults are:
- max_log_file = 50 (MiB)
- num_logs = 10
- max_log_file_action = ROTATE

The installer leaves other Auditd settings, including space-left and administrative action settings, unchanged.

### Uninstall and restoration behaviour

If the backup exists, the Linux uninstaller:

1. Copies it back to /etc/audit/auditd.conf.
2. Compares the restored file with the backup.
3. If Auditd was active, restarts it using the distribution-appropriate command: service auditd restart for the supported RHEL-family systems and systemctl restart auditd otherwise.
4. Verifies that Auditd remains active and that the restored file still matches the backup.
5. Removes the project state directory only after successful recovery.

If copying, comparison or restart verification fails, the uninstaller retains the state directory and backup for manual recovery. If Auditd was inactive before uninstall, the file is restored and verified without starting the service.

This mechanism restores the saved Auditd configuration only. It is not a backup of Auditd event logs in /var/log/audit, and it does not restore unrelated operating-system settings.

### Inspect the saved configuration

Before uninstalling, check the saved file and compare the relevant settings:

~~~bash
sudo ls -l /var/lib/linux-security-deployment/auditd.conf.original
sudo grep -E '^[[:space:]]*(max_log_file|num_logs|max_log_file_action|space_left_action|admin_space_left_action)[[:space:]]*=' \
  /etc/audit/auditd.conf \
  /var/lib/linux-security-deployment/auditd.conf.original
~~~

After an uninstall, verify the service and audit subsystem:

~~~bash
systemctl is-active auditd
sudo auditctl -s
~~~

A successful recovery should leave Auditd active if it was active before uninstall. Review lost and backlog in auditctl -s; these are runtime audit subsystem counters, not configuration-backup status indicators.

## 4. Linux log rotation

The endpoint installer manages /etc/logrotate.d/linux-security. The policy uses the operating system's logrotate utility; the project supplies the policy, not a separate rotation engine.

### Operational logs

The following logs are rotated weekly, with 8 compressed rotations:
- /var/log/linux-security/*.log
- /var/log/clamav/daily-scan.log
- /var/log/clamav/freshclam-update.log
- /var/log/yara/daily-scan.log

The FreshClam fallback cron updater writes to /var/log/clamav/freshclam-update.log when a systemd FreshClam updater unit is not available. The policy also covers that path when present.

### Structured detection events

/var/log/linux-security/events.json is rotated weekly with 12 compressed rotations. The rule uses copytruncate, which copies the current file and truncates it in place so Wazuh log collection can continue reading the same path. The configured file ownership and mode are root:wazuh 0640.

### Important behaviour

- compress stores rotated copies as gzip files.
- missingok avoids errors when a log does not exist.
- notifempty skips empty logs.
- copytruncate copies the current log and truncates the original in place; a small window in which log entries can be missed is possible with this rotation method.
- Rotation is weekly according to logrotate scheduling, not a strict maximum-size limit.

### Inspect and test the policy

~~~bash
sudo cat /etc/logrotate.d/linux-security
sudo logrotate -d /etc/logrotate.conf
sudo logrotate -d /etc/logrotate.d/linux-security
~~~

Debug mode reports what logrotate would do without performing rotation. Do not use -f against production logs merely to test the configuration; use a temporary test log and a separate state file.

## 5. Windows deployment-log retention

The Windows installer writes project deployment logs under:

    C:\ProgramData\VMSecurity\logs

At the start of a deployment run, it removes only regular files matching deploy-*.log whose last-write time is more than 90 days old. Recent deployment logs and unrelated files are not selected by this cleanup. The cleanup is performed during deployment; it is not a continuously running scheduled retention task.

The Windows uninstaller removes the project state directory after confirmation. It does not remove Microsoft Defender or change Defender settings.

Inspect the log directory in Administrator PowerShell:

~~~powershell
$LogRoot = Join-Path $env:ProgramData 'VMSecurity\logs'
Get-ChildItem -LiteralPath $LogRoot -File |
  Sort-Object LastWriteTime |
  Select-Object Name, Length, LastWriteTime
~~~

## 6. What these mechanisms do not replace

These project controls are deliberately narrow:
- They are not a full backup of the Wazuh Manager, Indexer or Dashboard.
- They do not configure Wazuh Indexer alert or state-index retention.
- They do not back up Wazuh archives or raw event streams.
- They do not replace VM snapshots, off-host backups, tested disaster recovery or configuration management.
- They do not define the legally required retention period for Auditd evidence or security events.

Set central Wazuh Indexer retention separately, and ensure it excludes state indices unless an explicitly reviewed policy says otherwise. Follow your organisation's evidence preservation, audit, privacy and incident-response requirements.

## 7. Validation evidence

The following tests were performed against the merged implementation during repository validation:

| Test | Method | Result and scope |
|---|---|---|
| Manager backup retention | Ran the repository's actual retention helper against an isolated fixture containing 12 timestamp-PID directories plus unrelated entries | Passed: 10 matching directories remained, the two oldest were pruned, and unrelated entries were preserved. Live Manager backups were not modified. |
| Linux Auditd recovery on Rocky Linux 10.3 | Uninstalled after preserving the actual pre-deployment configuration independently | Passed: original configuration matched byte-for-byte, Auditd remained active, and the project state directory was removed. |
| Linux Auditd recovery on Ubuntu 26.04.1 | Ran the merged uninstaller with a deliberately synthetic baseline because the genuine pre-deployment backup was unavailable | Passed: synthetic baseline was restored byte-for-byte, Auditd remained active, and the state directory was removed. This validates the recovery code path, not the historical pre-deployment settings. |
| Windows deployment-log retention | Created old and recent deploy-*.log fixtures plus an unrelated old log, then ran the merged installer | Passed: only the old matching deployment log was removed. |
| FreshClam log rotation | Ran logrotate against a temporary FreshClam-named test log with the project's rotation directives and a separate state file | Passed: active path remained, rotated copy was gzip-compressed and valid, and the active file was truncated. This tested logrotate behaviour using an isolated fixture. |

The tests above validate the listed behaviours and environments. They do not establish production capacity, regulatory suitability or a full disaster-recovery capability.
