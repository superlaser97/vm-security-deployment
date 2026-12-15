# Software, Updates and Maintenance

This is an administrator reference. The quick installation steps in the main README are sufficient for normal deployment.

## What gets installed?

| Platform | Software and configuration |
|---|---|
| Linux | Wazuh Agent, ClamAV and FreshClam, Auditd, YARA, the project scan script, a daily scan schedule and selected Wazuh rules. |
| Windows | Wazuh Agent and collection of Microsoft Defender events. Defender is a Windows component; the project does not install a second antivirus. |

The Wazuh Manager, Indexer and Dashboard must already exist. The project does not install them.

## Software sources

Linux packages are installed from the supported operating-system repositories. The Wazuh Agent comes from the official Wazuh package repository. ClamAV updates its signature database through FreshClam.

Windows downloads the Wazuh Agent MSI from the official Wazuh package repository and checks its digital signature before installation. Microsoft Defender is managed by Windows and any existing Group Policy or MDM policy.

YARA rule content is not included. Operators are responsible for selecting, reviewing and updating the rule files.

## Supported systems

| Platform | Supported releases |
|---|---|
| Linux | Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, Rocky Linux 9, AlmaLinux 9 and RHEL 9. Ubuntu 26.04.1 is included under 26.04 LTS. |
| Windows | 64-bit Windows 10/11 and Windows Server 2016 or later. |
| Wazuh | Existing Wazuh 4.x Manager. Keep Agent and Manager versions compatible. |

Ubuntu 26.04 LTS is supported by the installer: the Wazuh 4.14.11 Agent package is published for Ubuntu, and the Ubuntu 26.04 repositories provide the required ClamAV, FreshClam, Auditd, audispd-plugins and YARA packages. Package availability has been checked against the Ubuntu archive; the full deployment still needs an end-to-end test on the exact image before broad deployment. Ubuntu 26.10 is not yet in the supported list.

Validate the exact operating-system image and Wazuh version in a test VM before broad deployment.

## Updating

- Re-run the same endpoint installation commands to update project-managed packages and configuration.
- Linux updates only the endpoint dependency packages managed by this project; it does not perform a blanket operating-system upgrade.
- The Wazuh Agent is upgraded to the latest available 4.x package from the official Wazuh repository on every deployment run. The Windows installer discovers the latest 4.x MSI from the official package index and verifies its Authenticode signature.
- Existing Wazuh enrollment identity and keys are preserved. An existing Agent pointed at a different Manager is not silently repointed or re-enrolled.
- Keep the Wazuh Manager on a compatible 4.x release. The endpoint does not have credentials to query the Manager's API, so version compatibility must be validated operationally before rollout.
- ClamAV signature updates are configured automatically on Linux.
- Review YARA rules before adding or changing them.
- Test upgrades on a non-production VM before fleet deployment.

## Logs and checks

Linux:

- Deployment and verification reports: logs in the installer directory or /var/log/linux-security-deployment when using the one-line bootstrap.
- Scanner activity: /var/log/linux-security/scan.log.
- Security detections and errors: /var/log/linux-security/events.json.
- Wazuh Agent: /var/ossec/logs/ossec.log.

Windows:

- Wazuh Agent log: C:\Program Files (x86)\ossec-agent\ossec.log.
- Project installer logs: C:\ProgramData\VMSecurity\logs.

Useful service checks:

```bash
sudo systemctl status wazuh-agent
sudo systemctl status auditd
```

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
```

## Storage and retention

The project applies bounded retention to its own endpoint and Manager-generated files. These defaults are starting points for test deployments; review them against operational, legal and audit requirements before production use. The detailed scope, backup/rollback behaviour, inspection commands and validation evidence are documented in [Backup, Recovery and Retention](backup-and-retention.md).

| Data | Default behavior | Notes |
|---|---|---|
| Linux scanner and cron logs | Weekly rotation, 8 compressed rotations | Includes the FreshClam fallback updater log. |
| Linux detection event JSON | Weekly rotation, 12 compressed rotations | Wazuh log collection reads this file; rotation uses copy-truncate. |
| Auditd | 50 MiB per file, 10 rotated files, rotate action | Approximate upper bound is 500 MiB per endpoint, excluding small metadata/temporary overhead. The installer saves the original `/etc/audit/auditd.conf` in `/var/lib/linux-security-deployment/auditd.conf.original`; uninstall restores it. Existing space-left and action settings are not changed. |
| Windows project deployment logs | 90 days | Only old `deploy-*.log` files in `C:\\ProgramData\VMSecurity\\logs` are pruned during a deployment run. |
| Manager configuration backups | Latest 10 timestamped project backup directories | Only directories matching the project's timestamp-PID naming convention are pruned. Other files and directories are left untouched. |
| Wazuh Indexer alerts, inventory and vulnerability state | No policy installed by this project | Configure Index State Management separately after choosing retention requirements. |

The Auditd file-size and rotation-count settings are project defaults, not a universal audit-retention recommendation. Audit evidence requirements may require larger files, more rotations, central forwarding, or a different retention design. The endpoint installer does not change Auditd's `space_left_action`, `admin_space_left_action`, or other alerting actions.

The project does not delete Wazuh Indexer data, vulnerability state, agent databases or Wazuh archives. Do not manually delete files under the Indexer data directory. See [Storage capacity and retention planning](storage-capacity-and-retention.md) for central sizing assumptions and an example ISM policy.

### Check endpoint storage

Linux:

```bash
df -hT
sudo du -xhd1 /var/ossec /var/lib/clamav /var/log/audit /var/log/linux-security /var/log/clamav 2>/dev/null | sort -h
sudo auditctl -s
sudo grep -E '^(max_log_file|num_logs|max_log_file_action|space_left_action|admin_space_left_action)' /etc/audit/auditd.conf
```

Windows (Administrator PowerShell):

```powershell
$paths = @("${env:ProgramFiles(x86)}\ossec-agent", "${env:ProgramData}\VMSecurity")
foreach ($path in $paths) {
  if (Test-Path $path) {
    $bytes = (Get-ChildItem $path -File -Recurse -Force -ErrorAction SilentlyContinue |
      Measure-Object Length -Sum).Sum
    [pscustomobject]@{ Path = $path; SizeGB = [math]::Round($bytes / 1GB, 3) }
  }
}
```

These commands measure local usage; they do not predict production capacity. Capture representative measurements during testing before finalising VM disk allocations.

## Safety and rollback

The endpoint uninstaller previews the removal and requires explicit confirmation (default No). Linux removes only OS packages recorded as newly installed by this project; packages already present before deployment are retained. Windows removes the Wazuh Agent only when the installer recorded that it originally installed it. Project logs and project configuration are removed after confirmation.

Removing an endpoint does not remove its entry or group configuration from the Wazuh Manager. Clean up disconnected endpoints centrally according to your normal process.

Do not remove ClamAV, YARA, Auditd or the Wazuh Agent package manually if other services depend on them. Take a VM snapshot or ensure you have a rollback route before changing production settings.

## More detailed references

- [Backup, recovery and retention](backup-and-retention.md) — detailed Manager backup/rollback, Linux Auditd restoration, Linux log rotation and Windows deployment-log retention behaviour.

- [Detection profiles](detection-profiles.md) — what events are monitored.
- [Rule reference](rule-reference.md) — project rule IDs and alert levels.
- [Dashboard setup](dashboard-setup.md) — how to import the Linux dashboard.
- [Wazuh documentation](https://documentation.wazuh.com/current/) — official product guidance.
