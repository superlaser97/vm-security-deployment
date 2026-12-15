# Software and Maintenance

The project configures endpoint security on Linux and Windows. Wazuh Manager, Indexer and Dashboard must already be installed.

## Components

| Platform | Project-managed components |
|---|---|
| Linux | Wazuh Agent, ClamAV/FreshClam, Auditd, YARA, daily scan job, selected FIM and Wazuh rules |
| Windows | Wazuh Agent configuration and Microsoft Defender event collection |

Linux packages come from the operating-system repositories; the Wazuh Agent comes from the official Wazuh repository. Windows downloads the signed Wazuh Agent MSI from Wazuh. The project does not install a second Windows antivirus.

YARA rules are not included. Add reviewed rules to `/opt/linux-security/yara-rules`.

## Supported systems

| Platform | Releases |
|---|---|
| Linux | Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, Rocky Linux 9/10, RHEL 9, Fedora 44/45 |
| Windows | 64-bit Windows 10/11 and Windows Server 2016 or later |
| Wazuh | Existing Wazuh 4.x deployment |

Test the exact OS image and Wazuh version before wider deployment. Keep Agent and Manager versions compatible.

## Updates

Re-run the same endpoint installer to update project-managed packages and configuration.

- Linux: updates only the dependencies managed by this project; it does not upgrade the whole OS.
- Windows and Linux: upgrades the Wazuh Agent to the latest available 4.x package from the official Wazuh repository.
- Existing Agent identity and enrollment keys are preserved. An Agent already enrolled to another Manager is not silently repointed.
- ClamAV signature updates are configured automatically.
- Review YARA rules before adding or changing them.

## Logs and service checks

| Platform | Log | Service check |
|---|---|---|
| Linux | `/var/log/linux-security/scan.log` | `systemctl status wazuh-agent auditd` |
| Linux | `/var/log/linux-security/events.json` | `tail -n 30 /var/log/linux-security/scan.log` |
| Windows | `C:\\Program Files (x86)\\ossec-agent\\ossec.log` | `Get-Service WazuhSvc` |
| Windows | `C:\\ProgramData\\VMSecurity\\logs` | `Get-MpComputerStatus` |

## Retention defaults

| Data | Default |
|---|---|
| Linux operational logs | 8 weekly compressed rotations |
| Linux detection events | 12 weekly compressed rotations |
| Auditd | 50 MiB per file, 10 files, rotate |
| Windows deployment logs | Remove old `deploy-*.log` files after 90 days, during deployment |
| Manager configuration backups | Keep 10 newest project backup directories |
| Wazuh Indexer data | Not managed by this project |

Auditd settings are defaults, not a universal audit-retention recommendation. Review local evidence requirements. The project does not change Auditd space-left actions or configure Indexer retention.

See [Backup and retention](backup-and-retention.md) for the exact behaviour and [Storage planning](storage-capacity-and-retention.md) for Manager/Indexer sizing.

## Routine checks

Linux:

```bash
df -hT
sudo du -xhd1 /var/ossec /var/lib/clamav /var/log/audit /var/log/linux-security 2>/dev/null | sort -h
sudo auditctl -s
```

Windows (Administrator PowerShell):

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
Get-ChildItem "$env:ProgramData\VMSecurity" -File -Recurse |
  Measure-Object Length -Sum
```

## Removal

Uninstallers preview changes and require confirmation. Linux removes only packages recorded as newly installed by this project. Windows removes the Wazuh Agent only if this project originally installed it. Defender settings are retained.

Removing an endpoint does not remove its Manager entry or group. Clean those up separately when appropriate.

## Related guides

- [Backup and retention](backup-and-retention.md)
- [Detection profiles](detection-profiles.md)
- [Rule reference](rule-reference.md)
- [Dashboard setup](dashboard-setup.md)
- [Official Wazuh documentation](https://documentation.wazuh.com/current/)
