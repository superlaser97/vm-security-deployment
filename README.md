# VM Security Deployment

[![Validate](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml)

Add security monitoring to Linux and Windows VMs that already report to Wazuh.

**Requires:** an existing Wazuh 4.x Manager, Indexer and Dashboard. This project does not install or upgrade those services.

![Deployment overview](docs/images/deployment-overview.png)

## 1. Configure the Wazuh Manager

Run once on the **Manager master** as root:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh
```

This creates the Linux and Windows Agent groups, installs the project Linux rules and applies shared Agent settings. In a cluster, run it on the master only.

Optional: add Telegram notifications for Critical alerts (Wazuh levels 12–15):

```bash
sudo bash manager-install.sh --telegram
```

See [Manager setup](wazuh-manager/README.md) and [Telegram notifications](docs/telegram-notifications.md).

## 2. Install on Linux

Run on each Linux VM. Replace the address with the Manager or agent load-balancer address:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh -o install.sh
sudo bash install.sh --manager <WAZUH_MANAGER_IP_OR_DNS>
```

Includes Wazuh Agent, ClamAV/FreshClam, Auditd, YARA scanning, daily malware scans and selected file-integrity monitoring. Add your reviewed YARA rules to `/opt/linux-security/yara-rules`; rules are not bundled.

Supported releases: Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, Rocky Linux 9/10, RHEL 9 and Fedora 44/45.

## 3. Install on Windows

Open **PowerShell as Administrator**:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
$p = "$env:TEMP\vm-security-install.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/install.ps1" -OutFile $p
& $p -Manager "<WAZUH_MANAGER_IP_OR_DNS>"
```

Uses the existing Microsoft Defender installation and Wazuh Agent. It does not install another antivirus or override Defender, Group Policy or MDM settings.

## 4. Verify

Linux:

```bash
sudo systemctl status wazuh-agent
sudo tail -n 30 /var/log/linux-security/scan.log
```

Windows:

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
```

Confirm both endpoints are connected and assigned to the expected Wazuh groups.

## 5. Uninstall

Use `uninstall.sh` on Linux or `windows/uninstall.ps1` on Windows. Both preview changes and require confirmation. Only project-managed components are removed; pre-existing shared packages and Defender settings are retained.

## Documentation

| Guide | Use it for |
|---|---|
| [Manager setup](wazuh-manager/README.md) | Manager configuration and options |
| [Windows setup](windows/README.md) | Windows install, verification and removal |
| [Dashboard setup](docs/dashboard-setup.md) | Import and use the three dashboards |
| [Detection profiles](docs/detection-profiles.md) | What is monitored |
| [Rule reference](docs/rule-reference.md) | Rule IDs, severity and notification coverage |
| [Telegram notifications](docs/telegram-notifications.md) | Telegram setup, filters and security |
| [Backup and retention](docs/backup-and-retention.md) | Backup, restore and log-retention behaviour |
| [Storage planning](docs/storage-capacity-and-retention.md) | Manager/Indexer sizing and alert retention |
| [Maintenance](docs/dependencies-and-maintenance.md) | Updates, logs and routine checks |
| [Cluster notes](docs/wazuh-server-cluster-setup.md) | Existing Wazuh clusters |

Test on a non-production VM before wider deployment. Review installer scripts and pin a reviewed Git reference for repeatable deployments.

## License

MIT
