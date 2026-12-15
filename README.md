# VM Security Deployment

[![Validate deployment package](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A simple way to add endpoint security monitoring to Linux and Windows virtual machines that already report to Wazuh.

Download and run the Wazuh Manager setup once, then download and run the relevant endpoint installer on each VM. The separate download and execution steps keep interactive prompts connected to the terminal.

> This project does not install Wazuh Manager, Indexer or Dashboard. It adds this project's rules and endpoint groups to an existing Wazuh Manager.

## 1. Set up the Wazuh Manager

Run this on your **Wazuh Manager master** as root. It creates the standard Linux and Windows endpoint groups, installs this project's Linux detection rules, and applies the shared settings used by both platforms.

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh
```

This does not install or upgrade Wazuh itself. In a Wazuh cluster, run it on the master only; Wazuh distributes the shared group settings to workers.

Optional: use custom group names or configure only one platform.

```bash
sudo bash manager-install.sh --linux-group linux-servers --windows-group windows-servers
```

## 2. Install on Linux VMs

Run on each Linux VM you want to protect. Replace the example with the Manager or agent load-balancer address.

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh -o install.sh
sudo bash install.sh --manager <WAZUH_MANAGER_IP_OR_DNS>
```

The installer downloads the package and configures the endpoint. Run the same two commands again whenever you want to update it: project-managed packages and configuration are refreshed, and the Wazuh Agent is upgraded to the latest available 4.x package from the official repository. Existing Agent enrollment keys and identity are preserved. To use the Manager prompt, run `sudo bash install.sh` without the `--manager` option. On supported Linux systems it installs or configures:

- Wazuh Agent, connected to your Manager.
- ClamAV with automatic signature updates.
- Auditd rules for important account, privilege, SSH and scheduled-task changes.
- YARA scanning using rules that you provide.
- A daily malware scan (default: 02:15 local time).

Supported Linux releases: Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13, Rocky Linux 9/10, RHEL 9, and Fedora 44/45. Ubuntu 26.04.1 is included under 26.04 LTS. Rocky Linux 9/10 uses CRB and the matching EPEL 9/10 repositories. Rocky Linux 10 installs the EPEL `clamav-freshclam` updater package; Rocky Linux 9 and RHEL 9 use `clamav-update`. RHEL requires an entitled CodeReady Builder repository and the official EPEL 9 release package for ClamAV. YARA is installed from the distribution repositories. The VM needs root/sudo access and HTTPS access to the operating-system, EPEL (where applicable), and Wazuh package repositories.

## 3. Install on Windows VMs

Open **Windows PowerShell as Administrator** on each Windows VM. Replace the example with the Manager or agent load-balancer address.

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; $p="$env:TEMP\vm-security-install.ps1"; Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/install.ps1" -OutFile $p
& $p -Manager "<WAZUH_MANAGER_IP_OR_DNS>"
```

The installer upgrades an existing Wazuh Agent to the latest available 4.x Windows release, preserving its Manager address, `ossec.conf` and enrollment keys. It checks Microsoft Defender Antivirus but does not install a second antivirus or override Defender policy.

Supported systems: 64-bit Windows 10/11 and Windows Server 2016 or later. Defender must be installed and available. Existing Group Policy, MDM and antivirus settings are not overridden.

## 4. Remove the endpoint installation

Uninstalling this project removes project-managed components and packages recorded as newly installed by this project. Pre-existing shared software is retained.

**Linux — remove this project's endpoint components:**

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/uninstall.sh -o uninstall.sh
sudo bash uninstall.sh
```

The uninstaller previews the removal and requires confirmation (default No). It removes only packages recorded as newly installed by this project; pre-existing shared packages are retained. Use `sudo bash uninstall.sh --yes` to skip the prompt.

**Windows — open PowerShell as Administrator:**

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; $p="$env:TEMP\vm-security-uninstall.ps1"; Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/uninstall.ps1" -OutFile $p
& $p
```

The uninstaller previews the removal and requires confirmation (default No). It removes the Wazuh Agent only if the installer recorded that it originally installed it. Microsoft Defender and its settings are left unchanged.

After removing an Agent, remove its disconnected entry from the Wazuh Manager when appropriate. Manager-side groups and shared settings are not removed. When keeping the Wazuh Agent, move it out of the project's endpoint group or update that group's shared settings centrally to stop project-specific collection.

## What is monitored?

| Platform | Included |
|---|---|
| Linux | Malware scans (ClamAV and YARA), system audit events, file integrity monitoring and Wazuh Agent health. |
| Windows | Microsoft Defender events, selected file and registry integrity checks, Wazuh Agent health and software inventory. |

Linux YARA rules are not bundled. Add reviewed rule files to /opt/linux-security/yara-rules on each Linux endpoint. An empty rules folder means YARA has no rules to match.

Clean scan results are kept in local operational logs and do not generate Wazuh alerts. Detections and scanner errors are sent to Wazuh.

## Verification

On Linux:

```bash
sudo systemctl status wazuh-agent
sudo tail -n 30 /var/log/linux-security/scan.log
```

On Windows PowerShell:

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
```

In Wazuh, check that the endpoint is connected and assigned to the expected group. Linux project alerts use this repository's custom rules. Windows Defender events use Wazuh's built-in Windows Defender rules.

## Documentation

Start with the quick-start steps above. The other documents are optional references for administrators:

- [Wazuh Manager setup](wazuh-manager/README.md) — the Manager configuration steps and options.
- [Dashboard setup](docs/dashboard-setup.md) — import the Wazuh Alert Overview, Linux VM Security or Windows VM Security dashboard.
- [Windows endpoint guide](windows/README.md) — Windows-specific checks and options.
- [Detection profiles](docs/detection-profiles.md) — what the Linux monitoring rules watch.
- [Rule reference](docs/rule-reference.md) — custom Linux rule IDs and alert levels.
- [Dependencies and maintenance](docs/dependencies-and-maintenance.md) — software sources, updates and safe maintenance.
- [Backup, recovery and retention](docs/backup-and-retention.md) — Manager configuration rollback, Linux Auditd recovery, Linux log rotation and Windows deployment-log retention.
- [Storage capacity and retention](docs/storage-capacity-and-retention.md) — central sizing estimates, Indexer retention and testing measurements.
- [Wazuh cluster and Manager notes](docs/wazuh-server-cluster-setup.md) — optional central-platform reference.

## Important notes

- Run the Manager setup on the Wazuh master only.
- Test on a non-production VM before wider deployment.
- Malware scans use CPU and disk I/O. Adjust the schedule and scan paths to suit the VM.
- Review any detections before taking action; legitimate administrative activity can trigger audit alerts.
- The installation commands download scripts and then run them as administrator/root. Review the scripts first, or pin a reviewed Git reference for repeatable deployment.

## License

This project is licensed under the [MIT License](LICENSE).
