# Windows Endpoint Setup

Use this guide on a 64-bit Windows 10/11 or Windows Server 2016+ VM.

## Before you start

- Open Windows PowerShell as Administrator.
- Confirm an existing Wazuh Manager 4.x is reachable.
- Run the project Manager setup and create the Windows Agent group.
- Confirm Microsoft Defender Antivirus is installed and available.

## Install

Replace the address with the Manager or agent load-balancer address:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
$p = "$env:TEMP\vm-security-install.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/install.ps1" -OutFile $p
& $p -Manager "<WAZUH_MANAGER_IP_OR_DNS>"
```

Optional parameters: `-AgentGroup "GROUP"` and `-AgentName "NAME"`.

The installer verifies the official Wazuh Agent MSI signature. It installs the Agent if missing or upgrades it if present. Existing `ossec.conf` and `client.keys` are preserved during an in-place upgrade.

Windows protection uses Microsoft Defender Antivirus. This deployment does not install ClamAV, Sysmon or another third-party antivirus. It collects Microsoft Defender events, selected file/registry changes and software inventory without overriding Defender, Group Policy or MDM settings.

## Verify

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
```

Confirm the Agent is running, Defender status is expected, and the endpoint appears in the correct Wazuh group.

## Uninstall

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
$p = "$env:TEMP\vm-security-uninstall.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/uninstall.ps1" -OutFile $p
& $p
```

The uninstaller previews changes and requires confirmation. It removes the Wazuh Agent only if this project originally installed it. Defender and its settings are retained.

## Deployment log retention

Logs are stored in `C:\\ProgramData\\VMSecurity\\logs`. At the start of a deployment, only `deploy-*.log` files older than 90 days are deleted. Unrelated files are kept. The uninstaller removes the project state directory after confirmation.

See [Backup and retention](../docs/backup-and-retention.md) for details.
