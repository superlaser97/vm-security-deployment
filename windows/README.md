# Windows Endpoint Setup

This guide covers the Windows part of VM Security Deployment. It is designed for Windows administrators who already have a working Wazuh Manager.

## Before you start

- 64-bit Windows 10/11 or Windows Server 2016 or later.
- Windows PowerShell 5.1 or later, opened as **Administrator**.
- An existing Wazuh Manager 4.x that can be reached by this VM.
- The Manager setup has been run and the Windows endpoint group exists.
- Microsoft Defender Antivirus is installed and available.

The VM needs network access to the Manager for Agent reporting and enrollment, and HTTPS access to download the Wazuh Agent installer.

## Install

Replace the example address with the Manager or agent load-balancer DNS name/IP. Run these commands in Administrator PowerShell:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; $p="$env:TEMP\vm-security-install.ps1"; Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/install.ps1" -OutFile $p
& $p -Manager "<WAZUH_MANAGER_IP_OR_DNS>"
```

To use a different Agent group or name, add -AgentGroup "GROUP" or -AgentName "NAME" to the end of the command.

The installer:

1. Checks that Windows and Microsoft Defender are available.
2. Downloads the official Wazuh Agent installer and checks its digital signature.
3. Installs the Agent if it is not already installed, or upgrades it to the latest available 4.x version if present.
4. Preserves existing `ossec.conf` and `client.keys` during an in-place upgrade, and does not silently change Manager enrollment.

It does not install ClamAV, Sysmon or another antivirus. It does not turn off or override Defender, third-party antivirus, Group Policy or MDM settings.

Optional installer switches:

- -RefreshDefenderSignatures — request a Defender security intelligence update.
- -SetDailyQuickScan — request a daily Defender quick scan. Central policy may override it.
- -InstallDefenderFeature — install the built-in Defender feature on supported Windows Server systems, when the Windows Server management tools are available.

## Verify

Run:

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus
```

The Wazuh Agent service should be running. Defender status should show whether antivirus and real-time protection are enabled. If another antivirus or central policy places Defender in passive mode, the installer reports this and leaves the policy unchanged.

In Wazuh, confirm the endpoint is connected and belongs to the expected group. Defender events are collected from the Windows Defender Operational event log and evaluated by Wazuh's built-in rules.

## Uninstall

Open Administrator PowerShell and run:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; $p="$env:TEMP\vm-security-uninstall.ps1"; Invoke-WebRequest "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/windows/uninstall.ps1" -OutFile $p
& $p
```

The uninstaller shows a removal summary and requires confirmation (default No). It removes the Wazuh Agent only if this project originally installed it; pre-existing Agents are retained. Project deployment logs are removed after confirmation.

Microsoft Defender and its settings are never removed or disabled by the uninstaller. Remove the disconnected endpoint entry from the Wazuh Manager when appropriate.

## Deployment log retention

Project deployment logs are written to `C:\\ProgramData\\VMSecurity\\logs`. At the start of each deployment, the installer removes only `deploy-*.log` files older than 90 days. Other files in the directory are not affected. The Windows uninstaller removes the project state directory after confirmation. See [Backup, Recovery and Retention](../docs/backup-and-retention.md) for the detailed scope and verification command.

## What Windows sends to Wazuh

- Microsoft Defender Antivirus events.
- File integrity changes in selected Windows directories.
- Changes to selected auto-start registry locations.
- Software and operating-system inventory collected by the Wazuh Agent.

Windows uses native Defender and Windows event collection. Linux-only tools such as ClamAV, Auditd and YARA are not installed on Windows by this package.
