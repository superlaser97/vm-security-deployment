# Windows Endpoint Implementation

A Windows-specific implementation of the cross-platform VM security package, separate from the Linux scripts. The Linux deployment remains under the repository root and is documented in [README.md](../README.md).

## Design

- Microsoft Defender Antivirus is the primary antivirus when installed and active.
- ClamAV and Sysmon are not installed by default.
- Wazuh Agent forwards endpoint telemetry and receives centralized configuration.
- Wazuh collects the native Microsoft Defender Operational event channel. Built-in Defender decoders and rules are used; custom decoders are not required.
- Windows Security Auditing and Event Logs replace Linux Auditd.
- Wazuh Syscollector provides OS/software inventory; Wazuh FIM monitors selected file and registry persistence locations.
- YARA is not installed or scheduled by the current Windows installer. It may be considered as a future optional supplemental scanner if a Windows-specific implementation is developed and tested.

## Supported systems

64-bit Windows 10/11 and Windows Server 2016, 2019, 2022 and 2025. Requires elevated Windows PowerShell 5.1 or later. Test the exact Windows image, Defender mode and Agent version before fleet rollout.

Defender availability and mode depend on Windows edition, third-party antivirus and centrally managed policy. The installer reports Defender status but does not disable tamper protection, override GPO/MDM or force Defender out of passive mode. Windows Server 2016 and later includes Defender Antivirus by default. The optional -InstallDefenderFeature switch installs the built-in Windows Server feature where appropriate; it is not automatic.

## Deploy the endpoint

Run from an elevated PowerShell console:

~~~powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows\deploy.ps1 -Manager "wazuh-manager.example.internal"
~~~

Optional parameters:

~~~powershell
# Refresh Defender signatures at deployment time.
.\windows\deploy.ps1 -Manager "wazuh-manager.example.internal" -RefreshDefenderSignatures

# Explicitly set a daily quick scan at 02:15 local time.
.\windows\deploy.ps1 -Manager "wazuh-manager.example.internal" -SetDailyQuickScan -DailyQuickScanTime "02:15:00"

# Install the built-in Defender feature on a supported Windows Server.
.\windows\deploy.ps1 -Manager "wazuh-manager.example.internal" -InstallDefenderFeature
~~~

The installer checks Windows edition, Defender status and administrator context, verifies the official Wazuh MSI Authenticode signature, and installs the Wazuh Agent with the selected Manager/name/group. It leaves an existing Agent's installation and enrollment untouched; it refuses to silently repoint an existing Agent to another Manager.

The default Wazuh group is windows-servers. Create this group on the Manager before enrolling Windows endpoints. Pin Wazuh Agent version to one compatible with your Manager using -WazuhAgentVersion.

## Manager-side configuration

Copy wazuh-manager/windows/agent.conf to:

~~~text
/var/ossec/etc/shared/windows-servers/agent.conf
~~~

Set permissions:

~~~bash
sudo chown wazuh:wazuh /var/ossec/etc/shared/windows-servers/agent.conf
sudo chmod 0640 /var/ossec/etc/shared/windows-servers/agent.conf
~~~

This enables Defender Operational event collection and FIM for a small set of persistence-related directories and registry keys. The standard Security, System and Application channels are collected by default by the Wazuh Agent. The configuration in this repository adds the Defender Operational channel. Wazuh Syscollector is enabled by default; the project does not duplicate the default inventory block.

Wazuh provides built-in Windows Defender rules in the 62100–62599 range. Avoid duplicate custom rules unless an additional detection requirement is identified. Syscollector is enabled by default and supplies Windows software inventory for Wazuh Vulnerability Detection.

## Verification

~~~powershell
Get-MpComputerStatus |
  Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled,
                AntivirusSignatureVersion, AntivirusSignatureLastUpdated

Get-MpThreatDetection |
  Select-Object InitialDetectionTime, ThreatID, ActionSuccess,
                ThreatStatusID, Resources, ProcessName

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 20

Get-Service WazuhSvc
Get-Content "$env:ProgramFiles(x86)\ossec-agent\ossec.log" -Tail 50
~~~

On-demand scans:

~~~powershell
.\windows\scan.ps1 -ScanType QuickScan -UpdateSignatures
.\windows\scan.ps1 -ScanType FullScan
~~~

Defender already provides real-time protection and scheduled maintenance scans according to local/central policy. The deployment does not create a second recurring scanner. Use -SetDailyQuickScan only when you explicitly want this package to set a scan time.

## Native auditing

The Wazuh Agent collects standard Security, System and Application channels. For stronger user/process attribution, configure Windows Advanced Audit Policy using Group Policy or your endpoint management platform:

- Logon and Logoff.
- Account Logon.
- Account Management and Security Group Management.
- Process Creation, with command-line inclusion enabled.
- Audit Policy Change.

This package does not silently alter domain/MDM audit policies. Process command-line auditing increases event volume and can record sensitive command arguments; apply an approved policy and retention period.

## Relationship to the Linux implementation

The Windows package does not modify or replace the Linux installer. Linux continues to use ClamAV/FreshClam, Auditd and classic YARA with the Linux project rules. Windows uses Defender and native Windows telemetry. Both endpoints report to the same Wazuh Manager, but the project currently maintains separate Manager group configuration and platform-specific detection workflows.

The custom **Linux VM Security** Dashboard saved objects are Linux-rule-specific and do not currently aggregate Windows Defender events. Use Wazuh's built-in Windows Defender rules and Security Events/Discover views for Windows investigations. A unified cross-platform dashboard is not included yet.

## Defender Antivirus vs. Defender for Endpoint

This implementation uses Microsoft Defender Antivirus and its local PowerShell/event-log interface. It does not require Microsoft Defender for Endpoint (MDE). MDE is a separate endpoint detection/response service; advanced EDR investigation and response depend on the organization's MDE licensing and onboarding. Local Defender Antivirus alone does not provide all MDE cloud EDR capabilities.

YARA is not part of the current Windows deployment. Do not assume the Windows installer downloads, configures or runs YARA; a future Windows YARA module would need its own tested PowerShell integration, rule lifecycle and event schema.
