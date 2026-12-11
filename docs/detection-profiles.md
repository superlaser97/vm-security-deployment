# What the Endpoint Monitors

This page describes the monitoring enabled by the project. You do not need to change these settings for a standard installation.

## Linux

The Linux installer adds three groups of monitoring.

**1. Important system changes**

Auditd watches changes to account and group files, sudo permissions, SSH server settings and scheduled-task configuration. The optional enhanced profile adds selected watches for shell startup files, SSH keys, system services, firewall settings, kernel settings and a small set of sensitive administration tools.

This is a focused starter policy, not a full record of every command executed on the VM. Normal administrator activity can trigger alerts.

**2. Malware scans**

ClamAV scans the configured locations every day. YARA checks the same scan paths against rule files supplied by the operator. YARA rules are not bundled or downloaded automatically.

Add reviewed YARA rule files to /opt/linux-security/yara-rules. Without rule files, YARA has nothing to match.

**3. File integrity**

Wazuh monitors selected important system files and directories for unexpected changes.

The two optional Linux settings are in the endpoint deployment configuration:

- ENABLE_AUDITD_ENHANCED_PROFILE — enables the extra Auditd watches.
- ENABLE_YARA_METADATA_PROFILE — includes additional file details in YARA detection events.

Keep the endpoint settings aligned with the corresponding Manager settings in wazuh-manager/profiles.conf.

## Windows

Windows uses Microsoft Defender Antivirus and native Windows event collection. The Manager receives events from the Microsoft-Windows-Windows Defender/Operational channel and applies Wazuh's built-in Defender rules.

Wazuh File Integrity Monitoring also checks selected folders and auto-start registry locations. Software and operating-system inventory is collected by the Wazuh Agent.

The Windows installer does not install ClamAV, Auditd, YARA or Sysmon. It does not override Defender, Group Policy or MDM settings.

## What creates an alert?

The project sends malware detections, selected Auditd matches and scanner errors to Wazuh. A successful scan is recorded locally but does not create an alert.

For the numeric rule list, see the [Wazuh rule reference](rule-reference.md). For the complete monitoring design, see the scripts and configuration files in the repository.
