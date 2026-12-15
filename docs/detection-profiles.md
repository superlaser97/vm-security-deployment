# What the Endpoint Monitors

This project enables focused security monitoring. It is not a complete record of every action on an endpoint.

## Linux

- **Auditd:** watches account and group files, sudo permissions, SSH settings and scheduled-task configuration. The optional enhanced profile adds selected watches for shell startup files, SSH keys, services, firewall and kernel settings.
- **Malware scans:** ClamAV scans configured locations daily. YARA scans the same paths using rules supplied by the operator.
- **File integrity:** Wazuh monitors selected system files and directories.

Add reviewed YARA rules to `/opt/linux-security/yara-rules`. No YARA rules are bundled.

Optional settings are in `config/deployment.conf` and `wazuh-manager/profiles.conf`:

- `ENABLE_AUDITD_ENHANCED_PROFILE`
- `ENABLE_YARA_METADATA_PROFILE`

Keep the endpoint and Manager settings aligned.

## Windows

- Microsoft Defender Antivirus events from the Defender Operational event channel.
- File integrity checks on selected folders and auto-start registry locations.
- Software and operating-system inventory.

The Windows installer does not install ClamAV, Auditd, YARA or Sysmon. It does not override Defender, Group Policy or MDM settings.

## Alerts

Detections and scanner errors are sent to Wazuh. Successful scans are recorded locally and do not create alerts.

See the [rule reference](rule-reference.md) for rule IDs and severity.
