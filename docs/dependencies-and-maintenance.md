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

- Keep the operating system and installed packages updated using your normal patch process.
- ClamAV signature updates are configured automatically on Linux.
- Keep Wazuh Manager and Agent versions compatible. The Linux installer keeps an existing Agent version unless an explicit version change is configured.
- The Windows installer preserves an existing Agent installation. It does not silently re-enrol an Agent that points to a different Manager.
- Review YARA rules before adding or changing them.
- Test changes to Auditd rules, scan paths and schedules on a non-production VM first.

Run the endpoint installer again to apply the current project configuration. It is designed to avoid rewriting unchanged managed files, but upgrades should still be tested before fleet deployment.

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

## Safety and rollback

The endpoint uninstaller removes the project's scheduled scanner, project Auditd rule files and scanner configuration. It keeps shared packages and security logs by default. The Wazuh Agent can be removed with an explicit option.

Removing an endpoint does not remove its entry or group configuration from the Wazuh Manager. Clean up disconnected endpoints centrally according to your normal process.

Do not remove ClamAV, YARA, Auditd or the Wazuh Agent package manually if other services depend on them. Take a VM snapshot or ensure you have a rollback route before changing production settings.

## More detailed references

- [Detection profiles](detection-profiles.md) — what events are monitored.
- [Rule reference](rule-reference.md) — project rule IDs and alert levels.
- [Dashboard setup](dashboard-setup.md) — how to import the Linux dashboard.
- [Wazuh documentation](https://documentation.wazuh.com/current/) — official product guidance.
