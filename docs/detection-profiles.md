# Linux Auditd and YARA detection profiles; Windows Defender integration

The Linux implementation selectively extends endpoint telemetry using detection concepts reviewed in the public [SOCFortress Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) repository, especially its [Auditd](https://github.com/socfortress/Wazuh-Rules/tree/main/Auditd) and [YARA](https://github.com/socfortress/Wazuh-Rules/tree/main/Yara) examples.

The implementation here is maintained independently. It does not run the SOCFortress bulk installer, copy its XML rule files, disable Wazuh's default Auditd decoders, or replace the Wazuh default ruleset. The SOCFortress repository's top-level listing currently has no root LICENSE file; check the upstream terms and attribution requirements before redistributing any upstream file directly. The YARA scanner in this project continues to emit JSON Lines rather than SOCFortress's `wazuh-yara:` text format.

## Platform scope

The Auditd profile and YARA metadata event integration described below are **Linux-only**. They are controlled by `ENABLE_AUDITD_ENHANCED_PROFILE` and `ENABLE_YARA_METADATA_PROFILE` in the Linux endpoint and Manager profile files.

The separate Windows implementation uses Microsoft Defender Antivirus and Windows Event Channels. Its Manager shared Agent configuration collects `Microsoft-Windows-Windows Defender/Operational`, and Wazuh's built-in Windows Defender decoders/rules classify those records. The current Windows installer does not install YARA, ClamAV, Auditd or Sysmon, and it does not add custom Windows Defender rule IDs. See [Windows endpoint implementation](../windows/README.md) and [Wazuh's Defender collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html).

## Enablement

Endpoint options are in `config/deployment.conf`:

- `ENABLE_AUDITD_ENHANCED_PROFILE=true`
- `ENABLE_YARA_METADATA_PROFILE=true`

Manager-side options are in `wazuh-manager/profiles.conf` and use the same names. Keep endpoint and Manager options aligned. The Manager-side installer backs up and installs only this project's managed XML files.

## Auditd enhanced profile

The endpoint installer creates `/etc/audit/rules.d/60-linux-security-enhanced.rules` when enabled. It adds existing-path watches for:

- Shell startup and dynamic-loader persistence paths.
- Existing root and user `.ssh` directories.
- Systemd units, Auditd configuration, firewall configuration, kernel module configuration and sysctl configuration.
- Execution of selected tools: `chattr`, `debugfs`, `getcap`, firewall managers, kernel module utilities and `setenforce`.

The profile intentionally avoids a system-wide `execve` audit rule because it can generate very high event volume. It does not use `-D`, so it does not clear existing audit policy. Paths are added only when they exist on the endpoint. Duplicate path/permission/key watches are de-duplicated before the rule file is loaded through `augenrules --load`.

Auditd may be configured in immutable mode by existing policy. In that case, loading changes may fail until the host is rebooted or policy is changed under your normal change process. Review the output and existing rules before deploying.

### Auditd rule mapping

| Wazuh rule | Audit key | Purpose |
|---:|---|---|
| 110100 | linux_security_persistence_bash | Shell startup file changes |
| 110101 | linux_security_ssh_keys | Existing SSH directories and authorised-key material |
| 110102 | linux_security_systemd | Systemd service persistence configuration |
| 110103 | linux_security_dynamic_loader | Dynamic-loader persistence |
| 110104 | linux_security_audit_config | Audit policy/configuration changes |
| 110105 | linux_security_firewall_config | Host firewall configuration changes |
| 110106 | linux_security_kernel_config | Kernel module/sysctl configuration |
| 110110 | linux_security_immutable_tool | chattr execution |
| 110111 | linux_security_rawdisk_tool | debugfs execution |
| 110112 | linux_security_capability_tool | getcap execution |
| 110113 | linux_security_firewall_tool | Firewall command execution |
| 110114 | linux_security_module_tool | Kernel module command execution |
| 110115 | linux_security_mac_policy_tool | SELinux enforcement command execution |

Some administrative actions are legitimate. Validate expected change windows and tune alert levels locally. Audit watches may increase audit log volume.

The rules use Wazuh's native Auditd decoder fields, including `audit.key`, and the standard grouped Auditd rule as parent (`80700`). No custom Auditd decoder is installed.

The current endpoint rules retain the traditional `-w` watch syntax for compatibility with the tested distribution packages. The upstream `auditctl` documentation marks `-w` as deprecated because of performance concerns. Converting these watches to syscall/path rules is a separate compatibility change and must be tested against the supported kernels and audit-userspace versions before rollout; do not remove the current watches without validating equivalent event coverage.

## YARA metadata profile

When enabled, the scanner invokes YARA with metadata output enabled and emits these JSON fields on a match:

- `rule`, `file`, `rule_file`
- `rule_severity`
- `rule_description`, `rule_author`, `rule_reference`, `rule_mitre`
- `rule_metadata` and `rule_metadata_raw`

Severity is read from the YARA rule metadata key `severity` (or `risk`). Recognised values are critical, high, medium and low. Missing or unrecognised severity defaults to high to avoid silently downgrading detections.

The Manager profile applies rule IDs 110200–110202 to map critical/high/medium-or-low YARA results to Wazuh alert levels 14/12/7. When the Manager profile is disabled, the original base YARA rule 100501 still alerts on matches.

YARA metadata is optional; rules without metadata still produce detection events. Use trusted YARA signatures and review their metadata before relying on severity mapping.

## Windows Defender and native Windows auditing

The Windows Agent group configuration collects the Defender Operational event channel using `eventchannel`. Wazuh documents built-in Windows Defender rules in the 62100–62599 range. The project deliberately reuses these rules instead of cloning or overriding them.

The Agent also collects the standard Security, System and Application channels. For additional actor/process details, enable the required Windows Advanced Audit Policy settings through the organisation's approved GPO/MDM or endpoint policy. Recommended categories include account logon, logon/logoff, account and security-group management, process creation, and audit-policy changes. Process command-line inclusion can expose secrets in arguments and increase log volume; apply a controlled policy and retention period.

The current Windows shared configuration enables Wazuh FIM on selected persistence-related directories and registry Run/RunOnce locations. This is not a full Windows file-system baseline. Add locations only after testing event volume and performance on representative endpoints.

## Validation

On a Linux endpoint:

    sudo ./tests/test-endpoint.sh

The offline test uses stub binaries and checks YARA metadata parsing:

    python3 tests/test-scanner.py

On the Wazuh Manager after applying the selected Linux profiles:

    sudo ./test-rules.sh

The Windows package has a static CI validation script (`python3 tests/test-windows-package.py`). It does not replace an end-to-end Windows test: verify a Defender event reaches the Manager and matches the built-in Windows Defender rules on a Windows pilot.

The Auditd test input is synthetic. Confirm the actual decoder and matched rule ID on the target Wazuh Manager using `wazuh-logtest`; do not assume a synthetic test proves end-to-end event delivery.
