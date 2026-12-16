# Wazuh Rule Reference

This page lists the **custom Linux Wazuh rules** supplied by this repository. The Manager helper installs the Linux base rules and whichever optional Linux profiles are enabled in `wazuh-manager/profiles.conf`. Windows Defender detections use Wazuh's built-in rules and are documented separately below; this repository currently adds no Windows-specific custom rule IDs.

Rule IDs are project-local identifiers. Check for conflicts with rules already installed or maintained locally on your Wazuh Manager before deployment; the helper validates incoming IDs against the Manager's installed rules.

JSON detections (ClamAV, YARA, scanner errors and integration tests) are children of Wazuh's built-in JSON parent rule `86600`. The Manager installer verifies that this parent is present before applying the project rules. Auditd detections inherit from Wazuh's built-in Auditd grouping rule `80700`; enhanced YARA rules inherit from the project's base YARA rule `100501`.

## Alert Level Classification

| Severity | Wazuh Level | Response expectation | Telegram Notification |
|---|---:|---|---|
| **Critical** | `12–15` | Requires immediate investigation and response. | Yes |
| **High** | `8–11` | Should be investigated and addressed, but is non-urgent. | No |
| **Medium** | `4–7` | Useful for correlation and supporting triage of higher-severity alerts. | No |
| **Low** | `0–3` | Informational; review as context requires. | No |

Telegram notifications are restricted to Critical alerts (levels `12–15`). All other levels remain searchable in Wazuh Dashboard/Indexer.

## Built-in successful system-user login rule adjustment

The Manager setup overrides Wazuh's built-in rule `40101` at **level 5** instead of its default level 12. Rule 40101 is not a generic successful-login rule: it matches a successful authentication when the username is in Wazuh's built-in `SYS_USERS` list (which includes names such as `user` and `nobody`). The original match condition, description, MITRE mapping and groups are retained; only the alert level is changed.

This keeps unexpected logins by these accounts visible as lower-priority alerts, separate from level-12 ClamAV/YARA malware detections. The Manager setup installs the override under `/var/ossec/etc/rules/` and validates the resulting rule with `wazuh-logtest`.

The change affects alerts generated after the Manager loads the override. Existing documents already stored in `wazuh-alerts-*` are not rewritten and will retain their previously indexed level.

## Base rules

| Rule ID | Alert level | Detection |
|---:|---:|---|
| 100500 | 15 | ClamAV detected malware. |
| 100501 | 15 | YARA rule matched a file. |
| 100502 | 11 | Scanner or integration error. |
| 100510 | 4 | Auditd identity/account configuration changed. |
| 100511 | 7 | Sudo privilege configuration changed. |
| 100512 | 4 | SSH server configuration changed. |
| 100513 | 7 | Cron configuration changed. |
| 100599 | 1 | Synthetic endpoint-to-Wazuh integration test event. |

The Auditd rules use Wazuh's native Auditd decoder and standard grouped Auditd rule `80700`; this project does not install a custom Auditd decoder.

## Optional enhanced Auditd rules

Alert levels in this profile are graded within the **Medium (`4–7`)** tier using the following classification:

| Wazuh Level | Classification |
|---:|---|
| `4` | Read-only discovery or low-friction signals with high benign noise. |
| `5` | Config or command activity that happens routinely during patching, orchestration, or normal ops. |
| `6` | High-impact persistence or kernel/access-control changes that shouldn't happen casually. |
| `7` | Top of the Medium ceiling, rare, high-signal rootkit primitives or defense-evasion actions that should immediately feed escalation rules. |

These rules are enabled by `ENABLE_AUDITD_ENHANCED_PROFILE=true` in both endpoint `config/deployment.conf` and Manager `wazuh-manager/profiles.conf`.


| Rule ID | Alert level | Detection |
|---:|---:|---|
| 110100 | 6 | Shell startup persistence file changed. |
| 110101 | 6 | SSH directory or authorised-key material changed. |
| 110102 | 5 | Systemd unit or service persistence configuration changed. |
| 110103 | 7 | Dynamic-loader configuration changed. |
| 110104 | 7 | Audit policy or Auditd configuration changed. |
| 110105 | 5 | Host firewall configuration changed. |
| 110106 | 6 | Kernel module or sysctl configuration changed. |
| 110110 | 6 | `chattr` executed. |
| 110111 | 7 | `debugfs` executed. |
| 110112 | 4 | `getcap` executed. |
| 110113 | 5 | Host firewall management command executed. |
| 110114 | 6 | Kernel module management command executed. |
| 110115 | 7 | SELinux enforcement mode command executed. |

These are targeted watches, not a complete activity audit. Some monitored administrative actions are legitimate; tune and investigate alerts in the context of approved change activity. The endpoint profile does not enable system-wide `execve` auditing and does not clear pre-existing Auditd rules.

## Optional YARA metadata rules

These rules are enabled by `ENABLE_YARA_METADATA_PROFILE=true` in both endpoint and Manager profile configuration. They refine the base YARA detection rule (`100501`) using metadata from the matched YARA rule.

| Rule ID | Alert level | YARA metadata severity |
|---:|---:|---|
| 110200 | 14 | `critical` |
| 110201 | 12 | `high` |
| 110202 | 7 | `medium` or `low` |

The endpoint scanner reads the YARA rule metadata field `severity` (or `risk`). Missing or unrecognised severity is normalised to `high`, avoiding a silent severity downgrade. Metadata can also include description, author, reference and MITRE information.

## UniFi Cloud Gateway Ultra integration

The optional UniFi integration uses project-local rule IDs `119000–119099`, installed by `manager-install.sh --unifi`. It receives UniFi CEF and hostapd events through the Wazuh 4.x remote syslog listener. The allowed source address must be explicitly supplied with `--unifi-allowed-ip`.

| Rule ID | Alert level | Detection |
|---:|---:|---|
| 119000 | 0 | UniFi CEF base event (parent). |
| 119001 | 5 | Administrator accessed the UniFi console. |
| 119002 | 7 | UniFi configuration changed. |
| 119016 | 7 | UniFi configuration created. |
| 119017 | 8 | UniFi configuration removed. |
| 119003 | 11 | UniFi IPS threat detection fallback when risk metadata is absent or unrecognised. |
| 119004 | 13 | Five or more IPS detections from the same source within five minutes. |\n| 119018 | 3 | UniFi IPS threat with Low risk. |\n| 119019 | 7 | UniFi IPS threat with Medium risk. |\n| 119020 | 11 | UniFi IPS threat with High risk. |\n| 119021 | 12 | UniFi IPS threat with Very High risk. |
| 119005 | 7 | Firewall blocked traffic. |
| 119006 | 8 | Managed UniFi device offline. |
| 119007 | 8 | UniFi device update failed. |
| 119009 | 3 | Wireless client connected. |
| 119010 | 3 | Unclassified CEF event. |
| 119011 | 8 | RADIUS authentication failure. |
| 119012 | 10 | Five or more RADIUS failures for one station within two minutes. |
| 119013–119014 | 3 | Wireless station associated/disassociated. |

The upstream UniFi rules are used as a decoder/event-format reference, not copied as the project's severity policy. Routine firewall blocks and individual authentication failures remain below the Telegram threshold. IPS detections are classified from the UniFi `UNIFIrisk` field: Low = level 3, Medium = level 7, High = level 11, and Very High = level 12. If risk metadata is absent or unrecognised, the base IPS rule remains at level 11 (High). Repeated detections remain level 13 and therefore trigger the existing Critical-only Telegram monitor; individual IPS detections trigger Telegram only when their risk is Very High. The integration does not assume that UniFi exposes failed administrator logins as a distinct CEF event; add a rule only after validating the actual event sample.

The CEF event IDs and field availability may vary by UniFi OS/Network release. Unclassified CEF events are retained at level 3 to support discovery without producing notification noise. Validate representative messages using `wazuh-logtest`. See [the UniFi integration guide](integrations/unifi-cloud-gateway-ultra.md).

## Windows built-in Defender rules

The Windows implementation collects the `Microsoft-Windows-Windows Defender/Operational` event channel. Wazuh's built-in Windows Defender rules are defined in the 62100–62599 range in `0600-win-wdefender_rules.xml`. These IDs belong to the Wazuh ruleset, not to this project. The Windows Agent configuration and deployment instructions are in [windows/README.md](../windows/README.md).

Defender events use the same Telegram severity policy as all other alerts: only Wazuh levels `12–15` are notified. No rule-ID or category exception is applied.

Microsoft distinguishes potentially unwanted applications from malware in its [classification guidance](https://learn.microsoft.com/en-us/defender-xdr/criteria). Wazuh documents its Defender event collection and sample alerts in the [Windows Defender logs collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html). The corresponding built-in definitions are in [0600-win-wdefender_rules.xml](https://github.com/wazuh/wazuh/blob/master/ruleset/rules/0600-win-wdefender_rules.xml).

The default Windows package does not install ClamAV, Auditd or Sysmon and does not create a second custom Defender rule set. If the built-in rules do not expose a field or detection required by the operating environment, add a narrowly scoped custom rule only after reviewing the actual event structure and testing it with `wazuh-logtest`.

## Telegram Notification Coverage

The Telegram monitor sends notifications only for Wazuh alerts with `rule.level` in the Critical range (`12–15`). This applies equally to built-in Wazuh rules and repository-defined rules; rule IDs and event categories do not create exceptions.

High (`8–11`), Medium (`4–7`) and Low (`0–3`) alerts remain available in Wazuh Dashboard/Indexer but do not trigger Telegram notifications. This includes lower-level ClamAV, YARA and Windows Defender events.

The monitor evaluates once per minute against `wazuh-alerts-*`, searches the preceding one-minute timestamp window and requests up to 20 newest matching records per evaluation. The result limit is a cap, not pagination. Telegram delivery depends on OpenSearch Alerting/Notifications and Telegram availability.

The offline alerting tests verify the Critical range, exclusions, monitor update behaviour and message template. They do not prove live OpenSearch query execution or Telegram delivery. Validate those separately with benign test events in a non-production test group.

## Validation

For the custom Linux rules, on the Wazuh master after applying the selected profiles, run:

```bash
cd /opt/vm-security-deployment/wazuh-manager
sudo ./test-rules.sh
```

The tests submit synthetic events to `wazuh-logtest`; they validate rule parsing and matching, not live endpoint delivery. Confirm the actual decoder and matched rule IDs on the target Manager. Do not use live malware to validate the pipeline.
