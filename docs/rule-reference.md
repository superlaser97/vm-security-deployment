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
| 100500 | 12 | ClamAV detected malware. |
| 100501 | 12 | YARA rule matched a file. |
| 100502 | 8 | Scanner or integration error. |
| 100510 | 8 | Auditd identity/account configuration changed. |
| 100511 | 10 | Sudo privilege configuration changed. |
| 100512 | 8 | SSH server configuration changed. |
| 100513 | 7 | Cron configuration changed. |
| 100599 | 3 | Synthetic endpoint-to-Wazuh integration test event. |

The Auditd rules use Wazuh's native Auditd decoder and standard grouped Auditd rule `80700`; this project does not install a custom Auditd decoder.

## Optional enhanced Auditd rules

These rules are enabled by `ENABLE_AUDITD_ENHANCED_PROFILE=true` in both endpoint `config/deployment.conf` and Manager `wazuh-manager/profiles.conf`.

| Rule ID | Alert level | Detection |
|---:|---:|---|
| 110100 | 10 | Shell startup persistence file changed. |
| 110101 | 10 | SSH directory or authorised-key material changed. |
| 110102 | 9 | Systemd unit or service persistence configuration changed. |
| 110103 | 12 | Dynamic-loader configuration changed. |
| 110104 | 10 | Audit policy or Auditd configuration changed. |
| 110105 | 8 | Host firewall configuration changed. |
| 110106 | 9 | Kernel module or sysctl configuration changed. |
| 110110 | 10 | `chattr` executed. |
| 110111 | 10 | `debugfs` executed. |
| 110112 | 5 | `getcap` executed. |
| 110113 | 8 | Host firewall management command executed. |
| 110114 | 9 | Kernel module management command executed. |
| 110115 | 10 | SELinux enforcement mode command executed. |

These are targeted watches, not a complete activity audit. Some monitored administrative actions are legitimate; tune and investigate alerts in the context of approved change activity. The endpoint profile does not enable system-wide `execve` auditing and does not clear pre-existing Auditd rules.

## Optional YARA metadata rules

These rules are enabled by `ENABLE_YARA_METADATA_PROFILE=true` in both endpoint and Manager profile configuration. They refine the base YARA detection rule (`100501`) using metadata from the matched YARA rule.

| Rule ID | Alert level | YARA metadata severity |
|---:|---:|---|
| 110200 | 14 | `critical` |
| 110201 | 12 | `high` |
| 110202 | 7 | `medium` or `low` |

The endpoint scanner reads the YARA rule metadata field `severity` (or `risk`). Missing or unrecognised severity is normalised to `high`, avoiding a silent severity downgrade. Metadata can also include description, author, reference and MITRE information.

## Windows built-in Defender rules

The Windows implementation collects the `Microsoft-Windows-Windows Defender/Operational` event channel. Wazuh's built-in Windows Defender rules are defined in the 62100–62599 range in `0600-win-wdefender_rules.xml`. These IDs belong to the Wazuh ruleset, not to this project. The Windows Agent configuration and deployment instructions are in [windows/README.md](../windows/README.md).

The Telegram detection-specific filter considers these Defender built-in rules below the general severity threshold:

| Wazuh rule ID | Windows Event ID | Meaning |
|---:|---:|---|
| `62113` | `1006` | The antimalware engine found malware or potentially unwanted software. |
| `62123` | `1116` | Microsoft Defender detected malware or potentially unwanted software. |
| `62124` | `1117` | Microsoft Defender took an action in response to a detection, such as cleaning or quarantining. |

These events must also pass an exact category allowlist on the structured keyword field `data.win.eventdata.categoryName`: `Virus`, `Trojan`, `Worm`, `Backdoor`, `Ransomware`, `Rootkit`, `Spyware`, `Exploit` or `Botnet`. A PUA category such as `Potentially unwanted software` is not in the allowlist. The monitor uses a `terms` query against this structured field, not `match_phrase` against the full raw `data.win.system.message` value. See [Telegram Notifications](telegram-notifications.md) for the complete filtering and message behavior.

Microsoft distinguishes potentially unwanted applications from malware in its [classification guidance](https://learn.microsoft.com/en-us/defender-xdr/criteria). Wazuh documents its Defender event collection and sample alerts in the [Windows Defender logs collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html). The corresponding built-in definitions are in [0600-win-wdefender_rules.xml](https://github.com/wazuh/wazuh/blob/master/ruleset/rules/0600-win-wdefender_rules.xml).

The default Windows package does not install ClamAV, Auditd or Sysmon and does not create a second custom Defender rule set. If the built-in rules do not expose a field or detection required by the operating environment, add a narrowly scoped custom rule only after reviewing the actual event structure and testing it with `wazuh-logtest`.

## Telegram Notification Coverage

The Telegram monitor uses two independent inclusion paths. It notifies for **every Wazuh alert with `rule.level >= 12`**, regardless of rule ID or whether the rule is built in or supplied by this repository. It also notifies for selected detection-specific rules below level 12. The two conditions are combined with OR logic.

A high-severity notification means that personnel should review the event; it does not establish that the activity is malicious. False positives and authorised administrative activity can still generate notifications. The alert should be triaged using its source event, agent context and approved change records.

### Severity-based coverage

All alerts at level 12 or higher are included. The rule ID does not need to be added to a notification allowlist. This includes built-in Wazuh detections such as rule `40501` (the supplied example was indexed at level 15), as well as repository rules such as `110103` (level 12), `100500` (level 12), `110201` (level 12) and `110200` (level 14).

### Detection-specific coverage below level 12

Selected detections below the severity threshold remain eligible:

| Source | Rule ID | Additional condition |
|---|---:|---|
| Windows Defender | `62113`, `62123`, `62124` | `data.win.eventdata.categoryName` must exactly match an allowlisted malware category. |
| Linux ClamAV | `100500` | Included by rule ID (also level 12). |
| Linux YARA | `110200`, `110201` | Included by rule ID (also levels 12+). |

The Defender category allowlist is `Virus`, `Trojan`, `Worm`, `Backdoor`, `Ransomware`, `Rootkit`, `Spyware`, `Exploit` and `Botnet`. A category such as `Potentially unwanted software` does not qualify through the detection-specific path. However, any Defender event whose Wazuh rule level is 12 or higher still qualifies through the severity path.

### Exclusions and interpretation

Alerts below level 12 are not sent unless they match the detection-specific conditions above. Examples include the level-5 successful system-user login override (`40101`), scanner/integration errors (`100502`) and medium/low YARA metadata findings (`110202`). These exclusions apply only to the detection-specific path: if one of these rules is later configured to level 12 or higher, the severity path includes it.

The notification policy is not a complete record of all endpoint activity. Alerts excluded from Telegram remain available in Wazuh Dashboard/Indexer according to normal retention and indexing configuration.

### Scheduling and delivery

The managed OpenSearch query-level monitor evaluates once per minute against `wazuh-alerts-*`, searches the preceding one-minute timestamp window and triggers when at least one matching alert is found. The current query requests up to 20 newest matching records per evaluation. The Telegram action is throttled for one minute. The result limit is a per-evaluation cap, not pagination: if more than 20 matching records occur in one window, excess records are not included in that message. Monitor operators should review alert volume and tune batching before relying on this mechanism for high-volume environments. Delivery also depends on OpenSearch Alerting/Notifications and Telegram availability.

The Telegram message includes agent name, agent IP, rule ID, rule level, description and timestamp. Windows Defender alerts additionally include available threat, category, severity, action, result, path and detection-time fields. Avoid sending full raw event JSON or secrets to Telegram.

### Validation

The offline alerting tests verify the level-12 threshold, selected lower-level detection path, Defender category restriction, monitor update behaviour and notification message template. They do not prove live OpenSearch query execution or Telegram delivery. Validate those separately in a non-production test group using benign test events and confirm the resulting monitor execution and Telegram message.

## Validation

For the custom Linux rules, on the Wazuh master after applying the selected profiles, run:

```bash
cd /opt/vm-security-deployment/wazuh-manager
sudo ./test-rules.sh
```

The tests submit synthetic events to `wazuh-logtest`; they validate rule parsing and matching, not live endpoint delivery. Confirm the actual decoder and matched rule IDs on the target Manager. Do not use live malware to validate the pipeline.
