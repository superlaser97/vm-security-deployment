# Telegram Notifications

The optional Manager setup provisions a Telegram notification channel and an OpenSearch Alerting monitor in the existing Wazuh Indexer. It does not install another service.

## Enable Telegram during Manager setup

Run on the Wazuh Manager master as root:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh | sudo bash -s -- --telegram

The normal Manager group and rule setup runs first. The Telegram step then prompts for:

- **Indexer HTTPS URL:** the OpenSearch/Wazuh Indexer API endpoint, usually port 9200. The default is `https://127.0.0.1:9200`; use it when the certificate SAN contains `IP Address:127.0.0.1`. Otherwise enter a DNS name or IP address explicitly listed in the Indexer server certificate's Subject Alternative Name (SAN).

To inspect the certificate presented by a local Indexer, run:

```bash
openssl s_client -connect localhost:9200 -showcerts </dev/null 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName
```

Use one of the `DNS:` or `IP Address:` entries shown by that command in the HTTPS URL. If using a DNS SAN, make sure that name resolves to the Indexer from the Wazuh Manager (for example, verify with `getent hosts <dns-name>`).
- **Indexer username/password:** an account permitted to manage Notifications channels and Alerting monitors and read wazuh-alerts-*. The password is entered visibly in the terminal during this setup.
- **CA certificate:** path to the CA certificate that signed the Indexer HTTPS certificate. The default is /etc/wazuh-indexer/certs/root-ca.pem when present. Leave blank only when the certificate chains to a CA trusted by the system. TLS verification is not disabled.
- **Telegram bot token:** create a bot with @BotFather. Token input is visible while typing.
- **Chat ID:** numeric Telegram user or group chat ID. Add the bot to a group and send a message in the group before retrieving its ID.
- **Topic/thread ID:** optional Telegram forum topic ID; leave blank for the general group chat.

The script sends a test message before creating OpenSearch resources. Since manager-install.sh is normally run through a pipe, the Bash setup script collects the values directly from the controlling terminal (/dev/tty) before starting the Python helper. The Indexer password and Telegram bot token are both entered visibly. If your SSH client does not allocate a PTY, download the bootstrap to a file and execute it so stdin remains attached to the terminal:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o /tmp/manager-install.sh
    sudo bash /tmp/manager-install.sh --telegram

## What it creates

- A Notifications custom webhook channel named VM Security Telegram.
- An Alerting query-level monitor named VM Security Telegram Critical Alerts, scheduled once per minute against wazuh-alerts-*.
- A severity-and-detection Alerting monitor that runs once per minute against `wazuh-alerts-*`.
- Telegram messages containing up to 20 matching records, including agent name, IP address, rule ID, rule level, description and timestamp.

The monitor uses two OR-combined inclusion paths: every alert with `rule.level >= 12`, regardless of rule ID, and selected detection-specific rules below level 12. This means high-severity built-in detections such as rule `40501` are included without maintaining an exhaustive rule-ID allowlist. The selected lower-level path retains these detection-specific filters:

| Source | Included detections |
|---|---|
| Linux ClamAV | Rule `100500` — malware found. |
| Linux YARA | Rules `110200` (critical) and `110201` (high). Medium/low rule `110202` is excluded. |
| Windows Defender | Built-in rules `62113`, `62123` and `62124` (Defender Event IDs `1006`, `1116` and `1117`), only when the structured `data.win.eventdata.categoryName` field exactly matches an allowlisted malware category. |

Alerts below level 12 do not trigger unless they match the detection-specific path. Successful logins such as rule `40101`, routine system events, scanner errors and Defender events whose structured category is not allowlisted are therefore excluded when below level 12. Any such event at level 12 or higher is included by the severity path. The filter uses exact values from `data.win.eventdata.categoryName`, rather than searching the raw `data.win.system.message`. Microsoft classifies potentially unwanted applications separately from malware. See [Microsoft's malware and PUA classification](https://learn.microsoft.com/en-us/defender-xdr/criteria).

The monitor's query is managed by the installer. Rerun the Manager installer with `--telegram` to update an existing monitor to the current filter; it is updated in place when the chat/topic still matches.

## Telegram message content

The monitor sends one Telegram `sendMessage` text message when its trigger fires. The message contains a heading followed by up to 20 Wazuh alert summaries:

```text
🚨 WAZUH SECURITY ALERT(S)
The following security alert(s) were recorded in the last minute:

Agent: <agent.name>
IP: <agent.ip>
Rule: <rule.id> | Level: <rule.level>
Description: <rule.description>
Time: <timestamp>
```

The template maps each line to these indexed alert fields:

| Telegram line | Wazuh field |
|---|---|
| Agent | `_source.agent.name` |
| IP | `_source.agent.ip` |
| Rule | `_source.rule.id` |
| Level | `_source.rule.level` |
| Description | `_source.rule.description` |
| Time | `_source.timestamp` |

When more than one alert matches a monitor evaluation, the common summary is repeated for each result in the same Telegram message, followed by Windows-specific fields when available. The query sorts newest first and requests at most 20 records. If a Telegram forum topic ID was configured, the message is sent to that topic; otherwise it is sent to the general chat.

### Example from the Windows Defender EICAR event

For the EICAR alert supplied during testing, the enriched template with rule `62124` enabled would render approximately as follows:

```text
🚨 WAZUH MALWARE DETECTION(S)
The following malware detection(s) were recorded in the last minute:

Agent: DESKTOP-OQE0PHH
IP: 192.168.102.10
Rule: 62124 | Level: 3
Description: Windows Defender: Antimalware platform performed an action to protect you from potentially unwanted software (Unknown)
Time: 2026-12-14T02:31:32.595+0000
Threat: Virus:DOS/EICAR
Category: Virus
Severity: Severe
Action: Clean
Result: The operation completed successfully.
Additional actions: No additional actions required
Path: file:_C:\Users\user\Downloads\Unconfirmed 714909.crdownload; webfile:_C:\Users\user\Downloads\Unconfirmed 714909.crdownload|https://codeload.github.com/fire1ce/eicar-standard-antivirus-test-files/zip/refs/heads/master|pid:10212,ProcessStart:134416890853788229
Detection time: 2026-12-14T02:31:26.615Z
```

The Windows-specific lines are rendered only when their corresponding `data.win.eventdata` values exist. Each optional value is wrapped in a Mustache section, so absent fields are omitted rather than shown as empty labels. The path is copied from the Defender event and can contain local usernames, file names, URLs or process metadata; treat the Telegram destination as security-sensitive.

The message also omits the agent ID, manager name, event record ID, full raw Windows event message and other Defender metadata such as detection/remediation user and engine versions. The full event remains available in Wazuh Dashboard/Indexer for investigation.

### Scheduling, event window and throttling

- The query-level monitor is scheduled once per minute.
- Each evaluation searches `wazuh-alerts-*` for timestamps in the preceding one-minute window.
- Results are sorted newest first and limited to 20 records. At most 20 matching alert records are included in one Telegram message per evaluation; this is a cap, not pagination, so excess matches in a single window are not included.
- The trigger fires when the query returns at least one record.
- The Telegram action has a one-minute throttle.
- Wazuh rule level is both displayed and used as an inclusion condition: all level-12+ alerts qualify, while selected detections such as Defender rule `62124` can also qualify at level 3.

The schedule and query window are operational settings, not a guarantee of delivery at an exact second. Delivery also depends on the OpenSearch Alerting/Notifications plugins and Telegram API being available.

### Windows Defender category filter

A Windows event must pass both the Defender rule-ID allowlist and an exact category allowlist on the keyword field `data.win.eventdata.categoryName`. The permitted values are:

- `Virus`
- `Trojan`
- `Worm`
- `Backdoor`
- `Ransomware`
- `Rootkit`
- `Spyware`
- `Exploit`
- `Botnet`

The query uses an OpenSearch `terms` condition, so the category must exactly equal one of these values. A PUA event with a category such as `Potentially unwanted software` is excluded because that value is not in the allowlist. The filter no longer uses `match_phrase` against `data.win.system.message`: that field is mapped as `keyword` in the tested Wazuh Indexer and does not support phrase matching within the full message value. The structured `categoryName` field is also mapped as `keyword`, making exact `terms` matching appropriate.

### Windows Defender enrichment fields

For Windows Defender records, the template conditionally adds these fields from `_source.data.win.eventdata`:

| Telegram label | Wazuh field | Purpose |
|---|---|---|
| Threat | `threatName` | Defender threat or detection name, for example `Virus:DOS/EICAR`. |
| Category | `categoryName` | Defender detection category, for example `Virus`. |
| Severity | `severityName` | Defender severity label, for example `Severe`. |
| Action | `actionName` | Remediation action taken, for example `Clean` or `Quarantine`. |
| Result | `errorDescription` | Result text returned by Defender. |
| Additional actions | `additionalActionsString` | Whether Defender requires further action. |
| Path | `path` | Detected file/path context and, where provided, origin URL or process metadata. |
| Detection time | `detectionTime` | Defender's event detection timestamp. |

These lines are inside a conditional `data.win.eventdata` section. Linux ClamAV and YARA alerts do not have this Windows event object, so they retain the common summary fields without empty Windows-specific labels.

The template does not send every indexed field. For example, it omits `detectionUser`, `remediationUser`, Defender engine/version fields, event record ID, manager name and the full raw event message. Add other fields only through an explicit template change and validate their availability against real indexed event samples.

**Message-size consideration:** Telegram limits text-message length. The file path is the most variable field and can be lengthy; multiple events in one evaluation may produce a large combined message. The 20-result cap does not guarantee that a message containing 20 large records will fit Telegram's limit. Validate worst-case message sizes and consider splitting or batching before production use; do not add the entire raw event JSON.

## Security and operational notes

- The bot token is stored in the OpenSearch Notifications webhook URL. Indexer administrators who can inspect notification configurations may be able to retrieve it. Restrict API and Dashboard access to trusted administrators.
- The Indexer account password is used only during setup and is not written to the repository or a local credentials file.
- The script verifies Indexer TLS certificates and does not offer an insecure certificate-verification bypass.
- This configures the Indexer-side Notifications and Alerting plugins. It does not modify endpoint agents or Wazuh Manager rules.
- If a monitor with the managed name already exists but points to a different notification destination or chat/topic, setup stops rather than overwriting it. Review or remove it manually before rerunning.


### Older self-signed CA certificates

Python 3.13 and later enable OpenSSL strict X.509 validation by default. Older private CA certificates that omit the CA `keyUsage` extension can therefore be rejected even when supplied explicitly as a trusted CA. The installer detects this specific verification error and asks whether to allow a one-run compatibility mode. The mode relaxes strict RFC 5280 checks for the Indexer TLS context only; certificate verification, trust anchoring, validity checks and hostname verification remain enabled. Telegram's own HTTPS connection continues to use normal strict verification.

The preferred long-term fix is to issue a standards-compliant CA certificate with critical `keyUsage=keyCertSign,cRLSign`, then ensure the Indexer server certificate chains to it. Do not use the compatibility mode for an unknown or untrusted certificate.
