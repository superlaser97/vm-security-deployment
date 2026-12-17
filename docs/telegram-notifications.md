# Telegram Notifications

The optional Manager setup creates an OpenSearch Notifications channel and an Alerting monitor. It sends **Critical Wazuh alerts only (levels 12–15)**. Other alerts remain available in Wazuh Dashboard.

## Enable

Run on the Wazuh Manager master:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh --telegram
```

The setup prompts for:

- Indexer HTTPS URL (port 9200 is typical). The hostname/IP must match a Subject Alternative Name (SAN) in the Indexer certificate.
- Indexer account with permission to manage Notifications, manage Alerting monitors and read `wazuh-alerts-*`.
- CA certificate path, unless the certificate chains to a system-trusted CA.
- Telegram bot token, chat ID and optional forum topic ID.

Create the bot with Telegram's `@BotFather`. Add it to the destination group and send a message before retrieving the group chat ID.

The script sends a test message before creating OpenSearch resources. The Indexer password and bot token are entered visibly in the terminal. If piping the installer does not provide a terminal, download it to a file and run it as shown above.

## What gets created

- Notifications webhook channel: `VM Security Telegram`.
- Query-level monitor: `VM Security Telegram Critical Alerts`.
- Schedule: once per minute, searching the preceding 10-minute window.
- Action throttle: 10 minutes to reduce repeat notifications while the lookback window overlaps.
- Result limit: up to 20 newest matching alerts per evaluation.

The filter is based only on `rule.level` 12–15. It applies to built-in and project rules, including Windows Defender. The SOC-tuned levels keep ClamAV/YARA base detections at 15, scanner errors at 11, and administrative Auditd changes in the 4–7 Medium tier. Enhanced Auditd events are deliberately below the Telegram threshold. There are no rule-ID or event-category exceptions. Lower-level alerts are not sent.

The 20-record limit is a cap, not pagination. A busy 10-minute window may contain more alerts than the message includes. The overlapping lookback can include the same event in successive evaluations; the 10-minute action throttle reduces repeat sends, but does not provide per-event deduplication.

## Message contents

Common fields:

| Telegram label | Wazuh field |
|---|---|
| Agent | `agent.name` |
| IP | `agent.ip` |
| Rule | `rule.id` |
| Level | `rule.level` |
| Description | `rule.description` |
| Time | `timestamp` |

For Windows Defender events, the message may also include threat name, category, severity, action, result, additional actions, path and detection time when those fields exist. Linux alerts do not show these optional Windows fields.

The full raw event is not sent. File paths and URLs in Defender events may contain sensitive information; use a trusted Telegram destination.

## Verify and troubleshoot

1. Generate a controlled test alert with a rule level of 12–15 in a non-production test group.
2. Confirm it appears in `wazuh-alerts-*`.
3. Check the monitor's execution and trigger state in OpenSearch Alerting.
4. Confirm the Telegram message arrives.

If no message arrives, check the Indexer query, monitor permissions, notification channel, TLS trust and Telegram bot/chat settings. A successful offline test does not prove live delivery.

## Security notes

- The bot token is stored in the OpenSearch Notifications webhook URL. Restrict access to notification configuration and API credentials.
- The Indexer password is used during setup and is not written to the repository or a local credentials file.
- TLS certificate verification remains enabled. Do not bypass certificate checks.
- Telegram message size is limited. Long Defender paths and multiple events may exceed the platform's message limit; validate expected event volume before production use.

For the alert-level definitions, see the [rule reference](rule-reference.md).
