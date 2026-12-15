# Wazuh Manager Setup

This package provides a two-step setup for adding project-specific rules and endpoint groups to an existing Wazuh Manager. It does not install Wazuh Manager, Indexer, Dashboard or a load balancer.

## Recommended setup

Run once on the Wazuh Manager master as root:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
    sudo bash manager-install.sh

By default this:

- Creates or checks the linux-servers and windows-servers Agent groups.
- Installs and validates the project's Linux custom rules.
- Overrides Wazuh rule `40101` to level `5` for successful logins by built-in system-user accounts, keeping these below level-12 malware detections.
- Applies the shared Agent configuration for Linux and Windows.
- Restarts Wazuh Manager only when the managed configuration changes.

In a Wazuh cluster, run this on the master only. Shared Agent configuration is synchronised to workers by Wazuh.

## Options

Use a different group name:

    sudo bash manager-install.sh --linux-group linux-vms --windows-group windows-vms

When you choose custom group names, use the same names during endpoint installation: Linux accepts --group linux-vms; Windows accepts -AgentGroup "windows-vms".

Configure one platform only:

    sudo bash manager-install.sh --skip-windows

Use --skip-linux to configure the Windows group only. Use --ref to select a reviewed branch, tag or commit.

## Optional Telegram notifications

Add --telegram to configure Telegram delivery for Critical Wazuh alerts (levels 12–15):

    sudo bash manager-install.sh --telegram

Because the installer is downloaded and run separately, its standard input remains connected to the terminal. The Bash setup script then prompts for the Indexer HTTPS URL (which must match a DNS name or IP address in the Indexer server certificate SAN), Indexer API username/password, CA certificate (or system trust), Telegram bot token, chat ID and optional Telegram forum topic ID. The Indexer password and Telegram bot token are both visible while typing. The Indexer URL defaults to `https://127.0.0.1:9200`; this default is valid only when that IP address appears in the Indexer certificate SAN. It sends a test message before creating or updating anything in OpenSearch. When Python/OpenSSL reports that a trusted legacy CA lacks the CA `keyUsage` extension, the setup explains the issue and asks whether to use a one-run compatibility mode. The preferred long-term fix is a CA certificate with critical `keyUsage=keyCertSign,cRLSign`; see the [Telegram notifications guide](../docs/telegram-notifications.md).

The setup creates a Notifications custom-webhook channel and a one-minute query-level Alerting monitor over `wazuh-alerts-*`. The monitor notifies only for Wazuh alerts with levels `12–15` (Critical), regardless of rule ID. High (`8–11`), Medium (`4–7`) and Low (`0–3`) alerts are excluded from Telegram and remain available in Wazuh Dashboard/Indexer. Windows Defender events (built-in rules `62113`, `62123` and `62124`, corresponding to Event IDs `1006`, `1116` and `1117`) follow the same level range; no category-based exception is used. The query returns up to 20 newest matching records per evaluation; this is a cap, not pagination. It displays agent name, IP, rule ID/level, rule description and timestamp. Windows Defender records additionally include available threat name, category, severity, action, result, file path and detection time; the full event JSON is not forwarded. See the [Telegram notifications guide](../docs/telegram-notifications.md) for the exact message template, filter behavior and exclusions. Rerunning the installer recreates the managed monitor whenever one or more monitors with the exact managed name already exist. This intentionally replaces stale or mismatched Telegram chat/topic destinations using the values entered during the current run. The script creates the replacement first, then deletes the previous exact-name monitor(s); unrelated monitors are not touched. Recreation assigns a new monitor ID and resets that monitor's execution history.

The setup does not install or upgrade Wazuh, OpenSearch or Dashboard. It stores the bot token in the OpenSearch Notifications channel URL, where Indexer administrators can access it. Restrict access to trusted administrators. The normal Manager setup remains unchanged unless --telegram is supplied.

For API permissions, use an Indexer account allowed to manage Notifications channels, Alerting monitors and read wazuh-alerts-*. See the Telegram notifications guide in the docs folder for full setup notes.

## Requirements

- Wazuh Manager 4.x is already installed and running or can be started.
- Run on the Manager master with root privileges.
- The standard Wazuh Manager tools and a wazuh service account are present.

## Configuration backup retention and rollback

This is a project-built configuration rollback safeguard, not a native Wazuh backup facility and not a full Manager backup. When managed Manager rules or the target group's shared Agent configuration need to change, the setup copies the existing managed files into a timestamped directory under `/var/ossec/etc/linux-security-backups`. The backup can include the four project-managed custom rule files (depending on enabled profiles) and the target group's `agent.conf`; only files that already exist are copied. If the managed files already match, no backup is created and no Manager restart is needed.

The setup validates the candidate configuration and rule assertions. On validation, assertion or restart failure, it restores the previous managed files; files that did not previously exist are removed from the managed target locations. After setup processing, it retains the latest 10 directories matching the project's timestamp-PID naming convention. Other directory names and files are left untouched. This does not back up the Indexer, Dashboard, alert history, agent keys, vulnerability feed, queues or the operating system.

Keep an independent off-host backup if your change-control or audit requirements need longer retention or disaster recovery. For the complete file list, retention matching rules, inspection commands and limitations, see [Backup, Recovery and Retention](../docs/backup-and-retention.md).

This setup script does not remove Manager rules or groups. Remove project configuration only as part of a planned change, using the saved backup and your normal Wazuh change-control process.
