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

Add --telegram to configure Telegram delivery for high-severity and selected security alerts:

    sudo bash manager-install.sh --telegram

Because the installer is downloaded and run separately, its standard input remains connected to the terminal. The Bash setup script then prompts for the Indexer HTTPS URL (which must match a DNS name or IP address in the Indexer server certificate SAN), Indexer API username/password, CA certificate (or system trust), Telegram bot token, chat ID and optional Telegram forum topic ID. The Indexer password and Telegram bot token are both visible while typing. The Indexer URL defaults to `https://127.0.0.1:9200`; this default is valid only when that IP address appears in the Indexer certificate SAN. It sends a test message before creating or updating anything in OpenSearch. When Python/OpenSSL reports that a trusted legacy CA lacks the CA `keyUsage` extension, the setup explains the issue and asks whether to use a one-run compatibility mode. The preferred long-term fix is a CA certificate with critical `keyUsage=keyCertSign,cRLSign`; see the [Telegram notifications guide](../docs/telegram-notifications.md).

The setup creates a Notifications custom-webhook channel and a one-minute query-level Alerting monitor over `wazuh-alerts-*`. The monitor notifies for every Wazuh alert at level 12 or higher, regardless of rule ID, plus selected lower-level detections: ClamAV rule `100500`, high/critical YARA rules `110201`/`110200`, and Windows Defender rules `62113`/`62123`/`62124` only when the structured `data.win.eventdata.categoryName` exactly matches an allowlisted malware category. The Defender rules correspond to Event IDs `1006` (engine finding), `1116` (detection) and `1117` (response/action). Lower-level successful-login events, routine logs, scanner errors, medium/low YARA findings and Defender events whose structured category is not allowlisted are excluded unless their Wazuh rule level is 12 or higher. The query returns up to 20 newest matching records per evaluation; this is a cap, not pagination. It displays agent name, IP, rule ID/level, rule description and timestamp. Windows Defender records additionally include available threat name, category, severity, action, result, file path and detection time; the full event JSON is not forwarded. See the [Telegram notifications guide](../docs/telegram-notifications.md) for the exact message template, filter behavior and exclusions. Rerunning the installer updates an existing managed monitor in place when its Telegram destination is unchanged.

The setup does not install or upgrade Wazuh, OpenSearch or Dashboard. It stores the bot token in the OpenSearch Notifications channel URL, where Indexer administrators can access it. Restrict access to trusted administrators. The normal Manager setup remains unchanged unless --telegram is supplied.

For API permissions, use an Indexer account allowed to manage Notifications channels, Alerting monitors and read wazuh-alerts-*. See the Telegram notifications guide in the docs folder for full setup notes.

## Requirements

- Wazuh Manager 4.x is already installed and running or can be started.
- Run on the Manager master with root privileges.
- The standard Wazuh Manager tools and a wazuh service account are present.

## Rollback

Before changing the project rules or shared Agent settings, the existing managed files are backed up under /var/ossec/etc/linux-security-backups. The original Wazuh Manager installation is not replaced.

This setup script does not remove Manager rules or groups. Remove project configuration only as part of a planned change, using the saved backup and your normal Wazuh change-control process.
