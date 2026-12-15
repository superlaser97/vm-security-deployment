# Wazuh Manager Setup

Run this setup **once on the Wazuh Manager master**. It adds project rules and endpoint groups to an existing Wazuh 4.x deployment. It does not install or upgrade Wazuh, the Indexer or Dashboard.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh
```

By default, setup:

- Creates or checks the `linux-servers` and `windows-servers` Agent groups.
- Installs and validates the project's Linux rules.
- Applies the shared Agent configuration for both platforms.
- Restarts Wazuh Manager only when managed configuration changes.

In a cluster, run setup on the master only. Wazuh synchronises shared group configuration to workers.

## UniFi Cloud Gateway Ultra syslog

The optional UniFi integration receives CEF and hostapd syslog directly on a Wazuh 4.x Manager. It installs project-maintained decoders/rules, adds an allowlisted remote syslog listener, validates the configuration and backs up the previous files.

```bash
sudo bash manager-install.sh --skip-linux --skip-windows --unifi --unifi-allowed-ip 192.168.1.1
```

Replace the example with the gateway's source IP as seen by the Manager. Defaults are UDP/514; use `--unifi-port` and `--unifi-protocol` to change them. Configure the UniFi console to send syslog to the Manager's reachable IP and restrict the Manager firewall to the gateway source. Existing syslog listeners are not overwritten. See [UniFi Cloud Gateway Ultra integration](../docs/integrations/unifi-cloud-gateway-ultra.md).

## Options

```bash
sudo bash manager-install.sh --linux-group linux-vms --windows-group windows-vms
sudo bash manager-install.sh --skip-windows
sudo bash manager-install.sh --skip-linux
sudo bash manager-install.sh --ref <branch-tag-or-commit>
```

Use the same custom group names when installing endpoints (`--group` on Linux, `-AgentGroup` on Windows).

## Telegram notifications

Add `--telegram` to configure an OpenSearch Notifications channel and Alerting monitor:

```bash
sudo bash manager-install.sh --telegram
```

The setup prompts for the Indexer HTTPS endpoint, API credentials, trusted CA certificate, Telegram bot token and chat ID. It sends a test message before creating the notification resources. Credentials are entered visibly in the terminal.

Only Critical alerts (Wazuh levels 12–15) are sent. Other alerts remain in Wazuh for investigation. The bot token is stored in the OpenSearch notification configuration; restrict access to trusted Indexer administrators.

See [Telegram notifications](../docs/telegram-notifications.md) for required permissions, certificate requirements, message fields and troubleshooting.

## Requirements

- Existing Wazuh Manager 4.x.
- Root access on the Manager master.
- Standard Wazuh Manager tools and the `wazuh` service account.

## Backup and rollback

When project-managed rules or the target group's `agent.conf` need changing, setup saves existing files under:

```text
/var/ossec/etc/linux-security-backups/YYYYMMDD-HHMMSS-PID/
```

It validates the new configuration and restores the previous files if validation, rule tests or Manager restart fail. After setup, it keeps the 10 newest matching backup directories. This is a project configuration rollback safeguard, not a full Wazuh backup.

See [Backup and retention](../docs/backup-and-retention.md) for the exact file list, limitations and recovery checks.
