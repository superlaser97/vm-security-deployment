# UniFi Cloud Gateway Ultra integration

This optional integration receives UniFi Network CEF, selected UniFi OS operational syslog, and hostapd events directly on an existing **Wazuh 4.x Manager**. It is based on the community [ph0tacular/unifi-wazuh](https://github.com/ph0tacular/unifi-wazuh) decoders, with project-local rule IDs and severity levels aligned to [the project rule classification](../../docs/rule-reference.md).

## Install

Run on the Wazuh Manager master. In a cluster, run the setup on the master only.

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh --skip-linux --skip-windows --unifi --unifi-allowed-ip 192.168.1.1
```

Replace `192.168.1.1` with the gateway's actual source IP as seen by the Manager. The default listener is UDP/514. For a different port or TCP:

```bash
sudo bash manager-install.sh --skip-linux --skip-windows --unifi \
  --unifi-allowed-ip 192.168.1.1 --unifi-port 5514 --unifi-protocol udp
```

The installer:
- Adds a dedicated Wazuh 4.x `<remote><connection>syslog</connection></remote>` listener.
- Restricts accepted syslog sources using the required `<allowed-ips>` setting.
- Installs the UniFi decoders and rules without replacing other custom rules.
- Backs up managed files, validates with `wazuh-analysisd -t`, and restarts only when needed.
- Refuses to overwrite an existing syslog listener; review existing listeners manually if one is already configured.

The installer does not change your gateway's remote-syslog settings or host firewall. Configure the gateway to send syslog to the Manager's reachable IP and selected port/protocol. Restrict the host firewall to the gateway source address.

## Events and severity

| Event | Rule ID | Level | Telegram |
|---|---:|---:|---|
| Admin console access | 119001 | 5 | No |
| Configuration changed | 119002 | 7 | No |
| Configuration created | 119016 | 7 | No |
| Configuration removed | 119017 | 8 | No |
| IPS detection (risk metadata missing/unrecognised) | 119003 | 11 | No |\n| IPS detection — Low risk | 119018 | 3 | No |\n| IPS detection — Medium risk | 119019 | 7 | No |\n| IPS detection — High risk | 119020 | 11 | No |\n| IPS detection — Very High risk | 119021 | 12 | Yes |
| Repeated IPS detections | 119004 | 13 | Yes |
| Firewall block | 119005 | 7 | No |
| Managed device offline | 119006 | 8 | No |
| Device update failed | 119007 | 8 | No |
| Wireless client connected | 119009 | 3 | No |
| Unclassified CEF event | 119010 | 3 | No |
| RADIUS authentication failure | 119011 | 8 | No |
| Repeated RADIUS failures | 119012 | 10 | No |
| Wireless station associated/disassociated | 119013/119014 | 3 | No |
| UniFi OS operational messages (`ubios-udapi-server`, `mcad`, `earlyoom`) | 119015 | 0 | No |

Telegram follows the repository-wide policy: only levels 12–15 are notified. UniFi IPS alerts use the `UNIFIrisk` extension field (not the numeric CEF header severity): Low maps to level 3, Medium to 7, High to 11, and Very High to 12. Missing or unrecognised risk metadata falls back to level 11. Repeated IPS detections remain level 13. Routine firewall denies, individual authentication failures and operational events remain searchable without generating Telegram noise. Rule matching depends on the event fields emitted by the installed UniFi OS/Network versions; verify representative samples with `wazuh-logtest`.

## Validation

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest
```

Paste representative CEF, UniFi OS operational, and hostapd lines from the gateway and confirm the expected decoder and rule ID. UniFi OS operational messages are decoded for classification at level 0 and do not generate alerts. The current operational decoder explicitly covers `ubios-udapi-server`, `mcad`, and `earlyoom`; extend it only after observing additional process formats. Do not assume every upstream event ID is stable across UniFi releases. Unmatched CEF events are retained at level 3 for discovery and subsequent rule refinement.

## Operational log archival

UniFi OS operational messages are decoded by rule `119015` at level 0. They are not written to `alerts.json` because they do not generate alerts. To retain all incoming events in JSON archives, an administrator may enable `<logall_json>yes</logall_json>` in the Manager's `<global>` section of `/var/ossec/etc/ossec.conf` and restart the Manager after validating the configuration.

This is an optional Manager-wide setting, not enabled by this integration's installer. It archives events from all configured sources, not only UniFi, and can increase disk usage substantially. Configure appropriate log rotation, retention and access controls, and monitor available storage before enabling it. `<logall>` is not required for JSON archives.

## Removal

Remove the UniFi listener block from `/var/ossec/etc/ossec.conf` and remove only the two files installed by this integration:

```bash
sudo rm -f /var/ossec/etc/decoders/unifi_decoders.xml
sudo rm -f /var/ossec/etc/rules/unifi_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

Keep the timestamped backup under `/var/ossec/etc/unifi-backups/` until the removal is verified.
