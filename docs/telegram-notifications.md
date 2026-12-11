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
- A malware-only Alerting monitor that runs once per minute against `wazuh-alerts-*`.
- Telegram messages containing up to five matching records, including agent name, IP address, rule ID, rule level, description and timestamp.

The monitor no longer uses a broad `rule.level >= 12` threshold. It uses detection-specific filters:

| Source | Included detections |
|---|---|
| Linux ClamAV | Rule `100500` — malware found. |
| Linux YARA | Rules `110200` (critical) and `110201` (high). Medium/low rule `110202` is excluded. |
| Windows Defender | Built-in rules `62113` and `62123`, only when the raw Defender event message identifies a malware family such as Virus, Trojan, Worm, Backdoor, Ransomware, Rootkit, Spyware, Exploit or Botnet. |

Successful logins such as rule `40101`, routine system events, scanner errors and Windows potentially unwanted applications (PUAs) do not trigger this monitor. Microsoft classifies PUAs separately from malware. See [Microsoft's malware and PUA classification](https://learn.microsoft.com/en-us/defender-xdr/criteria).

The monitor's query is managed by the installer. Rerun the Manager installer with `--telegram` to update an existing monitor to the current filter; it is updated in place when the chat/topic still matches.

## Security and operational notes

- The bot token is stored in the OpenSearch Notifications webhook URL. Indexer administrators who can inspect notification configurations may be able to retrieve it. Restrict API and Dashboard access to trusted administrators.
- The Indexer account password is used only during setup and is not written to the repository or a local credentials file.
- The script verifies Indexer TLS certificates and does not offer an insecure certificate-verification bypass.
- This configures the Indexer-side Notifications and Alerting plugins. It does not modify endpoint agents or Wazuh Manager rules.
- If a monitor with the managed name already exists but points to a different notification destination or chat/topic, setup stops rather than overwriting it. Review or remove it manually before rerunning.


### Older self-signed CA certificates

Python 3.13 and later enable OpenSSL strict X.509 validation by default. Older private CA certificates that omit the CA `keyUsage` extension can therefore be rejected even when supplied explicitly as a trusted CA. The installer detects this specific verification error and asks whether to allow a one-run compatibility mode. The mode relaxes strict RFC 5280 checks for the Indexer TLS context only; certificate verification, trust anchoring, validity checks and hostname verification remain enabled. Telegram's own HTTPS connection continues to use normal strict verification.

The preferred long-term fix is to issue a standards-compliant CA certificate with critical `keyUsage=keyCertSign,cRLSign`, then ensure the Indexer server certificate chains to it. Do not use the compatibility mode for an unknown or untrusted certificate.
