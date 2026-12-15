# Storage Planning

Use this guide to estimate disk space and choose retention for a Wazuh 4.x deployment. These are starting estimates; measure your own event volume before production use.

The project configures endpoint collection and Manager rules. It does not manage Wazuh Manager, Indexer or Dashboard installation, and it does not set central Indexer retention.

## Storage locations

| Component | Main data |
|---|---|
| Manager | `/var/ossec/queue/vd/feed` (vulnerability feed), `/var/ossec/queue/db` (agent state), `/var/ossec/logs` |
| Manager | `/var/ossec/etc/linux-security-backups` (project configuration backups) |
| Indexer | `/var/lib/wazuh-indexer/nodes/0/indices` |
| Linux endpoint | `/var/ossec`, `/var/lib/clamav`, `/var/log/audit`, `/var/log/linux-security` |
| Windows endpoint | Wazuh Agent folder and `C:\\ProgramData\\VMSecurity` |

Keep Manager and Indexer capacity separate. Wazuh state indices (inventory, FIM and vulnerability state) represent current endpoint state; do not apply alert-index cleanup to them.

## Initial 90-day sizing

Wazuh publishes these approximate alert-storage estimates:

| Endpoint type | Indexer | Manager |
|---|---:|---:|
| Server | 3.7 GB | 0.1 GB |
| Workstation | 1.5 GB | 0.04 GB |
| Network device | 7.4 GB | 0.2 GB |

Use:

```text
Indexer GB = servers × 3.7 + workstations × 1.5 + network devices × 7.4
Manager GB = servers × 0.1 + workstations × 0.04 + network devices × 0.2
```

These estimates are not a complete disk allocation. Add OS space, logs, queues, replicas, temporary files, backups and growth.

The Wazuh vulnerability feed needs at least 20 GB free on the filesystem containing `/var/ossec` for initial extraction; the extracted database is approximately 11 GB. Keep this allowance separate from Indexer sizing.

Sources: [Wazuh Indexer requirements](https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html) and [Wazuh Server requirements](https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html).

For initial lab planning, leave at least 25% free space after the estimated steady-state requirement. This is a planning margin, not a Wazuh requirement.

## Project retention defaults

| Data | Project default |
|---|---|
| Linux operational logs | 8 weekly compressed rotations |
| Linux detection event JSON | 12 weekly compressed rotations |
| Auditd | 50 MiB per file, 10 files, rotate |
| Windows deployment logs | Delete old `deploy-*.log` files after 90 days during deployment |
| Manager configuration backups | Keep 10 newest matching project backup folders |
| Wazuh Indexer data | No retention policy installed by this project |

See [Backup and retention](backup-and-retention.md) for exact behaviour. Auditd defaults must be reviewed against your evidence-retention requirements.

## Wazuh Indexer alert retention

For Wazuh 4.x, daily alert indices are commonly named `wazuh-alerts-4.x-YYYY.MM.DD`. A 90-day alert retention period is a possible starting point, subject to your organisation's requirements.

Use Index State Management (ISM). Apply the policy **only** to the intended `wazuh-alerts-4.x-*` indices.

Do not apply an alert deletion policy to:

- `wazuh-states-*` (inventory, FIM and vulnerability state).
- Wazuh internal/configuration/security indices.
- Archives or other data streams.

Wazuh 5.x uses a different data layout. Do not apply the Wazuh 4.x pattern to Wazuh 5.x.

In Dashboard, open **Indexer management → Index Management → State management policies**. Create a policy that transitions alert indices to deletion after the approved minimum age, then apply it to existing alert indices if required. Check the pattern carefully before enabling deletion; this is irreversible without a separate backup.

Verify policy assignment and index age in Dev Tools:

```http
GET _cat/indices/wazuh-alerts-4.x-*?v&s=index
GET _plugins/_ism/explain/wazuh-alerts-4.x-*?show_policy=true
```

See [Wazuh Index lifecycle management](https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html).

## Measure actual usage

Collect measurements during representative operation, including scheduled scans and controlled detections.

Manager:

```bash
df -hT
sudo du -xhd1 /var/ossec 2>/dev/null | sort -h
sudo du -sh /var/ossec/queue/vd/feed /var/ossec/etc/linux-security-backups 2>/dev/null
```

Indexer:

```bash
df -hT
sudo du -xhd1 /var/lib/wazuh-indexer 2>/dev/null | sort -h
```

Dev Tools:

```http
GET _cat/indices/wazuh-alerts-*?v&s=store.size:desc
GET _cat/shards/wazuh-alerts-*?v
```

Calculate average daily growth:

```text
(ending used bytes - starting used bytes) / observed days
```

Repeat after changing endpoint count, collection settings or retention. Monitor free space, Indexer disk watermarks, Manager queue growth and ingestion errors.

**Never delete files directly from the Indexer data directory or delete Wazuh state indices as a generic cleanup step.**
