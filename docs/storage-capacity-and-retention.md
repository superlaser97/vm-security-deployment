# Storage Capacity and Retention Planning

This guide provides a starting point for sizing and retaining data in a Wazuh deployment using this project. It is intended for the testing and pre-production phases. The values below are planning estimates, not measurements of this project's production workload.

The project configures endpoint security collection and Manager-side rules. It does **not** install or administer the Wazuh Manager, Indexer or Dashboard binaries. Central retention must therefore be reviewed and configured by the Wazuh platform administrator.

## 1. Storage locations and data classes

Treat Manager and Indexer storage as separate capacity pools.

| Component | Main storage locations | Data |
|---|---|---|
| Wazuh Manager | `/var/ossec/queue/vd/feed` | Vulnerability detection feed/database. |
| Wazuh Manager | `/var/ossec/queue/db`, `/var/ossec/queue/agent-groups` and related queue paths | Agent state, databases and queues. |
| Wazuh Manager | `/var/ossec/logs` | Manager logs, alerts and (if enabled) archives. |
| Wazuh Manager | `/var/ossec/etc/linux-security-backups` | Timestamped backups of this project's managed rules and shared configuration. The project retains the latest 10 matching backup directories. |
| Wazuh Indexer | `/var/lib/wazuh-indexer/nodes/0/indices` | Indexed alerts and Wazuh state/inventory data. |
| Linux endpoint | `/var/ossec`, `/var/lib/clamav`, `/var/log/audit`, `/var/log/linux-security` | Agent state, ClamAV signatures, Auditd records and project scan logs. |
| Windows endpoint | `C:\\Program Files (x86)\\ossec-agent`, `C:\\ProgramData\\VMSecurity` | Agent state, Defender collection and project deployment logs. |

Wazuh distinguishes time-series alert/event data from stateful indices. Inventory, FIM and vulnerability indices represent the latest known endpoint state; do not treat them as disposable daily alert indices. See the [Wazuh index documentation](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html).

## 2. Initial capacity estimates

Wazuh's installation documentation publishes the following estimates for 90 days of alert data. Use them as an initial baseline, not as a guarantee for this project's event volume.

### Wazuh Indexer

| Endpoint class | Published average alerts/second | Estimated storage per endpoint for 90 days |
|---|---:|---:|
| Server | 0.25 | 3.7 GB |
| Workstation | 0.1 | 1.5 GB |
| Network device | 0.5 | 7.4 GB |

For a mixed fleet:

```text
Indexer baseline (GB / 90 days) =
  (server_count × 3.7)
  + (workstation_count × 1.5)
  + (network_device_count × 7.4)
```

The Wazuh estimate is based on average event rates. The project's Linux scanner emits Wazuh events for detections and scanner errors rather than every clean scan, but other enabled Wazuh modules (FIM, inventory, SCA, Defender events and Manager alerts) also contribute. Do not reduce the vendor estimate without measuring the actual workload.

### Wazuh Manager

Wazuh's installation guide estimates 90-day alert storage on the Manager as follows:

| Endpoint class | Estimated storage per endpoint for 90 days |
|---|---:|
| Server | 0.1 GB |
| Workstation | 0.04 GB |
| Network device | 0.2 GB |

Add the vulnerability detection database separately. Wazuh documents that the initial database extraction needs at least 20 GB free on the filesystem containing `/var/ossec`; after extraction, the database is approximately 11 GB. The actual feed size can vary by release and update.

```text
Manager planning baseline (GB) =
  (server_count × 0.1)
  + (workstation_count × 0.04)
  + (network_device_count × 0.2)
  + vulnerability_database_allowance
```

Use at least 11 GB as the documented post-extraction feed allowance, and ensure at least 20 GB is free before the first extraction. Add space for the operating system, Manager logs, queues, backups, temporary files and future growth.

Sources: [Wazuh Indexer installation requirements](https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html) and [Wazuh Server installation requirements](https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html).

### Planning margin

The formulas estimate a 90-day data baseline; they are not complete disk allocations. Add a planning margin for:
- Operating system and package updates.
- Index replicas, shard overhead, translogs, temporary files and recovery operations.
- Daily event-volume variation and fleet growth.
- Indexer disk watermarks and free-space requirements during maintenance.
- Backups and any separately retained archives.

For initial lab planning, reserve at least 25% free space after the estimated steady-state data requirement. Treat this as a conservative engineering allowance, not a Wazuh-published sizing figure. Revisit it using observed disk usage, event rates and replica configuration.

Do not add the Manager's vulnerability feed allowance to the Indexer estimate; these are different components and storage locations.

## 3. Project endpoint retention defaults

The endpoint and Manager controls applied by this repository are documented in [Dependencies and Maintenance](dependencies-and-maintenance.md) and the detailed [Backup, Recovery and Retention](backup-and-retention.md) guide:

- Linux operational logs: 8 weekly rotations.
- Linux detection event JSON: 12 weekly rotations.
- Auditd: 50 MiB maximum log file, 10 rotated files, rotate action. This is approximately 500 MiB before filesystem and metadata overhead. Audit evidence requirements may require a different setting.
- Windows project deployment logs: 90 days; only old `deploy-*.log` files are eligible for pruning during a deployment run.
- Manager configuration backups: latest 10 project-generated timestamp-PID directories.

These settings do not define retention for Wazuh alert indices, inventory, vulnerability state or archives.

## 4. Wazuh Indexer alert retention

### Scope and recommended starting point

For the Wazuh 4.x index layout used by this project, alert indices are commonly named `wazuh-alerts-4.x-YYYY.MM.DD`. A **90-day alert retention period** is a reasonable initial testing target, subject to the organisation's audit and incident-response requirements.

Use Index State Management (ISM) rather than deleting index files manually. The policy below is an example for alert indices only. It is not installed by this repository and must be reviewed before use.

Do not attach this policy to:
- `wazuh-states-*` indices (including vulnerability, inventory and FIM state).
- Wazuh configuration, security, ISM or internal indices.
- Raw archives or other data streams.

Wazuh 5.x introduces a different data-stream layout and shipped lifecycle policies. Do not apply the Wazuh 4.x index pattern below to a 5.x deployment. Follow the documentation for the installed Wazuh release. Also do not edit Wazuh's shipped default data-stream policies through the ISM API; Wazuh may recreate them during startup or upgrade.

### Create a 90-day policy

1. Confirm the actual alert index names and current policy assignments in the Indexer.
2. In Wazuh Dashboard, open **Indexer management → Index Management → State management policies**.
3. Create a policy with a unique ID, for example `vmsec-alerts-90d`.
4. Use the following JSON as a starting point. Confirm that the pattern matches only the intended Wazuh 4.x alert indices in your deployment.

```json
{
  "policy": {
    "policy_id": "vmsec-alerts-90d",
    "description": "Retain Wazuh 4.x alert indices for at least 90 days",
    "schema_version": 17,
    "error_notification": null,
    "default_state": "retention",
    "states": [
      {
        "name": "retention",
        "actions": [],
        "transitions": [
          {
            "state_name": "delete",
            "conditions": {
              "min_index_age": "90d"
            }
          }
        ]
      },
      {
        "name": "delete",
        "actions": [
          {
            "retry": {
              "count": 3,
              "backoff": "exponential",
              "delay": "1m"
            },
            "delete": {}
          }
        ],
        "transitions": []
      }
    ],
    "ism_template": [
      {
        "index_patterns": [
          "wazuh-alerts-4.x-*"
        ],
        "priority": 1
      }
    ]
  }
}
```

5. Review any existing index templates and ISM policies for overlapping patterns and priority conflicts before saving.
6. For existing alert indices, open **Indexer management → Index Management → Indices**, select only the intended `wazuh-alerts-4.x-*` indices, choose **Actions → Apply policy**, and select `vmsec-alerts-90d`.
7. Verify the policy assignment and ISM execution state before relying on automatic deletion.

The policy's `min_index_age` condition is appropriate for daily indices because their age is measured from index creation. Wazuh documentation explains the policy editor and application workflow in [Index lifecycle management](https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html).

**Important:** policy creation and application can cause irreversible deletion once an index reaches the configured age. Validate the index pattern, retention requirement, snapshots and recovery procedure before applying it to existing indices. Keep a backup/snapshot strategy separate from searchable-index retention.

### Verify

Use the Indexer Dev Tools console:

```http
GET _cat/indices/wazuh-alerts-4.x-*?v&s=index
GET _plugins/_ism/explain/wazuh-alerts-4.x-*?show_policy=true
```

Confirm that:
- Only intended alert indices are managed by the custom policy.
- The policy is in a healthy state and has no failed actions.
- Indices are not being deleted earlier than the approved retention period.
- The remaining disk space and index growth rate are within the capacity plan.

## 5. Archives and high-volume data

Wazuh archives can retain all received events, including events that do not produce alerts. They can materially increase storage requirements. Keep archives disabled unless full raw-event retention is a documented requirement and the Indexer or archive destination has been sized for it.

Do not enable raw event indexing, verbose debug logging or additional event channels solely for convenience without estimating the resulting storage and retention impact.

## 6. Measure during testing

Collect measurements from a representative test period (ideally including normal operation, scheduled scans, software updates and simulated detections). Record the number and type of endpoints, the number of days observed, and whether the Indexer uses replicas.

### Manager

```bash
df -hT
sudo du -xhd1 /var/ossec 2>/dev/null | sort -h
sudo du -xhd1 /var/ossec/queue 2>/dev/null | sort -h
sudo du -xhd1 /var/ossec/logs 2>/dev/null | sort -h
sudo du -sh /var/ossec/queue/vd/feed 2>/dev/null
sudo du -sh /var/ossec/etc/linux-security-backups 2>/dev/null
```

### Indexer

```bash
df -hT
sudo du -xhd1 /var/lib/wazuh-indexer 2>/dev/null | sort -h
sudo du -sh /var/lib/wazuh-indexer/nodes/0/indices 2>/dev/null
```

In Dev Tools, also capture index sizes and document counts:

```http
GET _cat/indices/wazuh-alerts-*?v&s=store.size:desc
GET _cat/shards/wazuh-alerts-*?v
```

### Endpoints

Use the Linux and Windows checks in [Dependencies and Maintenance](dependencies-and-maintenance.md). Track the size of ClamAV signatures, Auditd logs, Wazuh Agent state, security logs and Windows project logs separately.

After a representative test period, calculate average daily growth:

```text
average daily growth = (ending used bytes - starting used bytes) / observed days
```

Use the measured daily growth and the approved retention period to revise the capacity estimate. Repeat after changing FIM paths, event channels, scan paths, agent groups, enabled modules or retention policies.

## 7. Operational safeguards

- Monitor filesystem free space and Indexer disk watermarks.
- Alert on Manager queue growth, dropped events and Indexer write/rejection errors.
- Keep snapshots/backups before changing lifecycle policies.
- Never delete files directly from the Indexer data directory.
- Never delete Wazuh state indices as a generic storage-cleanup measure.
- Reassess sizing when endpoint count, event rate, enabled collection or retention changes.
