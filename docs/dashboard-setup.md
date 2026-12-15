# Dashboard Setup

This project provides three optional dashboards. They require an existing Wazuh Dashboard/OpenSearch Dashboards and indexed alerts in `wazuh-alerts-*`.

| Dashboard | Purpose |
|---|---|
| Wazuh Alert Overview | All indexed alerts, grouped by Wazuh rule level |
| Linux VM Security | Project Linux malware, Auditd and scanner alerts |
| Windows VM Security | Windows alerts and Microsoft Defender events |

## Import a dashboard

1. Download the required `.ndjson` file from the `wazuh-dashboard/` directory in this repository.
2. In Dashboard, open **Management → Dashboards Management → Saved objects**.
3. Select **Import**, choose the file and complete the import.
4. Open **☰ → Explore → Dashboards** and select the dashboard.

For an update, import the matching package and choose **Overwrite** only for that dashboard's saved objects. The three packages use separate object IDs.

The saved objects were validated with OpenSearch Dashboards 2.19.7. Test imports on a non-production system before using another version.

## Wazuh Alert Overview

File: `wazuh-alert-overview.ndjson`

Shows alert counts by observed `rule.level` and a recent-alert table with timestamp, level, reporting agent IP/name, rule ID and description.

- Default time range: last 24 hours.
- Uses `wazuh-alerts-*` without filtering to this project's Linux rules.
- Selecting a bar filters the alert table to that level.
- Levels with no matching documents are not shown as zero-count bars.

**IP field:** `agent.ip` is the endpoint reporting the alert, not necessarily the remote source or attacker IP. Check event-specific fields such as `data.srcip` when relevant.

Before import, confirm alerts exist and the required fields are mapped:

```http
GET wazuh-alerts-*/_mapping/field/rule.level,agent.ip,agent.name,rule.id,rule.description,timestamp
GET wazuh-alerts-*/_search
{
  "size": 5,
  "sort": [{"timestamp": {"order": "desc"}}]
}
```

## Linux VM Security

Files:
- New install: `linux-vm-security-dashboard.ndjson`
- Update: `linux-vm-security-dashboard-only.ndjson`

Shows project Linux alert trends, severity, malware detections, Auditd activity and investigation details. It filters to project Linux alerts and excludes the synthetic integration test.

The malware table displays indexed ClamAV/YARA alerts and the file metadata emitted by the scanner. The filesystem owner is the current owner; it does not identify who introduced the file.

Auditd activity uses the indexed field `data.audit.key`:

```http
GET wazuh-alerts-*/_mapping/field/data.audit.key
```

If an older visualization reports a missing `data.scanner` field, import the updated Linux package and overwrite the existing Linux objects. The current malware chart groups by `rule.id`.

Windows Defender events do not appear in this Linux-specific dashboard.

## Windows VM Security

File: `windows-vm-security-dashboard.ndjson`

Shows Windows alert counts, severity, affected endpoints, alert trends, Defender event IDs and recent alert details.

- Main dashboard filter: `rule.groups: windows`.
- Defender panels: `rule.groups: windows_defender`.
- Default time range: last 24 hours.

Custom Windows rules without the `windows` group are not included by the default filter.

Check that Windows alerts are indexed:

```http
GET wazuh-alerts-*/_search
{
  "size": 5,
  "query": {"term": {"rule.groups": "windows"}},
  "sort": [{"timestamp": {"order": "desc"}}]
}
GET wazuh-alerts-*/_mapping/field/data.win.system.eventID
```

## Quick troubleshooting

| Symptom | Check |
|---|---|
| Dashboard is empty | Widen the time range; search for a known alert in Discover; confirm Agent connectivity and Indexer ingestion. |
| Linux Auditd chart is empty | Confirm `data.audit.key` exists in indexed events; re-import the latest Linux package if needed. |
| Malware details are missing | Update the Linux endpoint scanner and wait for a new detection; old alerts are not enriched retroactively. |
| Windows alerts are missing | Search for `rule.groups: windows`; confirm the matched rule uses that group. |
| Defender event ID is blank | Check `data.win.system.eventID` in the raw alert and its mapping. |

An empty panel means no matching indexed alert was found for the selected time range and filter; it does not prove the endpoint is unprotected.
