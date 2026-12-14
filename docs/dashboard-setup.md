# Dashboard Guide

This guide covers three optional OpenSearch Dashboards packages:

- **Wazuh Alert Overview** — a platform-wide view of indexed Wazuh alerts from Linux, Windows and other monitored endpoints.
- **Linux VM Security** — project-specific Linux malware, Auditd, scanner and endpoint investigation views.
- **Windows VM Security** — Windows-group alert trends, severity, affected endpoints and Microsoft Defender event details.

Neither dashboard is required for endpoint installation.

## Wazuh Alert Overview (all Wazuh alerts)

The **Wazuh Alert Overview** dashboard is a separate, lightweight dashboard for reviewing alert volume by Wazuh rule level and inspecting individual alerts. It uses the existing `wazuh-alerts-*` index pattern and does not filter on this repository's `linux_security` rule group.

It contains two saved objects embedded in the dashboard:

| Dashboard item | What it shows |
|---|---|
| Alerts by level | A bar chart counting indexed alert documents for each observed `rule.level` from 0 to 15. Levels are sorted in ascending order. |
| Alert details | The latest alerts, showing timestamp, alert level, reporting agent IP, agent name, rule ID and rule description. |

The dashboard starts with the last 24 hours of data. Both panels use the dashboard's global time picker. Selecting a bar can be used to filter the alert details table to that level.

**IP address meaning:** the `agent.ip` column is the address of the endpoint reporting the alert. It is not necessarily the remote source or attacker address. For detections that contain network context, inspect event-specific fields such as `data.srcip` separately.

The chart shows levels that have matching documents in the selected time period; it does not draw zero-count buckets for levels with no alerts. It reflects documents indexed in `wazuh-alerts-*`, not every event decoded by the Manager. Events below the Manager's configured alert threshold, including level 0 events in a typical configuration, might not be present in this index.

### Before importing

You need a working Wazuh Dashboard and Indexer, recent alert documents in `wazuh-alerts-*`, and a Dashboard account allowed to read that index and import saved objects.

First, open **OpenSearch Dashboards → Dev Tools** and verify the required field mappings:

```text
GET wazuh-alerts-*/_mapping/field/rule.level
GET wazuh-alerts-*/_mapping/field/agent.ip
GET wazuh-alerts-*/_mapping/field/agent.name
GET wazuh-alerts-*/_mapping/field/rule.id
GET wazuh-alerts-*/_mapping/field/rule.description
GET wazuh-alerts-*/_mapping/field/timestamp
```

Then verify that the index contains recent alert documents:

```json
GET wazuh-alerts-*/_search
{
  "size": 5,
  "sort": [
    { "timestamp": { "order": "desc" } }
  ],
  "_source": [
    "timestamp",
    "rule.level",
    "agent.ip",
    "agent.name",
    "rule.id",
    "rule.description"
  ]
}
```

Confirm that the returned documents contain the fields used by the dashboard. If the index has no recent documents, check agent connectivity, Manager alert generation and Indexer ingestion before importing.

### Import Wazuh Alert Overview

1. Download [wazuh-alert-overview.ndjson](https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/wazuh-dashboard/wazuh-alert-overview.ndjson) from this repository. Alternatively, download the file from the `wazuh-dashboard/` directory in a checked-out copy of the repository.
2. Sign in to OpenSearch Dashboards.
3. Open **Management → Dashboards Management → Saved objects**.
4. Select **Import** and choose `wazuh-alert-overview.ndjson`.
5. Review the import summary, then complete the import. The package contains three objects: one dashboard, one visualization and one saved search.
6. Open **☰ → Explore → Dashboards**, then select **Wazuh Alert Overview**.

The initial import should not conflict with the existing Linux VM Security objects because this dashboard uses its own saved-object IDs. When importing an updated version later, overwrite the matching Wazuh Alert Overview objects. Do not overwrite or delete the Linux VM Security objects.

### Use and verify the dashboard

- Set the time picker to the period you want to review. The default is **Last 24 hours**.
- Confirm the bars show the alert levels that have matching indexed documents in that period.
- Compare a bar's count with a Discover query for the same level and time range, for example `rule.level: 12`.
- Confirm the alert table shows timestamp, `rule.level`, `agent.ip`, `agent.name`, `rule.id` and `rule.description`.
- Select a bar and confirm that the alert table is filtered to the selected level. Clear the resulting filter to return to all levels.
- Change the time range and confirm both the chart and table update.

The Dashboard package is built for the OpenSearch Dashboards 2.19.7 legacy visualization format used by this repository. Test imports on a non-production Dashboard before using a different product version.

### Wazuh Alert Overview troubleshooting

**The chart or table is empty**

- Widen the time range, for example to the last seven days.
- Run the sample search above in Dev Tools and check that it returns documents.
- In Discover, select `wazuh-alerts-*` and search for a known rule ID.
- Check that the endpoint is connected and that alerts are reaching the Indexer.

**A level is missing from the chart**

The chart displays levels with at least one indexed alert in the selected time range. A level with no matching alert is not displayed as a zero-count bar. Also confirm that the Manager is configured to index the events you expect; low-level events might not be stored in `wazuh-alerts-*`.

**The endpoint IP column is blank**

Check that `agent.ip` is present in the returned alert document and mapped in the index. The dashboard uses the reporting agent's IP address, not the event's remote source IP.

**The description is blank or truncated**

Check `rule.description` in the returned alert document. The dashboard displays the value indexed by Wazuh; it does not generate or rewrite alert descriptions.

**Selecting a bar does not filter the table**

Confirm that the click action creates a filter for `rule.level`, and that the dashboard panels are using the same `wazuh-alerts-*` index pattern. Clear existing filters and try again.

## Windows VM Security dashboard (Windows alerts)

The **Windows VM Security** dashboard is a dedicated view of indexed Windows-group alerts. It uses the existing `wazuh-alerts-*` index pattern and filters the main dashboard on `rule.groups: windows`. This includes Wazuh's built-in Windows Defender detections, which also carry the `windows_defender` group.

It contains eight saved objects: one dashboard, five visualizations and two saved searches.

| Dashboard item | What it shows |
|---|---|
| Total alerts | Total Windows-group alert documents in the selected time range. |
| Alerts by severity | Alert counts grouped by `rule.level`. |
| Top affected endpoints | Alert counts grouped by `agent.name`. |
| Alert trend | Windows-group alerts over time. |
| Defender alerts by event ID | Windows Defender alert counts grouped by `data.win.system.eventID`. |
| Recent Windows alerts | Timestamp, level, reporting IP, agent, rule ID, description and event ID. |
| Defender event details | Defender rule and agent information, event ID, provider, channel and event message. |

The dashboard starts with the last 24 hours. All panels use the dashboard time range. The Defender event-ID visualization and Defender detail table are further restricted to `rule.groups: windows_defender`.

**Scope:** the main Windows dashboard query relies on the Wazuh rule group `windows`. It displays Windows alerts whose matched rule carries that group; custom Windows rules that use different groups will not appear until the query is expanded to include those groups.

### Before importing

Confirm that Windows endpoint alerts are arriving in `wazuh-alerts-*`. In OpenSearch Dashboards → Dev Tools, check the event ID mapping:

```text
GET wazuh-alerts-*/_mapping/field/data.win.system.eventID
```

Then query for recent Windows-group alerts:

```json
GET wazuh-alerts-*/_search
{
  "size": 5,
  "query": {
    "term": {
      "rule.groups": "windows"
    }
  },
  "sort": [
    { "timestamp": { "order": "desc" } }
  ],
  "_source": [
    "timestamp",
    "rule.level",
    "agent.ip",
    "agent.name",
    "rule.id",
    "rule.description",
    "data.win.system.eventID",
    "data.win.system.providerName"
  ]
}
```

Verify that the query returns recent Windows alerts. To confirm Defender specifically, change the group value to `windows_defender`.

### Import Windows VM Security

1. Download [windows-vm-security-dashboard.ndjson](https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/wazuh-dashboard/windows-vm-security-dashboard.ndjson).
2. Sign in to OpenSearch Dashboards.
3. Open **Management → Dashboards Management → Saved objects**.
4. Select **Import** and choose `windows-vm-security-dashboard.ndjson`.
5. Review the import summary and complete the import. The package contains eight saved objects.
6. Open **☰ → Explore → Dashboards**, then select **Windows VM Security**.

The package uses its own saved-object IDs and does not overwrite the Linux VM Security or Wazuh Alert Overview dashboards. When importing an updated Windows package later, overwrite only the matching Windows VM Security objects.

### Use and verify the dashboard

- Set the time picker to the period you want to review. The default is **Last 24 hours**.
- Confirm the severity chart and alert trend show Windows-group alerts.
- Confirm the affected-endpoint chart lists Windows agents.
- Confirm the Defender chart groups Defender alerts by Windows Event ID.
- Confirm the recent-alert table shows the reporting endpoint IP, alert level and description.
- Change the time range and confirm all panels update.

### Windows dashboard troubleshooting

**No Windows alerts appear**

- Widen the time range.
- In Discover, query `rule.groups: windows` against `wazuh-alerts-*`.
- Confirm that the Windows Agent is connected and that the Defender Operational event channel or other Windows event sources are being collected.
- Check the matched rule's `rule.groups`. Alerts without the `windows` group are outside this dashboard's default filter.

**Defender event IDs do not appear**

- Confirm that a Defender alert exists with `rule.groups: windows_defender`.
- Check that `data.win.system.eventID` is present in the alert document and mapped in the index pattern.
- Confirm that the event is within the selected time range.

**A table field is blank**

Check the corresponding field in the raw Wazuh alert document. Some columns, such as the Windows Event ID and event message, are only populated for Windows Event Channel records.

The package is built for the OpenSearch Dashboards 2.19.7 legacy visualization format used by this repository. Test imports on a non-production Dashboard before using a different product version.

## Linux VM Security dashboard



## What is included?

The **Linux VM Security** dashboard contains ten visualizations and two investigation tables:

| Dashboard item | What it shows |
|---|---|
| Alert charts | Total alerts, malware detections, Auditd activity, scanner errors, trends, severity and affected endpoints. |
| Recent security alerts | Recent project alerts, including useful Auditd actor fields. |
| Malware investigation details | ClamAV and YARA detections with file path, signature or rule, endpoint, file owner, file metadata and hash. |

The dashboard starts with the last 24 hours of data. It filters for this project's Linux alerts and excludes the synthetic integration test.

## Before importing

You need a working Wazuh Dashboard and Indexer, alerts arriving in the standard `wazuh-alerts-*` index, and this project's Linux Manager rules installed.

On a new Dashboard installation, open the Wazuh application once before importing so its default alerts index pattern is created. The saved objects use `timestamp` as the time field.

## Import

1. Sign in to Wazuh Dashboard.
2. Open **Dashboard management → Dashboards Management → Saved objects → Import**.
3. Import the package:
   - New installation: [linux-vm-security-dashboard.ndjson](../wazuh-dashboard/linux-vm-security-dashboard.ndjson)
   - Existing installation/update: [linux-vm-security-dashboard-only.ndjson](../wazuh-dashboard/linux-vm-security-dashboard-only.ndjson)
4. When updating existing objects, choose **Overwrite**.
5. Open **☰ → Explore → Dashboards**, then select **Linux VM Security**.

Both packages contain the dashboard, ten visualizations and six saved searches (17 saved objects). The `dashboard-only` filename is retained for compatibility; the current file also includes the saved searches. The import only creates or updates this project's saved objects. It does not change Wazuh's built-in dashboards, user roles or indexer data.

The **Malware detections by rule** chart groups malware detections by `rule.id`. It uses this standard mapped Wazuh field instead of the optional `data.scanner` field, avoiding a missing index-pattern-field error when no scanner event has populated that mapping.

If an older imported dashboard shows `Could not locate that index-pattern-field (id: data.scanner)`, re-import the updated Linux package and choose **Overwrite**. The updated visualization no longer depends on `data.scanner`.
## Investigating malware detections

The malware-investigation table shows the information emitted by the Linux scanner:

- **Where:** endpoint name and ID, and the detected file path.
- **Detection:** ClamAV signature, or YARA rule name, rule file, severity and available rule metadata.
- **File details:** current filesystem owner and group, UID/GID, permissions, size and modification time.
- **File identity:** SHA-256 hash and hash status.
- **Scan context:** scanner type and scan ID.

The filesystem owner is the account that owns the file now. It does not prove which person or process introduced the file. The scheduled scanner cannot determine that retrospectively.

The malware table filters for ClamAV and YARA detections (rules `100500`, `100501`, and enhanced YARA rules `110200–110202`). It displays indexed Wazuh alerts, not a live scan of the endpoint.

## Auditd activity

The Auditd activity chart groups alerts by `data.audit.key`. The updated dashboard and saved searches use this indexed field. The underlying Wazuh decoder field is named `audit.key`.

To check the indexed field mapping in Dev Tools, run:

```text
GET wazuh-alerts-*/_mapping/field/data.audit.key
```

The recent-alert table includes useful actor fields when they are present in the Auditd event, such as audit user IDs, effective IDs, executable, command, process IDs and session.

## Windows events

This dashboard is Linux-specific. Windows Defender events are collected using Wazuh's built-in Windows Defender rules and do not appear in these Linux charts.

To review Windows detections, open Wazuh Security events or Discover and search the standard alerts index for the Windows Defender rule range or relevant Defender event fields. See [Wazuh's Defender event collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html).

A unified Linux/Windows dashboard is not included yet. An empty Linux malware or Auditd panel does not mean Windows telemetry is missing.

## Common checks

**No data appears**

- Widen the time range, for example to the last seven days.
- In Discover, select the standard alerts index and search for a known Linux project rule such as `100500`.
- Check that the endpoint is connected and that the expected alert exists on the Manager.

**The Auditd activity by key chart is empty**

Re-import the update package with **Overwrite**. Confirm that `data.audit.key` exists in indexed alerts and that the field mapping is available.

**Malware details are missing**

The additional file metadata is emitted by the updated Linux scanner. Re-run the endpoint installer to update its scanner, then wait for a detection event from a subsequent scan. Older alerts will not gain metadata retroactively.

**Windows Defender alerts do not appear**

This is expected in the Linux dashboard. Review Windows alerts separately and confirm that the Windows Agent is collecting the Defender Operational event channel.

## Compatibility

The saved-object files use legacy visualization objects for the OpenSearch Dashboards 2.19.7 environment used during package validation. OpenSearch Dashboards migrates saved objects forward, not backward. Test imports on a non-production Dashboard before using a different product version.
