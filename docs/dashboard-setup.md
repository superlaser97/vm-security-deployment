# Linux VM Security Dashboard

This repository includes an importable saved-object package:

`wazuh-dashboard/linux-vm-security-dashboard.ndjson`

It creates a **Linux VM Security** dashboard with ten visualizations and a recent-alert table. The existing filtered searches remain separate saved objects for deeper investigation.

**Dashboard widgets**

| Widget | What it shows |
|---|---|
| Total alerts | Project alert count, excluding the synthetic integration test |
| Malware detections | ClamAV and YARA detection count |
| Auditd alerts | Baseline and enhanced Auditd alert count |
| Scanner errors | Scanner/integration error count |
| Alert trend | Project alert volume over time |
| Severity distribution | Alert counts grouped by Wazuh rule level |
| Top affected endpoints | Endpoints with the highest project alert counts |
| Top matching rules | Most frequently triggered project rule IDs |
| Auditd activity by key | Counts grouped by the Auditd key |
| Malware detections by scanner | ClamAV versus YARA alert counts |
| Recent security alerts | Search table of the latest project alerts |

The separate saved searches cover malware detections, Auditd activity, scanner errors, all security alerts and integration-test events. The integration-test search is not embedded in the operational dashboard.
The dashboard defaults to the **last 24 hours**. A separate saved search for integration-test events is included but is not embedded in the operational dashboard.

## Prerequisites

- Wazuh Dashboard and Wazuh Indexer are installed and operational.
- The Wazuh Manager forwards alerts to the indexer.
- The project's custom Manager rules have been installed and tested.
- The standard Wazuh `wazuh-alerts-*` index pattern is available.

The saved objects reference the standard Wazuh index-pattern saved-object ID `wazuh-alerts-*`. Open the Wazuh application once before importing if this is a new Dashboard installation. Confirm the pattern uses `timestamp` as its time field.

## Import the dashboard and widgets

For a fresh import, sign in to Wazuh Dashboard and open **Dashboard management → Dashboards Management → Saved objects → Import**. Import [`linux-vm-security-dashboard.ndjson`](../wazuh-dashboard/linux-vm-security-dashboard.ndjson), which contains the five saved searches, ten visualizations and the dashboard.

Because your previous import already created the five searches, use [`linux-vm-security-dashboard-only.ndjson`](../wazuh-dashboard/linux-vm-security-dashboard-only.ndjson) instead. Despite the legacy filename, this update bundle contains the dashboard plus all ten visualization objects; it deliberately excludes the five searches so they do not need to be re-imported.

After importing, navigate to **☰ → Explore → Dashboards** and open **Linux VM Security**. If it is not visible immediately, refresh the Dashboards page or search for its title.

The import creates or updates only the saved objects in the selected package. It does not overwrite Wazuh's built-in dashboards, change the system-wide default dashboard, alter user roles, or modify indexer data. When updating a previous Linux VM Security package, choose **Overwrite** for objects with the same project IDs so the old dashboard definition is replaced by the widget-enabled version.

## Filters used by the dashboard

The main dashboard query is:

```text
rule.groups: linux_security and not rule.id: 100599
```

Individual panels use:

| Panel | Query |
|---|---|
| Malware | `rule.id: 100500 or rule.id: 100501 or rule.id: 110200 or rule.id: 110201 or rule.id: 110202` |
| Auditd | `rule.id: 100510 or rule.id: 100511 or rule.id: 100512 or rule.id: 100513 or rule.id: 110100 or rule.id: 110101 or rule.id: 110102 or rule.id: 110103 or rule.id: 110104 or rule.id: 110105 or rule.id: 110106 or rule.id: 110110 or rule.id: 110111 or rule.id: 110112 or rule.id: 110113 or rule.id: 110114 or rule.id: 110115` |
| Scanner errors | `rule.id: 100502` |
| All project alerts | `rule.groups: linux_security and not rule.id: 100599` |

A separate saved search named **Linux VM Security - Integration test events** is included for checking synthetic rule `100599`.

## Expected behaviour

- ClamAV detections appear in Malware detections as rule `100500`.
- YARA detections appear as rule `100501` or enhanced rules `110200–110202`.
- Auditd changes appear in Auditd activity when their corresponding project rules match.
- Scanner errors appear as rule `100502`.
- Integration-test events are excluded from the main dashboard but can be found using the separate saved search.

The visualizations and table show indexed Wazuh alerts, not raw events. An event appears only after collection, rule matching, alert generation and indexing. The dashboard uses `timestamp` as its time field and restores the last-24-hours range when opened.

## Troubleshooting

**The dashboard imports but panels show no results**

- Set the time range to **Last 24 hours** or widen it.
- In Discover, select `wazuh-alerts-*` and search for `rule.id: 100500`.
- Confirm the index pattern time field is `timestamp`.
- Confirm the expected rule ID appears in `/var/ossec/logs/alerts/alerts.json` on the Manager.
- Confirm Filebeat is forwarding alerts and the matching `wazuh-alerts-*` indices exist.

**Import reports a missing index pattern**

Open the Wazuh application to initialise its default alerts index pattern, then import again or map the saved-object reference to the existing `wazuh-alerts-*` pattern.

**The imported panels do not reflect a rule change**

The saved searches filter by this project's rule IDs. If rule IDs change, update the panel queries and regenerate/import the saved-object package.

## Compatibility

The package uses legacy visualization saved objects supported by OpenSearch Dashboards 2.19.7. Visualization objects declare migration version `7.10.0`; the dashboard object deliberately remains at migration version `7.9.3`, matching the maximum dashboard migration version reported by the affected importer. These are saved-object migration levels, not product versions. OpenSearch Dashboards migrates objects forward, not backward, so do not import objects exported from a newer product release into this instance.
