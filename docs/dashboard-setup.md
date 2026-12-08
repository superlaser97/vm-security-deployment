# Linux VM Security Dashboard

This repository includes an importable saved-object package:

`wazuh-dashboard/linux-vm-security-dashboard.ndjson`

It creates a **Linux VM Security** dashboard with four filtered tables:

| Panel | Included events |
|---|---|
| Malware detections | ClamAV rule `100500`, base YARA `100501`, and enhanced YARA rules `110200–110202` |
| Auditd activity | Baseline rules `100510–100513` and enhanced rules `110100–110115` |
| Scanner errors | Scanner/integration error rule `100502` |
| All security alerts | Project alerts with `rule.groups: linux_security`, excluding integration-test rule `100599` |

The dashboard defaults to the **last 24 hours**. A separate saved search for integration-test events is included but is not embedded in the operational dashboard.

## Prerequisites

- Wazuh Dashboard and Wazuh Indexer are installed and operational.
- The Wazuh Manager forwards alerts to the indexer.
- The project's custom Manager rules have been installed and tested.
- The standard Wazuh `wazuh-alerts-*` index pattern is available.

The saved objects reference the standard Wazuh index-pattern saved-object ID `wazuh-alerts-*`. Open the Wazuh application once before importing if this is a new Dashboard installation. Confirm the pattern uses `timestamp` as its time field.

## Import the dashboard

1. Sign in to Wazuh Dashboard.
2. Open **Dashboard management → Dashboards Management → Saved objects**.
3. Select **Import**.
4. Choose `wazuh-dashboard/linux-vm-security-dashboard.ndjson` from this repository.
5. Import the saved objects. If the importer asks you to resolve the index-pattern reference, select the existing `wazuh-alerts-*` pattern.
6. Open **Dashboards** and select **Linux VM Security**.

### Import only the dashboard after its searches succeeded

If an earlier import successfully created the five **Linux VM Security** saved searches but reported an error for the dashboard itself, import [`linux-vm-security-dashboard-only.ndjson`](../wazuh-dashboard/linux-vm-security-dashboard-only.ndjson). This file contains only the dashboard object and expects the five saved searches and the `wazuh-alerts-*` index pattern to already exist. It avoids re-importing the saved searches.

The import creates or updates only the saved objects in this package. It does not overwrite Wazuh's built-in dashboards, change the system-wide default dashboard, alter user roles, or modify indexer data. Choose overwrite only when intentionally updating an earlier copy of this project's saved objects.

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

The panels show indexed Wazuh alerts, not raw events. An event appears only after collection, rule matching, alert generation and indexing.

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

The package uses standard saved-search, dashboard, and index-pattern references for Wazuh Dashboard/OpenSearch Dashboards. Its dashboard saved-object migration metadata and embedded panel version fields are deliberately set to `7.9.3`, matching the maximum dashboard migration version reported by the affected importer. This is a saved-object migration level, not the Wazuh or OpenSearch Dashboards product version. OpenSearch Dashboards can migrate older saved objects forward, but cannot migrate objects exported from a newer version backward; test imports on a non-production Dashboard before distributing the package.
