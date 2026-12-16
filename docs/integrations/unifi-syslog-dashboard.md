# UniFi Syslog dashboard

The **UniFi Syslog** dashboard is exported as
`wazuh-dashboard/unifi-syslog-dashboard.ndjson` and targets Wazuh 4.14.x
Dashboards / OpenSearch Dashboards saved-object import.

It contains:
- A total count of indexed UniFi alerts.
- A severity breakdown by Wazuh `rule.level`.
- Recent decoded UniFi alert details, including rule, endpoint, and IPS fields.
- Raw UniFi syslog events, including level-0 UniFi OS operational messages.

## Import

1. Open the Wazuh Dashboard.
2. Navigate to **Dashboard Management → Saved Objects → Import**.
3. Select `unifi-syslog-dashboard.ndjson`.
4. If prompted about the `wazuh-archives-*` index pattern, import/overwrite the saved index pattern included in the package.
5. Open **UniFi Syslog** and set the time range as required.

The alert panels use the existing `wazuh-alerts-*` index pattern and filter on
`rule.groups: unifi`.

## Raw syslog and level-0 events

Wazuh does not index level-0 events in `wazuh-alerts-*`. The raw-event panel
uses `wazuh-archives-*`, so it will remain empty until JSON archival and
Filebeat archive indexing are enabled.

On the Wazuh Manager, back up `/var/ossec/etc/ossec.conf` and enable
`logall_json` inside the existing `<global>` section:

```xml
<global>
  ...
  <logall_json>yes</logall_json>
</global>
```

Do not create a second `<global>` section. Validate and restart the manager:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

On the Wazuh Indexer/Filebeat host, enable the Wazuh archives input in
`/etc/filebeat/filebeat.yml` under the existing `filebeat.modules` Wazuh
module:

```yaml
- module: wazuh
  alerts:
    enabled: true
  archives:
    enabled: true
    var.paths: ["/var/ossec/logs/archives/archives.json"]
```

Preserve any existing module settings and paths rather than duplicating the
module entry. Restart Filebeat:

```bash
sudo systemctl restart filebeat
```

Confirm that the `wazuh-archives-*` index is being populated before relying on
the raw-event panel. Enabling `logall_json` archives all incoming events, not
only UniFi. It can significantly increase disk usage; configure retention and
monitor storage. Keep archive access restricted because raw events may contain
sensitive network and user information.

If you only need security alerts, the first three panels work with the existing
`wazuh-alerts-*` index and do not require archive collection.
