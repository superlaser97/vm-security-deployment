#!/usr/bin/env python3
"""Validate the UniFi Syslog dashboard saved-object package."""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "wazuh-dashboard" / "unifi-syslog-dashboard.ndjson"


def read_ndjson(path: pathlib.Path):
    objects = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            objects.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid NDJSON at line {line_number}: {exc}")
    ids = [item["id"] for item in objects]
    assert len(ids) == len(set(ids)), "Duplicate saved-object IDs"
    return objects


objects = read_ndjson(PACKAGE)
by_id = {item["id"]: item for item in objects}
assert set(by_id) == {
    "wazuh-archives-*",
    "unifi-syslog-total-alerts",
    "unifi-syslog-alerts-by-severity",
    "unifi-syslog-alert-details",
    "unifi-syslog-raw-events",
    "unifi-syslog-dashboard",
}

archive_index = by_id["wazuh-archives-*"]
assert archive_index["type"] == "index-pattern"
assert archive_index["attributes"]["title"] == "wazuh-archives-*"
assert archive_index["attributes"]["timeFieldName"] == "timestamp"

for object_id in ("unifi-syslog-total-alerts", "unifi-syslog-alerts-by-severity"):
    saved = by_id[object_id]
    assert saved["type"] == "visualization"
    state = json.loads(saved["attributes"]["visState"])
    assert state["aggs"]
    source = json.loads(saved["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
    assert source["query"]["query"] == "rule.groups: unifi"
    assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-alerts-*" for ref in saved["references"])

severity = json.loads(by_id["unifi-syslog-alerts-by-severity"]["attributes"]["visState"])
assert severity["type"] == "pie"
severity_terms = next(agg for agg in severity["aggs"] if agg["type"] == "terms")
assert severity_terms["params"]["field"] == "rule.level"

alerts = by_id["unifi-syslog-alert-details"]
assert alerts["type"] == "search"
assert alerts["attributes"]["columns"] == [
    "timestamp", "rule.level", "agent.name", "agent.ip", "rule.id",
    "rule.description", "data.srcip", "data.dstip", "data.srcmac",
    "data.uni_risk", "data.uni_signature", "full_log"
]
alerts_query = json.loads(alerts["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
assert alerts_query["query"]["query"] == "rule.groups: unifi"
assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-alerts-*" for ref in alerts["references"])

raw = by_id["unifi-syslog-raw-events"]
assert raw["type"] == "search"
assert raw["attributes"]["columns"] == [
    "timestamp", "predecoder.hostname", "predecoder.program_name",
    "decoder.name", "location", "full_log"
]
raw_query = json.loads(raw["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
assert raw_query["query"]["query"] == (
    "decoder.name: unifi or decoder.name: unifi-os or decoder.name: unifi-hostapd"
)
assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-archives-*" for ref in raw["references"])

dashboard = by_id["unifi-syslog-dashboard"]
assert dashboard["type"] == "dashboard"
assert dashboard["attributes"]["title"] == "UniFi Syslog"
assert dashboard["attributes"]["timeFrom"] == "now-24h"
assert dashboard["attributes"]["timeTo"] == "now"
panels = json.loads(dashboard["attributes"]["panelsJSON"])
assert len(panels) == 4
refs = {ref["name"]: ref for ref in dashboard["references"]}
assert refs["panel_0"]["id"] == "unifi-syslog-total-alerts"
assert refs["panel_1"]["id"] == "unifi-syslog-alerts-by-severity"
assert refs["panel_2"]["id"] == "unifi-syslog-alert-details"
assert refs["panel_3"]["id"] == "unifi-syslog-raw-events"
assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-alerts-*" for ref in dashboard["references"])
assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-archives-*" for ref in dashboard["references"])
assert all(panel["version"] == "7.9.3" for panel in panels)

print("PASS: UniFi Syslog dashboard objects, references, queries, and archive panel validated.")
