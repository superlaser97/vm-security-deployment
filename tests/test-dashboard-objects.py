#!/usr/bin/env python3
"""Validate the Linux VM Security dashboard, saved searches and visualizations."""
from __future__ import annotations
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "wazuh-dashboard" / "linux-vm-security-dashboard.ndjson"
WIDGET_PACKAGE = ROOT / "wazuh-dashboard" / "linux-vm-security-dashboard-only.ndjson"
INDEX_ID = "wazuh-alerts-*"

def read_ndjson(path: pathlib.Path):
    items = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid NDJSON in {path.name} line {number}: {exc}")
    ids = [item["id"] for item in items]
    assert len(ids) == len(set(ids)), f"Duplicate saved-object IDs in {path.name}"
    return items

objects = read_ndjson(PACKAGE)
by_id = {obj["id"]: obj for obj in objects}
dashboard = by_id["linux-vm-security-dashboard"]
visualizations = {obj["id"]: obj for obj in objects if obj["type"] == "visualization"}
searches = {obj["id"]: obj for obj in objects if obj["type"] == "search"}
assert len(searches) == 6
assert len(visualizations) == 10
assert dashboard["type"] == "dashboard"
assert dashboard.get("migrationVersion", {}).get("dashboard") == "7.9.3"
assert dashboard["attributes"]["refreshInterval"] == {"pause": True, "value": 0}
assert dashboard["attributes"]["timeFrom"] == "now-24h"
assert dashboard["attributes"]["timeTo"] == "now"
dashboard_query = json.loads(dashboard["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])["query"]["query"]
assert "rule.groups: linux_security" in dashboard_query and "not rule.id: 100599" in dashboard_query

panels = json.loads(dashboard["attributes"]["panelsJSON"])
assert len(panels) == 12
assert [panels[i]["gridData"]["x"] for i in range(4)] == [0, 12, 24, 36], "The four KPI cards must occupy separate positions across the first row."
assert all(panels[i]["gridData"]["y"] == 0 for i in range(4)), "All four KPI cards must share the first row."
assert all(panel.get("version") == "7.9.3" for panel in panels)
references = {ref["name"]: ref for ref in dashboard["references"]}
assert all(panel["panelRefName"] in references for panel in panels)
assert sum(1 for p in panels if references[p["panelRefName"]]["type"] == "visualization") == 10
assert sum(1 for p in panels if references[p["panelRefName"]]["type"] == "search") == 2
assert any(ref["type"] == "search" and ref["id"] == "linux-vm-security-recent-search" for ref in dashboard["references"])
assert any(ref["type"] == "search" and ref["id"] == "linux-vm-security-malware-detail-search" for ref in dashboard["references"])
assert any(ref["type"] == "index-pattern" and ref["id"] == INDEX_ID for ref in dashboard["references"])

expected_viz = {
    "linux-vm-security-total-alerts": ("metric", "rule.groups: linux_security"),
    "linux-vm-security-malware-metric": ("metric", "rule.id: 100500"),
    "linux-vm-security-audit-metric": ("metric", "rule.id: 100510"),
    "linux-vm-security-errors-metric": ("metric", "rule.id: 100502"),
    "linux-vm-security-alert-trend": ("area", "rule.groups: linux_security"),
    "linux-vm-security-severity-chart": ("pie", "rule.groups: linux_security"),
    "linux-vm-security-top-agents": ("horizontal_bar", "rule.groups: linux_security"),
    "linux-vm-security-top-rules": ("horizontal_bar", "rule.groups: linux_security"),
    "linux-vm-security-audit-keys": ("pie", "rule.id: 100510"),
    "linux-vm-security-malware-sources": ("pie", "rule.id: 100500"),
}
for object_id, (expected_type, query_fragment) in expected_viz.items():
    viz = visualizations[object_id]
    assert viz.get("migrationVersion", {}).get("visualization") == "7.10.0"
    state = json.loads(viz["attributes"]["visState"])
    assert state["type"] == expected_type
    source = json.loads(viz["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
    assert query_fragment in source["query"]["query"]
    if object_id == "linux-vm-security-audit-keys":
        terms_agg = next(agg for agg in state["aggs"] if agg["type"] == "terms")
        assert terms_agg["params"]["field"] == "data.audit.key"
    assert any(ref["type"] == "index-pattern" and ref["id"] == INDEX_ID for ref in viz["references"])
    assert isinstance(state.get("aggs"), list) and state["aggs"]

for object_id in (
    "linux-vm-security-malware-search",
    "linux-vm-security-audit-search",
    "linux-vm-security-errors-search",
    "linux-vm-security-recent-search",
    "linux-vm-security-integration-test-search",
  "linux-vm-security-malware-detail-search",
):
    saved = searches[object_id]
    assert saved["type"] == "search"
    assert any(ref["type"] == "index-pattern" and ref["id"] == INDEX_ID for ref in saved["references"])
    json.loads(saved["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])

widget_objects = read_ndjson(WIDGET_PACKAGE)
widget_by_id = {obj["id"]: obj for obj in widget_objects}
assert len(widget_objects) == 17
assert widget_by_id["linux-vm-security-dashboard"] == dashboard
assert {obj["id"] for obj in widget_objects if obj["type"] == "visualization"} == set(visualizations)
assert {obj["id"] for obj in widget_objects if obj["type"] == "search"} == set(searches)
assert all(widget_by_id[object_id] == saved for object_id, saved in searches.items())
assert widget_by_id["linux-vm-security-malware-detail-search"]["type"] == "search"
assert "data.file_sha256" in widget_by_id["linux-vm-security-malware-detail-search"]["attributes"]["columns"]
assert "data.file_owner" in searches["linux-vm-security-malware-search"]["attributes"]["columns"]
assert "data.audit.key" in searches["linux-vm-security-audit-search"]["attributes"]["columns"]
# Validate the platform-wide Wazuh Alert Overview package independently from
# the Linux-only dashboard above. Its query must not inherit linux_security.
OVERVIEW_PACKAGE = ROOT / "wazuh-dashboard" / "wazuh-alert-overview.ndjson"
overview_objects = read_ndjson(OVERVIEW_PACKAGE)
overview_by_id = {obj["id"]: obj for obj in overview_objects}
assert len(overview_objects) == 3
assert set(overview_by_id) == {
    "wazuh-alert-overview-levels",
    "wazuh-alert-overview-alert-details",
    "wazuh-alert-overview-dashboard",
}

overview_viz = overview_by_id["wazuh-alert-overview-levels"]
assert overview_viz["type"] == "visualization"
assert overview_viz.get("migrationVersion", {}).get("visualization") == "7.10.0"
overview_state = json.loads(overview_viz["attributes"]["visState"])
assert overview_state["type"] == "histogram"
assert overview_state["params"]["categoryAxes"][0]["position"] == "bottom"
assert overview_state["params"]["valueAxes"][0]["position"] == "left"
level_agg = next(agg for agg in overview_state["aggs"] if agg["type"] == "terms")
assert level_agg["params"]["field"] == "rule.level"
assert level_agg["params"]["size"] >= 16
assert level_agg["params"]["order"] == "asc"
assert level_agg["params"]["orderBy"] == "_key"
overview_viz_source = json.loads(
    overview_viz["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
)
assert overview_viz_source["query"]["query"] == ""
assert "linux_security" not in json.dumps(overview_viz_source)
assert any(
    ref["type"] == "index-pattern" and ref["id"] == INDEX_ID
    for ref in overview_viz["references"]
)

overview_search = overview_by_id["wazuh-alert-overview-alert-details"]
assert overview_search["type"] == "search"
assert overview_search["attributes"]["columns"] == [
    "timestamp", "rule.level", "agent.ip", "agent.name", "rule.id", "rule.description"
]
assert overview_search["attributes"]["sort"] == [["timestamp", "desc"]]
overview_search_source = json.loads(
    overview_search["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
)
assert overview_search_source["query"]["query"] == ""
assert "linux_security" not in json.dumps(overview_search_source)
assert any(
    ref["type"] == "index-pattern" and ref["id"] == INDEX_ID
    for ref in overview_search["references"]
)

overview_dashboard = overview_by_id["wazuh-alert-overview-dashboard"]
assert overview_dashboard["type"] == "dashboard"
assert overview_dashboard["attributes"]["title"] == "Wazuh Alert Overview"
assert overview_dashboard["attributes"]["timeFrom"] == "now-24h"
assert overview_dashboard["attributes"]["timeTo"] == "now"
assert overview_dashboard["attributes"]["refreshInterval"] == {"pause": True, "value": 0}
overview_dashboard_source = json.loads(
    overview_dashboard["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
)
assert overview_dashboard_source["query"]["query"] == ""
assert "linux_security" not in json.dumps(overview_dashboard_source)
overview_panels = json.loads(overview_dashboard["attributes"]["panelsJSON"])
assert len(overview_panels) == 2
overview_refs = {ref["name"]: ref for ref in overview_dashboard["references"]}
assert overview_refs["panel_0"]["type"] == "visualization"
assert overview_refs["panel_0"]["id"] == overview_viz["id"]
assert overview_refs["panel_1"]["type"] == "search"
assert overview_refs["panel_1"]["id"] == overview_search["id"]
assert any(
    ref["type"] == "index-pattern" and ref["id"] == INDEX_ID
    for ref in overview_dashboard["references"]
)
assert all(panel["version"] == "7.9.3" for panel in overview_panels)
print(
    "PASS: Linux VM Security objects remain valid; Wazuh Alert Overview has "
    "a platform-wide level chart and alert-details table."
)
