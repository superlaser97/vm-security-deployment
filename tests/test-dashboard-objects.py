#!/usr/bin/env python3
"""Validate the importable Linux VM Security Dashboard saved-object package."""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "wazuh-dashboard" / "linux-vm-security-dashboard.ndjson"

objects = []
for number, line in enumerate(PACKAGE.read_text(encoding="utf-8").splitlines(), start=1):
    if not line.strip():
        continue
    try:
        objects.append(json.loads(line))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid NDJSON on line {number}: {exc}")

by_id = {obj["id"]: obj for obj in objects}
assert len(by_id) == len(objects), "Saved-object IDs must be unique within the package."

dashboard = by_id["linux-vm-security-dashboard"]

# The dashboard-only import is for cases where its dependent searches are
# already present on the target Dashboard instance.
DASHBOARD_ONLY = ROOT / "wazuh-dashboard" / "linux-vm-security-dashboard-only.ndjson"
dashboard_only_lines = [
    json.loads(line)
    for line in DASHBOARD_ONLY.read_text(encoding="utf-8").splitlines()
    if line.strip()
]
assert len(dashboard_only_lines) == 1, "Dashboard-only package must contain exactly one saved object."
assert dashboard_only_lines[0] == dashboard, "Dashboard-only package must match the dashboard in the full package."
assert dashboard["type"] == "dashboard"
assert dashboard.get("migrationVersion", {}).get("dashboard") == "7.9.3", "Dashboard migration metadata must stay compatible with the documented 7.9.3 import ceiling."
refresh_interval = dashboard["attributes"].get("refreshInterval")
assert isinstance(refresh_interval, dict), "Dashboard refreshInterval must be a structured object, not a JSON string."
assert refresh_interval == {"pause": True, "value": 0}, "Dashboard should open with auto-refresh paused."
dashboard_query = json.loads(
    dashboard["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
)["query"]["query"]
assert "rule.groups: linux_security" in dashboard_query
assert "100599" in dashboard_query and "not" in dashboard_query.lower()

panels = json.loads(dashboard["attributes"]["panelsJSON"])
assert len(panels) == 4, f"Expected four dashboard panels, found {len(panels)}"
assert all(panel.get("version") == "7.9.3" for panel in panels), "Embedded panel versions must match the 7.9.3 compatibility target."
reference_names = {ref["name"] for ref in dashboard["references"]}
assert all(panel["panelRefName"] in reference_names for panel in panels)

expected_queries = {
    "linux-vm-security-malware-search": ("100500", "100501", "110200", "110201", "110202"),
    "linux-vm-security-audit-search": ("100510", "100511", "100512", "100513", "110100", "110115"),
    "linux-vm-security-errors-search": ("100502",),
    "linux-vm-security-recent-search": ("linux_security", "100599"),
    "linux-vm-security-integration-test-search": ("100599",),
}
panel_search_ids = {ref["id"] for ref in dashboard["references"] if ref["type"] == "search"}
for object_id, tokens in expected_queries.items():
    saved_search = by_id[object_id]
    assert saved_search["type"] == "search"
    refs = saved_search.get("references", [])
    assert any(ref["type"] == "index-pattern" and ref["id"] == "wazuh-alerts-*" for ref in refs)
    query = json.loads(
        saved_search["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
    )["query"]["query"]
    for token in tokens:
        assert token in query, f"{object_id} query is missing {token}"

assert "linux-vm-security-integration-test-search" not in panel_search_ids
assert dashboard["attributes"]["timeFrom"] == "now-24h"
assert dashboard["attributes"]["timeTo"] == "now"

print(f"PASS: {len(objects)} valid saved objects; four filtered panels and a separate integration-test search.")
