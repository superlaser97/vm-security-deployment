#!/usr/bin/env bash
set -Eeuo pipefail
EVENT_LOG="${SECURITY_EVENT_LOG:-/var/log/linux-security/events.json}"
CONFIG="/etc/linux-security/security-scan.json"
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
for cmd in python3 clamscan yara auditctl; do command -v "$cmd" >/dev/null 2>&1 || { echo "FAIL: missing command $cmd"; exit 1; }; done
[[ -x /var/ossec/bin/wazuh-control ]] || { echo "FAIL: Wazuh Agent not installed"; exit 1; }
systemctl is-active --quiet wazuh-agent || { echo "FAIL: Wazuh Agent inactive"; exit 1; }
systemctl is-active --quiet auditd || { echo "FAIL: auditd inactive"; exit 1; }
[[ -r "$EVENT_LOG" ]] || { echo "FAIL: event log not readable"; exit 1; }
python3 - "$CONFIG" "$EVENT_LOG" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert config.get("scan_paths"), "scan_paths is empty"
for line in pathlib.Path(sys.argv[2]).read_text().splitlines():
    json.loads(line)
print("PASS: scan configuration and event log are valid JSON")
PY
if [[ "${1:-}" == "--emit-test-event" ]]; then
  python3 - "$EVENT_LOG" <<'PY'
import datetime, json, pathlib, socket, sys
record = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
          "event_type": "security_integration_test", "hostname": socket.getfqdn(),
          "scanner": "test", "severity": "info", "result": "test_only"}
with pathlib.Path(sys.argv[1]).open("a") as f: f.write(json.dumps(record) + "\n")
print("PASS: appended non-alerting integration test event")
PY
fi
echo "PASS: endpoint services and configuration checks completed"
