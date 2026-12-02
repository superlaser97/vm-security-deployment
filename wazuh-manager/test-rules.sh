#!/usr/bin/env bash
set -Eeuo pipefail
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
LOGTEST="${WAZUH_HOME}/bin/wazuh-logtest"
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
[[ -x "$LOGTEST" ]] || { echo "wazuh-logtest not found" >&2; exit 1; }
run_test() {
  local label="$1" event="$2"
  echo "===== $label ====="
  printf '%s\n' "$event" | "$LOGTEST" 2>&1
}
run_test "ClamAV detection (expect 100500)" '{"timestamp":"2026-12-02T02:20:00Z","event_type":"clamav_detection","hostname":"test-vm","scanner":"clamav","severity":"critical","result":"infected","file":"/tmp/eicar.com","signature":"Eicar-Test-Signature","scan_id":"test"}'
run_test "YARA detection (expect 100501)" '{"timestamp":"2026-12-02T02:21:00Z","event_type":"yara_detection","hostname":"test-vm","scanner":"yara","severity":"high","result":"matched","file":"/tmp/test.bin","rule":"Test_Rule","scan_id":"test"}'
run_test "Scan error (expect 100502)" '{"timestamp":"2026-12-02T02:22:00Z","event_type":"security_scan_error","hostname":"test-vm","scanner":"clamav","severity":"high","result":"error","error":"test error","scan_id":"test"}'
run_test "Endpoint test event (expect 100599)" '{"timestamp":"2026-12-02T02:23:00Z","event_type":"security_integration_test","hostname":"test-vm","scanner":"test","severity":"info","result":"test_only"}'
