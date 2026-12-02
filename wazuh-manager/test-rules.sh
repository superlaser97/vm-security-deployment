#!/usr/bin/env bash
# Run on the Wazuh Manager after applying the selected profiles.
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
run_test "YARA detection (expect 100501 or enhanced 110200/110201/110202)" '{"timestamp":"2026-12-02T02:21:00Z","event_type":"yara_detection","hostname":"test-vm","scanner":"yara","severity":"critical","result":"matched","file":"/tmp/test.bin","rule":"Test_Rule","rule_severity":"critical","rule_description":"synthetic test","rule_author":"unit-test","rule_reference":"https://example.invalid/rule","scan_id":"test"}'
run_test "Scan error (expect 100502)" '{"timestamp":"2026-12-02T02:22:00Z","event_type":"security_scan_error","hostname":"test-vm","scanner":"clamav","severity":"high","result":"error","error":"test error","scan_id":"test"}'
run_test "Endpoint test event (expect 100599)" '{"timestamp":"2026-12-02T02:23:00Z","event_type":"security_integration_test","hostname":"test-vm","scanner":"test","severity":"info","result":"test_only"}'
run_test "Auditd shell persistence file write (expect 110100 when profile enabled)" 'type=SYSCALL msg=audit(1760000000.123:1234): arch=c000003e syscall=257 success=yes exit=3 a0=7fff0000 a1=7fff1000 a2=1b6 a3=0 items=1 ppid=1 pid=123 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="vim" exe="/usr/bin/vim" key="linux_security_persistence_bash"'
