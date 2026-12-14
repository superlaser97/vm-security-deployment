#!/usr/bin/env bash
# Run on the Wazuh Manager after applying the selected profiles.
# Inputs are synthetic and tested locally with wazuh-logtest; nothing is sent to endpoints.
set -Eeuo pipefail

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
LOGTEST="${WAZUH_HOME}/bin/wazuh-logtest"
PROFILE_CONFIG="$BASE_DIR/profiles.conf"

[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
[[ -x "$LOGTEST" ]] || { echo "wazuh-logtest not found: $LOGTEST" >&2; exit 1; }
[[ -r "$PROFILE_CONFIG" ]] || { echo "Manager profiles.conf is missing" >&2; exit 1; }

source "$PROFILE_CONFIG"
: "${ENABLE_AUDITD_ENHANCED_PROFILE:=true}"
: "${ENABLE_YARA_METADATA_PROFILE:=true}"

case "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" in true|false) ;; *) echo "Invalid ENABLE_AUDITD_ENHANCED_PROFILE" >&2; exit 1 ;; esac
case "${ENABLE_YARA_METADATA_PROFILE,,}" in true|false) ;; *) echo "Invalid ENABLE_YARA_METADATA_PROFILE" >&2; exit 1 ;; esac

assert_rule() {
  local label="$1" expected_id="$2" expected_level="$3" event="$4" output
  if ! output="$(printf '%s\n' "$event" | "$LOGTEST" 2>&1)"; then
    printf 'FAIL: %s (wazuh-logtest exited unsuccessfully)\n%s\n' "$label" "$output" >&2
    return 1
  fi
  if grep -Fq "id: '$expected_id'" <<< "$output" &&
     grep -Fq "level: '$expected_level'" <<< "$output"; then
    printf 'PASS: %s -> rule %s (level %s)\n' "$label" "$expected_id" "$expected_level"
  else
    printf 'FAIL: %s; expected rule %s level %s. Actual wazuh-logtest output:\n%s\n' \
      "$label" "$expected_id" "$expected_level" "$output" >&2
    return 1
  fi
}

clamav_event='{"timestamp":"2026-12-08T02:20:00Z","event_type":"clamav_detection","hostname":"linux-security-rule-test","scanner":"clamav","severity":"critical","result":"infected","file":"/tmp/eicar-test.txt","signature":"Eicar-Test-Signature","scan_id":"synthetic-test"}'
error_event='{"timestamp":"2026-12-08T02:22:00Z","event_type":"security_scan_error","hostname":"linux-security-rule-test","scanner":"clamav","severity":"high","result":"error","error":"synthetic rule validation","scan_id":"synthetic-test"}'
integration_event='{"timestamp":"2026-12-08T02:23:00Z","event_type":"security_integration_test","hostname":"linux-security-rule-test","scanner":"test","severity":"info","result":"test_only"}'

assert_rule "ClamAV JSON detection" 100500 12 "$clamav_event"
assert_rule "Scanner error JSON detection" 100502 8 "$error_event"
system_login_event='May 20 12:00:52 ubuntulab2204 sshd[11279]: Accepted password for user from 172.28.8.190 port 55348 ssh2'
assert_rule "Successful system-user SSH login uses reduced severity" 40101 5 "$system_login_event"

assert_rule "Endpoint integration JSON event" 100599 3 "$integration_event"

yara_event() {
  local severity="$1"
  printf '{"timestamp":"2026-12-08T02:21:00Z","event_type":"yara_detection","hostname":"linux-security-rule-test","scanner":"yara","severity":"%s","result":"matched","file":"/tmp/yara-test.bin","rule":"LinuxSecurity_Test_Rule","rule_severity":"%s","rule_description":"Synthetic rule validation","rule_author":"local-test","rule_reference":"https://example.invalid/test","scan_id":"synthetic-test"}' \
    "$severity" "$severity"
}

if [[ "${ENABLE_YARA_METADATA_PROFILE,,}" == true ]]; then
  assert_rule "Critical YARA metadata detection" 110200 14 "$(yara_event critical)"
  assert_rule "High YARA metadata detection" 110201 12 "$(yara_event high)"
  assert_rule "Medium YARA metadata detection" 110202 7 "$(yara_event medium)"
  assert_rule "Low YARA metadata detection" 110202 7 "$(yara_event low)"
else
  assert_rule "Base YARA detection (metadata profile disabled)" 100501 12 "$(yara_event critical)"
fi

audit_base_event='type=SYSCALL msg=audit(1760000000.123:1234): arch=c000003e syscall=257 success=yes exit=3 a0=7fff0000 a1=7fff1000 a2=1b6 a3=0 items=1 ppid=1 pid=123 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="vim" exe="/usr/bin/vim" key="linux_security_identity"'
assert_rule "Baseline Auditd identity detection" 100510 8 "$audit_base_event"

if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == true ]]; then
  audit_enhanced_event='type=SYSCALL msg=audit(1760000000.124:1235): arch=c000003e syscall=257 success=yes exit=3 a0=7fff0000 a1=7fff1000 a2=1b6 a3=0 items=1 ppid=1 pid=124 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="vim" exe="/usr/bin/vim" key="linux_security_persistence_bash"'
  assert_rule "Enhanced Auditd persistence detection" 110100 10 "$audit_enhanced_event"
else
  echo "SKIP: Enhanced Auditd assertions disabled in profiles.conf"
fi

echo "PASS: all enabled project rule assertions matched their expected final rule IDs."
