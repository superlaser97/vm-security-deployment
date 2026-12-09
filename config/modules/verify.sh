verify_deployment() {
  log "Running post-installation verification"
  : > "$REPORT_FILE"
  {
    echo "Linux VM Security Deployment Verification"
    echo "Date: $(date -Is)"
    echo "OS: $PRETTY_NAME"
    echo "Wazuh manager configured: $WAZUH_MANAGER"
    echo
    check_cmd() {
      if command -v "$1" >/dev/null 2>&1; then
        printf 'PASS command: %s (%s)\n' "$1" "$(command -v "$1")"
      else
        printf 'FAIL command: %s\n' "$1"
      fi
    }
    if [[ -x /var/ossec/bin/wazuh-control ]]; then
      echo "PASS command: wazuh-control (/var/ossec/bin/wazuh-control)"
    else
      echo "FAIL command: wazuh-control missing at /var/ossec/bin/wazuh-control"
    fi
    for cmd in clamscan freshclam yara auditctl augenrules python3; do check_cmd "$cmd"; done
    for svc in wazuh-agent auditd; do
      if systemctl is-active --quiet "$svc"; then echo "PASS service: $svc active"; else echo "FAIL service: $svc not active"; fi
    done
    [[ -s "$SECURITY_EVENT_LOG" ]] && echo "PASS event log exists and is non-empty" || echo "INFO event log has no events yet"
    if [[ "$(stat -c '%U:%G:%a' /var/log/linux-security 2>/dev/null || true)" == "root:wazuh:750" &&
          "$(stat -c '%U:%G:%a' "$SECURITY_EVENT_LOG" 2>/dev/null || true)" == "root:wazuh:640" ]]; then
      echo "PASS Wazuh event-log directory and file permissions"
    else
      echo "FAIL Wazuh event-log directory/file ownership or permissions are incorrect"
    fi
    [[ -f /etc/cron.d/linux-security-daily-scan ]] && echo "PASS daily scan cron installed" || echo "FAIL daily scan cron missing"
    if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == "true" ]]; then
      [[ -s /etc/audit/rules.d/60-linux-security-enhanced.rules ]] && echo "PASS enhanced Auditd rule file installed" || echo "FAIL enhanced Auditd rule file missing"
      auditctl -l 2>/dev/null | grep -q 'linux_security_persistence_bash' && echo "PASS enhanced persistence audit watch loaded" || echo "FAIL enhanced persistence audit watch not loaded"
    else
      echo "INFO enhanced Auditd profile disabled"
    fi
    python3 - <<'PY'
import json, pathlib
p = pathlib.Path("/etc/linux-security/security-scan.json")
if p.exists():
    cfg = json.loads(p.read_text())
    print("YARA metadata profile: " + ("enabled" if cfg.get("yara_include_metadata", True) else "disabled"))
else:
    print("FAIL scanner configuration missing")
PY
  } | tee "$REPORT_FILE"
  grep -q '^FAIL' "$REPORT_FILE" && die "One or more verification checks failed"
}
