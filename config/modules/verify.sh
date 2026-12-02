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
    for cmd in wazuh-control clamscan freshclam yara auditctl python3; do check_cmd "$cmd"; done
    for svc in wazuh-agent auditd; do
      if systemctl is-active --quiet "$svc"; then echo "PASS service: $svc active"; else echo "FAIL service: $svc not active"; fi
    done
    [[ -s "$SECURITY_EVENT_LOG" ]] && echo "PASS event log non-empty" || echo "INFO event log has no events yet"
    [[ -f /etc/cron.d/linux-security-daily-scan ]] && echo "PASS daily scan cron installed" || echo "FAIL daily scan cron missing"
  } | tee "$REPORT_FILE"
  grep -q '^FAIL' "$REPORT_FILE" && die "One or more verification checks failed"
}
