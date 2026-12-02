configure_security_event_logging() {
  log "Preparing structured security event logging"
  install -d -o root -g root -m 0750 /var/log/linux-security
  touch "$SECURITY_EVENT_LOG" "$SECURITY_OPERATIONAL_LOG"
  if getent group wazuh >/dev/null 2>&1; then
    chown root:wazuh "$SECURITY_EVENT_LOG"
    chmod 0640 "$SECURITY_EVENT_LOG"
  else
    log "WARNING: wazuh group not found; event log remains root-only until agent installation creates it"
    chmod 0600 "$SECURITY_EVENT_LOG"
  fi
  chmod 0640 "$SECURITY_OPERATIONAL_LOG"
}
