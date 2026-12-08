configure_security_event_logging() {
  log "Ensuring structured security event logging is configured"
  install -d -o root -g root -m 0750 /var/log/linux-security
  if [[ ! -e "$SECURITY_EVENT_LOG" ]]; then
    install -m 0600 /dev/null "$SECURITY_EVENT_LOG"
  fi
  if [[ ! -e "$SECURITY_OPERATIONAL_LOG" ]]; then
    install -m 0640 /dev/null "$SECURITY_OPERATIONAL_LOG"
  fi

  if getent group wazuh >/dev/null 2>&1; then
    chown root:wazuh "$SECURITY_EVENT_LOG"
    chmod 0640 "$SECURITY_EVENT_LOG"
  else
    log "WARNING: wazuh group not found; event log remains root-only until Agent package creates it"
    chmod 0600 "$SECURITY_EVENT_LOG"
  fi
  chmod 0640 "$SECURITY_OPERATIONAL_LOG"
}
