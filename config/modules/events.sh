configure_security_event_logging() {
  log "Ensuring structured security event logging is configured"
  getent group wazuh >/dev/null 2>&1 || die "Wazuh group does not exist; the Agent package must be installed before configuring event logging."

  # Logcollector must be able to traverse the directory as well as read the
  # root:wazuh event file. A root:root 0750 directory would block that access.
  install -d -o root -g wazuh -m 0750 /var/log/linux-security
  chown root:wazuh /var/log/linux-security
  chmod 0750 /var/log/linux-security

  if [[ ! -e "$SECURITY_EVENT_LOG" ]]; then
    install -m 0600 /dev/null "$SECURITY_EVENT_LOG"
  fi
  if [[ ! -e "$SECURITY_OPERATIONAL_LOG" ]]; then
    install -m 0640 /dev/null "$SECURITY_OPERATIONAL_LOG"
  fi

  chown root:wazuh "$SECURITY_EVENT_LOG"
  chmod 0640 "$SECURITY_EVENT_LOG"
  chown root:root "$SECURITY_OPERATIONAL_LOG"
  chmod 0640 "$SECURITY_OPERATIONAL_LOG"
}
