configure_clamav() {
  log "Ensuring ClamAV signature updates are configured"
  install -d -m 0755 /var/log/clamav
  if [[ ! -e "$CLAMAV_LOG" ]]; then
    install -m 0640 /dev/null "$CLAMAV_LOG"
  elif [[ "$(stat -c '%a' "$CLAMAV_LOG")" != "640" ]]; then
    chmod 0640 "$CLAMAV_LOG"
  fi

  local updater_unit="" unit
  for unit in clamav-freshclam.service freshclam.service clamav-freshclam.timer; do
    if systemctl cat "$unit" >/dev/null 2>&1; then
      updater_unit="$unit"
      break
    fi
  done

  if [[ -n "$updater_unit" ]]; then
    rm -f /etc/cron.d/clamav-freshclam-update
    systemctl enable "$updater_unit"
    if ! systemctl is-active --quiet "$updater_unit"; then
      systemctl start "$updater_unit"
    fi
    log "FreshClam updater enabled through $updater_unit"
  else
    write_file_if_changed /etc/cron.d/clamav-freshclam-update 0644 <<'CRON'
SHELL=/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
45 1 * * * root /usr/bin/freshclam >> /var/log/clamav/freshclam-update.log 2>&1
CRON
    if ! compgen -G '/var/lib/clamav/daily.cvd' >/dev/null && ! compgen -G '/var/lib/clamav/daily.cld' >/dev/null; then
      log "No ClamAV daily database found; attempting initial FreshClam update"
      freshclam || log "WARNING: initial freshclam update failed; inspect network/proxy settings"
    else
      log "ClamAV database already exists; initial FreshClam update skipped"
    fi
  fi
}
