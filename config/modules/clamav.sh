configure_clamav() {
  log "Configuring ClamAV signature updates"
  mkdir -p /var/log/clamav
  touch "$CLAMAV_LOG"
  chmod 0640 "$CLAMAV_LOG"
  local updater_found=0
  for unit in clamav-freshclam.service clamav-freshclam.timer freshclam.service; do
    if systemctl list-unit-files --type=service --type=timer 2>/dev/null | grep -q "^$unit"; then
      systemctl enable --now "$unit"
      updater_found=1
      break
    fi
  done
  if [[ "$updater_found" -eq 0 ]]; then
    cat > /etc/cron.d/clamav-freshclam-update <<'CRON'
SHELL=/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
45 1 * * * root /usr/bin/freshclam >> /var/log/clamav/freshclam-update.log 2>&1
CRON
    chmod 0644 /etc/cron.d/clamav-freshclam-update
    freshclam || log "WARNING: initial freshclam update failed; inspect network/proxy settings"
  fi
}
