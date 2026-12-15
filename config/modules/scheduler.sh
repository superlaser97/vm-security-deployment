configure_daily_scans() {
  log "Ensuring daily ClamAV/YARA scan is scheduled at ${SCAN_HOUR}:${SCAN_MINUTE}"
  [[ "$SCAN_HOUR" =~ ^([0-9]|1[0-9]|2[0-3])$ ]] || die "SCAN_HOUR must be 0-23"
  [[ "$SCAN_MINUTE" =~ ^([0-9]|[1-5][0-9])$ ]] || die "SCAN_MINUTE must be 0-59"

  install -d -m 0750 /opt/linux-security/bin /etc/linux-security /var/log/linux-security /var/log/clamav /var/log/yara
  install_file_if_changed "$BASE_DIR/integrations/security_scan.py" /opt/linux-security/bin/security_scan.py 0750
  [[ "$WRITE_CHANGED" != true ]] || log "Updated scanner executable"

  local config_tmp
  config_tmp="$(mktemp /etc/linux-security/.security-scan.json.XXXXXX)"
  python3 - "$SCAN_PATHS" "$YARA_RULE_DIR" "$SECURITY_EVENT_LOG" "$SECURITY_OPERATIONAL_LOG" \
    "$ENABLE_YARA_METADATA_PROFILE" "$config_tmp" <<'PY'
import json, pathlib, shlex, sys
scan_paths, yara_dir, event_log, operational_log, metadata_profile, target = sys.argv[1:]
data = {
    "scan_paths": shlex.split(scan_paths),
    "yara_rule_dir": yara_dir,
    "event_log": event_log,
    "operational_log": operational_log,
    "yara_include_metadata": metadata_profile.strip().lower() == "true",
    "scan_timeout_seconds": 14400,
}
pathlib.Path(target).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
  install_file_if_changed "$config_tmp" /etc/linux-security/security-scan.json 0640
  [[ "$WRITE_CHANGED" != true ]] || log "Updated scanner configuration"
  rm -f "$config_tmp"

  write_file_if_changed /opt/linux-security/bin/daily-scan.sh 0750 <<'SCRIPT'
#!/usr/bin/env bash
set -Eeuo pipefail
exec 9>/run/lock/linux-security-daily-scan.lock
flock -n 9 || exit 0
exec /usr/bin/python3 /opt/linux-security/bin/security_scan.py /etc/linux-security/security-scan.json
SCRIPT

  write_file_if_changed /etc/cron.d/linux-security-daily-scan 0644 <<CRON
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
${SCAN_MINUTE} ${SCAN_HOUR} * * * root /opt/linux-security/bin/daily-scan.sh >> /var/log/linux-security/cron.log 2>&1
CRON

  write_file_if_changed /etc/logrotate.d/linux-security 0644 <<'ROTATE'
/var/log/linux-security/*.log /var/log/clamav/daily-scan.log /var/log/clamav/freshclam-update.log /var/log/yara/daily-scan.log {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
/var/log/linux-security/events.json {
    weekly
    rotate 12
    compress
    missingok
    notifempty
    copytruncate
    create 0640 root wazuh
}
ROTATE

  local cron_service
  case "$OS_PKG_MANAGER" in
    apt) cron_service=cron ;;
    *) cron_service=crond ;;
  esac
  systemctl enable "$cron_service"
  if ! systemctl is-active --quiet "$cron_service"; then systemctl start "$cron_service"; fi
}
