configure_daily_scans() {
  log "Installing daily ClamAV/YARA scan at ${SCAN_HOUR}:${SCAN_MINUTE}"
  [[ "$SCAN_HOUR" =~ ^([0-9]|1[0-9]|2[0-3])$ ]] || die "SCAN_HOUR must be 0-23"
  [[ "$SCAN_MINUTE" =~ ^([0-9]|[1-5][0-9])$ ]] || die "SCAN_MINUTE must be 0-59"

  install -d -m 0750 /opt/linux-security/bin /etc/linux-security /var/log/linux-security /var/log/clamav /var/log/yara
  install -m 0750 "$BASE_DIR/integrations/security_scan.py" /opt/linux-security/bin/security_scan.py

  python3 - "$SCAN_PATHS" "$YARA_RULE_DIR" "$SECURITY_EVENT_LOG" "$SECURITY_OPERATIONAL_LOG" \
    "$YARA_INCLUDE_METADATA_PROFILE" /etc/linux-security/security-scan.json <<'PY'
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
p = pathlib.Path(target)
p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
p.chmod(0o640)
PY
  chmod 0750 /opt/linux-security /opt/linux-security/bin

  cat > /opt/linux-security/bin/daily-scan.sh <<'SCRIPT'
#!/usr/bin/env bash
set -Eeuo pipefail
exec 9>/run/lock/linux-security-daily-scan.lock
flock -n 9 || exit 0
exec /usr/bin/python3 /opt/linux-security/bin/security_scan.py /etc/linux-security/security-scan.json
SCRIPT
  chmod 0750 /opt/linux-security/bin/daily-scan.sh

  cat > /etc/cron.d/linux-security-daily-scan <<CRON
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
${SCAN_MINUTE} ${SCAN_HOUR} * * * root /opt/linux-security/bin/daily-scan.sh >> /var/log/linux-security/cron.log 2>&1
CRON
  chmod 0644 /etc/cron.d/linux-security-daily-scan

  cat > /etc/logrotate.d/linux-security <<'ROTATE'
/var/log/linux-security/*.log /var/log/clamav/daily-scan.log /var/log/yara/daily-scan.log {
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
  if [[ "$OS_FAMILY" == debian ]]; then systemctl enable --now cron; else systemctl enable --now crond; fi
}
