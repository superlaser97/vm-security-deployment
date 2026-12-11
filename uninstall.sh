#!/usr/bin/env bash
# Remove this project's Linux endpoint configuration.
set -Eeuo pipefail
umask 027

REMOVE_AGENT=false
REMOVE_LOGS=false

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
usage() {
  cat <<'USAGE'
Usage:
  curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/uninstall.sh | sudo bash -s --

Options:
  --remove-wazuh-agent  Also uninstall the Wazuh Agent package.
  --remove-logs         Also delete /var/log/linux-security and its contents.
  -h, --help            Show this help.

By default, this removes this project's scan schedule, scanner files and
Auditd rules. It keeps Wazuh Agent, ClamAV, YARA, Auditd, system packages,
Wazuh repository settings, and existing security logs.
USAGE
}
while (($#)); do
  case "$1" in
    --remove-wazuh-agent) REMOVE_AGENT=true; shift ;;
    --remove-logs) REMOVE_LOGS=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || fail "Run as root, for example using sudo bash."

remove_file() {
  local path="$1"
  if [[ -f "$path" || -L "$path" ]]; then
    rm -f -- "$path"
    log "Removed $path"
  fi
}
remove_tree() {
  local path="$1"
  if [[ -d "$path" ]]; then
    rm -rf -- "$path"
    log "Removed $path"
  fi
}

# These names are reserved for this project.
remove_file /etc/cron.d/linux-security-daily-scan
remove_file /etc/cron.d/clamav-freshclam-update
remove_file /etc/logrotate.d/linux-security
remove_file /etc/audit/rules.d/50-linux-security.rules
remove_file /etc/audit/rules.d/60-linux-security-enhanced.rules
remove_file /etc/linux-security/security-scan.json
remove_file /etc/linux-security/wazuh-manager
remove_file /opt/linux-security/bin/daily-scan.sh
remove_file /opt/linux-security/bin/security_scan.py

if command -v augenrules >/dev/null 2>&1 && command -v auditctl >/dev/null 2>&1; then
  if augenrules --load; then
    log "Reloaded remaining Auditd rules."
  else
    log "WARNING: Auditd rules could not be reloaded. Existing immutable Auditd policy may require a planned reboot."
  fi
fi

if [[ "$REMOVE_AGENT" == true ]]; then
  if systemctl list-unit-files wazuh-agent.service --no-legend 2>/dev/null | grep -q wazuh-agent; then
    systemctl disable --now wazuh-agent || log "WARNING: Could not stop or disable wazuh-agent."
  fi
  if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W wazuh-agent >/dev/null 2>&1; then
    if apt-mark showhold 2>/dev/null | grep -Fxq wazuh-agent; then apt-mark unhold wazuh-agent >/dev/null; fi
    apt-get remove -y wazuh-agent
  elif command -v rpm >/dev/null 2>&1 && rpm -q wazuh-agent >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1; then dnf remove -y wazuh-agent; else yum remove -y wazuh-agent; fi
  else
    log "Wazuh Agent package not found; nothing to remove."
  fi
  log "Wazuh Agent removal requested. Remove the disconnected endpoint entry from the Wazuh Manager when appropriate."
else
  log "Wazuh Agent retained. Use --remove-wazuh-agent to uninstall it."
fi

if [[ "$REMOVE_LOGS" == true ]]; then
  remove_tree /var/log/linux-security
  remove_tree /var/log/linux-security-deployment
  remove_file /var/log/clamav/daily-scan.log
  remove_file /var/log/clamav/freshclam-update.log
  remove_file /var/log/yara/daily-scan.log
else
  log "Security logs retained under /var/log/linux-security."
fi

rmdir /etc/linux-security /opt/linux-security/bin /opt/linux-security 2>/dev/null || true
log "Linux project configuration removal completed."
log "ClamAV, FreshClam, YARA, Auditd and other OS dependencies were retained to avoid removing software that may be used elsewhere."
