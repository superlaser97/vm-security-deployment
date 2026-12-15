#!/usr/bin/env bash
# Remove components and configuration installed by VM Security Deployment.
set -Eeuo pipefail
umask 027

ASSUME_YES=false
KEEP_STATE_DIR=false
STATE_DIR="/var/lib/linux-security-deployment"
PACKAGE_STATE="$STATE_DIR/installed-packages"

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
usage() {
  cat <<'USAGE'
Usage:
  curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/uninstall.sh -o uninstall.sh
  sudo bash uninstall.sh

Options:
  -y, --yes  Skip the confirmation prompt.
  -h, --help Show this help.

The uninstaller removes project files, schedules, Auditd rules, logs, and
packages recorded as newly installed by this project. Packages already present
before deployment are retained. Wazuh Manager-side records and groups are not changed.
USAGE
}
while (($#)); do
  case "$1" in
    -y|--yes) ASSUME_YES=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
done
[[ $EUID -eq 0 ]] || fail "Run as root, for example using sudo bash."

cat <<'SUMMARY'
This removes VM Security Deployment endpoint files, schedules, Auditd rules,
security/deployment logs, and packages recorded as installed by this project.
Wazuh Agent is removed only if it was originally installed by this installer.
Packages that pre-dated the project installation are retained.
SUMMARY
if [[ -s "$PACKAGE_STATE" ]]; then
  printf 'Recorded packages to remove: '
  tr '\n' ' ' < "$PACKAGE_STATE"
  printf '\n'
else
  printf '%s\n' 'No package ownership records found; no OS packages will be removed.'
fi
printf '%s' 'Continue? [y/N] '
if [[ "$ASSUME_YES" != true ]]; then
  [[ -r /dev/tty ]] || { log "No interactive terminal. Re-run with --yes to confirm."; exit 1; }
  IFS= read -r answer < /dev/tty || answer=""
  [[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]] || { log "Cancelled. No changes made."; exit 0; }
fi

restart_auditd_service() {
  local os_id="" os_like=""
  if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    os_id="${ID:-}"
    os_like="${ID_LIKE:-}"
  fi

  case " ${os_id} ${os_like} " in
    *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*)
      service auditd restart
      ;;
    *)
      systemctl restart auditd
      ;;
  esac
}

remove_file() {
  local path="$1"
  if [[ -f "$path" || -L "$path" ]]; then rm -f -- "$path"; log "Removed $path"; fi
}
remove_tree() {
  local path="$1"
  if [[ -d "$path" ]]; then rm -rf -- "$path"; log "Removed $path"; fi
}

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
  if augenrules --load; then log "Reloaded remaining Auditd rules."; else log "WARNING: Remaining Auditd rules could not be reloaded; a planned reboot may be required."; fi
fi

if [[ -s "$PACKAGE_STATE" ]]; then
  # Stop the project-installed Agent cleanly before removing its package.
  if grep -Fxq wazuh-agent "$PACKAGE_STATE"; then
    systemctl disable --now wazuh-agent 2>/dev/null || true
    command -v apt-mark >/dev/null 2>&1 && apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
  fi
  # The state file is generated from validated package-manager package names.
  if command -v apt-get >/dev/null 2>&1; then
    xargs -r apt-get remove -y < "$PACKAGE_STATE"
  elif command -v dnf >/dev/null 2>&1; then
    xargs -r dnf remove -y < "$PACKAGE_STATE"
  elif command -v yum >/dev/null 2>&1; then
    xargs -r yum remove -y < "$PACKAGE_STATE"
  else
    log "WARNING: Unsupported package manager; recorded packages were not removed."
  fi
fi

remove_tree /var/log/linux-security
remove_tree /var/log/linux-security-deployment
remove_file /var/log/clamav/daily-scan.log
remove_file /var/log/clamav/freshclam-update.log
remove_file /var/log/yara/daily-scan.log
remove_tree /opt/linux-security
remove_tree /etc/linux-security

if [[ -f "$STATE_DIR/auditd.conf.original" ]]; then
  local_auditd_conf="/etc/audit/auditd.conf"
  original_auditd_conf="$STATE_DIR/auditd.conf.original"
  if cp -a "$original_auditd_conf" "$local_auditd_conf"; then
    if ! cmp -s "$original_auditd_conf" "$local_auditd_conf"; then
      KEEP_STATE_DIR=true
      log "WARNING: Restored Auditd config did not match its backup; backup retained at $original_auditd_conf."
    elif systemctl is-active --quiet auditd; then
      if restart_auditd_service; then
        if systemctl is-active --quiet auditd && cmp -s "$original_auditd_conf" "$local_auditd_conf"; then
          log "Restored the original Auditd configuration and verified the service restart."
        else
          KEEP_STATE_DIR=true
          log "WARNING: Auditd did not remain active with the restored configuration; backup retained at $original_auditd_conf."
        fi
      else
        KEEP_STATE_DIR=true
        log "WARNING: Original Auditd config was restored but the service restart failed; backup retained at $original_auditd_conf."
      fi
    else
      log "Restored and verified the original Auditd configuration; Auditd was not active."
    fi
  else
    KEEP_STATE_DIR=true
    log "WARNING: Could not restore the original Auditd configuration; backup retained at $original_auditd_conf."
  fi
fi

if [[ "$KEEP_STATE_DIR" == true ]]; then
  log "Retaining $STATE_DIR because the Auditd backup may be needed for recovery."
else
  remove_tree "$STATE_DIR"
fi
rmdir /etc/linux-security /opt/linux-security/bin /opt/linux-security 2>/dev/null || true
log "Linux endpoint uninstall completed. Manager-side endpoint records and groups were not changed."
