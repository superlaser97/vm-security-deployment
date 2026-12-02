#!/usr/bin/env bash
# Run on the Wazuh Manager as root. Applies only this project's managed rules and group agent.conf.
set -Eeuo pipefail
umask 027

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_HOME="${WAZUH_HOME:-/var/ossec}"
GROUP_NAME="${1:-linux-servers}"
RULE_DIR="${MANAGER_HOME}/etc/rules"
RULE_SOURCE="${BASE_DIR}/linux_security_rules.xml"
AUDIT_PROFILE_SOURCE="${BASE_DIR}/profiles/auditd-enhanced.xml"
YARA_PROFILE_SOURCE="${BASE_DIR}/profiles/yara-enhanced.xml"
PROFILE_CONFIG="${BASE_DIR}/profiles.conf"
AGENT_SOURCE="${BASE_DIR}/agent.conf"
GROUP_DIR="${MANAGER_HOME}/etc/shared/${GROUP_NAME}"
AGENT_TARGET="${GROUP_DIR}/agent.conf"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${MANAGER_HOME}/etc/linux-security-backups/${STAMP}"

log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "Run as root."
[[ -x "${MANAGER_HOME}/bin/verify-agent-conf" ]] || fail "Wazuh Manager tools not found."
[[ -x "${MANAGER_HOME}/bin/wazuh-analysisd" ]] || fail "wazuh-analysisd not found."
[[ -r "$RULE_SOURCE" && -r "$AGENT_SOURCE" && -r "$PROFILE_CONFIG" ]] || fail "Required Manager configuration files are missing."
[[ -r "$BASE_DIR/validate-rule-ids.py" ]] || fail "Rule ID validator is missing."
[[ "$GROUP_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || fail "Invalid agent group name."

# shellcheck disable=SC1090
source "$PROFILE_CONFIG"
: "${ENABLE_AUDITD_ENHANCED_PROFILE:=true}"
: "${ENABLE_YARA_METADATA_PROFILE:=true}"
case "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" in true|false) ;; *) fail "ENABLE_AUDITD_ENHANCED_PROFILE must be true or false." ;; esac
case "${ENABLE_YARA_METADATA_PROFILE,,}" in true|false) ;; *) fail "ENABLE_YARA_METADATA_PROFILE must be true or false." ;; esac

MANAGED_RULES=(
  "linux_security_rules.xml"
  "linux_security_auditd_enhanced.xml"
  "linux_security_yara_enhanced.xml"
)
RULE_SOURCES=("$RULE_SOURCE")
[[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" != "true" ]] || RULE_SOURCES+=("$AUDIT_PROFILE_SOURCE")
[[ "${ENABLE_YARA_METADATA_PROFILE,,}" != "true" ]] || RULE_SOURCES+=("$YARA_PROFILE_SOURCE")
for source_file in "${RULE_SOURCES[@]}"; do
  [[ -r "$source_file" ]] || fail "Selected rule profile missing: $source_file"
done

install -d -o wazuh -g wazuh -m 0750 "$GROUP_DIR" "$RULE_DIR" "$(dirname -- "$BACKUP_DIR")"
python3 "$BASE_DIR/validate-rule-ids.py" "$MANAGER_HOME" "${RULE_SOURCES[@]}" || fail "Incoming Wazuh rules failed validation."

# Back up all managed files before changing anything.
install -d -o root -g wazuh -m 0750 "$BACKUP_DIR"
for file in "${MANAGED_RULES[@]}"; do
  [[ ! -f "$RULE_DIR/$file" ]] || cp -a "$RULE_DIR/$file" "$BACKUP_DIR/$file"
done
[[ ! -f "$AGENT_TARGET" ]] || cp -a "$AGENT_TARGET" "$BACKUP_DIR/agent.conf"

TMP_AGENT="${GROUP_DIR}/.agent.conf.tmp.${STAMP}"
install -o wazuh -g wazuh -m 0660 "$AGENT_SOURCE" "$TMP_AGENT"
if ! "${MANAGER_HOME}/bin/verify-agent-conf" -f "$TMP_AGENT"; then
  rm -f "$TMP_AGENT"
  fail "Centralized agent.conf validation failed; no active configuration changed."
fi

restore_managed_files() {
  local file
  for file in "${MANAGED_RULES[@]}"; do
    if [[ -f "$BACKUP_DIR/$file" ]]; then
      cp -a "$BACKUP_DIR/$file" "$RULE_DIR/$file"
    else
      rm -f "$RULE_DIR/$file"
    fi
  done
  if [[ -f "$BACKUP_DIR/agent.conf" ]]; then
    cp -a "$BACKUP_DIR/agent.conf" "$AGENT_TARGET"
  else
    rm -f "$AGENT_TARGET"
  fi
  chown wazuh:wazuh "$RULE_DIR" "$GROUP_DIR" 2>/dev/null || true
}

# Install base rules, then enable or remove the two optional rule profiles.
install -o wazuh -g wazuh -m 0640 "$RULE_SOURCE" "$RULE_DIR/linux_security_rules.xml"
if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == "true" ]]; then
  install -o wazuh -g wazuh -m 0640 "$AUDIT_PROFILE_SOURCE" "$RULE_DIR/linux_security_auditd_enhanced.xml"
else
  rm -f "$RULE_DIR/linux_security_auditd_enhanced.xml"
fi
if [[ "${ENABLE_YARA_METADATA_PROFILE,,}" == "true" ]]; then
  install -o wazuh -g wazuh -m 0640 "$YARA_PROFILE_SOURCE" "$RULE_DIR/linux_security_yara_enhanced.xml"
else
  rm -f "$RULE_DIR/linux_security_yara_enhanced.xml"
fi

if ! "${MANAGER_HOME}/bin/wazuh-analysisd" -t; then
  restore_managed_files
  rm -f "$TMP_AGENT"
  fail "Wazuh analysis configuration test failed; managed files restored from backup."
fi

mv -f "$TMP_AGENT" "$AGENT_TARGET"
chown wazuh:wazuh "$RULE_DIR/linux_security_rules.xml" "$AGENT_TARGET"
chmod 0640 "$RULE_DIR/linux_security_rules.xml" "$AGENT_TARGET"
[[ ! -f "$RULE_DIR/linux_security_auditd_enhanced.xml" ]] || chown wazuh:wazuh "$RULE_DIR/linux_security_auditd_enhanced.xml"
[[ ! -f "$RULE_DIR/linux_security_yara_enhanced.xml" ]] || chown wazuh:wazuh "$RULE_DIR/linux_security_yara_enhanced.xml"

log "Profiles selected: Auditd enhanced=${ENABLE_AUDITD_ENHANCED_PROFILE}; YARA metadata=${ENABLE_YARA_METADATA_PROFILE}."
log "Restarting Wazuh Manager."
if ! systemctl restart wazuh-manager || ! systemctl is-active --quiet wazuh-manager; then
  log "ERROR: Wazuh Manager did not become active; restoring the previous managed configuration."
  restore_managed_files
  systemctl restart wazuh-manager || true
  fail "Manager restart failed. Previous managed configuration was restored; inspect /var/ossec/logs/ossec.log."
fi

log "Manager profiles and centralized agent.conf applied successfully."
log "Backup of previous managed files: $BACKUP_DIR"
