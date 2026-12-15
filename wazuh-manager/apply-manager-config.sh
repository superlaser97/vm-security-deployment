#!/usr/bin/env bash
# Run on the Wazuh Manager as root. Applies only this project's managed rules and group agent.conf.
# Repeated runs are safe: unchanged files are not rewritten and the service is not restarted.
set -Eeuo pipefail
umask 027

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_HOME="${WAZUH_HOME:-/var/ossec}"
GROUP_NAME="${1:-linux-servers}"
AGENT_ID="${2:-}"
RULE_DIR="${MANAGER_HOME}/etc/rules"
RULE_SOURCE="${BASE_DIR}/linux_security_rules.xml"
AUTH_OVERRIDE_SOURCE="${BASE_DIR}/linux_security_authentication_overrides.xml"
AUDIT_PROFILE_SOURCE="${BASE_DIR}/profiles/auditd-enhanced.xml"
YARA_PROFILE_SOURCE="${BASE_DIR}/profiles/yara-enhanced.xml"
PROFILE_CONFIG="${BASE_DIR}/profiles.conf"
AGENT_SOURCE="${BASE_DIR}/agent.conf"
GROUP_DIR="${MANAGER_HOME}/etc/shared/${GROUP_NAME}"
AGENT_TARGET="${GROUP_DIR}/agent.conf"
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
BACKUP_DIR="${MANAGER_HOME}/etc/linux-security-backups/${STAMP}"
TMP_AGENT=""

log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
cleanup() { [[ -z "$TMP_AGENT" ]] || rm -f "$TMP_AGENT"; }
trap cleanup EXIT
source "$BASE_DIR/backup-retention.sh"

[[ $EUID -eq 0 ]] || fail "Run as root."
[[ -x "${MANAGER_HOME}/bin/verify-agent-conf" ]] || fail "Wazuh Manager tools not found."
[[ -x "${MANAGER_HOME}/bin/wazuh-analysisd" ]] || fail "wazuh-analysisd not found."
[[ -x "${MANAGER_HOME}/bin/agent_groups" ]] || fail "Wazuh agent_groups utility not found."
[[ -x "$BASE_DIR/test-rules.sh" ]] || fail "Manager rule test script is missing or not executable."
[[ -r "$RULE_SOURCE" && -r "$AUTH_OVERRIDE_SOURCE" && -r "$AGENT_SOURCE" && -r "$PROFILE_CONFIG" ]] || fail "Required Manager configuration files are missing."
[[ -r "$BASE_DIR/validate-rule-ids.py" ]] || fail "Rule ID validator is missing."
[[ -r "$BASE_DIR/group-utils.sh" ]] || fail "Wazuh agent-group helper is missing."
[[ "$GROUP_NAME" =~ ^[A-Za-z0-9_.-]{1,128}$ && "$GROUP_NAME" != "." && "$GROUP_NAME" != ".." ]] ||
  fail "Invalid Wazuh agent group name. Use 1-128 letters, numbers, dots, underscores or hyphens; '.' and '..' are not allowed."
if [[ -n "$AGENT_ID" ]]; then
  [[ "$AGENT_ID" =~ ^[0-9]{3,}$ ]] || fail "Invalid Wazuh agent ID '$AGENT_ID'."
fi
[[ "$#" -le 2 ]] || fail "Usage: $0 [GROUP_NAME] [EXISTING_AGENT_ID]"

# Wazuh formats group listings as "<group-name> (<agent-count>)".
# Use the shared helper to recognise this format and handle "already exists" safely.
source "$BASE_DIR/group-utils.sh"
wazuh_ensure_agent_group "${MANAGER_HOME}/bin/agent_groups" "$GROUP_NAME" || fail "Could not ensure Wazuh agent group '$GROUP_NAME'."

source "$PROFILE_CONFIG"
: "${ENABLE_AUDITD_ENHANCED_PROFILE:=true}"
: "${ENABLE_YARA_METADATA_PROFILE:=true}"
case "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" in true|false) ;; *) fail "ENABLE_AUDITD_ENHANCED_PROFILE must be true or false." ;; esac
case "${ENABLE_YARA_METADATA_PROFILE,,}" in true|false) ;; *) fail "ENABLE_YARA_METADATA_PROFILE must be true or false." ;; esac

MANAGED_RULES=(
  "linux_security_rules.xml"
  "linux_security_authentication_overrides.xml"
  "linux_security_auditd_enhanced.xml"
  "linux_security_yara_enhanced.xml"
)
RULE_SOURCES=("$RULE_SOURCE" "$AUTH_OVERRIDE_SOURCE")
[[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" != "true" ]] || RULE_SOURCES+=("$AUDIT_PROFILE_SOURCE")
[[ "${ENABLE_YARA_METADATA_PROFILE,,}" != "true" ]] || RULE_SOURCES+=("$YARA_PROFILE_SOURCE")
for source_file in "${RULE_SOURCES[@]}"; do
  [[ -r "$source_file" ]] || fail "Selected rule profile missing: $source_file"
done

install -d -o wazuh -g wazuh -m 0750 "$GROUP_DIR" "$RULE_DIR"
python3 "$BASE_DIR/validate-rule-ids.py" "$MANAGER_HOME" "${RULE_SOURCES[@]}" || fail "Incoming Wazuh rules failed validation."
"${MANAGER_HOME}/bin/verify-agent-conf" -f "$AGENT_SOURCE" || fail "Centralized agent.conf validation failed."

file_matches() {
  local source_file="$1" target_file="$2" expected_owner="$3" expected_group="$4" expected_mode="$5"
  [[ -f "$target_file" ]] || return 1
  cmp -s "$source_file" "$target_file" || return 1
  [[ "$(stat -c '%U:%G:%a' "$target_file")" == "${expected_owner}:${expected_group}:${expected_mode#0}" ]]
}

declare -A DESIRED_RULE_FILES=()
DESIRED_RULE_FILES["$RULE_DIR/linux_security_rules.xml"]="$RULE_SOURCE"
DESIRED_RULE_FILES["$RULE_DIR/linux_security_authentication_overrides.xml"]="$AUTH_OVERRIDE_SOURCE"
if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == "true" ]]; then
  DESIRED_RULE_FILES["$RULE_DIR/linux_security_auditd_enhanced.xml"]="$AUDIT_PROFILE_SOURCE"
fi
if [[ "${ENABLE_YARA_METADATA_PROFILE,,}" == "true" ]]; then
  DESIRED_RULE_FILES["$RULE_DIR/linux_security_yara_enhanced.xml"]="$YARA_PROFILE_SOURCE"
fi

CHANGES_REQUIRED=false
for file in "${MANAGED_RULES[@]}"; do
  target_path="$RULE_DIR/$file"
  if [[ -n "${DESIRED_RULE_FILES[$target_path]:-}" ]]; then
    if ! file_matches "${DESIRED_RULE_FILES[$target_path]}" "$target_path" wazuh wazuh 0640; then
      CHANGES_REQUIRED=true
    fi
  elif [[ -e "$target_path" ]]; then
    CHANGES_REQUIRED=true
  fi
done
if ! file_matches "$AGENT_SOURCE" "$AGENT_TARGET" wazuh wazuh 0640; then
  CHANGES_REQUIRED=true
fi

if [[ "$CHANGES_REQUIRED" == false ]]; then
  "${MANAGER_HOME}/bin/wazuh-analysisd" -t || fail "Existing Wazuh analysis configuration test failed."
  if systemctl is-active --quiet wazuh-manager; then
    log "Managed rules and agent.conf already match the repository; no backup or Manager restart needed."
  else
    log "Managed files are current but Wazuh Manager is inactive; starting the service."
    systemctl start wazuh-manager
    systemctl is-active --quiet wazuh-manager || fail "Wazuh Manager did not become active."
  fi
  "$BASE_DIR/test-rules.sh" || fail "Manager rule assertions failed; inspect the test output before using these rules."
  if [[ -n "$AGENT_ID" ]]; then
    wazuh_assign_agent_to_group "${MANAGER_HOME}/bin/agent_groups" "$AGENT_ID" "$GROUP_NAME" ||
      fail "Manager configuration is valid, but Agent '$AGENT_ID' could not be assigned to group '$GROUP_NAME'."
  fi
  log "Manager profiles and rule assertions passed; no configuration changes were needed."
  prune_manager_backups "$MANAGER_HOME" 10
  exit 0
fi

install -d -o root -g wazuh -m 0750 "$BACKUP_DIR"
for file in "${MANAGED_RULES[@]}"; do
  [[ ! -f "$RULE_DIR/$file" ]] || cp -a "$RULE_DIR/$file" "$BACKUP_DIR/$file"
done
[[ ! -f "$AGENT_TARGET" ]] || cp -a "$AGENT_TARGET" "$BACKUP_DIR/agent.conf"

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

for target_path in "${!DESIRED_RULE_FILES[@]}"; do
  source_file="${DESIRED_RULE_FILES[$target_path]}"
  if ! file_matches "$source_file" "$target_path" wazuh wazuh 0640; then
    install -o wazuh -g wazuh -m 0640 "$source_file" "$target_path"
  fi
done
if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" != "true" ]]; then
  rm -f "$RULE_DIR/linux_security_auditd_enhanced.xml"
fi
if [[ "${ENABLE_YARA_METADATA_PROFILE,,}" != "true" ]]; then
  rm -f "$RULE_DIR/linux_security_yara_enhanced.xml"
fi

if ! file_matches "$AGENT_SOURCE" "$AGENT_TARGET" wazuh wazuh 0640; then
  TMP_AGENT="$(mktemp "$GROUP_DIR/.agent.conf.tmp.XXXXXX")"
  install -o wazuh -g wazuh -m 0640 "$AGENT_SOURCE" "$TMP_AGENT"
  if ! "${MANAGER_HOME}/bin/verify-agent-conf" -f "$TMP_AGENT"; then
    restore_managed_files
    fail "Centralized agent.conf validation failed; managed files restored."
  fi
  mv -f "$TMP_AGENT" "$AGENT_TARGET"
  TMP_AGENT=""
fi

if ! "${MANAGER_HOME}/bin/wazuh-analysisd" -t; then
  restore_managed_files
  fail "Wazuh analysis configuration test failed; managed files restored from backup."
fi

MANAGER_WAS_ACTIVE=false
if systemctl is-active --quiet wazuh-manager; then
  MANAGER_WAS_ACTIVE=true
else
  log "Wazuh Manager is inactive; starting it to execute the rule assertions."
  if ! systemctl start wazuh-manager || ! systemctl is-active --quiet wazuh-manager; then
    restore_managed_files
    fail "Wazuh Manager could not start with the candidate configuration; managed files restored."
  fi
fi

if ! "$BASE_DIR/test-rules.sh"; then
  log "ERROR: Manager rule assertions failed; restoring the previous managed configuration."
  restore_managed_files
  if [[ "$MANAGER_WAS_ACTIVE" == true ]]; then
    systemctl restart wazuh-manager || true
  else
    systemctl stop wazuh-manager || true
  fi
  fail "Manager rule assertions failed. Previous managed configuration was restored."
fi

if [[ "$MANAGER_WAS_ACTIVE" == true ]]; then
  log "Managed configuration and rule assertions passed; restarting Wazuh Manager."
  if ! systemctl restart wazuh-manager || ! systemctl is-active --quiet wazuh-manager; then
    log "ERROR: Wazuh Manager did not become active; restoring the previous managed configuration."
    restore_managed_files
    systemctl restart wazuh-manager || true
    fail "Manager restart failed. Previous managed configuration was restored; inspect ${MANAGER_HOME}/logs/ossec.log."
  fi
else
  log "Wazuh Manager is running with the validated candidate configuration; an additional restart is unnecessary."
fi

if [[ -n "$AGENT_ID" ]]; then
  wazuh_assign_agent_to_group "${MANAGER_HOME}/bin/agent_groups" "$AGENT_ID" "$GROUP_NAME" ||
    fail "Manager configuration was applied, but Agent '$AGENT_ID' could not be assigned to group '$GROUP_NAME'."
fi

log "Manager profiles, shared agent.conf, and rule assertions applied successfully."
log "Backup of previous managed files: $BACKUP_DIR"
prune_manager_backups "$MANAGER_HOME" 10
