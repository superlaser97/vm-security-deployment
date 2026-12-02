#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_HOME="${WAZUH_HOME:-/var/ossec}"
GROUP_NAME="${1:-linux-servers}"
RULE_SOURCE="${BASE_DIR}/linux_security_rules.xml"
AGENT_SOURCE="${BASE_DIR}/agent.conf"
RULE_TARGET="${MANAGER_HOME}/etc/rules/linux_security_rules.xml"
GROUP_DIR="${MANAGER_HOME}/etc/shared/${GROUP_NAME}"
AGENT_TARGET="${GROUP_DIR}/agent.conf"
STAMP="$(date +%Y%m%d-%H%M%S)"
log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "Run as root."
[[ -x "${MANAGER_HOME}/bin/verify-agent-conf" ]] || fail "Wazuh Manager tools not found."
[[ -x "${MANAGER_HOME}/bin/wazuh-analysisd" ]] || fail "wazuh-analysisd not found."
[[ -r "$RULE_SOURCE" && -r "$AGENT_SOURCE" ]] || fail "Manager source files missing."
[[ "$GROUP_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || fail "Invalid agent group name."
install -d -o wazuh -g wazuh -m 0750 "$GROUP_DIR" "${MANAGER_HOME}/etc/rules"
[[ ! -e "$RULE_TARGET" ]] || cp -a "$RULE_TARGET" "${RULE_TARGET}.bak.${STAMP}"
[[ ! -e "$AGENT_TARGET" ]] || cp -a "$AGENT_TARGET" "${AGENT_TARGET}.bak.${STAMP}"
TMP_AGENT="${GROUP_DIR}/.agent.conf.tmp"
TMP_RULE="${RULE_TARGET}.tmp"
install -o wazuh -g wazuh -m 0660 "$AGENT_SOURCE" "$TMP_AGENT"
"${MANAGER_HOME}/bin/verify-agent-conf" -f "$TMP_AGENT" || fail "agent.conf validation failed."
install -o wazuh -g wazuh -m 0640 "$RULE_SOURCE" "$TMP_RULE"
mv -f "$TMP_RULE" "$RULE_TARGET"
if ! "${MANAGER_HOME}/bin/wazuh-analysisd" -t; then
  rm -f "$RULE_TARGET"
  [[ ! -e "${RULE_TARGET}.bak.${STAMP}" ]] || cp -a "${RULE_TARGET}.bak.${STAMP}" "$RULE_TARGET"
  rm -f "$TMP_AGENT"
  fail "Wazuh analysis test failed; rules rolled back."
fi
mv -f "$TMP_AGENT" "$AGENT_TARGET"
chown wazuh:wazuh "$RULE_TARGET" "$AGENT_TARGET"
chmod 0640 "$RULE_TARGET"
chmod 0660 "$AGENT_TARGET"
log "Configuration installed for group '$GROUP_NAME'; restarting Wazuh Manager."
systemctl restart wazuh-manager
systemctl is-active --quiet wazuh-manager || fail "Manager did not become active."
