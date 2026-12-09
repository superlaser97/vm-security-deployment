#!/usr/bin/env bash
# Regression tests for Wazuh agent-group setup and existing-agent assignment.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/wazuh-manager/group-utils.sh"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
STUB="$TEMP_DIR/agent_groups"
CALL_LOG="$TEMP_DIR/calls.log"
MARKER="$TEMP_DIR/group-exists"
AGENT_GROUP_MARKER="$TEMP_DIR/agent-group-exists"
FIXTURE_MODE=existing
AGENT_ASSIGN_MODE=success

cat > "$STUB" <<'STUB'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$CALL_LOG"
if [[ "$1" == "-s" && "$2" == "-i" ]]; then
  if [[ -f "$AGENT_GROUP_MARKER" ]]; then
    echo "The agent 'test-agent' with ID '$3' has the group: '[u'default', u'linux-servers']'"
  else
    echo "The agent 'test-agent' with ID '$3' has the group: '[u'default']'"
  fi
  exit 0
fi
if [[ "$1" == "-a" && "$2" == "-i" ]]; then
  [[ "$AGENT_ASSIGN_MODE" == "success" ]] || {
    echo "simulated agent assignment failure" >&2
    exit 1
  }
  touch "$AGENT_GROUP_MARKER"
  echo "Group 'linux-servers' added to agent '$3'."
  exit 0
fi
case "$1" in
  -l)
    if [[ -f "$MARKER" ]]; then
      cat <<'LIST'
Groups (2):
  default (1)
  linux-servers (0)
Unassigned agents: 0.
LIST
    elif [[ "$FIXTURE_MODE" == "existing" ]]; then
      cat <<'LIST'
Groups (2):
  default (1)
  linux-servers (2)
Unassigned agents: 0.
LIST
    else
      cat <<'LIST'
Groups (1):
  default (1)
Unassigned agents: 0.
LIST
    fi
    ;;
  -a)
    case "$FIXTURE_MODE" in
      create) touch "$MARKER"; echo "Group 'linux-servers' created." ;;
      race) touch "$MARKER"; echo "Error 1711: The group already exists: linux-servers" >&2; exit 1 ;;
      fail) echo "simulated group creation failure" >&2; exit 1 ;;
      *) echo "Unexpected create request" >&2; exit 2 ;;
    esac
    ;;
  *) echo "Unexpected arguments: $*" >&2; exit 2 ;;
esac
STUB
chmod +x "$STUB"
export CALL_LOG MARKER AGENT_GROUP_MARKER FIXTURE_MODE AGENT_ASSIGN_MODE

: > "$CALL_LOG"
wazuh_ensure_agent_group "$STUB" linux-servers
! grep -q '^-a ' "$CALL_LOG" || {
  echo "FAIL: attempted to create an existing group" >&2
  exit 1
}
rm -f "$MARKER"; : > "$CALL_LOG"
FIXTURE_MODE=create
export FIXTURE_MODE
wazuh_ensure_agent_group "$STUB" linux-servers
[[ -f "$MARKER" ]] || { echo "FAIL: group create fixture did not set marker" >&2; exit 1; }
rm -f "$MARKER"; : > "$CALL_LOG"
FIXTURE_MODE=race
export FIXTURE_MODE
wazuh_ensure_agent_group "$STUB" linux-servers
rm -f "$MARKER"; : > "$CALL_LOG"
FIXTURE_MODE=fail
export FIXTURE_MODE
if wazuh_ensure_agent_group "$STUB" linux-servers >/dev/null 2>&1; then
  echo "FAIL: expected group creation failure" >&2
  exit 1
fi

rm -f "$AGENT_GROUP_MARKER"
AGENT_ASSIGN_MODE=success
export AGENT_ASSIGN_MODE
wazuh_assign_agent_to_group "$STUB" 001 linux-servers
wazuh_assign_agent_to_group "$STUB" 001 linux-servers
if wazuh_assign_agent_to_group "$STUB" invalid linux-servers >/dev/null 2>&1; then
  echo "FAIL: invalid Agent ID was accepted" >&2
  exit 1
fi
rm -f "$AGENT_GROUP_MARKER"
AGENT_ASSIGN_MODE=fail
export AGENT_ASSIGN_MODE
if wazuh_assign_agent_to_group "$STUB" 001 linux-servers >/dev/null 2>&1; then
  echo "FAIL: failed Agent assignment was accepted" >&2
  exit 1
fi

echo "PASS: group creation, race handling and idempotent Agent assignment."
