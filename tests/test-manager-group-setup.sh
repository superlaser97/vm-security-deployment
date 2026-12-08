#!/usr/bin/env bash
# Regression tests for Wazuh agent-group setup and agent_groups -l output.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/wazuh-manager/group-utils.sh"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
STUB="$TEMP_DIR/agent_groups"
CALL_LOG="$TEMP_DIR/calls.log"
MARKER="$TEMP_DIR/group-exists"

cat > "$STUB" <<'STUB'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$CALL_LOG"

case "$1" in
  -l)
    if [[ -f "$MARKER" ]]; then
      cat <<'LIST'
Groups (2):
  default (1)
  linux-servers (0)
Unassigned agents: 0.
LIST
    elif [[ "${FIXTURE_MODE:-}" == "existing" ]]; then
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
    case "${FIXTURE_MODE:-}" in
      create)
        touch "$MARKER"
        echo "Group 'linux-servers' created."
        ;;
      race)
        touch "$MARKER"
        echo "Error 1711: The group already exists: linux-servers" >&2
        exit 1
        ;;
      fail)
        echo "simulated group creation failure" >&2
        exit 1
        ;;
      *)
        echo "Unexpected create request" >&2
        exit 2
        ;;
    esac
    ;;
  *)
    echo "Unexpected arguments: $*" >&2
    exit 2
    ;;
esac
STUB
chmod +x "$STUB"

export CALL_LOG MARKER

# Existing group: parse the real Wazuh output shape and do not attempt creation.
: > "$CALL_LOG"
FIXTURE_MODE=existing
export FIXTURE_MODE
wazuh_ensure_agent_group "$STUB" linux-servers
! grep -q '^-a ' "$CALL_LOG" || {
  echo "FAIL: attempted to create an existing group" >&2
  exit 1
}

# Missing group: create it, then verify it appears in the refreshed group list.
rm -f "$MARKER"
: > "$CALL_LOG"
FIXTURE_MODE=create
export FIXTURE_MODE
wazuh_ensure_agent_group "$STUB" linux-servers
[[ -f "$MARKER" ]] || {
  echo "FAIL: create fixture did not create the group marker" >&2
  exit 1
}

# Race: create reports error 1711, but a fresh list confirms the group exists.
rm -f "$MARKER"
: > "$CALL_LOG"
FIXTURE_MODE=race
export FIXTURE_MODE
wazuh_ensure_agent_group "$STUB" linux-servers

# Real failure: group creation fails and a fresh list still does not show it.
rm -f "$MARKER"
: > "$CALL_LOG"
FIXTURE_MODE=fail
export FIXTURE_MODE
if wazuh_ensure_agent_group "$STUB" linux-servers >/dev/null 2>&1; then
  echo "FAIL: expected a failure when group creation failed and group remained absent" >&2
  exit 1
fi

echo "PASS: existing, newly-created, concurrently-created, and failed Wazuh agent-group cases."
