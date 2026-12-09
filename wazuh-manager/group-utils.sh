#!/usr/bin/env bash
# Helpers for idempotent Wazuh agent-group setup.
set -Eeuo pipefail

wazuh_group_is_listed() {
  local list_output="$1"
  local group_name="$2"
  # Rows have "<group-name> (<agent-count>)"; do not treat "Groups (N):" as a group.
  awk -v group="$group_name" '$1 == group && $2 ~ /^\([0-9]+\)$/ { found=1 } END { exit !found }' <<< "$list_output"
}

wazuh_ensure_agent_group() {
  local agent_groups_bin="$1"
  local group_name="$2"
  local list_output create_output

  [[ -x "$agent_groups_bin" ]] || {
    printf 'ERROR: Wazuh agent_groups utility is not executable: %s\n' "$agent_groups_bin" >&2
    return 1
  }
  if ! list_output="$("$agent_groups_bin" -l 2>&1)"; then
    printf 'ERROR: Could not list Wazuh agent groups:\n%s\n' "$list_output" >&2
    return 1
  fi
  if wazuh_group_is_listed "$list_output" "$group_name"; then
    printf "Agent group '%s' already exists; leaving it unchanged.\n" "$group_name"
    return 0
  fi

  printf "Agent group '%s' does not exist; creating it.\n" "$group_name"
  if create_output="$("$agent_groups_bin" -a -g "$group_name" -q 2>&1)"; then
    [[ -z "$create_output" ]] || printf '%s\n' "$create_output"
  else
    # Accept a concurrent create only when a refreshed listing proves the desired state.
    if ! list_output="$("$agent_groups_bin" -l 2>&1)"; then
      printf 'ERROR: Group creation failed and groups could not be listed afterwards.\n%s\n' "$create_output" >&2
      printf '%s\n' "$list_output" >&2
      return 1
    fi
    if wazuh_group_is_listed "$list_output" "$group_name"; then
      printf "Agent group '%s' is present; ignoring the create response because the desired state is satisfied.\n" "$group_name"
      return 0
    fi
    printf "ERROR: Could not create agent group '%s'.\n%s\n" "$group_name" "$create_output" >&2
    return 1
  fi

  if ! list_output="$("$agent_groups_bin" -l 2>&1)"; then
    printf 'ERROR: Group creation returned success, but the group list could not be verified.\n%s\n' "$list_output" >&2
    return 1
  fi
  if ! wazuh_group_is_listed "$list_output" "$group_name"; then
    printf "ERROR: Agent group '%s' was not listed after creation.\n" "$group_name" >&2
    printf '%s\n' "$list_output" >&2
    return 1
  fi
  printf "Agent group '%s' created and verified.\n" "$group_name"
}

wazuh_agent_has_group() {
  local agent_groups_bin="$1"
  local agent_id="$2"
  local group_name="$3"
  local status_output

  if ! status_output="$("$agent_groups_bin" -s -i "$agent_id" 2>&1)"; then
    printf "ERROR: Could not query groups for Wazuh agent '%s'.\n%s\n" "$agent_id" "$status_output" >&2
    return 1
  fi
  awk -v wanted="$group_name" '
    /[Gg]roups?:/ {
      line = $0
      sub(/^.*[Gg]roups?:[[:space:]]*/, "", line)
      gsub(/[^A-Za-z0-9_., -]/, " ", line)
      count = split(line, parts, /[ ,]+/)
      for (i = 1; i <= count; i++) if (parts[i] == wanted) found = 1
    }
    END { exit !found }
  ' <<< "$status_output"
}

wazuh_assign_agent_to_group() {
  local agent_groups_bin="$1"
  local agent_id="$2"
  local group_name="$3"
  local output

  [[ "$agent_id" =~ ^[0-9]{3,}$ ]] || {
    printf "ERROR: Invalid Wazuh agent ID '%s'.\n" "$agent_id" >&2
    return 1
  }
  if wazuh_agent_has_group "$agent_groups_bin" "$agent_id" "$group_name"; then
    printf "Wazuh agent '%s' already belongs to group '%s'; no change needed.\n" "$agent_id" "$group_name"
    return 0
  fi
  if ! output="$("$agent_groups_bin" -a -i "$agent_id" -g "$group_name" -q 2>&1)"; then
    printf "ERROR: Could not assign Wazuh agent '%s' to group '%s'.\n%s\n" "$agent_id" "$group_name" "$output" >&2
    return 1
  fi
  if ! wazuh_agent_has_group "$agent_groups_bin" "$agent_id" "$group_name"; then
    printf "ERROR: Wazuh agent '%s' was not listed in group '%s' after assignment.\n" "$agent_id" "$group_name" >&2
    return 1
  fi
  printf "Wazuh agent '%s' assigned to group '%s'.\n" "$agent_id" "$group_name"
}
