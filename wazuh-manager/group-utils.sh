#!/usr/bin/env bash
# Helpers for idempotent Wazuh agent-group setup.
set -Eeuo pipefail

wazuh_group_is_listed() {
  local list_output="$1"
  local group_name="$2"

  # agent_groups -l formats entries as "<group> (<agent-count>)".
  # Match the first column rather than the entire line so zero/nonzero
  # membership counts do not affect group detection.
  awk -v group="$group_name" '$1 == group { found=1 } END { exit !found }' <<< "$list_output"
}

wazuh_ensure_agent_group() {
  local agent_groups_bin="$1"
  local group_name="$2"
  local list_output
  local create_output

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
    # A concurrent setup process may have created the group after our first
    # list. Treat that as success only when a fresh list confirms the group.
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
