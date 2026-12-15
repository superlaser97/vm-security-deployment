#!/usr/bin/env bash
# Prune only timestamped backup directories created by this project.
# Keep the newest N directories; unknown names and files are never touched.
prune_manager_backups() {
  local manager_home="${1:-/var/ossec}" keep="${2:-10}"
  local backup_root="${manager_home}/etc/linux-security-backups"
  local name index
  [[ "$keep" =~ ^[1-9][0-9]*$ ]] || {
    log "WARNING: invalid Manager backup retention count '$keep'; pruning skipped."
    return 0
  }
  [[ -d "$backup_root" && ! -L "$backup_root" ]] || return 0

  local -a backups=()
  mapfile -t backups < <(
    find "$backup_root" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
      grep -E '^[0-9]{8}-[0-9]{6}-[0-9]+$' |
      sort -r
  )
  if (( ${#backups[@]} <= keep )); then
    log "Manager configuration backups: ${#backups[@]} found; retention limit is $keep."
    return 0
  fi

  for ((index=keep; index<${#backups[@]}; index++)); do
    name="${backups[index]}"
    [[ "$name" =~ ^[0-9]{8}-[0-9]{6}-[0-9]+$ ]] || continue
    if rm -rf -- "$backup_root/$name"; then
      log "Pruned expired Manager configuration backup: $name"
    else
      log "WARNING: could not prune Manager configuration backup: $name"
    fi
  done
}
