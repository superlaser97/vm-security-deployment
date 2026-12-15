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

configure_auditd_retention() {
  local auditd_conf="/etc/audit/auditd.conf"
  local state_dir="/var/lib/linux-security-deployment"
  local original_conf="$state_dir/auditd.conf.original"
  [[ -f "$auditd_conf" && ! -L "$auditd_conf" ]] || die "Auditd configuration is missing or is not a regular file: $auditd_conf"
  install -d -m 0750 "$state_dir"
  if [[ ! -e "$original_conf" ]]; then
    cp -a "$auditd_conf" "$original_conf"
    chmod 0600 "$original_conf"
  fi

  local retention_result
  retention_result="$(python3 - "$auditd_conf" <<'PY'
import os, re, stat, sys, tempfile
from pathlib import Path

path = Path(sys.argv[1])
settings = {
    "max_log_file": "50",
    "num_logs": "10",
    "max_log_file_action": "ROTATE",
}
original = path.stat()
lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
seen = set()
output = []
changed = False
for line in lines:
    match = re.match(r"^\s*(max_log_file|num_logs|max_log_file_action)\s*=", line)
    if not match:
        output.append(line)
        continue
    key = match.group(1)
    if key in seen:
        changed = True
        continue
    seen.add(key)
    replacement = f"{key} = {settings[key]}\n"
    output.append(replacement)
    if line.rstrip("\r\n") != replacement.rstrip("\n"):
        changed = True
for key, value in settings.items():
    if key not in seen:
        output.append(f"{key} = {value}\n")
        changed = True
if changed:
    fd, temporary = tempfile.mkstemp(prefix=".auditd.conf.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.writelines(output)
        os.chmod(temporary, stat.S_IMODE(original.st_mode))
        os.chown(temporary, original.st_uid, original.st_gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
print("changed" if changed else "unchanged")
PY
)"
  if [[ "$retention_result" == "changed" ]]; then
    log "Applied bounded Auditd retention (50 MiB per file, 10 rotated files); restarting Auditd to load auditd.conf."
    restart_auditd_service || die "Auditd could not restart after applying its retention settings."
    systemctl is-active --quiet auditd || die "Auditd is not active after its retention configuration was applied."
  else
    log "Auditd retention settings are already current; restart skipped."
  fi
}

configure_auditd() {
  log "Ensuring baseline and selected enhanced Auditd rules are configured"
  configure_auditd_retention
  install -d -m 0750 /etc/audit/rules.d
  local rules_changed=false active_rules expected_key

  write_file_if_changed /etc/audit/rules.d/50-linux-security.rules 0640 <<'RULES'
# Baseline identity, privilege, SSH and cron configuration monitoring.
-w /etc/passwd -p wa -k linux_security_identity
-w /etc/group -p wa -k linux_security_identity
-w /etc/shadow -p wa -k linux_security_identity
-w /etc/gshadow -p wa -k linux_security_identity
-w /etc/sudoers -p wa -k linux_security_privilege
-w /etc/sudoers.d/ -p wa -k linux_security_privilege
-w /etc/ssh/sshd_config -p wa -k linux_security_ssh
-w /etc/ssh/sshd_config.d/ -p wa -k linux_security_ssh
-w /etc/crontab -p wa -k linux_security_cron
-w /etc/cron.d/ -p wa -k linux_security_cron
-w /etc/cron.daily/ -p wa -k linux_security_cron
RULES
  [[ "$WRITE_CHANGED" != true ]] || rules_changed=true

  local enhanced_file="/etc/audit/rules.d/60-linux-security-enhanced.rules"
  if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == "true" ]]; then
    log "Ensuring optional enhanced Auditd detection profile"
    local enhanced_tmp
    enhanced_tmp="$(mktemp /etc/audit/rules.d/.60-linux-security-enhanced.XXXXXX)"
    : > "$enhanced_tmp"
    declare -A seen_watches=()

    add_watch() {
      local target="$1" permissions="$2" key="$3" identity
      [[ -e "$target" ]] || return 0
      [[ "$target" != *[[:space:]]* ]] || {
        log "WARNING: skipping Auditd watch path containing whitespace: $target"
        return 0
      }
      identity="${target}|${permissions}|${key}"
      [[ -n "${seen_watches[$identity]:-}" ]] && return 0
      seen_watches["$identity"]=1
      printf -- '-w %s -p %s -k %s\n' "$target" "$permissions" "$key" >> "$enhanced_tmp"
    }

    add_exec_watch() {
      local command_name="$1" key="$2" executable
      executable="$(command -v "$command_name" 2>/dev/null || true)"
      [[ -n "$executable" && -e "$executable" ]] || return 0
      executable="$(readlink -f -- "$executable" 2>/dev/null || printf '%s' "$executable")"
      add_watch "$executable" "x" "$key"
    }

    for target in /etc/profile /etc/profile.d /etc/bash.bashrc /etc/shells; do
      add_watch "$target" "wa" "linux_security_persistence_bash"
    done
    for target in /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d; do
      add_watch "$target" "wa" "linux_security_dynamic_loader"
    done
    for target in /root/.ssh /home/*/.ssh; do
      [[ -d "$target" ]] && add_watch "$target" "wa" "linux_security_ssh_keys"
    done

    add_watch /etc/systemd/system "wa" "linux_security_systemd"
    add_watch /etc/audit "wa" "linux_security_audit_config"
    add_watch /etc/audisp "wa" "linux_security_audit_config"
    add_watch /etc/ufw "wa" "linux_security_firewall_config"
    add_watch /etc/firewalld "wa" "linux_security_firewall_config"
    add_watch /etc/nftables.conf "wa" "linux_security_firewall_config"
    add_watch /etc/modprobe.d "wa" "linux_security_kernel_config"
    add_watch /etc/modules "wa" "linux_security_kernel_config"
    add_watch /etc/modules-load.d "wa" "linux_security_kernel_config"
    add_watch /etc/sysctl.conf "wa" "linux_security_kernel_config"
    add_watch /etc/sysctl.d "wa" "linux_security_kernel_config"

    add_exec_watch chattr "linux_security_immutable_tool"
    add_exec_watch debugfs "linux_security_rawdisk_tool"
    add_exec_watch getcap "linux_security_capability_tool"
    for command_name in iptables ip6tables nft firewall-cmd; do
      add_exec_watch "$command_name" "linux_security_firewall_tool"
    done
    for command_name in insmod modprobe rmmod; do
      add_exec_watch "$command_name" "linux_security_module_tool"
    done
    add_exec_watch setenforce "linux_security_mac_policy_tool"

    chmod 0640 "$enhanced_tmp"
    install_file_if_changed "$enhanced_tmp" "$enhanced_file" 0640
    [[ "$WRITE_CHANGED" != true ]] || rules_changed=true
    rm -f "$enhanced_tmp"
  else
    if [[ -e "$enhanced_file" ]]; then
      rm -f "$enhanced_file"
      rules_changed=true
    fi
    log "Enhanced Auditd profile disabled"
  fi

  local -a managed_rule_files=(/etc/audit/rules.d/50-linux-security.rules)
  local -a expected_keys=()
  [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" != "true" ]] || managed_rule_files+=("$enhanced_file")
  mapfile -t expected_keys < <(
    awk '{ for (i = 1; i < NF; i++) if ($i == "-k") print $(i + 1) }' "${managed_rule_files[@]}" | sort -u
  )

  active_rules="$(auditctl -l 2>/dev/null || true)"
  for expected_key in "${expected_keys[@]}"; do
    if ! grep -Fq -- "-k $expected_key" <<< "$active_rules"; then
      rules_changed=true
    fi
  done

  if [[ "$rules_changed" == true ]]; then
    log "Loading changed or missing managed Auditd rules"
    augenrules --load || die "augenrules could not load the Linux security audit rules; inspect auditd status and rules."
    active_rules="$(auditctl -l 2>/dev/null || true)"
    for expected_key in "${expected_keys[@]}"; do
      grep -Fq -- "-k $expected_key" <<< "$active_rules" ||
        die "Expected managed Auditd key '$expected_key' is not active after augenrules --load."
    done
  else
    log "Managed Auditd files and every expected active key are unchanged; reload skipped"
  fi

  local audit_service=auditd
  if ! systemctl cat auditd.service >/dev/null 2>&1 && systemctl cat audit.service >/dev/null 2>&1; then
    audit_service=audit
  fi
  systemctl enable "$audit_service"
  if ! systemctl is-active --quiet "$audit_service"; then
    systemctl start "$audit_service" || service "$audit_service" start
  fi
  log "Auditd baseline and selected enhanced profile configured"
}
