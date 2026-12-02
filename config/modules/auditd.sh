configure_auditd() {
  log "Configuring baseline auditd rules"
  install -d -m 0750 /etc/audit/rules.d

  cat > /etc/audit/rules.d/50-linux-security.rules <<'RULES'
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

  local enhanced_file="/etc/audit/rules.d/60-linux-security-enhanced.rules"
  if [[ "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" == "true" ]]; then
    log "Enabling optional enhanced Auditd detection profile"
    : > "$enhanced_file"

    add_watch() {
      local target="$1" permissions="$2" key="$3"
      [[ -e "$target" ]] || return 0
      [[ "$target" != *[[:space:]]* ]] || {
        log "WARNING: skipping Auditd watch path containing whitespace: $target"
        return 0
      }
      printf -- '-w %s -p %s -k %s\n' "$target" "$permissions" "$key" >> "$enhanced_file"
    }

    add_exec_watch() {
      local command_name="$1" key="$2" executable
      executable="$(command -v "$command_name" 2>/dev/null || true)"
      [[ -n "$executable" && -e "$executable" ]] || return 0
      executable="$(readlink -f -- "$executable" 2>/dev/null || printf '%s' "$executable")"
      add_watch "$executable" "x" "$key"
    }

    # Shell startup persistence locations.
    for target in /etc/profile /etc/profile.d /etc/bash.bashrc /etc/shells; do
      add_watch "$target" "wa" "linux_security_persistence_bash"
    done

    # Dynamic-loader persistence locations use a separate high-severity key.
    for target in /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d; do
      add_watch "$target" "wa" "linux_security_dynamic_loader"
    done

    # SSH authorised-key changes in existing user home directories.
    for target in /root/.ssh /home/*/.ssh; do
      [[ -d "$target" ]] && add_watch "$target" "wa" "linux_security_ssh_keys"
    done

    # Systemd service persistence, audit policy, firewall and kernel settings.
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

    # Watch execution of selected high-risk administrative tools only.
    # This deliberately avoids a host-wide execve rule that can generate very high event volume.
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

    chmod 0640 "$enhanced_file"
  else
    log "Enhanced Auditd profile disabled; removing its managed rules file if present"
    rm -f "$enhanced_file"
  fi

  if command -v augenrules >/dev/null 2>&1; then
    augenrules --load || die "augenrules could not load the Linux security audit rules; inspect auditd status and rules."
  else
    die "augenrules is unavailable; cannot load the persistent Auditd rules."
  fi

  systemctl enable auditd
  systemctl start auditd || service auditd start
  log "Auditd baseline and selected enhanced profile configured"
}
