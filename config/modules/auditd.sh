configure_auditd() {
  log "Configuring persistent auditd rules"
  install -d -m 0750 /etc/audit/rules.d
  cat > /etc/audit/rules.d/50-linux-security.rules <<'RULES'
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
  if command -v augenrules >/dev/null 2>&1; then augenrules --load || log "WARNING: audit rules failed to load"; fi
  systemctl enable auditd
  systemctl start auditd || service auditd start
}
