install_base_packages() {
  log "Installing prerequisite and security packages"
  if [[ "$OS_FAMILY" == debian ]]; then
    apt-get update
    pkg_install ca-certificates curl gnupg cron auditd audispd-plugins clamav clamav-freshclam yara python3 util-linux logrotate
  else
    pkg_install ca-certificates curl gnupg2 audit policycoreutils-python-utils cronie python3 dnf-plugins-core util-linux logrotate
    if [[ "$OS_ID" == rocky || "$OS_ID" == almalinux ]]; then dnf config-manager --set-enabled crb || true; fi
    pkg_install epel-release
    dnf makecache
    pkg_install clamav clamav-update yara
  fi
  command -v auditctl >/dev/null 2>&1 || die "auditctl not found"
  command -v clamscan >/dev/null 2>&1 || die "clamscan not found"
  command -v yara >/dev/null 2>&1 || die "yara not found; check enabled repositories"
}
