install_missing_packages() {
  local package
  local -a missing=()
  for package in "$@"; do
    if ! package_is_installed "$package"; then
      missing+=("$package")
    fi
  done

  if (( ${#missing[@]} == 0 )); then
    log "Required OS packages are already installed; skipping package installation"
    return 0
  fi

  log "Installing missing OS packages: ${missing[*]}"
  if [[ "$OS_FAMILY" == debian ]]; then
    apt-get update
  fi
  pkg_install "${missing[@]}"
}

install_base_packages() {
  log "Checking prerequisite and security packages"
  if [[ "$OS_FAMILY" == debian ]]; then
    install_missing_packages ca-certificates curl gnupg cron auditd audispd-plugins clamav clamav-freshclam yara python3 util-linux logrotate
  else
    install_missing_packages ca-certificates curl gnupg2 audit policycoreutils-python-utils cronie python3 dnf-plugins-core util-linux logrotate

    if [[ "$OS_ID" == rocky || "$OS_ID" == almalinux ]]; then
      if ! dnf repolist --enabled 2>/dev/null | grep -Eiq '^[[:space:]]*crb([[:space:]]|$)'; then
        dnf config-manager --set-enabled crb || log "WARNING: CRB could not be enabled automatically; confirm repository configuration"
      fi
    fi

    install_missing_packages epel-release
    install_missing_packages clamav clamav-update yara
  fi

  command -v auditctl >/dev/null 2>&1 || die "auditctl not found"
  command -v clamscan >/dev/null 2>&1 || die "clamscan not found"
  command -v yara >/dev/null 2>&1 || die "yara not found; check enabled repositories"
  command -v flock >/dev/null 2>&1 || die "flock not found; util-linux is required"
}
