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
  case "$OS_PKG_MANAGER" in
    apt) apt-get update ;;
    pacman) pacman -Sy --noconfirm ;;
    zypper) zypper --non-interactive refresh ;;
  esac
  pkg_install "${missing[@]}"
}

install_base_packages() {
  log "Checking prerequisite and security packages"
  case "$OS_ID" in
    ubuntu|debian)
      install_missing_packages ca-certificates curl gnupg cron auditd audispd-plugins clamav clamav-freshclam yara python3 util-linux logrotate
      ;;
    rocky|almalinux|rhel|ol|fedora|amzn)
      install_missing_packages ca-certificates curl gnupg2 audit policycoreutils-python-utils cronie python3 dnf-plugins-core util-linux logrotate
      if [[ "$OS_ID" == rocky || "$OS_ID" == almalinux ]]; then
        if ! dnf repolist --enabled 2>/dev/null | grep -Eiq '^[[:space:]]*crb([[:space:]]|$)'; then
          dnf config-manager --set-enabled crb || log "WARNING: CRB could not be enabled automatically; confirm repository configuration"
        fi
      fi
      if [[ "$OS_ID" != fedora && "$OS_ID" != amzn ]]; then
        install_missing_packages epel-release
      fi
      install_missing_packages clamav clamav-update yara
      ;;
    opensuse-leap|opensuse-tumbleweed|opensuse-microos|sles|opensuse)
      install_missing_packages ca-certificates curl gnupg audit auditd cronie python3 util-linux logrotate clamav yara
      ;;
    arch|manjaro|endeavouros)
      install_missing_packages ca-certificates curl gnupg cronie audit clamav yara python util-linux logrotate
      ;;
  esac

  command -v auditctl >/dev/null 2>&1 || die "auditctl not found"
  command -v clamscan >/dev/null 2>&1 || die "clamscan not found"
  command -v yara >/dev/null 2>&1 || die "yara not found; check enabled repositories"
  command -v flock >/dev/null 2>&1 || die "flock not found; util-linux is required"
}
