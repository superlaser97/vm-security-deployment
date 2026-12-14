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
    rocky|rhel|fedora)
      install_missing_packages ca-certificates curl gnupg2 audit cronie python3 util-linux logrotate
      if [[ "$OS_ID" == rocky || "$OS_ID" == rhel ]]; then
        install_missing_packages dnf-plugins-core
      fi
      if [[ "$OS_ID" == rocky ]]; then
        if ! dnf repolist --enabled 2>/dev/null | grep -Eiq '^[[:space:]]*crb([[:space:]]|$)'; then
          dnf config-manager --set-enabled crb || log "WARNING: CRB could not be enabled automatically; confirm repository configuration"
        fi
      fi
      case "$OS_ID" in
        rocky)
          install_missing_packages epel-release
          ;;
        rhel)
          install_missing_packages epel-release
          if command -v subscription-manager >/dev/null 2>&1; then
            local rhel_arch
            rhel_arch="$(uname -m)"
            subscription-manager repos --enable "codeready-builder-for-rhel-9-${rhel_arch}-rpms" ||
              log "WARNING: Could not enable CodeReady Builder; verify subscription and repository entitlement."
          else
            log "WARNING: subscription-manager is unavailable; enable CodeReady Builder before installing EPEL packages."
          fi
          ;;
      esac
      if [[ "$OS_ID" == fedora ]]; then
        install_missing_packages clamav clamav-freshclam yara
      else
        install_missing_packages clamav clamd clamav-update yara
      fi
      ;;

  esac

  command -v auditctl >/dev/null 2>&1 || die "auditctl not found"
  command -v clamscan >/dev/null 2>&1 || die "clamscan not found"
  command -v yara >/dev/null 2>&1 || die "yara not found; check enabled repositories"
  command -v flock >/dev/null 2>&1 || die "flock not found; util-linux is required"
}
