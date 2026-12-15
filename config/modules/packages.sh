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
  esac
  pkg_install "${missing[@]}"
  local state_dir="/var/lib/linux-security-deployment"
  local state_file="$state_dir/installed-packages"
  install -d -m 0750 "$state_dir"
  touch "$state_file"
  chmod 0600 "$state_file"
  for package in "${missing[@]}"; do
    grep -Fxq "$package" "$state_file" || printf '%s\n' "$package" >> "$state_file"
  done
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
      case "$OS_ID" in
        rocky)
          if ! dnf repolist --enabled 2>/dev/null | grep -Eiq '^[[:space:]]*crb([[:space:]]|$)'; then
            dnf config-manager --set-enabled crb || log "WARNING: CRB could not be enabled automatically; verify repository configuration."
          fi
          install_missing_packages epel-release
          ;;
        rhel)
          if command -v subscription-manager >/dev/null 2>&1; then
            local rhel_arch
            rhel_arch="$(uname -m)"
            subscription-manager repos --enable "codeready-builder-for-rhel-9-${rhel_arch}-rpms" ||
              log "WARNING: Could not enable CodeReady Builder; verify subscription and repository entitlement."
          else
            log "WARNING: subscription-manager is unavailable; enable CodeReady Builder before installing EPEL packages."
          fi
          if ! package_is_installed epel-release; then
            dnf install -y https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm
          fi
          ;;
      esac
      if [[ "$OS_ID" == fedora || ( "$OS_ID" == rocky && "$OS_VERSION_ID" == 10* ) ]]; then
        # Fedora and EPEL 10 publish the updater as clamav-freshclam.
        install_missing_packages clamav clamav-freshclam clamd yara
      else
        # EPEL 9 uses the clamav-update package name.
        install_missing_packages clamav clamd clamav-update yara
      fi
      ;;

  esac

  command -v auditctl >/dev/null 2>&1 || die "auditctl not found"
  command -v clamscan >/dev/null 2>&1 || die "clamscan not found"
  command -v yara >/dev/null 2>&1 || die "yara not found; check enabled repositories"
  command -v flock >/dev/null 2>&1 || die "flock not found; util-linux is required"

  # Refresh only packages managed by this deployment; do not run a blanket OS upgrade.
  local -a managed_packages=() installed_managed_packages=()
  local package
  case "$OS_ID" in
    ubuntu|debian)
      managed_packages=(ca-certificates curl gnupg cron auditd audispd-plugins clamav clamav-freshclam yara python3 util-linux logrotate)
      apt-get update
      for package in "${managed_packages[@]}"; do
        package_is_installed "$package" && installed_managed_packages+=("$package")
      done
      if (( ${#installed_managed_packages[@]} > 0 )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "${installed_managed_packages[@]}"
      fi
      ;;
    rocky|rhel|fedora)
      managed_packages=(ca-certificates curl gnupg2 audit cronie python3 util-linux logrotate clamav clamd yara)
      if [[ "$OS_ID" == fedora || ( "$OS_ID" == rocky && "$OS_VERSION_ID" == 10* ) ]]; then
        managed_packages+=(clamav-freshclam)
      else
        managed_packages+=(clamav-update)
      fi
      for package in "${managed_packages[@]}"; do
        package_is_installed "$package" && installed_managed_packages+=("$package")
      done
      if (( ${#installed_managed_packages[@]} > 0 )); then
        dnf upgrade -y "${installed_managed_packages[@]}" || log "WARNING: One or more managed packages could not be upgraded; review package-manager output."
      fi
      ;;
  esac
}
