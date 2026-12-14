detect_os() {
  [[ -r /etc/os-release ]] || die "/etc/os-release not found"
  source /etc/os-release
  OS_ID="${ID,,}"
  OS_VERSION_ID="${VERSION_ID:-unknown}"
  PRETTY_NAME="${PRETTY_NAME:-$OS_ID}"
  case "$OS_ID" in
    ubuntu|debian) OS_FAMILY=debian; OS_PKG_MANAGER=apt ;;
    rocky|rhel|fedora) OS_FAMILY=rhel; OS_PKG_MANAGER=dnf ;;
    *) die "Unsupported distribution: $OS_ID" ;;
  esac
}

validate_os() {
  case "$OS_ID:$OS_VERSION_ID" in
    ubuntu:22.04*|ubuntu:24.04*|ubuntu:26.04*|debian:12*|debian:13*|rocky:9*|rhel:9*|fedora:44*|fedora:45*) ;;
    *) die "Unsupported release: $OS_ID $OS_VERSION_ID." ;;
  esac
}

pkg_install() {
  case "$OS_PKG_MANAGER" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) dnf install -y "$@" ;;
    *) die "Unsupported package manager: $OS_PKG_MANAGER" ;;
  esac
}

package_is_installed() {
  local package="$1"
  case "$OS_PKG_MANAGER" in
    apt) [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" == "installed" ]] ;;
    dnf) rpm -q "$package" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}
