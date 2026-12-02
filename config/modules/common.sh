detect_os() {
  [[ -r /etc/os-release ]] || die "/etc/os-release not found"
  source /etc/os-release
  OS_ID="${ID,,}"
  OS_VERSION_ID="${VERSION_ID:-unknown}"
  PRETTY_NAME="${PRETTY_NAME:-$OS_ID}"
  case "$OS_ID" in
    ubuntu|debian) OS_FAMILY=debian ;;
    rocky|almalinux|rhel) OS_FAMILY=rhel ;;
    *) die "Unsupported distribution: $OS_ID" ;;
  esac
}
validate_os() {
  case "$OS_ID:$OS_VERSION_ID" in
    ubuntu:22.04*|ubuntu:24.04*|debian:12*|debian:13*|rocky:9*|almalinux:9*|rhel:9*) ;;
    *) die "Unsupported release: $OS_ID $OS_VERSION_ID" ;;
  esac
}
pkg_install() {
  if [[ "$OS_FAMILY" == debian ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  else
    dnf install -y "$@"
  fi
}
