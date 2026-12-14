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
    ubuntu:22.04*|ubuntu:24.04*|ubuntu:26.04*|debian:12*|debian:13*|rocky:9*|rocky:10*|rhel:9*|fedora:44*|fedora:45*) ;;
    *) die "Unsupported release: $OS_ID $OS_VERSION_ID." ;;
  esac
}

# Wazuh rejects generic localhost-style agent names during enrollment. Validate
# the effective name before installing packages or changing endpoint state.
validate_agent_name() {
  local agent_name="\${1:-}"
  local normalized="\${agent_name,,}"
  normalized="\${normalized%.}"

  case "$normalized" in
    ""|localhost|localhost.*|localhost4|localhost4.*|localhost6|localhost6.*|"(none)"|none|unknown)
      die "Generic Wazuh Agent name '$agent_name' is not allowed. Set a unique system hostname (for example: sudo hostnamectl set-hostname rocky10-server) and rerun the installer."
      ;;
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

# Sets WRITE_CHANGED=true only when content or mode differs. Writes through a
# temporary file in the destination directory so readers never see partial data.
write_file_if_changed() {
  local destination="$1" mode="$2" parent tmp current_mode
  parent="$(dirname -- "$destination")"
  mkdir -p "$parent"
  tmp="$(mktemp "${destination}.tmp.XXXXXX")"
  if ! cat > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod "$mode" "$tmp"
  current_mode=""
  [[ ! -f "$destination" ]] || current_mode="$(stat -c '%a' "$destination" 2>/dev/null || true)"
  if [[ -f "$destination" ]] && cmp -s "$tmp" "$destination" && [[ "$current_mode" == "${mode#0}" ]]; then
    rm -f "$tmp"
    WRITE_CHANGED=false
  else
    mv -f -- "$tmp" "$destination"
    WRITE_CHANGED=true
  fi
}

install_file_if_changed() {
  local source="$1" destination="$2" mode="$3" parent tmp current_mode
  parent="$(dirname -- "$destination")"
  mkdir -p "$parent"
  tmp="$(mktemp "${destination}.tmp.XXXXXX")"
  install -m "$mode" "$source" "$tmp"
  current_mode=""
  [[ ! -f "$destination" ]] || current_mode="$(stat -c '%a' "$destination" 2>/dev/null || true)"
  if [[ -f "$destination" ]] && cmp -s "$tmp" "$destination" && [[ "$current_mode" == "${mode#0}" ]]; then
    rm -f "$tmp"
    WRITE_CHANGED=false
  else
    mv -f -- "$tmp" "$destination"
    WRITE_CHANGED=true
  fi
}
