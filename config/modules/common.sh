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
    ubuntu:22.04*|ubuntu:24.04*|ubuntu:26.04*|debian:12*|debian:13*|rocky:9*|almalinux:9*|rhel:9*) ;;
    *) die "Unsupported release: $OS_ID $OS_VERSION_ID. Supported Ubuntu releases: 22.04, 24.04 and 26.04 LTS." ;;
  esac
}

pkg_install() {
  if [[ "$OS_FAMILY" == debian ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  else
    dnf install -y "$@"
  fi
}

package_is_installed() {
  local package="$1"
  if [[ "$OS_FAMILY" == debian ]]; then
    [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" == "installed" ]]
  else
    rpm -q "$package" >/dev/null 2>&1
  fi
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
