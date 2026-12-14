detect_os() {
  [[ -r /etc/os-release ]] || die "/etc/os-release not found"
  source /etc/os-release
  OS_ID="${ID,,}"
  OS_VERSION_ID="${VERSION_ID:-unknown}"
  PRETTY_NAME="${PRETTY_NAME:-$OS_ID}"
  case "$OS_ID" in
    ubuntu|debian) OS_FAMILY=debian; OS_PKG_MANAGER=apt ;;
    rocky|almalinux|rhel|ol|fedora|amzn) OS_FAMILY=rhel; OS_PKG_MANAGER=dnf ;;
    opensuse-leap|opensuse-tumbleweed|opensuse-microos|sles|opensuse) OS_FAMILY=suse; OS_PKG_MANAGER=zypper ;;
    arch|manjaro|endeavouros) OS_FAMILY=arch; OS_PKG_MANAGER=pacman ;;
    *) die "Unsupported distribution: $OS_ID" ;;
  esac
}

validate_os() {
  case "$OS_ID:$OS_VERSION_ID" in
    ubuntu:22.04*|ubuntu:24.04*|ubuntu:26.04*|debian:12*|debian:13*|rocky:9*|almalinux:9*|rhel:9*|ol:9*|fedora:44*|fedora:45*|amzn:2023*|opensuse-leap:16*|opensuse:16*|arch:*|manjaro:*|endeavouros:*) ;;
    *) die "Unsupported release: $OS_ID $OS_VERSION_ID." ;;
  esac
}

pkg_install() {
  case "$OS_PKG_MANAGER" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) dnf install -y "$@" ;;
    zypper) zypper --non-interactive install --no-recommends "$@" ;;
    pacman) pacman --noconfirm --needed -S "$@" ;;
    *) die "Unsupported package manager: $OS_PKG_MANAGER" ;;
  esac
}

package_is_installed() {
  local package="$1"
  case "$OS_PKG_MANAGER" in
    apt) [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" == "installed" ]] ;;
    dnf|zypper) rpm -q "$package" >/dev/null 2>&1 ;;
    pacman) pacman -Q "$package" >/dev/null 2>&1 ;;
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
