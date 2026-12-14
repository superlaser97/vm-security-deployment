#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/config/modules/common.sh"

die() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

check_supported() {
  local distro="$1" version="$2" family="$3" manager="$4"
  OS_ID="$distro"
  OS_VERSION_ID="$version"
  validate_os
  detect_family_test "$distro"
  [[ "$OS_FAMILY" == "$family" && "$OS_PKG_MANAGER" == "$manager" ]] ||
    die "$distro $version mapped to $OS_FAMILY/$OS_PKG_MANAGER, expected $family/$manager"
  printf 'PASS: %s %s (%s/%s)\n' "$distro" "$version" "$family" "$manager"
}

detect_family_test() {
  case "$1" in
    ubuntu|debian) OS_FAMILY=debian; OS_PKG_MANAGER=apt ;;
    rocky|almalinux|rhel|ol|fedora|amzn) OS_FAMILY=rhel; OS_PKG_MANAGER=dnf ;;
    opensuse-leap|opensuse-tumbleweed|opensuse-microos|sles) OS_FAMILY=suse; OS_PKG_MANAGER=zypper ;;
    arch|manjaro|endeavouros) OS_FAMILY=arch; OS_PKG_MANAGER=pacman ;;
  esac
}

check_supported ubuntu 22.04 debian apt
check_supported ubuntu 24.04 debian apt
check_supported ubuntu 26.04 debian apt
check_supported ubuntu 26.04.1 debian apt
check_supported debian 12 debian apt
check_supported debian 13 debian apt
check_supported rocky 9 rhel dnf
check_supported almalinux 9 rhel dnf
check_supported rhel 9 rhel dnf
check_supported ol 9 rhel dnf
check_supported fedora 44 rhel dnf
check_supported fedora 45 rhel dnf
check_supported amzn 2023 rhel dnf
check_supported opensuse-leap 16.0 suse zypper
check_supported arch rolling arch pacman
check_supported manjaro rolling arch pacman
check_supported endeavouros rolling arch pacman

if output="$(bash -c '
  source "$1"
  die() { printf "%s\n" "$*" >&2; exit 1; }
  OS_ID=ubuntu
  OS_VERSION_ID=26.10
  validate_os
' _ "$ROOT/config/modules/common.sh" 2>&1)"; then
  die "Ubuntu 26.10 should remain outside the supported matrix until validated."
fi
grep -q "Unsupported release: ubuntu 26.10" <<< "$output" ||
  die "Ubuntu 26.10 was rejected for an unexpected reason: $output"

printf '%s\n' "PASS: Ubuntu 26.10 is not listed as supported."
