#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/config/modules/common.sh"

die() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

check_unsupported() {
  local distro="$1" version="$2" output
  if output="$(bash -c '
    source "$1"
    die() { printf "%s\\n" "$*" >&2; exit 1; }
    OS_ID="$2"
    OS_VERSION_ID="$3"
    validate_os
  ' _ "$ROOT/config/modules/common.sh" "$distro" "$version" 2>&1)"; then
    die "$distro $version should not be listed as supported."
  fi
  grep -q "Unsupported release: $distro $version" <<< "$output" ||
    die "$distro $version was rejected for an unexpected reason: $output"
  printf 'PASS: %s %s remains outside the supported matrix.\\n' "$distro" "$version"
}

check_supported() {
  local distro="$1" version="$2" family="$3" manager="$4" expected_family expected_manager
  OS_ID="$distro"
  OS_VERSION_ID="$version"
  validate_os
  case "$distro" in
    ubuntu|debian) expected_family=debian; expected_manager=apt ;;
    rocky|almalinux|rhel|ol|fedora|amzn) expected_family=rhel; expected_manager=dnf ;;
    opensuse-leap|opensuse-tumbleweed|opensuse-microos|sles|opensuse) expected_family=suse; expected_manager=zypper ;;
    arch|manjaro|endeavouros) expected_family=arch; expected_manager=pacman ;;
  esac
  [[ "$expected_family" == "$family" && "$expected_manager" == "$manager" ]] ||
    die "$distro $version maps to $expected_family/$expected_manager, expected $family/$manager"
  printf 'PASS: %s %s (%s/%s)\\n' "$distro" "$version" "$family" "$manager"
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
check_unsupported amzn 2023
check_supported opensuse-leap 16.0 suse zypper
check_supported opensuse 16.0 suse zypper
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
