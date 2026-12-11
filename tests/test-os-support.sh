#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/config/modules/common.sh"

die() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

check_supported() {
  local distro="$1" version="$2"
  OS_ID="$distro"
  OS_VERSION_ID="$version"
  validate_os
  printf 'PASS: %s %s\n' "$distro" "$version"
}

check_supported ubuntu 22.04
check_supported ubuntu 24.04
check_supported ubuntu 26.04
check_supported ubuntu 26.04.1
check_supported debian 12
check_supported debian 13
check_supported rocky 9
check_supported almalinux 9
check_supported rhel 9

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
