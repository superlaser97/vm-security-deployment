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
    die() { printf "%s\n" "$*" >&2; exit 1; }
    OS_ID="$2"
    OS_VERSION_ID="$3"
    validate_os
  ' _ "$ROOT/config/modules/common.sh" "$distro" "$version" 2>&1)"; then
    die "$distro $version should not be listed as supported."
  fi
  grep -q "Unsupported release: $distro $version" <<< "$output" ||
    die "$distro $version was rejected for an unexpected reason: $output"
  printf 'PASS: %s %s remains outside the supported matrix.\n' "$distro" "$version"
}

check_supported() {
  local distro="$1" version="$2" family="$3" manager="$4" expected_family expected_manager
  OS_ID="$distro"
  OS_VERSION_ID="$version"
  validate_os
  case "$distro" in
    ubuntu|debian) expected_family=debian; expected_manager=apt ;;
    rocky|rhel|fedora) expected_family=rhel; expected_manager=dnf ;;
    *) die "Unexpected distribution in supported test: $distro" ;;
  esac
  [[ "$expected_family" == "$family" && "$expected_manager" == "$manager" ]] ||
    die "$distro $version maps to $expected_family/$expected_manager, expected $family/$manager"
  printf 'PASS: %s %s (%s/%s)\n' "$distro" "$version" "$family" "$manager"
}

check_supported ubuntu 22.04 debian apt
check_supported ubuntu 24.04 debian apt
check_supported ubuntu 26.04 debian apt
check_supported ubuntu 26.04.1 debian apt
check_supported debian 12 debian apt
check_supported debian 13 debian apt
check_supported rocky 9 rhel dnf
check_supported rocky 10 rhel dnf
check_supported rhel 9 rhel dnf
check_supported fedora 44 rhel dnf
check_supported fedora 45 rhel dnf
check_unsupported amzn 2023
check_unsupported almalinux 9
check_unsupported ol 9
check_unsupported opensuse-leap 16.0
check_unsupported arch rolling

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

check_agent_name_rejected() {
  local name="$1" output
  if output="$(bash -c '
    source "$1"
    die() { printf "%s\n" "$*" >&2; exit 1; }
    validate_agent_name "$2"
  ' _ "$ROOT/config/modules/common.sh" "$name" 2>&1)"; then
    die "Generic agent name '$name' should have been rejected."
  fi
  grep -q "Generic Wazuh Agent name" <<< "$output" ||
    die "Generic agent name '$name' was rejected for an unexpected reason: $output"
  printf 'PASS: generic agent name %s is rejected.\n' "$name"
}

check_agent_name_accepted() {
  local name="$1"
  bash -c '
    source "$1"
    die() { printf "%s\n" "$*" >&2; exit 1; }
    validate_agent_name "$2"
  ' _ "$ROOT/config/modules/common.sh" "$name" ||
    die "Valid agent name '$name' was rejected."
  printf 'PASS: valid agent name %s is accepted.\n' "$name"
}

for name in localhost localhost.localdomain localhost4 localhost4.localdomain4 localhost6 localhost6.localdomain6 '(none)' unknown; do
  check_agent_name_rejected "$name"
done
check_agent_name_accepted rocky10-test
check_agent_name_accepted rocky10-test.example.internal
check_agent_name_accepted 192.168.102.25
