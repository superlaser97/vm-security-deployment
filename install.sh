#!/usr/bin/env bash
# Bootstrap installer for the Linux VM Security Deployment package.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh -o install.sh
#   sudo bash install.sh --manager ADDRESS
set -Eeuo pipefail
umask 027

REPOSITORY="superlaser97/vm-security-deployment"
REPOSITORY_REF="main"
DEPLOY_ARGS=()

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Usage:
  curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh -o install.sh
  sudo bash install.sh [OPTIONS]

Options:
  -m, --manager ADDRESS       Wazuh Manager/load-balancer DNS name or IP address.
      --manager-ip ADDRESS    Alias for --manager.
      --manager-address ADDR  Alias for --manager.
      --ref REF               Git branch, tag, or commit to download (default: main).
      --group NAME            Wazuh Agent group (default: linux-servers).
  -h, --help                  Show this help.

If --manager is omitted, deploy.sh prompts for the address when a terminal is
available. Pass --manager for unattended/non-interactive installations.
USAGE
}

while (($#)); do
  case "$1" in
    --ref)
      if (($# < 2)); then fail "Missing value after --ref."; fi
      REPOSITORY_REF="$2"
      shift 2
      ;;
    --ref=*)
      REPOSITORY_REF="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      DEPLOY_ARGS+=("$1")
      shift
      ;;
  esac
done

[[ $EUID -eq 0 ]] || fail "Run the bootstrap installer as root, for example using sudo bash."
command -v curl >/dev/null 2>&1 || fail "curl is required."
command -v tar >/dev/null 2>&1 || fail "tar is required."
command -v mktemp >/dev/null 2>&1 || fail "mktemp is required."
[[ "$REPOSITORY_REF" =~ ^[A-Za-z0-9._/-]+$ ]] || fail "Invalid --ref value."
[[ "$REPOSITORY_REF" != *".."* && "$REPOSITORY_REF" != /* && "$REPOSITORY_REF" != */ ]] || fail "Invalid --ref value."

WORK_DIR="$(mktemp -d -t vm-security-deployment.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT
ARCHIVE="$WORK_DIR/source.tar.gz"
SOURCE_DIR="$WORK_DIR/source"
mkdir -p "$SOURCE_DIR"

ARCHIVE_URL="https://codeload.github.com/$REPOSITORY/tar.gz/$REPOSITORY_REF"
log "Downloading $REPOSITORY at ref $REPOSITORY_REF"
curl -fL --retry 3 --proto '=https' --tlsv1.2 --silent --show-error "$ARCHIVE_URL" -o "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$SOURCE_DIR" --strip-components=1 --no-same-owner --no-same-permissions
[[ -x "$SOURCE_DIR/deploy.sh" ]] || fail "Downloaded source does not contain deploy.sh."
chmod 0750 "$SOURCE_DIR/deploy.sh"

PERSISTENT_LOG_DIR="${DEPLOY_LOG_DIR:-/var/log/linux-security-deployment}"
log "Starting endpoint deployment"
DEPLOY_LOG_DIR="$PERSISTENT_LOG_DIR" "$SOURCE_DIR/deploy.sh" "${DEPLOY_ARGS[@]}"
log "Deployment completed. Logs and verification reports: $PERSISTENT_LOG_DIR"
