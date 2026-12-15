#!/usr/bin/env bash
# Bootstrap installer for configuring an already-installed Wazuh Manager.
set -Eeuo pipefail
umask 027
REPOSITORY="superlaser97/vm-security-deployment"
REPOSITORY_REF="main"
SETUP_ARGS=()
log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
usage() {
  cat <<'USAGE'
Usage:
  curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
  sudo bash manager-install.sh [OPTIONS]

Options:
  --ref REF             Git branch, tag or commit to download (default: main).
  --linux-group NAME    Linux endpoint group (default: linux-servers).
  --windows-group NAME  Windows endpoint group (default: windows-servers).
  --skip-linux          Skip Linux rules/group configuration.
  --skip-windows        Skip Windows group configuration.
  --manager-home PATH   Wazuh installation path (default: /var/ossec).
  --telegram            Configure Telegram notifications for critical Wazuh alerts.
  --unifi               Install UniFi syslog integration (requires --unifi-allowed-ip).
  --unifi-allowed-ip IP Gateway source IP/CIDR permitted to send syslog.
  --unifi-port PORT     Syslog port (default: 514).
  --unifi-protocol      Syslog transport: udp or tcp (default: udp).
  -h, --help            Show this help.

This configures an existing Wazuh Manager. It does not install Wazuh itself.
USAGE
}
while (($#)); do
  case "$1" in
    --ref)
      (($# >= 2)) || fail "Missing value after --ref."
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
      SETUP_ARGS+=("$1")
      shift
      ;;
  esac
done
[[ $EUID -eq 0 ]] || fail "Run as root, for example using sudo bash."
command -v curl >/dev/null 2>&1 || fail "curl is required."
command -v tar >/dev/null 2>&1 || fail "tar is required."
command -v mktemp >/dev/null 2>&1 || fail "mktemp is required."
[[ "$REPOSITORY_REF" =~ ^[A-Za-z0-9._/-]+$ ]] || fail "Invalid --ref value."
[[ "$REPOSITORY_REF" != *".."* && "$REPOSITORY_REF" != /* && "$REPOSITORY_REF" != */ ]] || fail "Invalid --ref value."
WORK_DIR="$(mktemp -d -t vm-security-manager.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT
ARCHIVE="$WORK_DIR/source.tar.gz"
SOURCE_DIR="$WORK_DIR/source"
mkdir -p "$SOURCE_DIR"
ARCHIVE_URL="https://codeload.github.com/$REPOSITORY/tar.gz/$REPOSITORY_REF"
log "Downloading $REPOSITORY at ref $REPOSITORY_REF"
curl -fL --retry 3 --proto '=https' --tlsv1.2 --silent --show-error "$ARCHIVE_URL" -o "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$SOURCE_DIR" --strip-components=1 --no-same-owner --no-same-permissions
[[ -r "$SOURCE_DIR/wazuh-manager/setup.sh" ]] || fail "Downloaded source does not contain the Manager setup script."
bash "$SOURCE_DIR/wazuh-manager/setup.sh" "${SETUP_ARGS[@]}"
