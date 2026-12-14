#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${BASE_DIR}/config/deployment.conf"
LOG_DIR="${DEPLOY_LOG_DIR:-${BASE_DIR}/logs}"
LOG_FILE="${LOG_DIR}/deployment-$(date +%Y%m%d-%H%M%S)-$$.log"
REPORT_FILE="${LOG_DIR}/verification-$(date +%Y%m%d-%H%M%S)-$$.txt"
mkdir -p "$LOG_DIR"
log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG_FILE"; }
die() { log "ERROR: $*"; exit 1; }
usage() {
  cat <<'USAGE'
Usage: sudo ./deploy.sh [--manager ADDRESS] [--group NAME]

Options:
  -m, --manager ADDRESS       Wazuh Manager/load-balancer DNS name or IP address.
      --manager-ip ADDRESS    Alias for --manager.
      --manager-address ADDR  Alias for --manager.
      --group NAME             Wazuh Agent group (default: linux-servers).
  -h, --help                  Show this help.

When no manager address is supplied and the config still contains its example
placeholder, the installer prompts for an address. In non-interactive sessions,
pass --manager explicitly.
USAGE
}
MANAGER_OVERRIDE=""
AGENT_GROUP_OVERRIDE=""
while (($#)); do
  case "$1" in
    -m|--manager|--manager-ip|--manager-address)
      if (($# < 2)); then usage >&2; die "Missing address after $1"; fi
      MANAGER_OVERRIDE="$2"
      shift 2
      ;;
    --manager=*|--manager-ip=*|--manager-address=*)
      MANAGER_OVERRIDE="${1#*=}"
      shift
      ;;
    --group|--agent-group)
      if (($# < 2)); then usage >&2; die "Missing group name after $1"; fi
      AGENT_GROUP_OVERRIDE="$2"
      shift 2
      ;;
    --group=*|--agent-group=*)
      AGENT_GROUP_OVERRIDE="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "Unknown argument: $1"
      ;;
  esac
done

[[ $EUID -eq 0 ]] || die "Run as root: sudo ./deploy.sh"
[[ -r "$CONFIG_FILE" ]] || die "Missing config file: $CONFIG_FILE"
source "$CONFIG_FILE"
[[ -z "$AGENT_GROUP_OVERRIDE" ]] || WAZUH_AGENT_GROUP="$AGENT_GROUP_OVERRIDE"

MANAGER_STATE_FILE="/etc/linux-security/wazuh-manager"
WAZUH_MANAGER="${MANAGER_OVERRIDE:-${WAZUH_MANAGER:-}}"
if [[ -z "$MANAGER_OVERRIDE" && "$WAZUH_MANAGER" == "wazuh-manager.example.internal" && -s "$MANAGER_STATE_FILE" ]]; then
  WAZUH_MANAGER="$(< "$MANAGER_STATE_FILE")"
fi
if [[ -z "$WAZUH_MANAGER" || "$WAZUH_MANAGER" == "wazuh-manager.example.internal" ]]; then
  if [[ -r /dev/tty ]]; then
    printf 'Enter the Wazuh Manager or load-balancer DNS name/IP: ' > /dev/tty
    IFS= read -r WAZUH_MANAGER < /dev/tty || die "Could not read the Wazuh Manager address."
  else
    die "Wazuh Manager address is required. Re-run with --manager ADDRESS."
  fi
fi
if [[ ! "$WAZUH_MANAGER" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ && ! "$WAZUH_MANAGER" =~ ^[A-Fa-f0-9:]+$ ]]; then
  die "Invalid Wazuh Manager address. Use a DNS name, IPv4 address, or IPv6 address without brackets."
fi
[[ ${#WAZUH_MANAGER} -le 253 ]] || die "Wazuh Manager address is too long."
: "${WAZUH_AGENT_NAME:=$(hostname -f 2>/dev/null || hostname)}"
: "${WAZUH_AGENT_GROUP:=linux-servers}"
[[ "$WAZUH_AGENT_GROUP" =~ ^[A-Za-z0-9_.-]{1,128}$ && "$WAZUH_AGENT_GROUP" != "." && "$WAZUH_AGENT_GROUP" != ".." ]] ||
  die "Invalid Wazuh Agent group name. Use 1-128 letters, numbers, dots, underscores or hyphens; '.' and '..' are not allowed."
: "${WAZUH_AGENT_VERSION:=}"
: "${ENABLE_AUDITD_ENHANCED_PROFILE:=true}"
: "${ENABLE_YARA_METADATA_PROFILE:=true}"
: "${SCAN_PATHS:=/home /tmp /var/tmp /opt /usr/local/bin}"
: "${SCAN_HOUR:=2}"
: "${SCAN_MINUTE:=15}"
: "${YARA_RULE_DIR:=/opt/linux-security/yara-rules}"
: "${CLAMAV_LOG:=/var/log/clamav/daily-scan.log}"
: "${SECURITY_EVENT_LOG:=/var/log/linux-security/events.json}"
: "${SECURITY_OPERATIONAL_LOG:=/var/log/linux-security/scan.log}"

[[ "$SECURITY_EVENT_LOG" == "/var/log/linux-security/events.json" ]] ||
  die "SECURITY_EVENT_LOG is fixed at /var/log/linux-security/events.json because the Manager shared agent.conf collects that exact path."
[[ "$SECURITY_OPERATIONAL_LOG" == "/var/log/linux-security/scan.log" ]] ||
  die "SECURITY_OPERATIONAL_LOG is fixed at /var/log/linux-security/scan.log; update the project design before changing it."

case "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" in true|false) ;; *) die "ENABLE_AUDITD_ENHANCED_PROFILE must be true or false" ;; esac
case "${ENABLE_YARA_METADATA_PROFILE,,}" in true|false) ;; *) die "ENABLE_YARA_METADATA_PROFILE must be true or false" ;; esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v curl >/dev/null 2>&1 || die "curl is required"

. "$BASE_DIR/config/modules/common.sh"
. "$BASE_DIR/config/modules/packages.sh"

log "Starting Linux VM security deployment"
detect_os
log "Detected: $PRETTY_NAME ($OS_ID/$OS_VERSION_ID, family=$OS_FAMILY)"
validate_os
validate_agent_name "$WAZUH_AGENT_NAME"

# util-linux is part of the supported package set but may be absent on a minimal
# image. Install only this lock prerequisite before taking the deployment lock;
# the OS package manager serialises that bootstrap operation.
if ! command -v flock >/dev/null 2>&1; then
  log "flock is missing; installing util-linux before acquiring the deployment lock"
  install_missing_packages util-linux
fi
command -v flock >/dev/null 2>&1 || die "flock is still unavailable after installing util-linux."

# Acquire the lock before the remaining package-manager operations and file changes.
exec 9>/run/lock/linux-security-deployment.lock
flock -n 9 || die "Another Linux VM security deployment is already running."

. "$BASE_DIR/config/modules/wazuh.sh"
. "$BASE_DIR/config/modules/clamav.sh"
. "$BASE_DIR/config/modules/auditd.sh"
. "$BASE_DIR/config/modules/yara.sh"
. "$BASE_DIR/config/modules/events.sh"
. "$BASE_DIR/config/modules/scheduler.sh"
. "$BASE_DIR/config/modules/verify.sh"

install_base_packages

write_file_if_changed "$MANAGER_STATE_FILE" 0600 <<< "$WAZUH_MANAGER"
[[ "$WRITE_CHANGED" != true ]] || log "Saved Wazuh Manager address for subsequent runs."
install_wazuh_agent
configure_clamav
configure_auditd
configure_yara
configure_security_event_logging
configure_daily_scans
verify_deployment
log "Deployment finished. Verification report: $REPORT_FILE"
