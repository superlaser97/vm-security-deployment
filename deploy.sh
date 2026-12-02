#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${BASE_DIR}/config/deployment.conf"
LOG_DIR="${BASE_DIR}/logs"
LOG_FILE="${LOG_DIR}/deployment-$(date +%Y%m%d-%H%M%S).log"
REPORT_FILE="${LOG_DIR}/verification-$(date +%Y%m%d-%H%M%S).txt"
mkdir -p "$LOG_DIR"
log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG_FILE"; }
die() { log "ERROR: $*"; exit 1; }
trap 'rc=$?; log "ERROR: command failed at line ${LINENO} (exit ${rc})"; exit "$rc"' ERR

[[ $EUID -eq 0 ]] || die "Run as root: sudo ./deploy.sh"
[[ -r "$CONFIG_FILE" ]] || die "Missing config file: $CONFIG_FILE"
source "$CONFIG_FILE"

: "${WAZUH_MANAGER:?Set WAZUH_MANAGER in config/deployment.conf}"
: "${WAZUH_AGENT_NAME:=$(hostname -f 2>/dev/null || hostname)}"
: "${WAZUH_AGENT_GROUP:=linux-servers}"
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

case "${ENABLE_AUDITD_ENHANCED_PROFILE,,}" in true|false) ;; *) die "ENABLE_AUDITD_ENHANCED_PROFILE must be true or false" ;; esac
case "${ENABLE_YARA_METADATA_PROFILE,,}" in true|false) ;; *) die "ENABLE_YARA_METADATA_PROFILE must be true or false" ;; esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v curl >/dev/null 2>&1 || die "curl is required"

. "$BASE_DIR/config/modules/common.sh"
. "$BASE_DIR/config/modules/packages.sh"
. "$BASE_DIR/config/modules/wazuh.sh"
. "$BASE_DIR/config/modules/clamav.sh"
. "$BASE_DIR/config/modules/auditd.sh"
. "$BASE_DIR/config/modules/yara.sh"
. "$BASE_DIR/config/modules/events.sh"
. "$BASE_DIR/config/modules/scheduler.sh"
. "$BASE_DIR/config/modules/verify.sh"

log "Starting Linux VM security deployment"
detect_os
log "Detected: $PRETTY_NAME ($OS_ID/$OS_VERSION_ID, family=$OS_FAMILY)"
validate_os
install_base_packages
install_wazuh_agent
configure_clamav
configure_auditd
configure_yara
configure_security_event_logging
configure_daily_scans
verify_deployment
log "Deployment finished. Verification report: $REPORT_FILE"
