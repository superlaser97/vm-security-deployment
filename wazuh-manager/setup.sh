#!/usr/bin/env bash
# Apply this project's Linux and Windows group configuration to an existing Manager.
set -Eeuo pipefail
umask 027
BASE_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
MANAGER_HOME="$(printenv WAZUH_HOME || printf '/var/ossec')"
LINUX_GROUP="linux-servers"
WINDOWS_GROUP="windows-servers"
DO_LINUX=true
DO_WINDOWS=true
DO_TELEGRAM=false
DO_UNIFI=false
UNIFI_ALLOWED_IP=""
UNIFI_PORT="514"
UNIFI_PROTOCOL="udp"
WINDOWS_CHANGED=false
WINDOWS_BACKUP=""
WINDOWS_TARGET=""
WINDOWS_WAS_PRESENT=false
ROLLBACK_NEEDED=false
log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
usage() {
  cat <<'USAGE'
Usage: sudo bash wazuh-manager/setup.sh [OPTIONS]
Options:
  --linux-group NAME    Linux endpoint group (default: linux-servers).
  --windows-group NAME  Windows endpoint group (default: windows-servers).
  --skip-linux          Skip Linux rules and shared configuration.
  --skip-windows        Skip Windows shared configuration.
  --manager-home PATH   Wazuh installation path (default: /var/ossec).
  --telegram            Configure Telegram webhook and critical-alert monitor.
  --unifi               Install UniFi syslog integration (requires --unifi-allowed-ip).
  --unifi-allowed-ip IP Gateway source IP/CIDR permitted to send syslog.
  --unifi-port PORT     Syslog port (default: 514).
  --unifi-protocol      Syslog transport: udp or tcp (default: udp).
  -h, --help            Show this help.
USAGE
}
while (($#)); do
  case "$1" in
    --linux-group|--windows-group|--manager-home|--unifi-allowed-ip|--unifi-port|--unifi-protocol)
      (($# >= 2)) || fail "Missing value after $1."
      case "$1" in
        --linux-group) LINUX_GROUP="$2" ;;
        --windows-group) WINDOWS_GROUP="$2" ;;
        --manager-home) MANAGER_HOME="$2" ;;
        --unifi-allowed-ip) UNIFI_ALLOWED_IP="$2" ;;
        --unifi-port) UNIFI_PORT="$2" ;;
        --unifi-protocol) UNIFI_PROTOCOL="$2" ;;
      esac
      shift 2
      ;;
    --skip-linux) DO_LINUX=false; shift ;;
    --skip-windows) DO_WINDOWS=false; shift ;;
    --telegram) DO_TELEGRAM=true; shift ;;
    --unifi) DO_UNIFI=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
done
[[ $EUID -eq 0 ]] || fail "Run as root."
[[ "$DO_LINUX" == true || "$DO_WINDOWS" == true || "$DO_TELEGRAM" == true || "$DO_UNIFI" == true ]] || fail "Nothing selected."
if [[ "$DO_UNIFI" == true ]]; then
  [[ -n "$UNIFI_ALLOWED_IP" ]] || fail "--unifi requires --unifi-allowed-ip IP_OR_CIDR."
  [[ -r "$BASE_DIR/install-unifi.sh" ]] || fail "UniFi installer is missing."
fi
if [[ "$DO_TELEGRAM" == true ]]; then
  command -v python3 >/dev/null 2>&1 || fail "python3 is required for Telegram alert setup."
  [[ -r "$BASE_DIR/setup-telegram-alerts.py" ]] || fail "Telegram setup helper is missing."
fi
for group in "$LINUX_GROUP" "$WINDOWS_GROUP"; do
  [[ "$group" =~ ^[A-Za-z0-9_.-]{1,128}$ && "$group" != "." && "$group" != ".." ]] || fail "Invalid Wazuh group name: $group"
done
if [[ "$DO_LINUX" == true && "$DO_WINDOWS" == true && "$LINUX_GROUP" == "$WINDOWS_GROUP" ]]; then
  fail "Linux and Windows groups must be different because each uses a different shared agent.conf."
fi
AGENT_GROUPS="$MANAGER_HOME/bin/agent_groups"
VERIFY_CONF="$MANAGER_HOME/bin/verify-agent-conf"
ANALYSISD="$MANAGER_HOME/bin/wazuh-analysisd"
MANAGER_CONF="$BASE_DIR/windows/agent.conf"
BACKUP_DIR="$MANAGER_HOME/etc/linux-security-backups/$(date +%Y%m%d-%H%M%S)-$$"
TMP_CONF=""
cleanup() {
  local status=$?
  [[ -z "$TMP_CONF" ]] || rm -f "$TMP_CONF"
  if [[ $status -ne 0 && "$ROLLBACK_NEEDED" == true ]]; then
    log "Restoring the previous Windows shared configuration."
    if [[ "$WINDOWS_WAS_PRESENT" == true && -f "$WINDOWS_BACKUP" ]]; then
      install -o wazuh -g wazuh -m 0640 "$WINDOWS_BACKUP" "$WINDOWS_TARGET"
    else
      rm -f "$WINDOWS_TARGET"
    fi
    if systemctl is-active --quiet wazuh-manager; then systemctl restart wazuh-manager || true; fi
  fi
}
trap cleanup EXIT
source "$BASE_DIR/backup-retention.sh"
[[ -x "$AGENT_GROUPS" && -x "$VERIFY_CONF" && -x "$ANALYSISD" ]] || fail "Wazuh Manager tools were not found under $MANAGER_HOME. Install Wazuh Manager first."
source "$BASE_DIR/group-utils.sh"

if [[ "$DO_WINDOWS" == true ]]; then
  [[ -r "$MANAGER_CONF" ]] || fail "Windows shared configuration is missing: $MANAGER_CONF"
  wazuh_ensure_agent_group "$AGENT_GROUPS" "$WINDOWS_GROUP" || fail "Could not create or verify the Windows group."
  WINDOWS_TARGET="$MANAGER_HOME/etc/shared/$WINDOWS_GROUP/agent.conf"
  install -d -o wazuh -g wazuh -m 0750 "$(dirname "$WINDOWS_TARGET")"
  "$VERIFY_CONF" -f "$MANAGER_CONF" || fail "The Windows shared configuration did not pass Wazuh validation."
  if [[ ! -f "$WINDOWS_TARGET" ]] || ! cmp -s "$MANAGER_CONF" "$WINDOWS_TARGET" ||
     [[ "$(stat -c '%U:%G:%a' "$WINDOWS_TARGET" 2>/dev/null || true)" != "wazuh:wazuh:640" ]]; then
    install -d -o root -g wazuh -m 0750 "$BACKUP_DIR"
    if [[ -f "$WINDOWS_TARGET" ]]; then
      WINDOWS_WAS_PRESENT=true
      WINDOWS_BACKUP="$BACKUP_DIR/windows-$WINDOWS_GROUP-agent.conf"
      cp -a "$WINDOWS_TARGET" "$WINDOWS_BACKUP"
    fi
    TMP_CONF="$(mktemp "$(dirname "$WINDOWS_TARGET")/.agent.conf.tmp.XXXXXX")"
    install -o wazuh -g wazuh -m 0640 "$MANAGER_CONF" "$TMP_CONF"
    "$VERIFY_CONF" -f "$TMP_CONF" || fail "The staged Windows shared configuration did not pass Wazuh validation."
    mv -f "$TMP_CONF" "$WINDOWS_TARGET"
    TMP_CONF=""
    WINDOWS_CHANGED=true
    ROLLBACK_NEEDED=true
    log "Windows group '$WINDOWS_GROUP' configuration updated."
  else
    log "Windows group '$WINDOWS_GROUP' configuration is already current."
  fi
fi

SERVICE_STAMP_BEFORE="$(systemctl show -p ActiveEnterTimestampMonotonic --value wazuh-manager 2>/dev/null || true)"
if [[ "$DO_LINUX" == true ]]; then
  [[ -r "$BASE_DIR/apply-manager-config.sh" ]] || fail "Linux Manager configuration script is missing."
  log "Applying Linux rules and '$LINUX_GROUP' shared configuration."
  WAZUH_HOME="$MANAGER_HOME" bash "$BASE_DIR/apply-manager-config.sh" "$LINUX_GROUP"
fi
if [[ "$DO_WINDOWS" == true && "$WINDOWS_CHANGED" == true ]]; then
  SERVICE_STAMP_AFTER="$(systemctl show -p ActiveEnterTimestampMonotonic --value wazuh-manager 2>/dev/null || true)"
  if [[ -z "$SERVICE_STAMP_AFTER" || "$SERVICE_STAMP_AFTER" == "0" ]]; then
    systemctl start wazuh-manager || fail "Could not start Wazuh Manager."
  elif [[ "$SERVICE_STAMP_AFTER" == "$SERVICE_STAMP_BEFORE" ]]; then
    systemctl restart wazuh-manager || fail "Wazuh Manager did not restart after the Windows configuration changed."
  else
    log "Wazuh Manager was already restarted while applying the Linux configuration."
  fi
  systemctl is-active --quiet wazuh-manager || fail "Wazuh Manager is not active after configuration."
fi
ROLLBACK_NEEDED=false
if [[ "$DO_UNIFI" == true ]]; then
  log "Installing UniFi remote syslog integration."
  WAZUH_HOME="$MANAGER_HOME" bash "$BASE_DIR/install-unifi.sh" --allowed-ip "$UNIFI_ALLOWED_IP" --port "$UNIFI_PORT" --protocol "$UNIFI_PROTOCOL"
fi
if [[ "$DO_TELEGRAM" == true ]]; then
  log "Configuring Telegram notification channel and critical-alert monitor through the Wazuh Indexer API."

  # The bootstrap was invoked as curl | sudo bash, so stdin is still the
  # installer pipe here. Switch stdin to the controlling terminal once so
  # every Bash prompt and the Python helper inherit the same interactive input.
  [[ -r /dev/tty ]] || fail "Telegram setup requires an interactive terminal. Reconnect with SSH PTY allocation enabled."
  exec </dev/tty
  prompt_tty() {
    local target="$1" label="$2" default_value="${3-}" answer prompt
    if [[ -n "$default_value" ]]; then
      prompt="$label [$default_value]: "
    else
      prompt="$label: "
    fi
    printf '%s' "$prompt" >&2
    IFS= read -r answer || fail "Could not read '$label' from the terminal."
    [[ -n "$answer" ]] || answer="$default_value"
    printf -v "$target" '%s' "$answer"
    log "Received $label; continuing."
  }

  DEFAULT_CA=""
  [[ ! -r /etc/wazuh-indexer/certs/root-ca.pem ]] || DEFAULT_CA="/etc/wazuh-indexer/certs/root-ca.pem"
  prompt_tty INDEXER_URL "Wazuh Indexer HTTPS URL (DNS name/IP must match certificate SAN)" "https://127.0.0.1:9200"
  prompt_tty INDEXER_USERNAME "Indexer API username" "admin"
  prompt_tty INDEXER_PASSWORD "Indexer API password"
  prompt_tty INDEXER_CA "Indexer CA certificate path (blank uses system trust)" "$DEFAULT_CA"
  printf '%s' "Telegram bot token: " >&2
  IFS= read -r TELEGRAM_BOT_TOKEN || fail "Could not read the Telegram bot token from the terminal."
  printf '\n' >&2
  log "Received Telegram bot token; continuing."
  prompt_tty TELEGRAM_CHAT_ID "Telegram chat ID (numeric; include -100 prefix for groups)"
  prompt_tty TELEGRAM_THREAD_ID "Telegram topic/thread ID (leave blank for general chat)"

  VMSEC_INDEXER_URL="$INDEXER_URL" \
  VMSEC_INDEXER_USERNAME="$INDEXER_USERNAME" \
  VMSEC_INDEXER_PASSWORD="$INDEXER_PASSWORD" \
  VMSEC_INDEXER_CA="$INDEXER_CA" \
  VMSEC_TELEGRAM_BOT_TOKEN="$TELEGRAM_BOT_TOKEN" \
  VMSEC_TELEGRAM_CHAT_ID="$TELEGRAM_CHAT_ID" \
  VMSEC_TELEGRAM_THREAD_ID="$TELEGRAM_THREAD_ID" \
    python3 "$BASE_DIR/setup-telegram-alerts.py"
fi
prune_manager_backups "$MANAGER_HOME" 10
log "Manager setup completed."
[[ "$DO_LINUX" != true ]] || log "Linux endpoints: use group '$LINUX_GROUP'."
[[ "$DO_WINDOWS" != true ]] || log "Windows endpoints: use group '$WINDOWS_GROUP'."
log "Wazuh Manager, Indexer and Dashboard binaries were not installed or upgraded."
[[ "$DO_TELEGRAM" != true ]] || log "Telegram notification configuration was added to the existing OpenSearch Indexer."
[[ "$DO_UNIFI" != true ]] || log "UniFi syslog integration was configured for source '$UNIFI_ALLOWED_IP' on $UNIFI_PROTOCOL/$UNIFI_PORT."
