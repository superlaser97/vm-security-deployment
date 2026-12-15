#!/usr/bin/env bash
# Install the optional UniFi syslog integration on an existing Wazuh 4.x Manager.
set -Eeuo pipefail
umask 027
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_HOME="${WAZUH_HOME:-/var/ossec}"
ALLOWED_IP=""
PORT="514"
PROTOCOL="udp"
log(){ printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail(){ log "ERROR: $*" >&2; exit 1; }
usage(){
  cat <<'USAGE'
Usage: sudo bash install-unifi.sh --allowed-ip GATEWAY_IP_OR_CIDR [OPTIONS]
Options:
  --allowed-ip VALUE  UniFi gateway source IP or CIDR (required).
  --port PORT         Syslog destination port (default: 514).
  --protocol udp|tcp  Syslog transport (default: udp).
  --manager-home PATH Wazuh installation path (default: /var/ossec).
USAGE
}
while (($#)); do
  case "$1" in
    --allowed-ip|--port|--protocol|--manager-home)
      (($# >= 2)) || fail "Missing value after $1."
      case "$1" in
        --allowed-ip) ALLOWED_IP="$2";;
        --port) PORT="$2";;
        --protocol) PROTOCOL="$2";;
        --manager-home) MANAGER_HOME="$2";;
      esac
      shift 2;;
    -h|--help) usage; exit 0;;
    *) fail "Unknown option: $1";;
  esac
done
[[ $EUID -eq 0 ]] || fail "Run as root."
[[ -n "$ALLOWED_IP" ]] || { usage; fail "--allowed-ip is required."; }
[[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= 1 && PORT <= 65535)) || fail "Invalid port."
[[ "$PROTOCOL" == udp || "$PROTOCOL" == tcp ]] || fail "Protocol must be udp or tcp."
OSSEC_CONF="$MANAGER_HOME/etc/ossec.conf"
DECODER_SOURCE="$BASE_DIR/unifi_decoders.xml"
RULE_SOURCE="$BASE_DIR/unifi_rules.xml"
DECODER_TARGET="$MANAGER_HOME/etc/decoders/unifi_decoders.xml"
RULE_TARGET="$MANAGER_HOME/etc/rules/unifi_rules.xml"
ANALYSISD="$MANAGER_HOME/bin/wazuh-analysisd"
[[ -f "$OSSEC_CONF" && -x "$ANALYSISD" ]] || fail "Wazuh Manager installation not found under $MANAGER_HOME."
[[ -r "$DECODER_SOURCE" && -r "$RULE_SOURCE" ]] || fail "UniFi decoder/rule source files are missing."
command -v python3 >/dev/null 2>&1 || fail "python3 is required."
python3 - "$ALLOWED_IP" <<'PY' || exit 1
import ipaddress, sys
try:
    ipaddress.ip_network(sys.argv[1], strict=False)
except ValueError as exc:
    print(f"Invalid --allowed-ip: {exc}", file=sys.stderr)
    raise SystemExit(1)
PY
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
BACKUP_DIR="$MANAGER_HOME/etc/unifi-backups/$STAMP"
mkdir -p "$BACKUP_DIR"
cp -a "$OSSEC_CONF" "$BACKUP_DIR/ossec.conf"
[[ ! -f "$DECODER_TARGET" ]] || cp -a "$DECODER_TARGET" "$BACKUP_DIR/unifi_decoders.xml"
[[ ! -f "$RULE_TARGET" ]] || cp -a "$RULE_TARGET" "$BACKUP_DIR/unifi_rules.xml"
CONFIG_CHANGED=false
DECODER_CHANGED=false
RULE_CHANGED=false
BLOCK="$(cat <<EOF
  <remote>
    <connection>syslog</connection>
    <port>$PORT</port>
    <protocol>$PROTOCOL</protocol>
    <allowed-ips>$ALLOWED_IP</allowed-ips>
  </remote>
EOF
)"
set +e
python3 - "$OSSEC_CONF" "$ALLOWED_IP" "$PORT" "$PROTOCOL" <<'PY'
import sys
import xml.etree.ElementTree as ET
path, allowed_ip, port, protocol = sys.argv[1:]
root = ET.parse(path).getroot()
listeners = []
for remote in root.findall("remote"):
    if (remote.findtext("connection") or "").strip() == "syslog":
        listeners.append((
            (remote.findtext("allowed-ips") or "").strip(),
            (remote.findtext("port") or "").strip(),
            (remote.findtext("protocol") or "").strip().lower(),
        ))
if not listeners:
    raise SystemExit(2)
if (allowed_ip, port, protocol) in listeners:
    raise SystemExit(0)
print("A different syslog listener already exists; refusing to overwrite it.", file=sys.stderr)
raise SystemExit(3)
PY
listener_status=$?
set -e
if [[ "$listener_status" -eq 2 ]]; then
  python3 - "$OSSEC_CONF" "$BLOCK" <<'PY'
from pathlib import Path
import re, sys
p = Path(sys.argv[1])
s = p.read_text()
updated, n = re.subn(r"</ossec_config>\s*$", sys.argv[2] + "\n</ossec_config>\n", s, count=1)
if n != 1:
    raise SystemExit("Could not safely locate the closing </ossec_config> tag.")
p.write_text(updated)
PY
  CONFIG_CHANGED=true
elif [[ "$listener_status" -ne 0 ]]; then
  fail "A conflicting syslog listener already exists in ossec.conf. Review it manually."
fi
if [[ ! -f "$DECODER_TARGET" ]] || ! cmp -s "$DECODER_SOURCE" "$DECODER_TARGET"; then
  install -o wazuh -g wazuh -m 0640 "$DECODER_SOURCE" "$DECODER_TARGET"
  DECODER_CHANGED=true
fi
if [[ ! -f "$RULE_TARGET" ]] || ! cmp -s "$RULE_SOURCE" "$RULE_TARGET"; then
  install -o wazuh -g wazuh -m 0640 "$RULE_SOURCE" "$RULE_TARGET"
  RULE_CHANGED=true
fi
if ! "$ANALYSISD" -t; then
  cp -a "$BACKUP_DIR/ossec.conf" "$OSSEC_CONF"
  if [[ -f "$BACKUP_DIR/unifi_decoders.xml" ]]; then cp -a "$BACKUP_DIR/unifi_decoders.xml" "$DECODER_TARGET"; else rm -f "$DECODER_TARGET"; fi
  if [[ -f "$BACKUP_DIR/unifi_rules.xml" ]]; then cp -a "$BACKUP_DIR/unifi_rules.xml" "$RULE_TARGET"; else rm -f "$RULE_TARGET"; fi
  fail "Wazuh configuration validation failed; previous files restored."
fi
if [[ "$CONFIG_CHANGED" == true || "$DECODER_CHANGED" == true || "$RULE_CHANGED" == true ]]; then
  systemctl restart wazuh-manager || {
    cp -a "$BACKUP_DIR/ossec.conf" "$OSSEC_CONF"
    if [[ -f "$BACKUP_DIR/unifi_decoders.xml" ]]; then cp -a "$BACKUP_DIR/unifi_decoders.xml" "$DECODER_TARGET"; else rm -f "$DECODER_TARGET"; fi
    if [[ -f "$BACKUP_DIR/unifi_rules.xml" ]]; then cp -a "$BACKUP_DIR/unifi_rules.xml" "$RULE_TARGET"; else rm -f "$RULE_TARGET"; fi
    systemctl restart wazuh-manager || true
    fail "Manager restart failed; previous files restored."
  }
elif ! systemctl is-active --quiet wazuh-manager; then
  systemctl start wazuh-manager || fail "Could not start Wazuh Manager."
fi
systemctl is-active --quiet wazuh-manager || fail "Wazuh Manager is not active."
log "UniFi integration installed. Syslog listener: $PROTOCOL/$PORT; allowed source: $ALLOWED_IP."
log "Backups: $BACKUP_DIR"
log "Restrict the host firewall to the same gateway source and UDP/TCP port."
