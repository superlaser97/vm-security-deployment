configure_agent_manager_address() {
  local config_file="/var/ossec/etc/ossec.conf"
  local result
  [[ -r "$config_file" ]] || die "Wazuh Agent configuration not found at $config_file"

  result="$(python3 - "$config_file" "$WAZUH_MANAGER" <<'PY'
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import time

path = pathlib.Path(sys.argv[1])
manager = sys.argv[2]
text = path.read_text(encoding="utf-8")
client_blocks = list(re.finditer(r"<client(?:\s[^>]*)?>.*?</client\s*>", text, re.I | re.S))
matches = []
for client in client_blocks:
    for server in re.finditer(r"<server(?:\s[^>]*)?>.*?</server\s*>", client.group(0), re.I | re.S):
        for address in re.finditer(r"(<address(?:\s[^>]*)?>)(.*?)(</address\s*>)", server.group(0), re.I | re.S):
            matches.append((client, server, address))

if len(matches) != 1:
    raise SystemExit(
        "Cannot safely set one Manager address: expected exactly one "
        "<client><server><address> in the Wazuh 4.x ossec.conf; "
        f"found {len(matches)}. Review multi-manager/failover configuration manually."
    )

client, server, address = matches[0]
old_value = address.group(2)
leading = old_value[:len(old_value) - len(old_value.lstrip())]
trailing = old_value[len(old_value.rstrip()):]
if old_value.strip() == manager:
    print("UNCHANGED")
    raise SystemExit(0)

new_inner = leading + manager + trailing
server_text = server.group(0)
new_address = address.group(1) + new_inner + address.group(3)
updated_server = server_text[:address.start()] + new_address + server_text[address.end():]
client_text = client.group(0)
updated_client = client_text[:server.start()] + updated_server + client_text[server.end():]
updated_text = text[:client.start()] + updated_client + text[client.end():]

metadata = path.stat()
backup = path.with_name(path.name + ".linux-security.bak." + time.strftime("%Y%m%d-%H%M%S") + "." + str(os.getpid()))
shutil.copy2(path, backup)
fd, temporary = tempfile.mkstemp(prefix=path.name + ".tmp.", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(updated_text)
    os.chmod(temporary, stat.S_IMODE(metadata.st_mode))
    os.chown(temporary, metadata.st_uid, metadata.st_gid)
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
print("UPDATED")
PY
)" || die "Could not safely update the Wazuh Manager address in ossec.conf."
  case "$result" in
    UPDATED)
      log "Updated Wazuh Agent Manager address in $config_file (backup created)."
      if [[ -s /var/ossec/etc/client.keys ]]; then
        log "WARNING: existing client.keys retained. If this address points to a different Manager, re-enrol the agent using your approved process."
      fi
      AGENT_CONFIG_CHANGED=true
      ;;
    UNCHANGED)
      AGENT_CONFIG_CHANGED=false
      ;;
    *)
      die "Unexpected result while configuring the Wazuh Agent Manager address."
      ;;
  esac
}

install_wazuh_agent() {
  local package_present=false package_changed=false repo_changed=false current_version=""
  log "Checking official Wazuh package repository and Agent installation"

  if [[ "$OS_PKG_MANAGER" == apt ]]; then
    local key_file="/usr/share/keyrings/wazuh.gpg"
    if [[ ! -s "$key_file" ]]; then
      local key_tmp ascii_tmp
      install -d -m 0755 /usr/share/keyrings
      key_tmp="$(mktemp /usr/share/keyrings/wazuh.gpg.tmp.XXXXXX)"
      ascii_tmp="$(mktemp)"
      curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$ascii_tmp"
      gpg --dearmor --yes --output "$key_tmp" "$ascii_tmp"
      chmod 0644 "$key_tmp"
      mv -f "$key_tmp" "$key_file"
      rm -f "$ascii_tmp"
    fi

    write_file_if_changed /etc/apt/sources.list.d/wazuh.list 0644 <<'REPO'
deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main
REPO
    [[ "$WRITE_CHANGED" != true ]] || repo_changed=true

    if package_is_installed wazuh-agent; then
      package_present=true
      current_version="$(dpkg-query -W -f='${Version}' wazuh-agent)"
    fi

    if [[ "$package_present" == false || ( -n "$WAZUH_AGENT_VERSION" && "$current_version" != "$WAZUH_AGENT_VERSION" ) ]]; then
      apt-get update
      export WAZUH_MANAGER WAZUH_AGENT_NAME WAZUH_AGENT_GROUP
      [[ -z "${WAZUH_REGISTRATION_PASSWORD:-}" ]] || export WAZUH_REGISTRATION_PASSWORD
      if [[ "$package_present" == true ]]; then
        if apt-mark showhold 2>/dev/null | grep -Fxq wazuh-agent; then apt-mark unhold wazuh-agent >/dev/null; fi
        log "Changing Wazuh Agent package version from $current_version to $WAZUH_AGENT_VERSION"
      elif [[ -z "$WAZUH_AGENT_VERSION" ]]; then
        log "WARNING: latest available Wazuh 4.x Agent selected; confirm compatibility with Manager."
      fi
      if [[ -n "$WAZUH_AGENT_VERSION" ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y "wazuh-agent=$WAZUH_AGENT_VERSION"
      else
        DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
      fi
      apt-mark hold wazuh-agent >/dev/null
      package_changed=true
    elif [[ "$repo_changed" == true ]]; then
      apt-get update
    else
      log "Wazuh Agent package already installed at $current_version; leaving its version unchanged"
      if ! apt-mark showhold 2>/dev/null | grep -Fxq wazuh-agent; then apt-mark hold wazuh-agent >/dev/null; fi
    fi
  elif [[ "$OS_PKG_MANAGER" == dnf ]]; then
    local rpm_key="/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH"
    install -d -m 0755 /etc/pki/rpm-gpg
    if [[ ! -s "$rpm_key" ]]; then
      local key_tmp
      key_tmp="$(mktemp /etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH.tmp.XXXXXX)"
      curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$key_tmp"
      chmod 0644 "$key_tmp"
      mv -f "$key_tmp" "$rpm_key"
      rpm --import "$rpm_key"
    fi

    write_file_if_changed /etc/yum.repos.d/wazuh.repo 0644 <<'REPO'
[wazuh]
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH
enabled=0
name=Wazuh repository
baseurl=https://packages.wazuh.com/4.x/yum/
REPO

    if package_is_installed wazuh-agent; then
      package_present=true
      current_version="$(rpm -q --qf '%{VERSION}-%{RELEASE}' wazuh-agent)"
    fi

    if [[ "$package_present" == false || ( -n "$WAZUH_AGENT_VERSION" && "$current_version" != "$WAZUH_AGENT_VERSION" ) ]]; then
      export WAZUH_MANAGER WAZUH_AGENT_NAME WAZUH_AGENT_GROUP
      [[ -z "${WAZUH_REGISTRATION_PASSWORD:-}" ]] || export WAZUH_REGISTRATION_PASSWORD
      if [[ -n "$WAZUH_AGENT_VERSION" ]]; then
        dnf install -y --enablerepo=wazuh "wazuh-agent-$WAZUH_AGENT_VERSION"
      else
        log "WARNING: latest available Wazuh 4.x Agent selected; confirm compatibility with Manager."
        dnf install -y --enablerepo=wazuh wazuh-agent
      fi
      package_changed=true
    else
      log "Wazuh Agent package already installed at $current_version; leaving its version unchanged"
    fi
  elif [[ "$OS_PKG_MANAGER" == dnf ]]; then
    local rpm_key="/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH"
    install -d -m 0755 /etc/pki/rpm-gpg
    if [[ ! -s "$rpm_key" ]]; then
      local key_tmp
      key_tmp="$(mktemp /etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH.tmp.XXXXXX)"
      curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$key_tmp"
      chmod 0644 "$key_tmp"
      mv -f "$key_tmp" "$rpm_key"
      rpm --import "$rpm_key"
    fi
    write_file_if_changed /etc/yum.repos.d/wazuh.repo 0644 <<'REPO'
[wazuh]
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH
enabled=0
name=Wazuh repository
baseurl=https://packages.wazuh.com/4.x/yum/
REPO
    if package_is_installed wazuh-agent; then
      package_present=true
      current_version="$(rpm -q --qf '%{VERSION}-%{RELEASE}' wazuh-agent)"
    fi
    if [[ "$package_present" == false || ( -n "$WAZUH_AGENT_VERSION" && "$current_version" != "$WAZUH_AGENT_VERSION" ) ]]; then
      export WAZUH_MANAGER WAZUH_AGENT_NAME WAZUH_AGENT_GROUP
      [[ -z "${WAZUH_REGISTRATION_PASSWORD:-}" ]] || export WAZUH_REGISTRATION_PASSWORD
      if [[ -n "$WAZUH_AGENT_VERSION" ]]; then
        dnf install -y --enablerepo=wazuh "wazuh-agent-$WAZUH_AGENT_VERSION"
      else
        log "WARNING: latest available Wazuh 4.x Agent selected; confirm compatibility with Manager."
        dnf install -y --enablerepo=wazuh wazuh-agent
      fi
      package_changed=true
    else
      log "Wazuh Agent package already installed at $current_version; leaving its version unchanged"
    fi
  elif [[ "$OS_PKG_MANAGER" == zypper ]]; then
    local rpm_key="/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH"
    install -d -m 0755 /etc/pki/rpm-gpg
    if [[ ! -s "$rpm_key" ]]; then
      curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$rpm_key"
      chmod 0644 "$rpm_key"
      rpm --import "$rpm_key"
    fi
    if ! zypper repos --uri | grep -Fq 'https://packages.wazuh.com/4.x/yum/'; then
      zypper --non-interactive addrepo --refresh https://packages.wazuh.com/4.x/yum/ wazuh
    fi
    if package_is_installed wazuh-agent; then
      package_present=true
      current_version="$(rpm -q --qf '%{VERSION}-%{RELEASE}' wazuh-agent)"
    fi
    if [[ "$package_present" == false || ( -n "$WAZUH_AGENT_VERSION" && "$current_version" != "$WAZUH_AGENT_VERSION" ) ]]; then
      if [[ -n "$WAZUH_AGENT_VERSION" ]]; then
        zypper --non-interactive install "wazuh-agent=$WAZUH_AGENT_VERSION"
      else
        zypper --non-interactive install wazuh-agent
      fi
      package_changed=true
    else
      log "Wazuh Agent package already installed at $current_version; leaving its version unchanged"
    fi
  elif [[ "$OS_PKG_MANAGER" == pacman ]]; then
    log "Wazuh does not publish a native pacman repository; install the official RPM is not supported on Arch-family systems."
    die "Wazuh Agent installation on Arch-family distributions is not yet implemented."
  fi

  if [[ "$package_present" == true && -s /var/ossec/etc/client.keys ]]; then
    local enrolled_id enrolled_name
    read -r enrolled_id enrolled_name < <(awk 'NF >= 2 { print $1, $2; exit }' /var/ossec/etc/client.keys)
    if [[ -n "$enrolled_id" ]]; then
      log "NOTICE: Existing Wazuh enrollment detected (ID=$enrolled_id, name=$enrolled_name). WAZUH_AGENT_GROUP is applied during enrollment only; add this Agent to the desired group on the Manager with: ./apply-manager-config.sh '$WAZUH_AGENT_GROUP' '$enrolled_id'"
      if [[ -n "$WAZUH_AGENT_NAME" && "$enrolled_name" != "$WAZUH_AGENT_NAME" ]]; then
        log "WARNING: Requested Agent name '$WAZUH_AGENT_NAME' differs from enrolled name '$enrolled_name'. This deployment will not rename or re-enrol an existing Agent; handle any rename through the approved Wazuh re-enrollment process."
      fi
    fi
  fi

  configure_agent_manager_address
  systemctl enable wazuh-agent
  if [[ "$package_changed" == true || "$AGENT_CONFIG_CHANGED" == true ]]; then
    [[ "$package_changed" != true ]] || systemctl daemon-reload
    systemctl restart wazuh-agent
  elif ! systemctl is-active --quiet wazuh-agent; then
    systemctl start wazuh-agent
  else
    log "Wazuh Agent is already enabled and active; restart skipped"
  fi
}
