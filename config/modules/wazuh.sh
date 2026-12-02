install_wazuh_agent() {
  log "Configuring official Wazuh package repository"
  if [[ "$OS_FAMILY" == debian ]]; then
    install -d -m 0755 /usr/share/keyrings
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
    chmod 0644 /usr/share/keyrings/wazuh.gpg
    printf '%s\n' 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
    apt-get update
    export WAZUH_MANAGER WAZUH_AGENT_NAME WAZUH_AGENT_GROUP
    [[ -z "${WAZUH_REGISTRATION_PASSWORD:-}" ]] || export WAZUH_REGISTRATION_PASSWORD
    if [[ -n "${WAZUH_AGENT_VERSION:-}" ]]; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y "wazuh-agent=${WAZUH_AGENT_VERSION}"
    else
      log "WARNING: latest available Wazuh 4.x agent selected; confirm compatibility with Manager."
      DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
    fi
    apt-mark hold wazuh-agent >/dev/null
  else
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/yum.repos.d/wazuh.repo <<'REPO'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=Wazuh repository
baseurl=https://packages.wazuh.com/4.x/yum/
REPO
    export WAZUH_MANAGER WAZUH_AGENT_NAME WAZUH_AGENT_GROUP
    [[ -z "${WAZUH_REGISTRATION_PASSWORD:-}" ]] || export WAZUH_REGISTRATION_PASSWORD
    if [[ -n "${WAZUH_AGENT_VERSION:-}" ]]; then
      dnf install -y "wazuh-agent-${WAZUH_AGENT_VERSION}"
    else
      log "WARNING: latest available Wazuh 4.x agent selected; confirm compatibility with Manager."
      dnf install -y wazuh-agent
    fi
    sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/wazuh.repo
  fi
  systemctl daemon-reload
  systemctl enable wazuh-agent
  systemctl restart wazuh-agent
}
