# Linux VM Security Deployment

Modular Linux VM security deployment package for Wazuh Agent, ClamAV, auditd and YARA.

## Retrieve on a Linux VM

Clone the public repository:

    git clone https://github.com/superlaser97/vm-security-deployment.git
    cd vm-security-deployment

Or download the current source tree as a ZIP:

    curl -fL -o vm-security-deployment.zip https://github.com/superlaser97/vm-security-deployment/archive/refs/heads/main.zip
    unzip vm-security-deployment.zip
    cd vm-security-deployment-main

## Components

- Wazuh Agent – forwards endpoint telemetry to an existing central Wazuh Manager.
- ClamAV – signature-based malware scanning and signature updates.
- auditd – monitors selected identity, privilege, SSH and cron configuration changes.
- YARA – scans files against locally supplied trusted YARA rules.

The integration writes detections and scan/integration errors to /var/log/linux-security/events.json. Clean scan completions remain in the operational log and are not sent as Wazuh alerts.

## Before deployment

The Manager address in config/deployment.conf is a documentation placeholder: wazuh-manager.example.internal. Replace it with the Manager address reachable from the target VM. Check the installed Wazuh Manager version and set a compatible WAZUH_AGENT_VERSION where appropriate. Keep any local enrollment password/configuration private.

The package targets Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux 9, AlmaLinux 9 and RHEL 9 (best effort; repository requirements vary). Validate each exact image and Wazuh version in disposable VMs before production use. It has not been tested against your live Wazuh Manager or every distribution variant.

## Endpoint deployment

Edit config/deployment.conf, then run:

    chmod 600 config/deployment.conf
    chmod +x deploy.sh
    sudo ./deploy.sh

Default scan schedule is 02:15 VM local time. Default paths are /home /tmp /var/tmp /opt /usr/local/bin. Add reviewed .yar or .yara files to /opt/linux-security/yara-rules; no third-party rules are bundled.

## Wazuh Manager central configuration

Ensure the linux-servers group exists. Copy wazuh-manager/ to the Manager and run:

    sudo ./apply-manager-config.sh linux-servers
    sudo ./test-rules.sh

The helper backs up existing config, validates the shared agent.conf, tests Manager analysis configuration, and restarts the Manager. Review current FIM/syscheck policy and clustered-manager change procedures before applying.

## Custom rules

| Rule ID | Detection | Level |
|---:|---|---:|
| 100500 | ClamAV malware detection | 12 |
| 100501 | YARA match | 12 |
| 100502 | Scanner/integration error | 8 |
| 100510 | Auditd identity database change | 8 |
| 100511 | Auditd sudo privilege configuration change | 10 |
| 100512 | Auditd SSH configuration change | 8 |
| 100513 | Auditd cron configuration change | 7 |
| 100599 | Explicit integration-test event | 3 |

## Tests

    python3 tests/test-scanner.py
    sudo ./tests/test-endpoint.sh
    sudo ./tests/test-endpoint.sh --emit-test-event

Run sudo ./wazuh-manager/test-rules.sh on the Manager after custom rules are installed. Synthetic test events are not real detections.

## Public repository safety

No credentials, private keys or internal network addresses are included in this source tree. The default Manager address is a documentation placeholder. The .gitignore is only a safeguard; review staged changes before every commit. Do not commit secrets, tokens, certificates, enrollment passwords, logs or scan output.

Daily recursive scanning can consume CPU, memory and disk I/O. Tune schedule and paths for the workload. Audit rules are a starter policy, not a complete compliance profile. The package does not install Wazuh Manager/Indexer/Dashboard, enable a firewall, change SSH access, quarantine detections or emit clean-scan alerts.
