# Linux VM Security Deployment

Modular Linux VM security deployment package for Wazuh Agent, ClamAV, auditd and YARA.

## Quick install on a Linux VM

The bootstrap installer downloads the repository over HTTPS, extracts it into a temporary directory, and runs the normal deployment script. Logs and verification reports are retained under /var/log/linux-security-deployment.

For a one-line installation with a Wazuh Manager/load-balancer address:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh | sudo bash -s -- --manager wazuh-lb.example.internal

Use an IP address in the same option when preferred:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh | sudo bash -s -- --manager 192.0.2.10

Omit --manager to be prompted for the address:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh | sudo bash

The bootstrap accepts --ref to select a branch, tag, or commit. For repeatable deployments, pin both the bootstrap URL and downloaded source to the same reviewed commit:

    curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/COMMIT_SHA/install.sh | sudo bash -s -- --ref COMMIT_SHA --manager 192.0.2.10

**Security note:** piping a remote script into a root shell executes downloaded code with full system privileges. Review the installer and the selected repository ref first. Pinning a reviewed commit avoids silently changing to a newer main branch revision.

## Manual installation

Clone the public repository:

    git clone https://github.com/superlaser97/vm-security-deployment.git
    cd vm-security-deployment

Run the installer with the Manager address:

    sudo ./deploy.sh --manager 192.0.2.10

You can also run sudo ./deploy.sh without --manager; it prompts when the config still contains the example placeholder. Use --help to see the supported arguments.

## Repeat-safe deployment

The endpoint installer is designed to converge on the configured state when run repeatedly. It checks for missing OS packages rather than reinstalling the full package set, leaves an installed Wazuh Agent version unchanged unless WAZUH_AGENT_VERSION explicitly requests a different version, and only rewrites managed configuration files when their content or mode differs. Auditd rules are reloaded only when managed rules changed or representative managed keys are not active. The Wazuh Agent is restarted only after a package or Manager-address configuration change, or started if it is inactive.

The selected Wazuh Manager/load-balancer address is saved in /etc/linux-security/wazuh-manager and reused on later runs when the repository config still contains its example placeholder. Existing event and operational logs are preserved. The installer does not automatically delete an existing Wazuh client key when changing Manager addresses; re-enrolment to a different Manager must be handled deliberately.

The Manager-side apply script also skips file replacement, backup creation and service restart when its managed rules and selected group's agent.conf already match the repository.

## Components

- Wazuh Agent – forwards endpoint telemetry to an existing central Wazuh Manager.
- ClamAV – signature-based malware scanning and signature updates.
- auditd – baseline configuration monitoring plus optional enhanced Linux activity auditing.
- YARA – scans files against locally supplied trusted YARA rules and can attach rule metadata to detections.

The endpoint integration writes detections and scan/integration errors to /var/log/linux-security/events.json. Clean scan completions remain in the operational log and are not sent as Wazuh alerts.

## Before deployment

Supply the Wazuh Manager or load-balancer DNS name/IP using --manager, or enter it when prompted. The address is written into the Wazuh Agent package deployment configuration; it can be supplied before the Manager is online, but the Agent will not connect until the server/listener and network path are available. Check the installed Wazuh Manager version and set a compatible WAZUH_AGENT_VERSION where appropriate. Keep any local enrollment password/configuration private.

The package targets Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux 9, AlmaLinux 9 and RHEL 9 (best effort; repository requirements vary). Validate each exact image and Wazuh version in disposable VMs before production use. It has not been tested against your live Wazuh Manager or every distribution variant.

## Endpoint deployment

Edit config/deployment.conf, then run:

    chmod 600 config/deployment.conf
    chmod +x deploy.sh
    sudo ./deploy.sh --manager wazuh-lb.example.internal

Default scan schedule is 02:15 VM local time. Default scan paths are /home /tmp /var/tmp /opt /usr/local/bin. Add reviewed .yar or .yara files to /opt/linux-security/yara-rules; no third-party YARA signatures are bundled.

### Optional endpoint profiles

The defaults enable both enhancements:

- ENABLE_AUDITD_ENHANCED_PROFILE=true adds narrowly scoped audit watches for shell persistence, SSH keys, systemd, dynamic-loader, firewall, audit and kernel-module configuration, plus execution watches for selected high-risk administration tools.
- ENABLE_YARA_METADATA_PROFILE=true asks YARA to include rule metadata in detection events. Rule metadata can include description, author, reference and severity. Missing or unrecognised severity metadata defaults to high so detections are not silently downgraded.

Set either value to false in config/deployment.conf to disable that endpoint feature. The Auditd profile writes a separate 60-linux-security-enhanced.rules file and does not clear existing audit rules. It does not enable system-wide execve auditing.

## Wazuh server cluster setup

For a full distributed Wazuh deployment, follow [Wazuh Server Cluster Setup](docs/wazuh-server-cluster-setup.md) before configuring endpoint agents. It covers the indexer cluster, Wazuh server master/workers, dashboard, load balancer, firewall ports, certificates, version alignment, validation, and the point at which to install this repository's custom rules. This repository does not install the Wazuh central components.

## Wazuh Manager central configuration

Run these steps on the **Wazuh master node only**. Do not run the helper on a worker, indexer, dashboard, or endpoint VM. The examples below assume the Wazuh 4.x installation path (/var/ossec) and an Ubuntu/Debian Manager.

1. Install Git if it is not already installed:

       sudo apt update
       sudo apt install -y git

2. Clone the repository onto the Wazuh master:

       sudo git clone https://github.com/superlaser97/vm-security-deployment.git /opt/vm-security-deployment

   If the repository is already present at that path, do not clone it again. Update the existing checkout when appropriate with:

       sudo git -C /opt/vm-security-deployment pull --ff-only

3. Change into the Manager configuration directory:

       cd /opt/vm-security-deployment/wazuh-manager

   Run the remaining commands from this directory. This is important because the helper reads its rule XML files, profiles, and validation script relative to its own location.

4. Check that the `linux-servers` agent group exists:

       sudo /var/ossec/bin/agent_groups -l

   If `linux-servers` is not listed, create it:

       sudo /var/ossec/bin/agent_groups -a -g linux-servers -q

   Run the list command again to confirm the group is present.

5. Review the centrally installed Auditd and YARA profile switches:

       sudo nano profiles.conf

   Keep these settings aligned with `ENABLE_AUDITD_ENHANCED_PROFILE` and `ENABLE_YARA_METADATA_PROFILE` in the endpoint's `config/deployment.conf`.

6. Apply the Manager configuration:

       sudo ./apply-manager-config.sh linux-servers

7. Run the synthetic rule tests:

       sudo ./test-rules.sh

The helper backs up existing managed rules and `agent.conf` only when a managed file needs changing, checks incoming rule IDs against installed Wazuh rules, validates `agent.conf`, runs the Manager analysis configuration test, and restarts the Manager only after a change. Re-running it with identical source files is a no-op apart from validation and service health checks. It installs only this project's base rules and the selected profiles. It does not install SOCFortress's full ruleset or change global decoder exclusions.

Wazuh synchronises the master-managed rules and shared group configuration to the workers. Do not manually copy these files to individual workers. The test script uses synthetic events; confirm the rule IDs reported by `wazuh-logtest` on your actual Manager. Review existing FIM/syscheck policy and clustered-manager change procedures before applying.

## Custom rule IDs

| Rule ID | Detection | Level |
|---:|---|---:|
| 100500 | ClamAV malware detection | 12 |
| 100501 | YARA match | 12 |
| 100502 | Scanner/integration error | 8 |
| 100510–100513 | Baseline identity, privilege, SSH and cron changes | 7–10 |
| 100599 | Explicit integration-test event | 3 |
| 110100–110115 | Optional enhanced Auditd detections | 5–12 |
| 110200–110202 | Optional YARA metadata severity mapping | 5–14 |

The optional enhanced IDs are in a separate range from the base rules. The Manager installer checks for conflicts before installation. Rule IDs must still be reviewed against any local rules added after the installer runs.

## Tests

    python3 tests/test-scanner.py
    python3 tests/test-rule-files.py
    sudo ./tests/test-endpoint.sh
    sudo ./tests/test-endpoint.sh --emit-test-event

On the Wazuh Manager:

    sudo ./test-rules.sh

The offline scanner test uses stub binaries and harmless fixtures; it does not use malware. Synthetic manager events do not prove live endpoint-to-manager delivery.

## External dependencies and maintenance

See [External Dependencies, Integration and Maintenance](docs/dependencies-and-maintenance.md) for the dependency register, official package sources, integration data flow, version compatibility, update/rollback procedures, YARA rule-pack provenance requirements and release checklist. Review it before changing package sources, tool versions, YARA rules or Wazuh Manager rules.

## SOCFortress reference

The enhanced Auditd/YARA detection concepts were reviewed against [SOCFortress Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules), particularly its [Auditd](https://github.com/socfortress/Wazuh-Rules/tree/main/Auditd) and [YARA](https://github.com/socfortress/Wazuh-Rules/tree/main/Yara) examples. This project uses a separately maintained, selective implementation that preserves its JSON event pipeline and Wazuh's native Auditd decoders; it does not run the SOCFortress bulk installer or wholesale-copy its rule files. SOCFortress is not affiliated with this project.

## Public repository safety and operations

No credentials, private keys or internal network addresses are included in this source tree. The default Manager address is a documentation placeholder. The .gitignore is only a safeguard; review changes before every commit. Do not commit secrets, tokens, certificates, enrollment passwords, logs or environment-specific configuration.

Daily recursive scanning can consume CPU, memory and disk I/O. Tune paths and schedule for the workload. Audit rules are a starter policy, not a complete compliance profile. The package does not install Wazuh Manager/Indexer/Dashboard, enable a firewall, change SSH access, quarantine detections or emit clean-scan alerts.
