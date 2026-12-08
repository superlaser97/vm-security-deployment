# Linux VM Security Deployment

[![Validate deployment package](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey)

A modular deployment package that adds endpoint security monitoring and malware scanning to Linux virtual machines, with telemetry forwarded to an existing Wazuh environment.

> [!IMPORTANT]
> **This repository does not install the central Wazuh platform.** You must already have a Wazuh Manager (or Manager load balancer) for endpoint reporting. Wazuh Indexer, Dashboard and distributed server-cluster deployment are outside the endpoint installer.

## What it provides

| Component | Purpose |
|---|---|
| **Wazuh Agent** | Sends endpoint events and Auditd telemetry to your Wazuh Manager. |
| **ClamAV + FreshClam** | Performs scheduled malware scans and updates ClamAV signatures. |
| **Auditd** | Monitors baseline account, privilege, SSH and cron changes, with an optional enhanced activity profile. |
| **YARA** | Scans configured paths against operator-supplied YARA rules. Optional metadata can enrich detections. |
| **Event integration** | Writes scanner detections and scan errors as JSON for Wazuh collection. |

The package configures a daily scan (default: **02:15 VM local time**), log rotation and post-installation checks. Its deployment scripts are designed to avoid unnecessary package operations, file rewrites and service restarts when the managed configuration is already current.

## How the pieces fit together

```mermaid
flowchart LR
  subgraph EP["Protected Linux VM"]
    CLAM["ClamAV"]
    YARA["YARA"]
    SCAN["Scheduled scan integration"]
    JSON[("events.json")]
    AUDIT["Auditd"]
    AUDITLOG[("audit.log")]
    AGENT["Wazuh Agent"]
    CLAM --> SCAN
    YARA --> SCAN
    SCAN --> JSON
    AUDIT --> AUDITLOG
    JSON --> AGENT
    AUDITLOG --> AGENT
  end

  RULES["Project rules and shared Agent configuration"] --> MANAGER["Existing Wazuh Manager"]
  AGENT -->|"Endpoint telemetry"| MANAGER
  MANAGER --> INDEXER["Wazuh Indexer"]
  INDEXER --> DASH["Wazuh Dashboard"]
```

The Manager-side rules and shared Agent configuration are supplied separately in `wazuh-manager/`. In a distributed Wazuh deployment, apply them on the master as described below; do not manually copy synchronised files to workers.

## Choose your starting point

| Your task | Start here |
|---|---|
| Protect a Linux VM that reports to an existing Wazuh Manager | [Endpoint quick start](#endpoint-quick-start) |
| Install this project's custom rules and shared Agent configuration | [Wazuh Manager integration](#wazuh-manager-integration) |
| Build a distributed Wazuh environment | [Wazuh server cluster setup](docs/wazuh-server-cluster-setup.md) |
| Understand the enhanced Auditd and YARA detections | [Detection profiles](docs/detection-profiles.md) |
| Review software sources, compatibility and maintenance | [Dependencies and maintenance](docs/dependencies-and-maintenance.md) |
| See every custom rule ID and alert level | [Wazuh rule reference](docs/rule-reference.md) |

## Before you install

- An existing Wazuh 4.x Manager or load-balancer address that the endpoint can reach.
- Root or `sudo` access on the Linux endpoint.
- Git and network access to the required operating-system and Wazuh package repositories, plus ClamAV signature update services.
- A compatible Wazuh Agent version. A fresh installation uses the available Wazuh 4.x Agent package unless you pin `WAZUH_AGENT_VERSION` in the configuration.

The deployment script currently accepts Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux 9, AlmaLinux 9 and RHEL 9. Package availability and repository behaviour can vary; validate the exact OS image and Wazuh version in a disposable VM before wider deployment.

## Endpoint quick start

Run these commands on the **Linux VM you want to protect**.

**1. Clone the repository**

```bash
git clone https://github.com/superlaser97/vm-security-deployment.git
```

**2. Enter the project directory**

```bash
cd vm-security-deployment
```

**3. Run the deployment**

Replace the example address with your Wazuh Manager or load-balancer DNS name/IP:

```bash
sudo ./deploy.sh --manager <WAZUH_MANAGER_OR_LOAD_BALANCER>
```

The deployment will:

1. Install the required packages and Wazuh Agent.
2. Configure the Agent to report to the supplied Manager address and join the configured group.
3. Configure ClamAV signature updates and Auditd rules.
4. Install the YARA scanning integration and create its rule directory.
5. Configure the daily scan, JSON event log and log rotation.
6. Run post-installation verification and write a report.

You can omit `--manager` when running interactively; the script prompts for the address if the example placeholder is still configured. **Always pass `--manager` for unattended/non-interactive deployment.**

<details>
<summary><strong>Alternative: bootstrap installation without cloning the repository</strong></summary>

The bootstrap downloads the repository archive into a temporary directory and invokes the same deployment script:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/install.sh | sudo bash -s -- --manager <WAZUH_MANAGER_OR_LOAD_BALANCER>
```

The bootstrap also accepts `--ref` to select a branch, tag or commit. For repeatable deployments, pin both the installer URL and downloaded source to the same reviewed commit:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/<COMMIT_SHA>/install.sh | sudo bash -s -- --ref <COMMIT_SHA> --manager <WAZUH_MANAGER_OR_LOAD_BALANCER>
```

> [!WARNING]
> Piping a remote script into a root shell executes downloaded code with full system privileges. Review the installer and source revision first. Prefer a reviewed, pinned commit for controlled deployments.

</details>

## Configuration

The main endpoint settings are in `config/deployment.conf`. The command-line `--manager` value takes precedence over `WAZUH_MANAGER` in that file.

| Setting | Default | Description |
|---|---|---|
| `WAZUH_MANAGER` | Example placeholder | Manager or load-balancer DNS name/IP. |
| `WAZUH_AGENT_NAME` | Host FQDN | Optional Agent name. |
| `WAZUH_AGENT_GROUP` | `linux-servers` | Wazuh group for the Agent. Create the group on the Manager first. |
| `WAZUH_AGENT_VERSION` | Empty | Optional exact Wazuh Agent package version. |
| `ENABLE_AUDITD_ENHANCED_PROFILE` | `true` | Enables the additional targeted Auditd watches. |
| `ENABLE_YARA_METADATA_PROFILE` | `true` | Includes YARA rule metadata in detections. |
| `SCAN_HOUR` / `SCAN_MINUTE` | `2` / `15` | Daily scan time in the VM's local time. |
| `SCAN_PATHS` | `/home /tmp /var/tmp /opt /usr/local/bin` | Directories included in scheduled scans. |
| `YARA_RULE_DIR` | `/opt/linux-security/yara-rules` | Directory for locally supplied `.yar`/`.yara` files. |

No third-party YARA rule pack is bundled. Add only trusted, reviewed rules to the configured YARA directory. Keep local configuration and any enrollment password private; do not commit credentials or environment-specific values.

The enhanced Auditd profile does not clear existing Auditd rules and does not enable system-wide `execve` auditing. See [Detection profiles](docs/detection-profiles.md) for scope and tuning notes.

## Wazuh Manager integration

This step installs the project's custom rules and shared Agent configuration. Run it on the **Wazuh master only**—not on a worker, indexer, dashboard or endpoint. The commands below assume Ubuntu/Debian and the default Wazuh 4.x path, `/var/ossec`.

**1. Install Git and clone the repository on the master**

```bash
sudo apt update
sudo apt install -y git
sudo git clone https://github.com/superlaser97/vm-security-deployment.git /opt/vm-security-deployment
```

If the repository already exists at that path, update it instead of cloning again:

```bash
sudo git -C /opt/vm-security-deployment pull --ff-only
```

**2. Enter the Manager configuration directory**

```bash
cd /opt/vm-security-deployment/wazuh-manager
```

Run the following commands from this directory.

**3. Ensure the `linux-servers` Agent group exists**

```bash
sudo /var/ossec/bin/agent_groups -l
```

If `linux-servers` is not listed, create it:

```bash
sudo /var/ossec/bin/agent_groups -a -g linux-servers -q
```

**4. Review the Manager-side profile settings**

```bash
sudo nano profiles.conf
```

Keep `ENABLE_AUDITD_ENHANCED_PROFILE` and `ENABLE_YARA_METADATA_PROFILE` aligned with the endpoint settings in `config/deployment.conf`.

**5. Apply the rules and shared Agent configuration**

```bash
sudo ./apply-manager-config.sh linux-servers
```

**6. Run the synthetic rule tests**

```bash
sudo ./test-rules.sh
```

The helper validates the incoming rules and shared configuration, backs up managed files when changes are needed, and restarts the local Manager only when its managed files change. Wazuh synchronises master-managed rules and shared group configuration to workers. Do not manually copy these files to individual workers. For clustered deployments, follow the [cluster guide](docs/wazuh-server-cluster-setup.md) for synchronisation checks and coordinated operational steps.

## Verification and logs

On an installed endpoint, check the main services:

```bash
sudo systemctl status wazuh-agent auditd
```

Useful endpoint files:

| Path | Purpose |
|---|---|
| `/var/log/linux-security/events.json` | JSON detections and scanner/integration errors collected by Wazuh. |
| `/var/log/linux-security/scan.log` | Scanner operational log. |
| `/etc/linux-security/security-scan.json` | Generated scanner configuration. |
| `/opt/linux-security/yara-rules/` | Locally supplied YARA rules. |
| `/var/log/linux-security-deployment/` | Bootstrap logs and verification reports when using `install.sh`. |

A direct `sudo ./deploy.sh` run stores its logs and verification report in the repository's `logs/` directory by default.

For endpoint checks after installation, run from the repository root:

```bash
sudo ./tests/test-endpoint.sh
```

To append a harmless synthetic integration event to the endpoint JSON event log:

```bash
sudo ./tests/test-endpoint.sh --emit-test-event
```

The Manager's `test-rules.sh` uses synthetic events to check rule matching. It does not prove that a live endpoint can reach the Manager or that end-to-end event delivery is working.

## Tests and CI

From the repository root, the offline test suite includes:

```bash
python3 tests/test-scanner.py
python3 tests/test-rule-files.py
python3 tests/test-deployment-config.py
bash tests/test-idempotency.sh
```

GitHub Actions also checks Python and shell syntax and runs these validation tests on pushes and pull requests. See the [validation workflow](.github/workflows/validate.yml).

## Scope and operational notes

- This project deploys endpoint components and supplies optional Manager-side rules/shared configuration. It does **not** install Wazuh Manager, Indexer, Dashboard or a load balancer.
- YARA rules are operator-supplied; no third-party signatures are downloaded automatically.
- Scans can consume CPU, memory and disk I/O. Tune paths and schedule for the VM workload.
- Auditd rules are a starter monitoring policy, not a complete compliance profile.
- Clean scan completions are written to operational logs, not sent as Wazuh alerts. This package does not quarantine files or configure the host firewall.
- If you change an endpoint's Manager address, an existing `client.keys` file is retained. Re-enrolment to a different Manager must be handled deliberately through your normal Wazuh process.
- Review local FIM/syscheck policy and test in a non-production VM before fleet-wide deployment.

## Documentation

- [Wazuh server cluster setup](docs/wazuh-server-cluster-setup.md) — distributed indexer, Manager master/workers, dashboard, load balancer, certificates, ports and validation.
- [Detection profiles](docs/detection-profiles.md) — enhanced Auditd monitoring, YARA metadata, rule behaviour and tuning.
- [Wazuh rule reference](docs/rule-reference.md) — project rule IDs, descriptions and alert levels.
- [Dependencies and maintenance](docs/dependencies-and-maintenance.md) — package sources, dependencies, version compatibility, updates, rollback and maintenance.

## License

This project is licensed under the [MIT License](LICENSE).
