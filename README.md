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

## Windows endpoint implementation

A separate Windows implementation is under development in the feature/windows-native-defender branch. It uses Microsoft Defender Antivirus, Windows Security Auditing/Event Logs, Wazuh Syscollector and Wazuh FIM. ClamAV and Sysmon are not installed by default.

See windows/README.md for the current implementation.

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
2. Configure the Agent to report to the supplied Manager address and join the configured group during enrollment. Existing Agents require a Manager-side group assignment.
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
| `WAZUH_AGENT_GROUP` | `linux-servers` | Wazuh group assigned during enrollment. Existing Agents must be added from the Manager. |
| `WAZUH_AGENT_VERSION` | Empty | Optional exact Wazuh Agent package version. |
| `ENABLE_AUDITD_ENHANCED_PROFILE` | `true` | Enables the additional targeted Auditd watches. |
| `ENABLE_YARA_METADATA_PROFILE` | `true` | Includes YARA rule metadata in detections. |
| `SCAN_HOUR` / `SCAN_MINUTE` | `2` / `15` | Daily scan time in the VM's local time. |
| `SCAN_PATHS` | `/home /tmp /var/tmp /opt /usr/local/bin` | Directories included in scheduled scans. |
| `YARA_RULE_DIR` | `/opt/linux-security/yara-rules` | Directory for locally supplied `.yar`/`.yara` files. |

No third-party YARA rule pack is bundled. Add only trusted, reviewed rules to the configured YARA directory. Keep local configuration and any enrollment password private; do not commit credentials or environment-specific values.

The enhanced Auditd profile does not clear existing Auditd rules and does not enable system-wide `execve` auditing. See [Detection profiles](docs/detection-profiles.md) for scope and tuning notes.

## Wazuh Manager integration

Run these steps on the **Wazuh master only**—not on a worker, indexer, dashboard, or endpoint. The examples assume Ubuntu/Debian and the default Wazuh 4.x installation path (`/var/ossec`).

**1. Clone the repository on the master**

```bash
sudo apt update
sudo apt install -y git
sudo git clone https://github.com/superlaser97/vm-security-deployment.git /opt/vm-security-deployment
```

If the repository is already present, update it instead:

```bash
sudo git -C /opt/vm-security-deployment pull --ff-only
```

**2. Enter the Manager configuration directory**

```bash
cd /opt/vm-security-deployment/wazuh-manager
```

**3. Review the selected detection profiles**

```bash
sudo nano profiles.conf
```

Keep the Auditd and YARA profile switches aligned with the endpoint settings in `config/deployment.conf`.

**4. Apply the Manager configuration and run the rule tests**

```bash
sudo ./apply-manager-config.sh linux-servers
```

The helper creates the `linux-servers` group if it does not already exist. It validates rule IDs and every referenced parent rule, validates the shared `agent.conf`, runs `wazuh-analysisd -t`, and executes synthetic `wazuh-logtest` assertions for the expected final rule IDs. If rule assertions fail after managed files have changed, the helper restores the previous managed files instead of declaring the installation successful.

For an already-enrolled Agent, pass its ID as the optional second argument to add it to the group without removing its other group memberships:

```bash
sudo ./apply-manager-config.sh linux-servers 001
```

Get the Agent ID from `/var/ossec/bin/agent_groups -l -g linux-servers` or `/var/ossec/bin/manage_agents -l`. The endpoint installer reports when an existing enrollment prevents the configured group/name from being applied automatically. Changing an existing Agent's name requires the approved Wazuh re-enrollment process.

The JSON rules inherit from Wazuh's built-in JSON parent rule `86600`; Auditd rules inherit from `80700`. The Manager's installed ruleset must contain these parent rules. Wazuh synchronises master-managed rules and shared group configuration to workers; do not manually copy these files to individual workers.

After installing the Manager rules, import the [Linux VM Security Dashboard](docs/dashboard-setup.md) to get alert KPI cards, charts, endpoint/rule breakdowns and a recent-alert table under **Explore → Dashboards**.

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
- Clean scan completions are written to operational logs, not sent as Wazuh alerts. An empty operator-managed YARA rules directory is logged as a warning, not raised as a recurring Wazuh incident. A missing configured scan path produces a scanner coverage error and a non-zero scan exit status.
- The JSON event log is fixed at `/var/log/linux-security/events.json` to match the Manager shared configuration. Its directory is owned by `root:wazuh` with group traversal enabled, while the event file remains mode `0640`.
- If you change an endpoint's Manager address, an existing `client.keys` file is retained. Re-enrolment to a different Manager must be handled deliberately through your normal Wazuh process.
- Review local FIM/syscheck policy and test in a non-production VM before fleet-wide deployment.

## Documentation

- [Wazuh server cluster setup](docs/wazuh-server-cluster-setup.md) — distributed indexer, Manager master/workers, dashboard, load balancer, certificates, ports and validation.
- [Detection profiles](docs/detection-profiles.md) — enhanced Auditd monitoring, YARA metadata, rule behaviour and tuning.
- [Wazuh rule reference](docs/rule-reference.md) — project rule IDs, descriptions and alert levels.
- [Dashboard setup](docs/dashboard-setup.md) — import the pre-filtered Linux VM Security dashboard and saved searches.
- [Dependencies and maintenance](docs/dependencies-and-maintenance.md) — package sources, dependencies, version compatibility, updates, rollback and maintenance.

## License

This project is licensed under the [MIT License](LICENSE).
