# Cross-platform VM Security Deployment

[![Validate deployment package](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/superlaser97/vm-security-deployment/actions/workflows/validate.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platforms: Linux and Windows](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)

A modular endpoint security deployment package for Linux and Windows virtual machines, forwarding endpoint telemetry to an existing Wazuh environment. The Linux implementation uses ClamAV, Auditd and YARA; the separate Windows implementation prioritises Microsoft Defender Antivirus and native Windows security telemetry.

> [!IMPORTANT]
> **This repository does not install the central Wazuh platform.** You must already have a Wazuh Manager (or Manager load balancer) for endpoint reporting. Wazuh Indexer, Dashboard and distributed server-cluster deployment are outside the endpoint installer.

## What it provides

| Component | Purpose |
|---|---|
| **Wazuh Agent** | Sends Linux and Windows endpoint telemetry to your existing Wazuh Manager. |
| **Linux antivirus** | ClamAV + FreshClam performs scheduled malware scans and signature updates. |
| **Windows antivirus** | Microsoft Defender Antivirus provides native real-time protection, scheduled maintenance scans and malware events. No additional antivirus is installed by default. |
| **Linux auditing** | Auditd monitors account, privilege, SSH, cron and selected persistence changes. |
| **Windows auditing** | Windows Security Auditing and Event Logs provide native account, logon, process and policy-change telemetry. Audit policy is managed through GPO/MDM or an approved endpoint policy. |
| **YARA** | Used by the Linux scanner against operator-supplied rules. A Windows YARA integration is not part of the current Windows installer. |
| **File integrity** | Wazuh FIM monitors selected Linux files and Windows files/registry locations. |
| **Event integration** | Linux scanner detections/errors are emitted as JSON; Windows Defender events are collected from the native Defender Operational event channel. |

The Linux deployment configures a daily ClamAV/YARA scan (default: **02:15 VM local time**), log rotation and post-installation checks. Windows uses Defender's built-in real-time protection and maintenance scanning; the Windows deployment does not add a second antivirus scheduler unless an administrator explicitly requests a daily quick-scan time.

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

  subgraph WIN["Protected Windows VM"]
    DEF["Microsoft Defender Antivirus"]
    WEVT["Defender Operational + Windows Event Logs"]
    WAFIM["Wazuh FIM: selected files and registry"]
    WAGENT["Wazuh Agent"]
    DEF --> WEVT
    WEVT --> WAGENT
    WAFIM --> WAGENT
  end

  RULES["Project rules and shared Agent configuration"] --> MANAGER["Existing Wazuh Manager"]
  AGENT -->|"Endpoint telemetry"| MANAGER
  MANAGER --> INDEXER["Wazuh Indexer"]
  INDEXER --> DASH["Wazuh Dashboard"]
```

The Manager-side rules and operating-system-specific shared Agent configurations are supplied separately in `wazuh-manager/`. Apply configuration on the Wazuh master; the cluster synchronises shared group configuration to workers. Do not manually copy synchronised files to workers.

## Choose your starting point

| Your task | Start here |
|---|---|
| Protect a Linux VM that reports to an existing Wazuh Manager | [Linux endpoint quick start](#linux-endpoint-quick-start) |
| Protect a Windows VM using Microsoft Defender and Wazuh | [Windows endpoint quick start](#windows-endpoint-quick-start) |
| Install this project's custom rules and shared Agent configuration | [Wazuh Manager integration](#wazuh-manager-integration) |
| Build a distributed Wazuh environment | [Wazuh server cluster setup](docs/wazuh-server-cluster-setup.md) |
| Understand Linux Auditd/YARA and Windows Defender integration | [Detection profiles](docs/detection-profiles.md) |
| Review software sources, compatibility and maintenance | [Dependencies and maintenance](docs/dependencies-and-maintenance.md) |
| See every custom rule ID and alert level | [Wazuh rule reference](docs/rule-reference.md) |

## Windows endpoint implementation

The Windows implementation is maintained separately from the Linux scripts in the `feature/windows-native-defender` branch and [draft pull request #2](https://github.com/superlaser97/vm-security-deployment/pull/2). It uses Microsoft Defender Antivirus, Windows Event Channels, Wazuh Syscollector and Wazuh FIM. It does not install ClamAV or Sysmon by default. Review [Windows endpoint implementation](windows/README.md) for deployment instructions and current limitations.

## Linux endpoint prerequisites

- An existing Wazuh 4.x Manager or load-balancer address that the endpoint can reach.
- Root or `sudo` access on the Linux endpoint.
- Git and network access to the required operating-system and Wazuh package repositories, plus ClamAV signature update services.
- A compatible Wazuh Agent version. A fresh installation uses the available Wazuh 4.x Agent package unless you pin `WAZUH_AGENT_VERSION` in the configuration.

The Linux deployment script currently accepts Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux 9, AlmaLinux 9 and RHEL 9. Package availability and repository behaviour can vary; validate the exact OS image and Wazuh version in a disposable VM before wider deployment.

## Windows endpoint prerequisites

- 64-bit Windows 10/11 or Windows Server 2016, 2019, 2022 or 2025.
- Windows PowerShell 5.1 or later, run as Administrator.
- Network access to the Wazuh Manager/load balancer on TCP 1514 (agent reporting) and TCP 1515 (enrollment), plus HTTPS access to the official Wazuh package repository for a fresh Agent installation.
- Microsoft Defender Antivirus installed and available. The installer checks its status and does not override third-party antivirus, passive mode, tamper protection, Group Policy or MDM settings.
- A Wazuh Manager 4.x deployment with a `windows-servers` agent group created before enrollment.

The Windows installer currently supports Windows 10/11 and Windows Server 2016 or later on 64-bit systems. See [Windows endpoint implementation](windows/README.md) for details.

## Linux endpoint quick start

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

## Windows endpoint quick start

Run an elevated Windows PowerShell 5.1 session on the VM:

```powershell
git clone https://github.com/superlaser97/vm-security-deployment.git
cd vm-security-deployment
Set-ExecutionPolicy -Scope Process Bypass
.\windows\deploy.ps1 -Manager \"wazuh-manager.example.internal\"
```

The installer checks the Windows/Defender state, downloads the official Wazuh Agent MSI, validates its Authenticode signature and enrolls a new Agent in `windows-servers`. Existing Agent installations are not silently re-enrolled or repointed. The default Windows profile uses Defender events and selected FIM paths/registry keys; it does not install ClamAV or Sysmon. Full instructions and limitations are in [windows/README.md](windows/README.md).

## Linux configuration

The Linux endpoint settings are in `config/deployment.conf`. The command-line `--manager` value takes precedence over `WAZUH_MANAGER` in that file. Windows deployment parameters are passed to `windows/deploy.ps1`; see [Windows endpoint implementation](windows/README.md).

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

### Configure Windows shared Agent settings on the Wazuh Manager

If the `windows-servers` group does not already exist, create it first. Then copy its shared configuration on the Wazuh master:

```bash
sudo /var/ossec/bin/agent_groups -a -g windows-servers -q
sudo install -d -o wazuh -g wazuh -m 0750 /var/ossec/etc/shared/windows-servers
sudo install -o wazuh -g wazuh -m 0640 windows/agent.conf /var/ossec/etc/shared/windows-servers/agent.conf
sudo /var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/windows-servers/agent.conf
sudo systemctl restart wazuh-manager
```

Use your normal Manager change procedure and verify the service after restart. The configuration collects Microsoft Defender Operational events and enables selected Windows FIM locations. Wazuh's built-in Windows Defender rules are used; the Linux `apply-manager-config.sh` does not install or modify Windows rules.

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

### Windows endpoint verification

Run in an elevated PowerShell session:

```powershell
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20
Get-Service WazuhSvc
Get-Content "$env:ProgramFiles(x86)\ossec-agent\ossec.log" -Tail 50
```

See [Windows endpoint implementation](windows/README.md) for on-demand scan and event collection checks.

## Tests and CI

From the repository root, the offline test suite includes:

```bash
python3 tests/test-scanner.py
python3 tests/test-rule-files.py
python3 tests/test-deployment-config.py
python3 tests/test-windows-package.py
bash tests/test-idempotency.sh
```

GitHub Actions also checks Python and shell syntax, Linux scanner/rule tests, Dashboard saved objects and the Windows package structure on pushes and pull requests. See the [validation workflow](.github/workflows/validate.yml).

## Scope and operational notes

- This project deploys Linux and Windows endpoint components and supplies optional Manager-side rules/shared configuration. It does **not** install Wazuh Manager, Indexer, Dashboard or a load balancer.
- YARA rules are operator-supplied for the Linux implementation; no third-party signatures are downloaded automatically. A Windows YARA integration is not included in the current Windows installer.
- Windows uses Microsoft Defender Antivirus and native Defender events. The project does not install ClamAV or Sysmon on Windows by default.
- Scans can consume CPU, memory and disk I/O. Tune paths and schedule for the VM workload.
- Auditd rules are a starter monitoring policy, not a complete compliance profile.
- Clean scan completions are written to operational logs, not sent as Wazuh alerts. An empty operator-managed YARA rules directory is logged as a warning, not raised as a recurring Wazuh incident. A missing configured scan path produces a scanner coverage error and a non-zero scan exit status.
- The JSON event log is fixed at `/var/log/linux-security/events.json` to match the Manager shared configuration. Its directory is owned by `root:wazuh` with group traversal enabled, while the event file remains mode `0640`.
- If you change an endpoint's Manager address, an existing `client.keys` file is retained. Re-enrolment to a different Manager must be handled deliberately through your normal Wazuh process.
- Review local FIM/syscheck policy and test in a non-production VM before fleet-wide deployment.

## Documentation

- [Wazuh server cluster setup](docs/wazuh-server-cluster-setup.md) — distributed indexer, Manager master/workers, dashboard, load balancer, certificates, ports, Linux/Windows endpoint onboarding and validation.
- [Detection profiles](docs/detection-profiles.md) — enhanced Auditd monitoring, YARA metadata, rule behaviour and tuning.
- [Wazuh rule reference](docs/rule-reference.md) — project rule IDs, descriptions and alert levels.
- [Dashboard setup](docs/dashboard-setup.md) — import the pre-filtered Linux VM Security dashboard and saved searches.
- [Dependencies and maintenance](docs/dependencies-and-maintenance.md) — Linux/Windows software sources, dependencies, version compatibility, updates, rollback and maintenance.
- [Windows endpoint implementation](windows/README.md) — Defender-first deployment, Wazuh configuration, verification and current limitations.

## License

This project is licensed under the [MIT License](LICENSE).
