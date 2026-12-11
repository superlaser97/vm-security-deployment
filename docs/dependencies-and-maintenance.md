# External Dependencies, Integration and Maintenance

**Review date:** 2026-12-11  
**Applies to:** Linux endpoint implementation and the Windows implementation in `feature/windows-native-defender` / draft PR #2.

This guide identifies the external software, package repositories, native security components, signature/rule sources and CI actions used by both endpoint implementations. Linux uses ClamAV, FreshClam, Auditd and classic YARA; Windows prioritises Microsoft Defender Antivirus, Windows Event Logs, Windows Security Auditing and Wazuh FIM/Syscollector. It explains how each dependency integrates, who maintains it, how to update it safely and how to validate changes.

The optional `install.sh` bootstrap is **Linux-only**: it downloads a selected GitHub branch, tag or commit over HTTPS, extracts it into a temporary directory, and invokes `deploy.sh`. It requires curl and tar, and retains bootstrap deployment logs under `/var/log/linux-security-deployment`. The convenience curl | sudo bash form executes downloaded code as root; review the script and pin a reviewed commit for repeatable deployments. Windows uses the separate PowerShell implementation in `windows/` and does not use this bootstrap.

## 1. Dependency model

### Platform split

| Platform | Installer | Primary malware protection | Audit/event telemetry | Scheduled scanning |
|---|---|---|---|---|
| Linux | `deploy.sh` / `install.sh` | ClamAV + FreshClam; optional YARA | Auditd | Project daily scan wrapper (default 02:15 local time) |
| Windows | `windows/deploy.ps1` | Microsoft Defender Antivirus | Windows Defender Operational, Security/System/Application Event Logs and centrally managed Advanced Audit Policy | Defender's own maintenance schedule; optional explicit daily quick-scan time |

The two deployment paths are intentionally separate. Linux-specific dependencies and configuration under sections 3.1–3.6 below do not apply to Windows. Windows does not install ClamAV, FreshClam, Auditd, Bash, systemd, cron or logrotate.

### Repeat-run behaviour

The installer is intended to be idempotent for the same inputs: it installs only missing OS packages, keeps an installed Wazuh Agent version unless WAZUH_AGENT_VERSION explicitly requests a different one, writes project-managed files only when content or mode differs, avoids reloading Auditd when managed rules are already active, and avoids restarting active services when no configuration changed. It preserves event/operational log contents and stores the selected Manager address under /etc/linux-security/wazuh-manager so a subsequent bootstrap invocation does not prompt again when the repository config still contains its placeholder.

Changing Manager address is a deliberate configuration change. The installer updates the single Wazuh 4.x <client><server><address> field and backs up ossec.conf first. It refuses to rewrite configurations with multiple Manager address blocks, which may represent an intentional failover configuration. If an existing client.keys file is present, changing Manager address does not delete or replace it; re-enrolment must be handled through the normal Wazuh enrollment process.

Agent name and group are enrollment attributes. Re-running the endpoint installer on an already-enrolled Agent does not silently rename it or change its Manager-side group. The installer reports the current enrollment identity and gives the Manager-side command to add the Agent to the configured group. That operation adds the requested group and preserves other group memberships; use Wazuh's supported re-enrollment process for a name change.

The Manager-side helper avoids rewriting files or restarting Wazuh Manager when its managed rules and group agent.conf already match the source. A changed Manager configuration still triggers validation, backup, and service restart.


The project does not build or vendor the main security products. Endpoint packages are obtained from the operating-system repositories and the official Wazuh package repository. ClamAV obtains malware signatures separately through FreshClam. YARA rules are supplied and reviewed by the operator; the installer does not automatically download a third-party rule pack.

The Wazuh Manager is an existing external service. This repository installs an Agent on endpoints and supplies optional Manager-side configuration and custom rules. It does not install or operate the Manager, Indexer or Dashboard.

SOCFortress Wazuh-Rules is a reference source for selected Auditd and YARA detection ideas, not a runtime dependency. This project maintains its own XML profiles and JSON event format. Do not run the SOCFortress bulk installer on top of this project.

## 2. Linux external dependency register

| Dependency | Source used by this project | Role and integration point | Maintenance owner |
|---|---|---|---|
| Wazuh Agent | Official Wazuh APT/YUM/DNF repository at packages.wazuh.com/4.x | Endpoint agent; receives Manager configuration and forwards endpoint events | Wazuh platform administrator |
| Wazuh Manager | Existing Wazuh 4.x deployment; not installed here | Receives endpoint telemetry, applies shared agent.conf, native Auditd decoders and project XML rules | Wazuh platform administrator |
| ClamAV scanner | Distribution package repository; EPEL on supported Enterprise Linux hosts | clamscan scans configured paths during the daily scan | Linux OS/package administrator |
| FreshClam and signature database | Distribution package plus ClamAV mirror network | freshclam updates the malware signature database independently of the scanner | Linux OS/package administrator |
| Audit userspace | Distribution package repository (auditd or audit) plus host Linux kernel Audit subsystem | auditd, auditctl and augenrules load endpoint rules and write native audit events | Linux OS/security administrator |
| Classic YARA CLI | Distribution package repository; EPEL where available, or a reviewed upstream VirusTotal/YARA release | yara evaluates locally supplied .yar/.yara files; -m exposes rule metadata | Linux OS/security content administrator |
| Python | Distribution python3 package | Runs the scanner integration; Python standard library only, no pip requirements | Linux OS/package administrator |
| Bash, systemd, cron, util-linux, logrotate, curl, GnuPG | Distribution repositories | Installer/runtime support: service control, scheduling, flock, log rotation, HTTPS retrieval and GPG key handling | Linux OS/package administrator |
| YARA rule content | Operator-approved rule repositories or internal rules; not bundled by default | Files staged under /opt/linux-security/yara-rules are evaluated by the endpoint scanner | Security content owner |
| GitHub Actions | actions/checkout and actions/setup-python in .github/workflows/validate.yml | CI checks source syntax, scanner tests and Wazuh XML/rule references | Repository maintainer |
| SOCFortress Wazuh-Rules | Public GitHub repository, reference only | Selected Auditd/YARA use-case reference; no files downloaded at runtime | Repository maintainer |

### Windows dependency register

| Dependency | Source / availability | Role and integration point | Maintenance owner |
|---|---|---|---|
| Wazuh Agent for Windows | Official Wazuh Windows MSI repository (`packages.wazuh.com/4.x/windows`) | Endpoint agent; installed by `windows/deploy.ps1`, forwards event-channel telemetry | Wazuh platform administrator |
| Microsoft Defender Antivirus | Windows component / Windows Server Defender feature | Primary antivirus; real-time protection, signatures, scans and threat remediation | Windows endpoint/security administrator |
| Defender PowerShell module | Windows Defender platform | `Get-MpComputerStatus`, `Get-MpThreatDetection`, `Update-MpSignature`, `Start-MpScan` and optional scan-schedule configuration | Windows endpoint/security administrator |
| Windows Event Log | Windows operating system | Defender Operational, Security, System and Application channels; collected by Wazuh Agent `eventchannel` support | Windows endpoint/security administrator |
| Windows Advanced Audit Policy | Windows Group Policy, local policy or endpoint management platform | Account, logon, process creation and audit-policy events; policy is not silently modified by this project | Windows/domain policy owner |
| Wazuh Syscollector and FIM | Wazuh Agent built-in modules | Software/OS/hotfix inventory, vulnerability detection inputs, selected file and registry integrity monitoring | Wazuh platform administrator |
| PowerShell 5.1+ | Windows component | Windows installer and on-demand Defender scan helper | Windows endpoint administrator |
| YARA (optional/future Windows extension) | Not installed by current Windows installer | Not currently used by the Windows deployment; do not treat it as an implemented Windows dependency | Security content owner |

Windows Defender Antivirus is used instead of installing a second antivirus. Microsoft Defender for Endpoint (MDE) is a separate service and is not required or configured by this project. Existing GPO/MDM, tamper protection and third-party antivirus policy remain authoritative.

### Authoritative source links

- Wazuh Linux Agent installation: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html
- Wazuh Windows Agent installation: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
- Wazuh Windows Defender event collection: https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html
- Wazuh Windows event-channel collection: https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html
- Wazuh system inventory and Syscollector: https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/configuration.html
- Wazuh Vulnerability Detection: https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html
- Wazuh Linux Agent upgrade guidance: https://documentation.wazuh.com/current/upgrade-guide/wazuh-agent/linux.html
- Wazuh package list and checksums: https://documentation.wazuh.com/current/installation-guide/packages-list.html
- ClamAV package installation notes: https://docs.clamav.net/manual/Installing/Packages.html
- ClamAV installation guide: https://docs.clamav.net/manual/Installing.html
- ClamAV upgrade guidance: https://docs.clamav.net/faq/faq-upgrade.html
- YARA upstream source and releases: https://github.com/VirusTotal/yara
- YARA getting started/build instructions: https://yara.readthedocs.io/en/latest/gettingstarted.html
- Linux Audit userspace project: https://github.com/linux-audit/audit-userspace
- Fedora/EPEL package catalogue: https://packages.fedoraproject.org/
- EPEL project FAQ and support model: https://fedoraproject.org/wiki/EPEL/FAQ
- SOCFortress Wazuh-Rules: https://github.com/socfortress/Wazuh-Rules
- GitHub Actions secure-use guidance: https://docs.github.com/en/actions/reference/security/secure-use

## 3. Endpoint package sources and installation

### 3.1 Operating-system package repositories

The package selection is implemented in config/modules/packages.sh.

**Debian/Ubuntu**

The installer runs apt-get update and installs:

- auditd and audispd-plugins for Auditd services and plugins.
- clamav and clamav-freshclam for the scanner and signature updater.
- yara for the classic YARA command-line tool.
- python3, cron, util-linux, logrotate, curl, gnupg and CA certificates for runtime and installation support.

Use the distribution's configured, signed APT repositories. Package versions and security fixes are maintained by distribution package maintainers and may not match the newest upstream release immediately. ClamAV documents that distribution packages can differ in paths, configuration and patch level from upstream builds.

**Rocky Linux / AlmaLinux / RHEL 9**

The installer uses DNF and enables EPEL. It installs audit, clamav, clamav-update, yara and supporting packages. Rocky Linux and AlmaLinux have a CRB enablement step in the installer. RHEL environments may require an active subscription and the appropriate supplemental repository configuration before EPEL dependencies can be resolved.

EPEL is a community-maintained Fedora Project add-on repository; it is not a Red Hat commercial support channel. Confirm that each package is available for the exact Enterprise Linux release and architecture before rollout. Package availability in Fedora does not guarantee availability in every EPEL release.

**Package availability checks**

Before deploying to a new image, query the package manager.

Debian/Ubuntu:

    apt-cache policy wazuh-agent clamav clamav-freshclam yara auditd
    apt-cache madison wazuh-agent

Enterprise Linux:

    dnf repolist --enabled
    dnf repoquery --info wazuh-agent clamav clamav-update yara audit
    dnf repoquery --show-duplicates wazuh-agent

If yara or another required package is unavailable, stop and resolve the approved repository/package source first. Do not download an arbitrary binary or disable package-signature verification to work around missing packages.

### 3.2 Wazuh Agent

The installer adds the official Wazuh 4.x package repository and imports the Wazuh package signing key. APT uses the keyring through signed-by; RPM installation has gpgcheck=1 and the Wazuh GPG key configured.

The version decision is controlled by WAZUH_AGENT_VERSION in config/deployment.conf:

- When set, the installer requests that package version.
- When empty, it installs the latest package visible in the Wazuh 4.x repository at install time and writes a warning.
- After an APT installation, the package is marked held.
- After an RPM installation, the Wazuh repository is disabled in the generated repo file.

Keep the Agent at the same version as, or older than, its Manager. Confirm the exact compatibility requirement in Wazuh's current upgrade documentation before upgrading either side. Do not upgrade an Agent fleet independently of the Manager compatibility plan.

**Recommended production policy:** determine and approve the Manager version first, select a compatible Agent package version, set WAZUH_AGENT_VERSION, and use that same approved version for the pilot and rollout. Record the package version and signing/checksum evidence in the change record.

Useful checks:

    /var/ossec/bin/wazuh-control info
    systemctl status wazuh-agent
    journalctl -u wazuh-agent --since "24 hours ago"

For a controlled upgrade, follow Wazuh's upgrade guide. Temporarily unhold the APT package or enable the RPM repository only for the approved change. Upgrade a pilot endpoint, confirm Manager connectivity and event delivery, then reapply the hold/disable setting. Keep a VM snapshot or approved package rollback route before changing the Agent.

### 3.3 ClamAV and FreshClam

The project uses the clamscan command, not a separately deployed clamd scanning service. Package splits differ by distribution:

- Debian/Ubuntu: clamav and clamav-freshclam.
- Enterprise Linux: clamav and clamav-update from configured repositories; exact subpackage layout is distribution-maintained.

ClamAV engine packages and malware signature databases are two different update streams. The OS package manager updates the engine. FreshClam updates the signature database from ClamAV's configured mirror network. The installer enables the first matching FreshClam systemd unit it finds. If it finds none, it creates a fallback cron entry at 01:45. The default full endpoint scan is scheduled for 02:15.

Do not run a second manual freshclam process while the FreshClam service is already updating the same database. Check the active service and its journal/log first. Diagnose a stale or locked database from FreshClam logs and configuration rather than deleting database files during an active update.

Checks:

    clamscan --version
    freshclam --version
    systemctl list-unit-files | grep -i freshclam
    systemctl status clamav-freshclam
    journalctl -u clamav-freshclam --since "24 hours ago"

The service unit name varies by package. Use the actual unit name reported by systemctl. Inspect /var/log/clamav/ for package-specific logs. Verify the displayed signature/database date and confirm that the last update completed successfully.

**Maintenance:** keep FreshClam enabled and monitor update failures daily through the host monitoring/log process. Upgrade the ClamAV engine through the approved OS repository after staging tests. Keep local ClamAV configuration changes in configuration management rather than modifying package-owned files without recording the change.

### 3.4 Auditd and the Linux Audit subsystem

Auditd is not an independent endpoint agent downloaded by this project. The auditd/audit package provides Linux Audit userspace tools such as auditd, auditctl and augenrules; the Linux kernel provides the audit event subsystem.

The endpoint module writes two project-owned files:

- /etc/audit/rules.d/50-linux-security.rules: baseline watches for identity, privilege, SSH and cron configuration.
- /etc/audit/rules.d/60-linux-security-enhanced.rules: optional watches for shell/dynamic-loader persistence, SSH keys, systemd, Auditd, firewall and kernel configuration, plus selected high-risk administrative tools.

augenrules --load compiles and loads the rules from /etc/audit/rules.d/. The deployment does not use auditctl -D and does not clear other rule files. It rewrites only the two files named above. Review local rule ordering and existing policy before deployment because Audit rules are cumulative and order matters.

The Manager reads /var/log/audit/audit.log using Wazuh's native Auditd decoder. Custom rules use the native grouped Auditd parent rule 80700 and the audit.key field. These are Wazuh ruleset integration points: validate them against the exact installed Wazuh Manager version before upgrading Wazuh.

The endpoint profile currently retains the traditional `-w` watch syntax for compatibility with the supported distribution packages. Upstream `auditctl` documentation marks `-w` as deprecated because of performance considerations. A conversion to syscall/path-based rules is deferred until equivalent coverage has been validated against the supported kernel and audit-userspace matrix.

Checks:

    systemctl status auditd
    auditctl -s
    auditctl -l
    augenrules --load

If the host uses immutable Audit policy (for example, a final -e 2 rule), changes may not be loadable until reboot or an approved policy change. Never remove existing security audit rules just to make this package load. Resolve conflicts with the host's Audit policy owner.

**Maintenance:** review the effective rule list after every package/profile change, check audit backlog/lost-event counters, monitor disk consumption under /var/log/audit/, and test representative writes/commands in a staging VM. High-volume syscall auditing is intentionally not enabled by this project.

### 3.5 YARA engine and YARA rules

This project uses **classic VirusTotal YARA CLI**, not YARA-X. It expects the yara executable and uses its recursive scan option. When the metadata profile is enabled it also uses -m and parses the metadata emitted on each match line.

Sources:

- Prefer a signed distribution package where it is available and maintained for the target OS.
- On Enterprise Linux, check the enabled EPEL repository for the exact release/architecture.
- If an approved package is not available, build from a reviewed, pinned upstream YARA release using its upstream build instructions. Record the source tag/commit, compiler/toolchain, build dependencies, configuration flags and resulting artifact hash. Do not use an unpinned master checkout for production builds.

YARA-X is a separate implementation. Do not replace classic YARA with YARA-X solely because it has a similar command name. First validate CLI arguments, metadata output, rule compatibility, modules and performance against this project's test corpus.

**Rule content is an independently maintained dependency.** No public YARA rule pack is automatically fetched or trusted by the installer. Add approved .yar/.yara files to /opt/linux-security/yara-rules on endpoints through a controlled configuration/release process. For each rule pack, record:

1. Source repository and exact release tag or commit SHA.
2. File paths, retrieval date and SHA-256 hash.
3. Licence/redistribution terms and attribution requirements.
4. Rule author, purpose, reference and review owner.
5. False-positive tests, performance observations and production approval date.

Use trusted sources and review every rule before rollout. Treat rule files as executable detection logic: an excessively broad rule can create large numbers of alerts or expensive scans. Do not configure endpoints to pull arbitrary latest rules directly from an unreviewed branch.

For metadata-based severity mapping, use quoted string values in YARA metadata. The scanner recognises severity or risk values of critical, high, medium or low. Missing or unrecognised values default to high, so a rule does not become low severity silently. Recommended metadata shape:

    rule Example_Detection {
      meta:
        description = "Describe the behaviour detected"
        author = "Detection Engineering"
        reference = "https://example.invalid/advisory"
        mitre = "T1059"
        severity = "high"
      strings:
        $marker = "example-marker"
      condition:
        $marker
    }

The example is a template only, not a production detection. Validate syntax with the approved YARA binary, run the scanner test suite, and test representative benign and known-positive samples in an isolated environment before distribution.

**Maintenance:** review upstream engine releases/security advisories monthly and before OS image refreshes; review rule pack commits at least monthly and for urgent threat intelligence; remove retired rules deliberately; run the regression corpus after each change; promote rule updates from test to pilot to fleet.

### 3.6 Python, shell and operating-system utilities

integrations/security_scan.py uses Python's standard library. There is no requirements.txt, virtual environment or runtime pip install step. The deployment uses python3 from the OS repository. The current CI workflow compiles and tests with Python 3.11; retain compatibility with the oldest Python version in the supported OS matrix when changing the code.

The shell installer requires Bash, systemd, curl and standard OS utilities. The daily scan wrapper uses flock from util-linux; the cron job uses cron on Debian/Ubuntu or crond on Enterprise Linux; log retention uses logrotate. GnuPG is used to import/convert the Wazuh package signing key. Keep these tools patched through the operating-system update process.

### 3.7 Windows-native components

The Windows implementation is separate from the Linux Bash modules and is maintained under `windows/`.

**Wazuh Agent MSI.** The PowerShell installer downloads the selected official Wazuh Windows MSI from `packages.wazuh.com/4.x/windows`, checks its Authenticode signature, and installs it with the Manager, Agent name and group properties. The example Agent version in the script is pinned; verify availability and Agent/Manager compatibility before changing it. Existing Wazuh Agent enrollment is preserved. The installer refuses to silently repoint an existing Agent to another Manager.

**Microsoft Defender Antivirus.** Defender is the primary Windows malware protection engine. The installer checks `Get-MpComputerStatus` and reports service, antivirus, real-time protection and signature state. Signature refresh and daily quick-scan scheduling are opt-in parameters. Defender is not forced out of passive mode, and the script does not override Group Policy, MDM, tamper protection or third-party antivirus settings. Windows Server Defender feature installation is separately opt-in.

**Defender event collection.** The Manager shared configuration collects `Microsoft-Windows-Windows Defender/Operational` using Wazuh's `eventchannel` log format. Wazuh has built-in Windows Defender decoders and rules (currently rule IDs 62100–62599); this project does not duplicate them with custom decoder/rule IDs. Refer to the official [Windows Defender log collection guide](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html).

**Windows auditing and FIM.** The shared Windows Agent configuration enables FIM on selected persistence-related directories and registry Run/RunOnce keys. Standard Security, System and Application event channels are collected by the Wazuh Agent. Stronger account/process attribution requires an approved Advanced Audit Policy; this project documents the recommended audit categories but does not silently change local/domain policy. Process command-line auditing can increase event volume and expose sensitive arguments.

**Inventory and vulnerability detection.** Wazuh Syscollector is enabled by default and collects Windows OS/software and installed-hotfix inventory. Wazuh Vulnerability Detection correlates that inventory with Wazuh CTI; no additional vulnerability scanner is installed by this project. See [Wazuh vulnerability detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html).

**YARA and Sysmon.** Neither YARA nor Sysmon is installed by the current Windows installer. They remain possible future opt-in extensions if a tested requirement justifies the additional software and telemetry volume.

## 4. Integration data flow

1. **Package installation:** the endpoint obtains the Agent, ClamAV, Auditd, YARA, Python and supporting utilities from configured package repositories.
2. **Endpoint telemetry:** Auditd writes native audit records to /var/log/audit/audit.log; Wazuh Agent reads that file using the Manager's shared agent.conf.
3. **Scheduled scanning:** cron invokes /opt/linux-security/bin/daily-scan.sh; the wrapper uses flock to avoid overlapping runs.
4. **Detection events:** ClamAV/YARA detections and scanner errors are appended as JSON Lines to /var/log/linux-security/events.json. Clean scan completion is kept in the operational log and is not emitted as an alert event. An empty operator-managed YARA rules directory is recorded as an operational warning rather than a recurring Wazuh incident. Missing scan paths emit an orchestrator error (or partial-coverage event), and the scan process exits non-zero even when other available paths were scanned.
5. **Central analysis:** Wazuh Agent forwards both sources. The Manager applies base project rules and optional profile XML files. Enhanced Auditd rules rely on matching endpoint Audit keys; enhanced YARA rules rely on metadata emitted by the endpoint scanner.

The event log location is intentionally fixed at /var/log/linux-security/events.json because the Manager shared agent.conf subscribes to that exact path. The containing directory is root:wazuh mode 0750, and the event file is root:wazuh mode 0640 so the Agent log collector can traverse and read it. Do not change the path on an endpoint without changing and validating the corresponding Manager shared configuration and logrotate policy.

The endpoint switches are in config/deployment.conf:

- ENABLE_AUDITD_ENHANCED_PROFILE
- ENABLE_YARA_METADATA_PROFILE

The Manager-side switches are in wazuh-manager/profiles.conf. Keep the two sides aligned. For example, enabling YARA metadata only on the endpoint produces metadata-rich events, but the Manager severity mapping is not installed unless its profile is also enabled.

The Manager-side installer backs up the files it manages and checks incoming XML syntax and rule-ID collisions before applying them. It does not replace Wazuh's global decoders or the complete default ruleset. Still, run it only under the Manager change process and confirm wazuh-analysisd -t, wazuh-logtest, service health and endpoint delivery after each change.

## 5. Versioning and update policy

### 5.1 Pin what must be compatible

| Item | Recommended policy |
|---|---|
| Wazuh Manager and Agent | Manager is the compatibility anchor; keep Agent at the same or an earlier supported version. Pin Agent package version for controlled fleet rollout. |
| ClamAV engine | Use the OS vendor/EPEL security update channel; test upgrades on a pilot image. |
| ClamAV signatures | Let FreshClam update from configured mirrors; monitor successful freshness rather than pinning a database version in Git. |
| Auditd package | Use the distribution security update channel; test loaded rules and event format after package/kernel updates. |
| YARA engine | Use a maintained signed OS package or a pinned upstream release; do not switch to YARA-X without compatibility testing. |
| YARA rule packs | Pin each source to a commit/tag and record hashes, licence and review date. |
| Project Manager rules | Version with this repository; validate unique IDs and parent-rule compatibility on the target Manager. |
| Windows Wazuh Agent MSI | Pin a version compatible with the Manager; verify the Authenticode signature and test a Windows pilot before fleet rollout. |
| Microsoft Defender Antivirus | Maintain through Windows servicing and approved Defender security-intelligence updates; do not deploy a second antivirus by default. |
| Windows audit policy | Version and review through GPO/MDM or the approved endpoint policy platform; assess Security log volume and command-line privacy. |
| Windows PowerShell deployment | Review script changes, test on supported Windows client and Server images, and retain the previous approved script/package for rollback. |
| GitHub Actions | Review action releases; pin each action to a verified full commit SHA for hardened production workflows. |

The deployment script does not automatically upgrade the entire endpoint. Repeated runs leave an installed Wazuh Agent at its current version unless WAZUH_AGENT_VERSION explicitly requests a different one. Apart from Wazuh's explicit hold/disable behaviour, product packages follow the OS repository update policy. The host's patch-management process must schedule and control updates to ClamAV, Auditd, YARA, Python and supporting utilities.

### 5.2 Routine maintenance cadence

| Frequency | Activity |
|---|---|
| Daily | Linux: confirm FreshClam update success and scanner errors. Windows: check Defender protection/signature health and Wazuh Agent connectivity. |
| Weekly | Apply approved Linux/Windows OS security updates to pilot VMs; inspect Wazuh Agent, Auditd/Defender event collection and scheduled scan health; review log growth and scan duration. |
| Monthly | Review Wazuh, ClamAV, Auditd, YARA and Microsoft Defender release/security notes; review EPEL/package availability, Windows servicing and Defender intelligence freshness; review any approved YARA rule sources and false positives. |
| Before every release | Run CI, test supported OS images, validate Manager rules with the target Wazuh version, test alert delivery, update dependency records and prepare rollback. |
| After an emergency advisory | Assess exposure immediately, test the smallest required update, then use the expedited change path. Do not wait for the monthly cycle. |

### 5.3 Standard dependency update procedure

1. **Identify the change.** Record the dependency, current/proposed versions, source URL, release/tag, package repository, signature/checksum evidence, release notes and reason for update.
2. **Check compatibility.** For Wazuh, check Manager/Agent compatibility first. For YARA, test -m output and the existing rule corpus. For Auditd, check kernel/audit userspace compatibility and effective rule loading. For ClamAV, check FreshClam service and database operation.
3. **Stage the change.** Update a disposable VM or representative image. Do not update the whole fleet or Manager during the first test.
4. **Run project tests.** In a checkout of this repository:

       python3 -m py_compile integrations/security_scan.py tests/test-scanner.py tests/test-rule-files.py tests/test-deployment-config.py wazuh-manager/validate-rule-ids.py
       bash -n deploy.sh
       python3 tests/test-windows-package.py
       python3 tests/test-scanner.py
       python3 tests/test-deployment-config.py
       python3 tests/test-rule-files.py

   GitHub Actions runs the source-level checks on push and pull request. CI does not prove live service integration.
5. **Run product checks.** Linux: check product versions, FreshClam freshness, effective Audit rules and Manager XML analysis. Windows: check Defender status/signature freshness, Defender Operational events, Wazuh Agent service and the selected file/registry FIM settings. Use `wazuh-logtest` for the relevant built-in/custom rule checks and confirm endpoint events arrive at the Manager.
6. **Promote gradually.** Apply to a pilot VM group, compare CPU/disk scan load, alert volume and false positives, then approve wider rollout.
7. **Record and recover.** Store exact approved versions and rule hashes. Keep VM snapshots or known-good packages and backed-up Manager rules/configuration. Do not rely on package-manager rollback to restore configuration or signature data.

### 5.4 Useful inventory commands

Run on each representative endpoint and record the output with the change ticket:

    cat /etc/os-release
    uname -r
    python3 --version
    bash --version | head -1
    clamscan --version
    freshclam --version
    yara --version
    auditctl -v
    auditctl -s
    auditctl -l
    systemctl is-active wazuh-agent auditd

For Debian/Ubuntu:

    dpkg-query -W wazuh-agent clamav clamav-freshclam auditd yara python3

For Enterprise Linux:

    rpm -q wazuh-agent clamav clamav-update audit yara python3
    dnf repolist --enabled

Some package names differ by distribution; reconcile missing names against that OS's package split rather than assuming that every distribution uses identical package names.

### Windows inventory and service checks

Run in an elevated PowerShell session on a representative Windows endpoint:

```powershell
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated
Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, ThreatStatusID, Resources, ProcessName
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20
Get-Service WazuhSvc
Get-Content "$env:ProgramFiles(x86)\\ossec-agent\\ossec.log" -Tail 50
```

For Wazuh inventory, confirm the endpoint is present in the inventory/Vulnerability Detection views and that recently installed software or hotfixes are reflected after Syscollector collection and Manager evaluation. Wazuh Syscollector's default scan interval is one hour and it scans on Agent start; inventory changes are sent to the Manager periodically. See [Syscollector configuration](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/configuring-scans.html).

## 6. Rule and configuration maintenance

### 6.1 Keep endpoint and Manager profiles in sync

Any change to a Linux Audit key in config/modules/auditd.sh must be reviewed together with the matching condition in wazuh-manager/profiles/auditd-enhanced.xml. Any change to Linux YARA event fields or severity semantics in integrations/security_scan.py must be reviewed alongside wazuh-manager/linux_security_rules.xml and wazuh-manager/profiles/yara-enhanced.xml. Windows Defender events currently use Wazuh's built-in Windows Defender rules; changes to the Windows event-channel collection or shared FIM configuration must be reviewed against `wazuh-manager/windows/agent.conf` and tested on a Windows pilot.

Do not rename event fields or Audit keys in one file only. Use one pull request for both sides, add/adjust synthetic test events, and validate on the exact Manager release.

### 6.2 Rule IDs and Wazuh ruleset upgrades

This project reserves:

- 100500–100599 for base rules.
- 110100–110115 for optional enhanced Auditd detections.
- 110200–110202 for optional YARA metadata severity mapping.

The Manager installer checks incoming IDs against installed rules and parses incoming XML before deployment. Run the validator against the target Manager before each application. A future Wazuh ruleset upgrade may change built-in IDs or decoder fields; in particular, the enhanced Auditd profile uses the native grouped rule 80700. Reconfirm parent rules, decoded fields and wazuh-logtest outcomes after every Wazuh major/minor upgrade.

### 6.3 YARA rule-pack lifecycle

Do not put large downloaded rule packs or generated scan results into this repository. Maintain a separate approved rule source or internal artifact bundle. A rule update pull request should include source provenance, commit/tag, hashes, licence review, metadata review, false-positive tests and estimated scan impact.

Prefer a staged release model:

- **Candidate:** new/changed rules isolated from production.
- **Pilot:** rules run against a representative endpoint sample and known benign corpus.
- **Approved:** signed or otherwise integrity-protected bundle promoted to the endpoint distribution mechanism.
- **Retired:** old rules removed with a recorded reason and release reference.

If a rule pack does not support the metadata convention, detections still occur; severity defaults to high. Do not claim metadata severity is verified until tests confirm the emitted JSON and Manager rule.

## 7. Supply-chain and change-control requirements

- Use HTTPS and package-manager signature verification. Do not use --nogpgcheck, unauthenticated mirrors or unsigned binaries to work around a failed repository.
- Verify upstream checksums/signatures for manually downloaded releases. Record hashes for internally mirrored packages and rule archives.
- Do not pipe remote installer scripts directly into a root shell. Review source and pin a release/commit before execution.
- Keep secrets, enrollment passwords, certificates, private keys, environment-specific Manager addresses and runtime logs out of this public repository.
- Pin GitHub Actions to verified full commit SHAs in hardened workflows. The workflow currently uses major-version tags for actions/checkout and actions/setup-python; convert those references to full SHAs and update them through reviewed dependency PRs.
- Limit workflow permissions to the minimum required. The validation workflow requests read-only repository contents and does not require deployment secrets.
- Do not automatically import the complete SOCFortress ruleset. Review individual rule logic, duplicate IDs, decoder assumptions and redistribution terms. SOCFortress is a reference source only in this project.
- Keep a Manager configuration backup and endpoint VM snapshot/rollback route before changing package versions, Audit policy, scan scope or rules.

## 8. Release checklist

- [ ] Dependency source links and package names still match the supported OS matrix.
- [ ] Wazuh Agent version is compatible with the target Manager.
- [ ] ClamAV engine and FreshClam update successfully on Linux endpoints.
- [ ] Windows Defender is enabled/healthy where it is the selected antivirus, and its security intelligence is current.
- [ ] Windows Defender Operational events are collected and matched by the built-in Wazuh Windows Defender rules.
- [ ] The Windows Wazuh Agent MSI signature is valid and the Agent remains connected to the intended Manager.
- [ ] YARA engine supports the scanner's expected CLI and metadata output.
- [ ] YARA rule packs have reviewed provenance, licence, hashes and test results.
- [ ] Auditd rules load without removing existing host policy.
- [ ] Endpoint Audit keys match the Manager's XML conditions.
- [ ] Manager rule IDs are unique and XML validation passes.
- [ ] Python, shell, offline scanner and rule-file CI checks pass.
- [ ] A pilot endpoint delivers expected events and the Manager produces expected alerts.
- [ ] Scan duration, CPU, disk I/O, log volume and false-positive rate are acceptable.
- [ ] Rollback artifacts and change records are available.

**Operational boundary:** successful CI does not mean production certification. Each supported Linux image, Windows edition, package source, Wazuh Manager/Agent version, Defender mode, Windows audit policy, Linux Audit policy and YARA rule collection still needs environment-level staging and end-to-end validation.
