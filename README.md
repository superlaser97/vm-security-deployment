# Linux VM Security Deployment

This repository contains the complete modular Linux VM security deployment package for **Wazuh Agent, ClamAV, auditd and YARA**.

## Download

Download the prepared package archive from the repository:

- [linux-vm-security-deployment.zip](./linux-vm-security-deployment.zip)

On a Linux VM with `curl` and `unzip`:

```bash
curl -fL -o linux-vm-security-deployment.zip \
  https://github.com/superlaser97/vm-security-deployment/raw/refs/heads/main/linux-vm-security-deployment.zip
unzip linux-vm-security-deployment.zip
cd linux-vm-security-deployment
```

Review the configuration and README before executing the deployment.

## Components

- Wazuh Agent registration and endpoint log collection
- ClamAV signature updates and daily scans
- auditd rules for identity, privilege, SSH and cron configuration changes
- YARA scanning using locally supplied trusted rules
- Structured JSON events and custom Wazuh Manager rules
- Endpoint/manager tests, verification and operational documentation

Only detections and scan/integration errors are intended to be forwarded as security events; clean scan completion is kept in the local operational log.

## Public repository safety

The included default Manager address is the documentation placeholder `wazuh-manager.example.internal`. Replace it with the actual Manager address reachable by the target VM before deployment. No real credentials or private keys are included. Do not commit local enrollment passwords, access tokens, private keys, certificates, logs or environment-specific configuration.

The archive's `.gitignore` is a safeguard, not a secret scanner. Review changes before committing.

## Compatibility and validation

The package targets Ubuntu 22.04/24.04, Debian 12/13 and EL9-family systems (Rocky Linux, AlmaLinux and RHEL; repository availability may vary). Confirm the Wazuh Agent version is compatible with the Manager before deployment. The package has not been tested against your live Wazuh environment or all distribution variants. Test in disposable VMs first.

The archive includes its own detailed README, deployment scripts, Manager-side configuration, custom rules and tests.
