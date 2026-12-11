# Wazuh Manager Setup

This package provides a one-command setup for adding project-specific rules and endpoint groups to an **existing** Wazuh Manager. It does not install Wazuh Manager, Indexer, Dashboard or a load balancer.

## Recommended setup

Run once on the Wazuh Manager master as root:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh | sudo bash -s --
```

By default this:

- Creates or checks the linux-servers and windows-servers Agent groups.
- Installs and validates the project's Linux custom rules.
- Applies the shared Agent configuration for Linux and Windows.
- Restarts Wazuh Manager only when the managed configuration changes.

In a Wazuh cluster, run this on the master only. Shared Agent configuration is synchronised to workers by Wazuh.

## Options

Use a different group name:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh | sudo bash -s -- --linux-group linux-vms --windows-group windows-vms
```

When you choose custom group names, use the same names during endpoint installation: Linux accepts --group linux-vms; Windows accepts -AgentGroup "windows-vms".

Configure one platform only:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh | sudo bash -s -- --skip-windows
```

Use --skip-linux to configure the Windows group only. Use --ref to select a reviewed branch, tag or commit.

## Requirements

- Wazuh Manager 4.x is already installed and running or can be started.
- Run on the Manager master with root privileges.
- The standard Wazuh Manager tools and a wazuh service account are present.

## Rollback

Before changing the project rules or shared Agent settings, the existing managed files are backed up under /var/ossec/etc/linux-security-backups. The original Wazuh Manager installation is not replaced.

This setup script does not remove Manager rules or groups. Remove project configuration only as part of a planned change, using the saved backup and your normal Wazuh change-control process.
