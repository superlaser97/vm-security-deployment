# Wazuh Manager and Cluster Notes

This is an optional reference for administrators. **You do not need to build a Wazuh cluster to use this project.** The endpoint package requires an existing Wazuh Manager that can receive agent connections.

## What is outside this project?

This repository does not install or manage:

- Wazuh Manager or its master/worker cluster.
- Wazuh Indexer or its cluster.
- Wazuh Dashboard.
- The agent-facing load balancer.

Use the [official Wazuh installation documentation](https://documentation.wazuh.com/current/installation-guide/index.html) to build or maintain those services.

## If you already have a Wazuh cluster

Run the one-line Manager setup on the **Wazuh Manager master only**:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh | sudo bash -s --
```

The setup creates or checks the Linux and Windows endpoint groups, applies this project's Linux custom rules, and installs the platform-specific shared Agent configuration. Wazuh synchronises shared configuration from the master to the workers. Do not manually copy the same shared files to every worker.

The Manager setup does not install, upgrade or reconfigure the Manager, Indexer or Dashboard.

## Network access

Make sure endpoints can reach the Manager or the configured agent load balancer using the ports required by your Wazuh deployment. The standard Agent reporting and enrollment ports are commonly TCP 1514 and TCP 1515; verify the actual ports and network policy in your environment.

In a cluster, use the address configured for agents (normally the load balancer or designated agent-facing endpoint), not an arbitrary worker node.

## Verification

After setup:

1. Check that Wazuh Manager is active.
2. Confirm the Linux and Windows groups exist.
3. Confirm the project rules are installed under the Manager rules directory.
4. Enroll one test Linux endpoint and one test Windows endpoint.
5. Confirm each endpoint is connected and receiving its group configuration.
6. Generate a controlled test event and check that it appears in Wazuh.

If the Manager is part of a cluster, confirm the configuration has synchronised to workers.

For endpoint installation commands, use the main [README](../README.md). For project rule IDs, see the [rule reference](rule-reference.md).
