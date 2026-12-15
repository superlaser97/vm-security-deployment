# Wazuh Manager and Cluster Notes

You do not need to build a cluster to use this project. You need an existing Wazuh Manager that can receive Agent connections.

## What this project does not manage

- Wazuh Manager master/worker cluster
- Wazuh Indexer or its cluster
- Wazuh Dashboard
- Agent-facing load balancer

Use the [official Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html) to install or maintain these services.

## Existing cluster

Run the project Manager setup on the **master only**:

```bash
curl -fsSL https://raw.githubusercontent.com/superlaser97/vm-security-deployment/main/manager-install.sh -o manager-install.sh
sudo bash manager-install.sh
```

Wazuh synchronises shared Agent group configuration to workers. Do not copy the same shared files to each worker manually.

## Network

Endpoints must reach the configured Manager or agent load balancer on the ports used by your deployment. Common defaults are TCP 1514 (Agent communication) and TCP 1515 (enrollment); verify your actual configuration.

## Verify

1. Confirm the Manager is active and both endpoint groups exist.
2. Confirm the project rules are installed.
3. Enrol one test Linux endpoint and one Windows endpoint.
4. Confirm both are connected and receive the expected group configuration.
5. Generate a controlled test event and check that it appears in Wazuh.

See the [main README](../README.md) for endpoint installation.
