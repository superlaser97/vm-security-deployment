# Distributed Wazuh Server Cluster Setup

**Review date:** 2026-12-08  
**Worked version:** Wazuh 4.14.11  
**Applies to:** A distributed deployment using a Wazuh server master/worker cluster, a Wazuh indexer cluster, a Wazuh dashboard, and an agent-facing load balancer.

This guide expands the Wazuh central-component setup for this repository. It is a deployment runbook, not an installer: **this repository supplies separate Linux and Windows endpoint implementations plus Manager-side rules/shared Agent configuration. It does not install the Wazuh server, indexer, dashboard, or load balancer.**

Use the official Wazuh installation assistant for the central components. The examples below assume Ubuntu/Debian-style hosts and use the currently documented Wazuh 4.14 installation assistant. Adapt the package prerequisites and repository commands when using an RPM-based distribution.

## 1. Understand the two clusters

Wazuh has separate cluster mechanisms for its server and indexer components.

- **Wazuh server cluster:** one master and one or more workers. The master owns agent registration and authoritative shared configuration/rules. Workers process agent events and receive synchronised data from the master.
- **Wazuh indexer cluster:** a separate OpenSearch-based cluster that stores and searches alerts. It has its own node discovery, certificates, transport ports, and quorum requirements.
- **Wazuh dashboard:** the web interface. It queries the indexer and talks to the Wazuh server API.
- **Load balancer:** a separate service in front of the Wazuh server nodes. The Wazuh server cluster does not create or manage this load balancer.

Do not confuse the Wazuh server's single master with the indexer's cluster-manager election. For production indexer high availability, Wazuh recommends at least three cluster-manager-eligible indexer nodes. A two-node indexer cluster does not provide cluster-manager fault tolerance if one node fails.

## 2. Example topology and address plan

The following is a practical reference layout. Replace all example addresses and names with reserved addresses and DNS records in your environment.

| Role | Example hostname | Example private IP | Count |
|---|---|---:|---:|
| Wazuh server master | wazuh-master | 10.20.10.11 | 1 |
| Wazuh server worker | wazuh-worker-1 | 10.20.10.12 | 1 |
| Wazuh server worker | wazuh-worker-2 | 10.20.10.13 | 1 |
| Wazuh indexer | wazuh-indexer-1 | 10.20.20.11 | 1 |
| Wazuh indexer | wazuh-indexer-2 | 10.20.20.12 | 1 |
| Wazuh indexer | wazuh-indexer-3 | 10.20.20.13 | 1 |
| Wazuh dashboard | wazuh-dashboard | 10.20.30.11 | 1 |
| Agent load balancer | wazuh-agent-lb | 10.20.40.11 | 1 or 2 |

For a lab, you can start with one indexer and one Wazuh master plus one worker. That is useful for learning, but it is not the same as a fault-tolerant production indexer cluster. For production indexer availability, use three cluster-manager-eligible indexer nodes.

Use static IP addresses or stable DNS records. Make sure every central node can resolve the names used in certificates and configuration. Synchronise time on all Wazuh hosts with NTP or chrony before creating certificates; clock drift can cause certificate validation problems and inconsistent event timestamps.

Before installation, review Wazuh's current component requirements and supported operating systems:
- https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html
- https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html
- https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html

## 3. Version plan

Your endpoint installation log showed Wazuh Agent package 4.14.11-1. The current Wazuh release notes and package list at the review date identify 4.14.11.

For this deployment:

1. Use Wazuh 4.14.11 for the indexer, server, and dashboard, and keep all central components at identical versions, including patch level.
2. Keep the Wazuh Manager at the same version as, or newer than, the endpoint Agents. Wazuh guarantees Agent/Manager compatibility when the Manager version is later than or equal to the Agent version.
3. Pin and record the package versions used for the master and every worker. All Wazuh server nodes in one cluster must run the same version.
4. Re-check the official package list and upgrade guide before installation. Do not assume the 4.14.11 example remains the latest release indefinitely.

References:
- https://documentation.wazuh.com/current/upgrade-guide/index.html
- https://documentation.wazuh.com/current/installation-guide/packages-list.html
- https://documentation.wazuh.com/current/release-notes/

## 4. Network and firewall requirements

Apply firewall rules between specific source and destination networks. Do not expose internal cluster and data-store ports to endpoint networks or the Internet.

| Source | Destination | Port/protocol | Purpose |
|---|---|---|---|
| Linux endpoints | Agent load balancer | TCP 1514 | Agent event/reporting connection |
| Linux endpoints | Agent load balancer | TCP 1515 | Agent enrollment |
| Windows endpoints | Agent load balancer | TCP 1514 | Wazuh Agent event/reporting connection |
| Windows endpoints | Agent load balancer | TCP 1515 | Wazuh Agent enrollment |
| Agent load balancer | Wazuh master/workers | TCP 1514, 1515 | Forward agent reporting/enrollment |
| Wazuh workers | Wazuh master | TCP 1516 | Wazuh server cluster communication |
| Wazuh server nodes | Wazuh indexer nodes | TCP 9200 | Filebeat and indexer API traffic |
| Wazuh indexer nodes | Other indexer nodes | TCP 9300-9400 | Indexer cluster transport |
| Wazuh dashboard | Wazuh indexer nodes | TCP 9200 | Dashboard searches and indexer API |
| Wazuh dashboard | Wazuh server API | TCP 55000 | Dashboard-to-Manager API |
| Administrator workstations | Wazuh dashboard | TCP 443 | Web interface |
| Central components | packages.wazuh.com | TCP 443 outbound | Package and installation downloads |
| Wazuh server | cti.wazuh.com | TCP 443 outbound | Vulnerability detection intelligence updates |

Wazuh Agent event traffic uses TCP 1514 by default. TCP 1515 is the enrollment service. UDP 1514 is optional and disabled by default. TCP 1516 is server-cluster communication and must be restricted to the Wazuh server nodes on a management-only/private network. Indexer ports 9200 and 9300-9400 should not be exposed to endpoint VMs or general user networks. Restrict TCP 55000 to the dashboard and authorised administration sources.

Wazuh port reference:
https://documentation.wazuh.com/current/getting-started/architecture.html

Wazuh server-cluster security requirements:
https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/security-requirements.html

## 5. Prepare the installation assistant and node configuration

Use one controlled administrative host as the staging location for the installation assistant and generated certificate/password bundle.

Create a working directory and download the Wazuh 4.14 assistant and configuration template:

~~~~bash
sudo -i
mkdir -p /root/wazuh-install
cd /root/wazuh-install

curl -fsSLO https://packages.wazuh.com/4.14/wazuh-install.sh
curl -fsSLO https://packages.wazuh.com/4.14/config.yml
chmod 0700 wazuh-install.sh
~~~~

Edit /root/wazuh-install/config.yml. Add every indexer, server, and dashboard node that will be part of this deployment. The node names must be unique and must match the hostnames passed to the installation assistant.

Example:

~~~~yaml
nodes:
  indexer:
    - name: wazuh-indexer-1
      ip: "10.20.20.11"
    - name: wazuh-indexer-2
      ip: "10.20.20.12"
    - name: wazuh-indexer-3
      ip: "10.20.20.13"

  server:
    - name: wazuh-master
      ip: "10.20.10.11"
      node_type: master
    - name: wazuh-worker-1
      ip: "10.20.10.12"
      node_type: worker
    - name: wazuh-worker-2
      ip: "10.20.10.13"
      node_type: worker

  dashboard:
    - name: wazuh-dashboard
      ip: "10.20.30.11"
~~~~

Generate the shared files:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --generate-config-files
~~~~

This creates /root/wazuh-install/wazuh-install-files.tar. It contains the generated certificates, cluster key material, and passwords needed by the central components.

Copy both wazuh-install.sh and wazuh-install-files.tar to every indexer, server, and dashboard VM using a secure transfer method such as SCP. Keep this archive restricted: it contains sensitive credentials and private keys. Do not place it in this Git repository, a web directory, or an endpoint VM. Retain a protected offline copy if required by your recovery process.

## 6. Install and initialise the Wazuh indexer cluster

Install the indexer nodes before the Wazuh server and dashboard nodes.

On each indexer VM, place the installation assistant and wazuh-install-files.tar in the same working directory. Run the command for that VM's node name.

On wazuh-indexer-1:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-indexer wazuh-indexer-1
~~~~

On wazuh-indexer-2:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-indexer wazuh-indexer-2
~~~~

On wazuh-indexer-3:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-indexer wazuh-indexer-3
~~~~

Use the exact names and addresses from config.yml. Do not run the cluster-initialisation command once per node.

After the indexer nodes have been installed, initialise the cluster **once**, from any one indexer node:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --start-cluster
~~~~

### Verify the indexer cluster

Retrieve the generated admin password from the protected installation archive:

~~~~bash
tar -O -xvf /root/wazuh-install/wazuh-install-files.tar   wazuh-install-files/wazuh-passwords.txt
~~~~

Treat the output as secret. Do not paste it into tickets, chat, terminal transcripts, or source control.

Check each indexer endpoint. Curl prompts for the password after entering the username:

~~~~bash
curl -k -u admin https://10.20.20.11:9200
curl -k -u admin https://10.20.20.11:9200/_cat/nodes?v
~~~~

The node listing should show all expected indexer nodes. If it does not, check TCP 9300-9400 connectivity between indexers, host name/IP consistency in config.yml, certificate deployment, time synchronisation, and the indexer service logs before proceeding.

Wazuh indexer installation assistant:
https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/installation-assistant.html

## 7. Install the Wazuh server master and workers

Install the Wazuh server component on every server VM. The Wazuh server package includes the Wazuh Manager and Filebeat.

On the master VM:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-server wazuh-master
~~~~

On the first worker:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-server wazuh-worker-1
~~~~

On the second worker:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-server wazuh-worker-2
~~~~

Repeat for every additional worker, using the exact name configured in config.yml. The installation assistant uses the shared generated configuration files to configure the central component certificates and node settings.

### Verify the server cluster configuration

On each Wazuh server node, inspect the cluster block in:

/var/ossec/etc/ossec.conf

Confirm the following:

- All nodes have the same cluster name.
- The master has node_type set to master.
- Each worker has node_type set to worker.
- Each node has a unique node_name.
- All nodes use the same generated cluster key.
- All nodes point to the private IP address or DNS name of the master in the nodes list.
- Cluster communication uses TCP 1516 and is enabled.

The following is an illustrative cluster block, not a replacement for the generated value. Do not reuse the example key:

~~~~xml
<cluster>
  <name>wazuh</name>
  <node_name>wazuh-master</node_name>
  <key>REPLACE_WITH_THE_SAME_GENERATED_32_CHARACTER_KEY_ON_EVERY_NODE</key>
  <node_type>master</node_type>
  <port>1516</port>
  <bind_addr>0.0.0.0</bind_addr>
  <nodes>
    <node>10.20.10.11</node>
  </nodes>
  <hidden>no</hidden>
  <disabled>no</disabled>
</cluster>
~~~~

The worker's block uses its own unique node_name, node_type worker, the same key, and the same master address.

Important: /var/ossec/etc/ossec.conf is node-local configuration. Wazuh does not automatically synchronise this file from the master to workers. Preserve each node's own node_name and node_type when configuring or maintaining this file. If you use the manual step-by-step installation method rather than the assistant, configure the cluster block separately on the master and every worker and restart wazuh-manager on each node.

### Verify server-cluster membership

On the master, run:

~~~~bash
sudo /var/ossec/bin/cluster_control -l
~~~~

The output should show one master and every expected worker, with all nodes on the same Wazuh Manager version.

Also use the Wazuh API Console in the dashboard (Server management > Dev Tools) to run:

~~~~http
GET /cluster/healthcheck
~~~~

The health check should report each node and its last keep-alive/synchronisation information. Check /var/ossec/logs/cluster.log on a node that is not connecting.

Wazuh server cluster configuration:
https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/cluster-nodes-configuration.html

## 8. Install the Wazuh dashboard

On the dashboard VM, place wazuh-install.sh and wazuh-install-files.tar in the working directory and run:

~~~~bash
cd /root/wazuh-install
bash ./wazuh-install.sh --wazuh-dashboard wazuh-dashboard
~~~~

The default dashboard web port is TCP 443. Open the dashboard from an administrator workstation:

https://10.20.30.11/

Use the generated credentials from wazuh-passwords.txt. Import the generated root CA certificate into the administrator workstation's trusted certificate store if you want the browser to trust the self-signed certificate, or configure a trusted certificate for the dashboard.

The installation assistant configures the dashboard's connection to the indexer and Wazuh server API. If you later edit the configuration manually, check:
- /etc/wazuh-dashboard/opensearch_dashboards.yml for the indexer hosts.
- /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml for the Wazuh server API host and credentials.

Dashboard installation assistant:
https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/installation-assistant.html

## 9. Configure an agent-facing load balancer

Linux and Windows endpoint deployment should point to one stable DNS name or virtual IP, not directly to a particular Wazuh worker. Both Agent platforms use TCP 1514 for reporting and TCP 1515 for enrollment:

~~~~bash
sudo ./deploy.sh --manager wazuh-agent-lb.example.internal
~~~~

For the one-line endpoint installer, use the same address with --manager.

Linux endpoint example:

~~~~bash
sudo ./deploy.sh --manager wazuh-agent-lb.example.internal
~~~~

Windows endpoint example, from an elevated PowerShell session:

~~~~powershell
.\\windows\\deploy.ps1 -Manager "wazuh-agent-lb.example.internal"
~~~~

Deploy HAProxy or an equivalent TCP load balancer on a separate VM or highly available pair. Configure:
- TCP 1515 for enrollment.
- TCP 1514 for ongoing agent reporting.

A minimal HAProxy example is shown below. Replace all server addresses with your Wazuh master and worker private IPs. This example uses the standard reporting frontend; if you deploy the optional Wazuh HAProxy Helper, follow its instructions and do not also configure the reporting frontend shown here.

~~~~text
frontend wazuh_register
    mode tcp
    bind :1515
    default_backend wazuh_register

backend wazuh_register
    mode tcp
    balance leastconn
    server master 10.20.10.11:1515 check
    server worker1 10.20.10.12:1515 check
    server worker2 10.20.10.13:1515 check

frontend wazuh_reporting_front
    mode tcp
    bind :1514
    default_backend wazuh_reporting

backend wazuh_reporting
    mode tcp
    balance leastconn
    server master 10.20.10.11:1514 check
    server worker1 10.20.10.12:1514 check
    server worker2 10.20.10.13:1514 check
~~~~

Validate the HAProxy configuration and service before onboarding endpoint VMs. Test that the load balancer can reach each backend, and that agents can connect to the load balancer on both ports. The load balancer is a separate component; it is not managed by the Wazuh server cluster.

Wazuh load balancer guidance:
https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/load-balancers.html

## 10. Secure credentials and clean up installation material

The generated wazuh-install-files.tar archive contains certificates, cluster key material, and passwords. Treat it as a high-value secret.

After installation:
1. Store the generated credentials in an approved secrets manager or password vault.
2. Change the default indexer and Wazuh API credentials using the distributed-environment procedure in the official Wazuh password-management guide.
3. When indexer credentials change, update the Filebeat keystore and Wazuh Manager indexer keystore on every Wazuh server node as required, then restart the affected services.
4. Update the dashboard's API/indexer credentials when they change.
5. Remove temporary copies of the installation archive and assistant from locations where they are no longer needed. Keep only the protected recovery copy required by your operating procedure.
6. Disable the Wazuh package repositories after all central components have been installed, if following Wazuh's recommended package-repository hardening procedure. Re-enable them only during approved maintenance/upgrade windows.

Do not commit the cluster key, certificates, private keys, generated passwords, or the installation archive into this repository.

Password management for distributed deployments:
https://documentation.wazuh.com/current/user-manual/user-administration/password-management.html

## 11. Verify end-to-end operation

Complete these checks before deploying the endpoint package fleet-wide.

### Wazuh indexer

On an indexer node:

~~~~bash
curl -k -u admin https://10.20.20.11:9200/_cat/nodes?v
~~~~

Expected: all indexer nodes are listed.

### Wazuh server cluster

On the master:

~~~~bash
sudo /var/ossec/bin/cluster_control -l
sudo systemctl status wazuh-manager
sudo systemctl status filebeat
~~~~

Expected: one master, all workers connected, and services active.

### Filebeat-to-indexer connectivity

On every Wazuh server node:

~~~~bash
sudo filebeat test output
~~~~

Expected: DNS resolution, TCP connection, TLS handshake, and indexer response all succeed. Check Filebeat's own logs if this fails.

### Cluster health and custom rules synchronisation

In the Wazuh dashboard API Console, run:

~~~~http
GET /cluster/healthcheck
GET /cluster/ruleset/synchronization
~~~~

The ruleset synchronisation endpoint reports synchronisation of the user-defined ruleset. It is useful after deploying this repository's custom Wazuh rules.

### Endpoint connectivity

Once the Wazuh server and load balancer are ready, deploy the repository to one Linux and one Windows test endpoint:

~~~~bash
sudo ./deploy.sh --manager wazuh-agent-lb.example.internal
~~~~

From an elevated PowerShell session on the Windows test endpoint, run:

~~~~powershell
.\\windows\\deploy.ps1 -Manager "wazuh-agent-lb.example.internal"
~~~~

For Linux, confirm:
- The endpoint's Wazuh Agent service is active.
- The Agent reports connected.
- The endpoint is visible in the Wazuh dashboard.
- /var/log/linux-security/events.json is being collected by the Agent.
- /var/log/audit/audit.log is being collected by the Agent.
- A harmless test event is received and decoded by the Manager.
- The expected custom Wazuh rule ID is triggered by the appropriate synthetic/test input.

For a Windows endpoint, also verify Defender status and local event collection:

~~~~powershell
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 10
Get-Service WazuhSvc
~~~~

The Windows CI test checks package structure and Manager XML only; it does not replace testing a live Windows endpoint.

Do not use live malware to validate the pipeline. Use the repository's harmless synthetic-event tests and Wazuh's wazuh-logtest tool.

### Windows endpoint connectivity

From an elevated PowerShell session on a Windows pilot endpoint, confirm that the load balancer is reachable:

~~~~powershell
Test-NetConnection wazuh-agent-lb.example.internal -Port 1514
Test-NetConnection wazuh-agent-lb.example.internal -Port 1515
Get-Service WazuhSvc
~~~~

The Windows Agent uses the same endpoint-facing ports as Linux. Confirm the Windows Agent is enrolled in the `windows-servers` group and that the endpoint appears in the Wazuh dashboard. To confirm Defender collection locally, run:

~~~~powershell
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 10
Get-Content "$env:ProgramFiles(x86)\ossec-agent\ossec.log" -Tail 50
~~~~

On the Manager, confirm the `windows-servers` shared `agent.conf` contains the Defender Operational event-channel collector and that the Windows Agent has received the shared configuration. Windows software and installed-hotfix inventory is provided by Syscollector and feeds Vulnerability Detection; this does not require a custom Windows rule installation.

## 12. Install this repository's custom Wazuh rules on the cluster

Only run the repository's Manager configuration helper on the **Wazuh master**. Do not run it on the workers, indexers, dashboard, or endpoint VMs. The commands below assume Ubuntu/Debian and the Wazuh 4.x default installation path (/var/ossec).

### 12.1 Clone the repository on the master

Install Git if it is not already installed:

~~~~bash
sudo apt update
sudo apt install -y git
~~~~

Clone the repository onto the master:

~~~~bash
sudo git clone https://github.com/superlaser97/vm-security-deployment.git /opt/vm-security-deployment
~~~~

If the repository already exists at that location, do not clone it again. Update the existing checkout when appropriate:

~~~~bash
sudo git -C /opt/vm-security-deployment pull --ff-only
~~~~

### 12.2 Enter the Manager configuration directory

Change into the repository's `wazuh-manager` directory:

~~~~bash
cd /opt/vm-security-deployment/wazuh-manager
~~~~

Run the following commands from this directory. The helper locates its XML rule files, profiles, and validation script relative to its own location.

### 12.3 Ensure the agent group exists

List the Manager's existing agent groups:

~~~~bash
sudo /var/ossec/bin/agent_groups -l
~~~~

If `linux-servers` is not listed, create it:

~~~~bash
sudo /var/ossec/bin/agent_groups -a -g linux-servers -q
~~~~

Run the list command again and confirm that `linux-servers` is present.

### 12.4 Review the selected detection profiles

Open the Manager profile settings:

~~~~bash
sudo nano profiles.conf
~~~~

Ensure `ENABLE_AUDITD_ENHANCED_PROFILE` and `ENABLE_YARA_METADATA_PROFILE` match the corresponding settings in the endpoint's `config/deployment.conf`.

### 12.5 Apply the Manager configuration

From inside `/opt/vm-security-deployment/wazuh-manager`, run:

~~~~bash
sudo ./apply-manager-config.sh linux-servers
~~~~

The helper installs the project rules under `/var/ossec/etc/rules` and the shared agent configuration under `/var/ossec/etc/shared/linux-servers/agent.conf`. It validates the rule IDs and configuration, backs up managed files if changes are needed, and restarts the local Manager only when the managed files change.

For an already-enrolled Agent, pass its ID as the second argument to add it to this group while preserving its existing group memberships:

~~~~bash
sudo ./apply-manager-config.sh linux-servers 001
~~~~

The endpoint installer cannot change a Manager-side group assignment itself. Agent name changes require the approved re-enrollment process.

### 12.6 Configure Windows shared Agent settings

The Linux `apply-manager-config.sh` helper installs only the Linux Auditd/YARA rules and the Linux shared Agent configuration. Do not use that helper to deploy Windows configuration.

On the Wazuh master, create the Windows endpoint group and install the Windows shared configuration:

~~~~bash
sudo /var/ossec/bin/agent_groups -a -g windows-servers -q
sudo install -d -o wazuh -g wazuh -m 0750 /var/ossec/etc/shared/windows-servers
sudo install -o wazuh -g wazuh -m 0640 /opt/vm-security-deployment/wazuh-manager/windows/agent.conf /var/ossec/etc/shared/windows-servers/agent.conf
sudo /var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/windows-servers/agent.conf
sudo systemctl restart wazuh-manager
~~~~

The source path above assumes the repository is checked out at `/opt/vm-security-deployment`; adjust it if your Manager-side checkout is elsewhere. Run the group-creation command only if `windows-servers` does not already exist. Confirm Windows Agents are assigned to this group. In a cluster, shared group configuration is synchronised from master to workers; do not copy it manually to worker nodes.

This Windows group configuration collects Defender Operational events and enables the selected Windows FIM paths/registry keys. Wazuh's built-in Windows Defender rules are used; this repository does not install a custom Windows Defender ruleset.

### 12.7 Run the synthetic Linux rule tests

Remain in the same directory and run:

~~~~bash
sudo ./test-rules.sh
~~~~

The tests use synthetic events. Confirm the rule IDs reported by `wazuh-logtest` on your actual Manager.

Wazuh synchronises user-defined rules and shared agent configuration from the master to the workers. Do not manually install or edit these synchronised files on individual workers.

After applying an update, verify the worker nodes have received the user-defined rules with:

~~~~http
GET /cluster/ruleset/synchronization
~~~~

The current repository helper restarts the Wazuh Manager on the machine where it is run. In a cluster, that is the master only. After the custom rules have synchronised, use the Wazuh API's coordinated cluster restart when a cluster-wide restart is required:

~~~~http
PUT /cluster/restart
~~~~

This API operation restarts Wazuh Manager services across the cluster. Use it within a planned change window and verify cluster health afterwards. Do not use this operation for an unchanged/no-op deployment.

Wazuh documents that the master synchronises user-defined rules, decoders, CDB lists, SCA policies, agent keys, and shared group files to workers:
https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/data-synchronization.html

Wazuh API coordinated cluster restart:
https://documentation.wazuh.com/current/user-manual/api/use-cases.html

## 13. Operational checks and common faults

| Symptom | What to check |
|---|---|
| Worker missing from cluster_control -l | Cluster key matches, unique node_name, node_type worker, TCP 1516 allowed, master address resolves, versions match, cluster.log |
| Indexer nodes do not join | TCP 9300-9400 between indexers, discovery/seed addresses, cluster.initial_master_nodes, certificate node names/DNs, time synchronisation |
| Filebeat cannot publish alerts | TCP 9200 from every server node to indexers, Filebeat hosts list, TLS CA/certificate paths, Filebeat keystore credentials |
| Dashboard cannot load data | Dashboard-to-indexer TCP 9200, dashboard-to-Manager API TCP 55000, generated credentials and certificates |
| Linux Agent does not connect | Endpoint-to-load-balancer TCP 1514/1515, HAProxy backends, authd enrollment, Wazuh Agent log and connection state |
| Windows Agent does not connect | Windows endpoint firewall/egress to TCP 1514/1515, HAProxy backends, `WazuhSvc` service, Manager/agent configuration, and `C:\Program Files (x86)\ossec-agent\ossec.log` |
| Windows Defender events missing | Defender Antivirus enabled/active, local Defender Operational channel has events, `windows-servers` group configuration is valid, Agent received shared config, and built-in Windows Defender rule IDs are enabled in the Manager ruleset |
| Custom rules missing on a worker | Apply only on master, inspect cluster.log, query GET /cluster/ruleset/synchronization, verify no local worker edits are competing with master files |

Useful service and log checks:

~~~~bash
sudo systemctl status wazuh-manager filebeat
sudo journalctl -u wazuh-manager --since "30 minutes ago"
sudo journalctl -u filebeat --since "30 minutes ago"
sudo tail -n 100 /var/ossec/logs/ossec.log
sudo tail -n 100 /var/ossec/logs/cluster.log
sudo /var/ossec/bin/cluster_control -l
~~~~

For indexer problems:

~~~~bash
sudo systemctl status wazuh-indexer
sudo journalctl -u wazuh-indexer --since "30 minutes ago"
~~~~

## 14. Official Wazuh documentation

Use the current official documentation as the source of truth for package versions, options, supported platforms, certificates, passwords, and upgrade procedures:

- Installation overview: https://documentation.wazuh.com/current/installation-guide/index.html
- Wazuh indexer assisted installation: https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/installation-assistant.html
- Wazuh server assisted installation: https://documentation.wazuh.com/current/installation-guide/wazuh-server/installation-assistant.html
- Wazuh dashboard assisted installation: https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/installation-assistant.html
- Server cluster node configuration: https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/cluster-nodes-configuration.html
- Server cluster data synchronisation: https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/data-synchronization.html
- Agent connections and load balancers: https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/agent-connections.html
- Required ports and architecture: https://documentation.wazuh.com/current/getting-started/architecture.html
- Component version compatibility: https://documentation.wazuh.com/current/upgrade-guide/index.html
