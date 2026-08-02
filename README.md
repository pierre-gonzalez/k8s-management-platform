# Kubernetes Management Platform

An interactive Python-based management utility for discovering VMware Workstation virtual machines, preparing Linux nodes, transferring versioned RKE2 payloads, and deploying an RKE2 cluster.

The project is designed for lab, disconnected, and partially air-gapped environments. RKE2 binaries and container images can be stored on the management machine and transferred to remote nodes instead of being downloaded separately by each node.

## Features

- Discover virtual machines registered with VMware Workstation
- Display VM names, power states, CPU, memory, NIC, MAC, and IP information
- Select VMs interactively for Kubernetes deployment
- Assign hostnames, static network settings, DNS, gateway, and RKE2 roles
- Save the cluster plan as JSON
- Connect to Linux nodes over SSH
- Configure hostnames and managed `/etc/hosts` entries
- Validate versioned RKE2 payloads with SHA-256 checksums
- Transfer payloads to each node over SFTP
- Install RKE2 from locally staged artifacts
- Bootstrap an RKE2 server and join agent nodes
- Wait for all configured Kubernetes nodes to become `Ready`

## Current Scope

The current implementation supports:

- VMware Workstation Pro
- Linux guests reachable over SSH
- Rocky Linux and similar systemd-based distributions
- One RKE2 server and one or more RKE2 agents
- Linux AMD64 RKE2 payloads
- Password-based SSH authentication
- IPv4 node addressing

Future versions may add support for multiple RKE2 server nodes, SSH keys, additional hypervisors, a web interface, rollback handling, and fully offline operating-system dependency management.

## Architecture

```text
Management Machine
├── VMware Workstation REST API client
├── VM and network discovery
├── Interactive cluster planner
├── SSH node configurator
├── Versioned RKE2 payload repository
├── SFTP payload transfer
└── RKE2 installation and validation
        │
        ├── RKE2 server
        ├── RKE2 agent
        └── RKE2 agent
```

## Project Layout

```text
K8s-MGMT/
├── .env
├── .gitignore
├── requirements.txt
├── main.py
├── vm_inventory.py
├── node_configurator.py
├── payload_manager.py
├── payload_transfer.py
├── rke2_installer.py
├── inventory/
│   └── cluster.json
└── payloads/
    └── rke2/
        └── <version>/
            ├── install.sh
            ├── rke2.linux-amd64.tar.gz
            ├── rke2-images.linux-amd64.tar.gz
            └── sha256sum-amd64.txt
```

## Requirements

### Management machine

- Python 3.10 or newer
- Network access to the VMware Workstation host
- Network access to the selected Linux VMs
- `arp-scan`
- SSH connectivity
- VMware Workstation REST API access

Example package installation on Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-venv arp-scan openssh-client
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Typical Python dependencies include:

```text
paramiko
python-dotenv
requests
```

### VMware Workstation host

- VMware Workstation Pro
- VMware Workstation REST API configured
- REST API reachable from the management machine
- Windows Firewall limited to the management machine where possible

### Managed Linux nodes

- SSH server enabled
- Shared or individually configured SSH credentials
- User account with `sudo` access
- `systemd`
- `tar`
- `sha256sum`
- Network connectivity between cluster nodes

## Environment Configuration

Create a `.env` file in the project root:

```dotenv
VMWARE_API_URL=http://VMWARE-HOST:PORT
VMWARE_API_USERNAME=replace-me
VMWARE_API_PASSWORD=replace-me

NETWORK_INTERFACE=replace-me

SSH_CONNECT_TIMEOUT=2
VM_SSH_USERNAME=replace-me
VM_SSH_PASSWORD=replace-me
VM_SSH_PORT=22
VM_SSH_AUTH_TIMEOUT=8
```

Protect the file:

```bash
chmod 600 .env
```

Never commit `.env` to source control.

Recommended `.gitignore` entries:

```gitignore
.env
.venv/
__pycache__/
*.pyc
inventory/cluster.json
```

The generated `cluster.json` may contain internal IP addresses and infrastructure details. Decide whether it is appropriate to commit it for your environment.

## VMware Workstation REST API

Configure REST API credentials on the VMware Workstation host:

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrest.exe" -C
```

Start the REST service:

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrest.exe" -p 8697
```

Some Workstation versions bind the service to localhost only. In that case, a restricted Windows port proxy and firewall rule can expose it to the management machine.

Always restrict REST API access to trusted systems. Basic authentication over plain HTTP does not encrypt credentials.

## RKE2 Payload Structure

Store each RKE2 release in a separate version directory:

```text
payloads/rke2/vX.Y.Z+rke2rN/
├── install.sh
├── rke2.linux-amd64.tar.gz
├── rke2-images.linux-amd64.tar.gz
└── sha256sum-amd64.txt
```

Example:

```bash
mkdir -p 'payloads/rke2/vX.Y.Z+rke2rN'
```

The payload manager validates the binary and image archives against the matching checksum file before deployment.

## Deployment Workflow

Run all commands from the project root with the Python virtual environment active.

### 1. Scan VMware and create a cluster plan

```bash
sudo -v
python3 main.py
```

The interactive planner:

1. Scans VMware Workstation.
2. Shows a numbered list of VMs.
3. Lets the operator select cluster nodes.
4. Prompts for:
   - Hostname
   - Desired IPv4 address
   - Prefix length
   - Default gateway
   - DNS servers
   - RKE2 role
5. Saves the plan to:

```text
inventory/cluster.json
```

Example node definition:

```json
{
  "vm_id": "VMWARE-VM-ID",
  "vm_name": "Example VM",
  "current_ip": "192.0.2.10",
  "desired_ip": "192.0.2.10",
  "hostname": "node-1",
  "prefix_length": 24,
  "gateway": "192.0.2.1",
  "dns_servers": [
    "192.0.2.1"
  ],
  "role": "agent"
}
```

### 2. Configure Linux hostnames and `/etc/hosts`

```bash
python3 node_configurator.py
```

This stage:

- Verifies SSH authentication
- Verifies `sudo`
- Sets persistent Linux hostnames
- Adds a managed block to `/etc/hosts`
- Confirms IPv4 hostname resolution

Managed entries are placed between markers:

```text
# BEGIN K8S-MGMT MANAGED HOSTS
192.0.2.10 node-1
192.0.2.11 node-2
192.0.2.12 node-3
# END K8S-MGMT MANAGED HOSTS
```

Entries outside this block are preserved.

### 3. Validate local RKE2 payloads

```bash
python3 payload_manager.py
```

The payload manager reports whether each version is complete and whether the RKE2 archives match the official SHA-256 values.

### 4. Transfer the selected payload

```bash
python3 payload_transfer.py
```

Payloads are staged on each node under:

```text
/var/tmp/k8s-mgmt/rke2/<version>/
```

Transfers use SFTP and remote SHA-256 verification. Files that already match may be skipped during repeated runs.

### 5. Install RKE2

```bash
python3 rke2_installer.py
```

The installer:

1. Selects a validated payload.
2. Confirms the staged artifacts exist on each node.
3. Installs RKE2 using the tarball method.
4. Configures and starts the server node.
5. Retrieves the generated cluster token.
6. Configures and starts agent nodes.
7. Waits for all configured nodes to register and become `Ready`.

The server kubeconfig is created at:

```text
/etc/rancher/rke2/rke2.yaml
```

## Air-Gapped and Hybrid Operation

The project supports a staged-artifact model:

- RKE2 binaries come from the management machine.
- RKE2 container images come from the management machine.
- Large RKE2 release files do not need to be downloaded by each target node.

In hybrid mode, nodes may still use configured repositories or internet access for operating-system packages and dependencies.

For a fully disconnected environment, collect all required operating-system RPM or DEB dependencies in advance and add dependency installation to the deployment workflow.

## Re-running the Workflow

The tools are designed to be reasonably safe to rerun:

- The cluster plan can be regenerated.
- The managed `/etc/hosts` block is replaced rather than duplicated.
- Existing matching payload files may be skipped.
- RKE2 installation commands use the selected staged release.
- Verification steps report failures without displaying the cluster token.

Snapshot-based lab environments can be restored and redeployed using the same workflow.

## Security Notes

- Do not hardcode passwords in Python files.
- Do not commit `.env`.
- Rotate credentials that have been exposed in shell history or logs.
- Prefer SSH keys over shared passwords for future production use.
- Verify SSH host keys instead of automatically accepting them in production.
- Protect the VMware Workstation REST API with network restrictions.
- Use TLS or an encrypted tunnel if the REST API crosses an untrusted network.
- Treat the RKE2 cluster token as a secret.
- Review generated cluster inventory files before committing them.

## Troubleshooting

### VMware API connection times out

Check:

- The VMware REST process is running.
- The forwarding port is listening.
- Windows Firewall permits the management machine.
- The active Windows network profile matches the firewall rule.
- The API URL and port in `.env` are correct.

### VM IP address is not discovered

Check:

```bash
sudo arp-scan --interface=YOUR_INTERFACE --localnet
```

The VM network adapter must normally be reachable on the same Layer 2 network for ARP discovery.

### SSH is reachable but authentication fails

Verify:

- Username and password in `.env`
- SSH password authentication is enabled{
  "cluster_name": "lab-rke2",
  "created_at": "2026-08-01T21:14:32.893598-05:00",
  "nodes": [
    {
      "vm_id": "081770C3LINGK3JOGUAI7M694DGUM7DV",
      "vm_name": "node 2",
      "vm_path": "C:\\Users\\user\\Documents\\Virtual Machines\\node 2\\node 2.vmx",
      "current_ip": "192.168.1.121",
      "desired_ip": "192.168.1.121",
      "hostname": "node-2",
      "prefix_length": 24,
      "gateway": "192.168.1.254",
      "dns_servers": [
        "192.168.1.254"
      ],
      "role": "server",
      "power_state": "poweredOn",
      "mac_addresses": [
        "00:0c:29:7d:bc:ed"
      ]
    },
    {
      "vm_id": "TVSHT4C57LGV7MQFQLHRFI22D89HMKEU",
      "vm_name": "node 3",
      "vm_path": "C:\\Users\\user\\Documents\\Virtual Machines\\node 3\\node 3.vmx",
      "current_ip": "192.168.1.122",
      "desired_ip": "192.168.1.122",
      "hostname": "node-3",
      "prefix_length": 24,
      "gateway": "192.168.1.254",
      "dns_servers": [
        "192.168.1.254"
      ],
      "role": "agent",
      "power_state": "poweredOn",
      "mac_addresses": [
        "00:0c:29:e9:20:a5"
      ]
    },
    {
      "vm_id": "F0CDSE6JDAVUNSO2U014NPGVFJ7LAUHC",
      "vm_name": "Rocky Linux 64-bit",
      "vm_path": "F:\\VMs\\node1\\Rocky Linux 64-bit.vmx",
      "current_ip": "192.168.1.120",
      "desired_ip": "192.168.1.120",
      "hostname": "node-1",
      "prefix_length": 24,
      "gateway": "192.168.1.254",
      "dns_servers": [
        "192.168.1.254"
      ],
      "role": "agent",
      "power_state": "poweredOn",
      "mac_addresses": [
        "00:0C:29:59:78:89"
      ]
    }
  ]
}

- The account is not locked
- The account has `sudo` permission

### Hostname verification returns IPv6 first

Use IPv4-specific resolution:

```bash
getent ahostsv4 node-1
```

### A node remains `NotReady`

Check the nodes:

```bash
sudo /var/lib/rancher/rke2/bin/kubectl \
  --kubeconfig /etc/rancher/rke2/rke2.yaml \
  get nodes -o wide
```

Check system pods:

```bash
sudo /var/lib/rancher/rke2/bin/kubectl \
  --kubeconfig /etc/rancher/rke2/rke2.yaml \
  get pods -A -o wide
```

Check the service logs on the affected node:

```bash
sudo journalctl -u rke2-server -n 100 --no-pager
```

or:

```bash
sudo journalctl -u rke2-agent -n 100 --no-pager
```

## Development Status

This project is currently an early-stage management and deployment utility intended for lab development and experimentation.

Before using it in production, add:

- Strong host-key verification
- SSH key authentication
- Secret management
- Structured logging
- Automated tests
- Rollback and recovery logic
- Multi-server RKE2 support
- More complete firewall configuration
- Fully offline dependency handling
- Additional operating-system validation


