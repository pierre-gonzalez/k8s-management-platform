#!/usr/bin/env python3

"""
RKE2 staged-payload cluster installer.

This utility installs RKE2 using versioned artifacts that were previously
transferred to each cluster node by payload_transfer.py.

Expected remote layout:

    /var/tmp/k8s-mgmt/rke2/<version>/
    ├── install.sh
    ├── rke2.linux-amd64.tar.gz
    ├── rke2-images.linux-amd64.tar.gz
    └── sha256sum-amd64.txt

Installation workflow:

1. Read inventory/cluster.json.
2. Discover and validate local RKE2 payloads.
3. Let the operator select a ready payload version.
4. Confirm the matching payload exists on every remote node.
5. Identify the single node configured as the RKE2 server.
6. Configure and install the bootstrap server from local artifacts.
7. Start rke2-server and retrieve its generated cluster token.
8. Configure and install all agent nodes from local artifacts.
9. Start rke2-agent on each worker.
10. Wait for every configured node to register with Kubernetes.
11. Display the final Kubernetes node inventory.

This version intentionally permits the remote operating system to reach the
internet for operating-system dependencies. The RKE2 binary archive and RKE2
container image archive are supplied from the staged payload directory.

Important:

- The RKE2 join token is never printed.
- The SSH and sudo passwords are read from .env.
- The install operation is designed to be safely rerunnable.
- This initial version supports exactly one RKE2 server.
"""

from __future__ import annotations

import base64
import shlex
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import paramiko

from node_configurator import (
    CLUSTER_CONFIG_FILE,
    ClusterNode,
    CommandResult,
    create_ssh_client,
    execute_command,
    execute_sudo_command,
    load_cluster_nodes,
    prompt_yes_no,
)
from payload_manager import (
    RKE2Payload,
    choose_payload,
    discover_payloads,
    display_payload,
)
from payload_transfer import (
    TRANSFER_FILE_KEYS,
    get_remote_payload_directory,
)
from vm_inventory import ApplicationConfig, load_config


# RKE2 startup can take several minutes while the image archive is imported.
INSTALL_TIMEOUT = 600
SERVICE_TIMEOUT = 900
CLUSTER_JOIN_TIMEOUT = 900
POLL_INTERVAL_SECONDS = 10


@dataclass
class InstallResult:
    """
    Result of installing RKE2 on one node.
    """

    hostname: str
    ip_address: str
    role: str
    success: bool
    message: str


def print_heading(title: str) -> None:
    """Print a consistently formatted terminal heading."""

    print()
    print(title)
    print("=" * len(title))


def execute_command_long(
    ssh_client: paramiko.SSHClient,
    command: str,
    timeout: float,
    stdin_text: str | None = None,
) -> CommandResult:
    """
    Execute a remote command using a caller-provided timeout.

    Installation and service startup take longer than ordinary inventory
    commands, so the normal SSH timeout is not sufficient.
    """

    stdin, stdout, stderr = ssh_client.exec_command(
        command,
        timeout=timeout,
    )

    if stdin_text is not None:
        stdin.write(stdin_text)
        stdin.flush()

    stdin.close()

    stdout_text = stdout.read().decode(
        "utf-8",
        errors="replace",
    ).strip()

    stderr_text = stderr.read().decode(
        "utf-8",
        errors="replace",
    ).strip()

    exit_status = stdout.channel.recv_exit_status()

    return CommandResult(
        exit_status=exit_status,
        stdout=stdout_text,
        stderr=stderr_text,
    )


def execute_sudo_shell(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    shell_command: str,
    timeout: float = INSTALL_TIMEOUT,
) -> CommandResult:
    """
    Execute a complete shell expression through sudo.

    This helper supports environment variables, pipes, redirection, and
    multiple shell commands.

    The sudo password is sent through stdin and is not embedded in the remote
    command string.
    """

    remote_command = (
        "sudo -S -p '' -- sh -c "
        + shlex.quote(shell_command)
    )

    return execute_command_long(
        ssh_client=ssh_client,
        command=remote_command,
        timeout=timeout,
        stdin_text=config.ssh_password + "\n",
    )


def write_root_file(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    destination: str,
    content: str,
    mode: str = "0600",
) -> None:
    """
    Write a root-owned configuration file on a remote node.

    The content is Base64 encoded locally to avoid quoting problems with YAML,
    passwords, tokens, and special characters.
    """

    encoded_content = base64.b64encode(
        content.encode("utf-8")
    ).decode("ascii")

    temporary_path = "/tmp/k8s-mgmt-rke2-config"

    create_result = execute_command_long(
        ssh_client=ssh_client,
        command=(
            f"printf '%s' {shlex.quote(encoded_content)} "
            f"| base64 --decode > {shlex.quote(temporary_path)}"
        ),
        timeout=30,
    )

    if create_result.exit_status != 0:
        raise RuntimeError(
            create_result.stderr
            or f"Could not create the temporary file for {destination}."
        )

    destination_directory = str(
        Path(destination).parent
    )

    install_result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=(
            f"mkdir -p {shlex.quote(destination_directory)} && "
            f"install -o root -g root -m {shlex.quote(mode)} "
            f"{shlex.quote(temporary_path)} "
            f"{shlex.quote(destination)}"
        ),
        timeout=30,
    )

    execute_command_long(
        ssh_client=ssh_client,
        command=f"rm -f {shlex.quote(temporary_path)}",
        timeout=15,
    )

    if install_result.exit_status != 0:
        raise RuntimeError(
            install_result.stderr
            or f"Could not install {destination}."
        )


def select_cluster_roles(
    nodes: list[ClusterNode],
) -> tuple[ClusterNode, list[ClusterNode]]:
    """
    Find the bootstrap server and all agent nodes.

    This first implementation requires exactly one server.
    """

    server_nodes = [
        node
        for node in nodes
        if node.role == "server"
    ]

    agent_nodes = [
        node
        for node in nodes
        if node.role == "agent"
    ]

    if len(server_nodes) != 1:
        raise RuntimeError(
            "This installer currently requires exactly one server node. "
            f"The configuration contains {len(server_nodes)}."
        )

    return server_nodes[0], agent_nodes


def verify_remote_payload(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    payload: RKE2Payload,
) -> str:
    """
    Confirm that every required payload file exists on a remote node.

    Returns:
        The remote payload directory.
    """

    remote_directory = get_remote_payload_directory(
        payload
    )

    required_remote_files = []

    for logical_name in TRANSFER_FILE_KEYS:
        filename = payload.files[
            logical_name
        ].filename

        required_remote_files.append(
            f"{remote_directory}/{filename}"
        )

    quoted_files = " ".join(
        shlex.quote(path)
        for path in required_remote_files
    )

    result = execute_command(
        ssh_client=ssh_client,
        command=(
            f"for file in {quoted_files}; do "
            '[ -s "$file" ] || exit 1; '
            "done"
        ),
        timeout=config.ssh_auth_timeout,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            f"The complete payload is not present at "
            f"{remote_directory}. Run payload_transfer.py first."
        )

    return remote_directory


def verify_prerequisites(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
) -> None:
    """
    Verify basic remote prerequisites.

    The node must have:

    - systemd
    - sha256sum
    - tar
    - sudo access
    """

    required_commands = [
        "systemctl",
        "sha256sum",
        "tar",
    ]

    for command_name in required_commands:
        result = execute_command(
            ssh_client=ssh_client,
            command=f"command -v {shlex.quote(command_name)}",
            timeout=config.ssh_auth_timeout,
        )

        if result.exit_status != 0:
            raise RuntimeError(
                f"Required command is missing: {command_name}"
            )

    sudo_result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command="true",
    )

    if sudo_result.exit_status != 0:
        raise RuntimeError(
            sudo_result.stderr
            or "The SSH account cannot use sudo."
        )


def configure_network_manager(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
) -> None:
    """
    Configure NetworkManager to ignore CNI-managed interfaces.

    RKE2 and Canal create interfaces that NetworkManager should not attempt
    to manage.
    """

    content = """\
[keyfile]
unmanaged-devices=interface-name:cali*;interface-name:flannel*;interface-name:tunl*;interface-name:vxlan.calico;interface-name:cni0
"""

    write_root_file(
        ssh_client=ssh_client,
        config=config,
        destination=(
            "/etc/NetworkManager/conf.d/"
            "rke2-canal.conf"
        ),
        content=content,
        mode="0644",
    )

    result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=(
            "if systemctl is-active --quiet NetworkManager; then "
            "systemctl reload NetworkManager; "
            "fi"
        ),
        timeout=30,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or "Could not reload NetworkManager."
        )


def configure_firewall(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    role: str,
) -> None:
    """
    Open the basic RKE2 and Canal ports when firewalld is active.

    All nodes:
        8472/udp
        9099/tcp
        10250/tcp

    Server:
        9345/tcp
        6443/tcp
    """

    ports = [
        "8472/udp",
        "9099/tcp",
        "10250/tcp",
    ]

    if role == "server":
        ports.extend(
            [
                "9345/tcp",
                "6443/tcp",
            ]
        )

    port_arguments = " ".join(
        f"--add-port={port}"
        for port in ports
    )

    result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=(
            "if command -v firewall-cmd >/dev/null 2>&1 "
            "&& systemctl is-active --quiet firewalld; then "
            f"firewall-cmd --permanent {port_arguments} && "
            "firewall-cmd --reload; "
            "fi"
        ),
        timeout=60,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or "Could not configure firewalld."
        )


def install_from_staged_payload(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    payload: RKE2Payload,
    role: str,
) -> None:
    """
    Install RKE2 from the remote versioned payload directory.

    INSTALL_RKE2_METHOD=tar forces the tarball installation method, even on
    Rocky Linux where the installer might otherwise choose RPM installation.

    INSTALL_RKE2_ARTIFACT_PATH prevents the installer from downloading the
    RKE2 binary archive and image archive.

    INSTALL_RKE2_TYPE determines which systemd service is installed:

        server -> rke2-server
        agent  -> rke2-agent
    """

    remote_directory = get_remote_payload_directory(
        payload
    )

    installer_path = (
        f"{remote_directory}/"
        f"{payload.files['installer'].filename}"
    )

    command = (
        f"INSTALL_RKE2_METHOD=tar "
        f"INSTALL_RKE2_TYPE={shlex.quote(role)} "
        f"INSTALL_RKE2_ARTIFACT_PATH="
        f"{shlex.quote(remote_directory)} "
        f"sh {shlex.quote(installer_path)}"
    )

    result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=command,
        timeout=INSTALL_TIMEOUT,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or result.stdout
            or f"RKE2 {role} installation failed."
        )


def build_server_config(
    node: ClusterNode,
) -> str:
    """
    Build the bootstrap RKE2 server configuration.
    """

    return f"""\
node-name: {node.hostname}
node-ip: {node.desired_ip}
advertise-address: {node.desired_ip}
tls-san:
  - {node.hostname}
  - {node.desired_ip}
write-kubeconfig-mode: "0640"
"""


def build_agent_config(
    node: ClusterNode,
    server_node: ClusterNode,
    token: str,
) -> str:
    """
    Build an RKE2 agent configuration.

    The agent registers with the server supervisor on TCP port 9345.
    """

    return f"""\
server: https://{server_node.desired_ip}:9345
token: {token}
node-name: {node.hostname}
node-ip: {node.desired_ip}
"""


def start_service(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    service_name: str,
) -> None:
    """
    Enable and start an RKE2 service.
    """

    result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=(
            f"systemctl daemon-reload && "
            f"systemctl enable {shlex.quote(service_name)} && "
            f"systemctl restart {shlex.quote(service_name)}"
        ),
        timeout=SERVICE_TIMEOUT,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or f"Could not start {service_name}."
        )


def wait_for_service(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    service_name: str,
) -> None:
    """
    Wait for a systemd service to become active.

    A log excerpt is included if startup does not complete.
    """

    deadline = time.monotonic() + SERVICE_TIMEOUT

    while time.monotonic() < deadline:
        result = execute_command(
            ssh_client=ssh_client,
            command=(
                f"systemctl is-active "
                f"{shlex.quote(service_name)}"
            ),
            timeout=config.ssh_auth_timeout,
        )

        if (
            result.exit_status == 0
            and result.stdout.strip() == "active"
        ):
            return

        time.sleep(POLL_INTERVAL_SECONDS)

    log_result = execute_sudo_shell(
        ssh_client=ssh_client,
        config=config,
        shell_command=(
            f"journalctl -u {shlex.quote(service_name)} "
            "--no-pager -n 40"
        ),
        timeout=60,
    )

    raise RuntimeError(
        f"{service_name} did not become active.\n"
        f"{log_result.stdout or log_result.stderr}"
    )


def retrieve_server_token(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
) -> str:
    """
    Wait for and retrieve the generated RKE2 registration token.
    """

    token_path = (
        "/var/lib/rancher/rke2/server/node-token"
    )

    deadline = time.monotonic() + SERVICE_TIMEOUT

    while time.monotonic() < deadline:
        result = execute_sudo_shell(
            ssh_client=ssh_client,
            config=config,
            shell_command=(
                f"if [ -s {shlex.quote(token_path)} ]; then "
                f"cat {shlex.quote(token_path)}; "
                "else exit 1; fi"
            ),
            timeout=30,
        )

        if result.exit_status == 0:
            token = result.stdout.strip()

            if token:
                return token

        time.sleep(POLL_INTERVAL_SECONDS)

    raise RuntimeError(
        "The server did not create its cluster token."
    )


def install_server(
    node: ClusterNode,
    payload: RKE2Payload,
    config: ApplicationConfig,
) -> tuple[InstallResult, str | None]:
    """
    Install and start the bootstrap server.
    """

    print()
    print(
        f"Installing server {node.hostname} "
        f"({node.current_ip})..."
    )

    ssh_client: paramiko.SSHClient | None = None

    try:
        ssh_client = create_ssh_client(
            config=config,
            ip_address=node.current_ip,
        )

        print("  [OK] SSH authentication successful")

        verify_prerequisites(
            ssh_client=ssh_client,
            config=config,
        )
        print("  [OK] Prerequisites verified")

        verify_remote_payload(
            ssh_client=ssh_client,
            config=config,
            payload=payload,
        )
        print("  [OK] Staged payload found")

        configure_network_manager(
            ssh_client=ssh_client,
            config=config,
        )
        print("  [OK] NetworkManager prepared")

        configure_firewall(
            ssh_client=ssh_client,
            config=config,
            role="server",
        )
        print("  [OK] Firewall configured")

        install_from_staged_payload(
            ssh_client=ssh_client,
            config=config,
            payload=payload,
            role="server",
        )
        print("  [OK] RKE2 server installed from payload")

        write_root_file(
            ssh_client=ssh_client,
            config=config,
            destination="/etc/rancher/rke2/config.yaml",
            content=build_server_config(node),
            mode="0600",
        )
        print("  [OK] Server configuration written")

        start_service(
            ssh_client=ssh_client,
            config=config,
            service_name="rke2-server",
        )

        wait_for_service(
            ssh_client=ssh_client,
            config=config,
            service_name="rke2-server",
        )
        print("  [OK] rke2-server is active")

        token = retrieve_server_token(
            ssh_client=ssh_client,
            config=config,
        )
        print("  [OK] Cluster token retrieved")

        return (
            InstallResult(
                hostname=node.hostname,
                ip_address=node.desired_ip,
                role="server",
                success=True,
                message="Server installation completed.",
            ),
            token,
        )

    except (
        paramiko.AuthenticationException,
        paramiko.SSHException,
        socket.timeout,
        TimeoutError,
        OSError,
        RuntimeError,
    ) as error:
        return (
            InstallResult(
                hostname=node.hostname,
                ip_address=node.desired_ip,
                role="server",
                success=False,
                message=str(error),
            ),
            None,
        )

    finally:
        if ssh_client is not None:
            ssh_client.close()


def install_agent(
    node: ClusterNode,
    server_node: ClusterNode,
    token: str,
    payload: RKE2Payload,
    config: ApplicationConfig,
) -> InstallResult:
    """
    Install and start one RKE2 agent.
    """

    print()
    print(
        f"Installing agent {node.hostname} "
        f"({node.current_ip})..."
    )

    ssh_client: paramiko.SSHClient | None = None

    try:
        ssh_client = create_ssh_client(
            config=config,
            ip_address=node.current_ip,
        )

        print("  [OK] SSH authentication successful")

        verify_prerequisites(
            ssh_client=ssh_client,
            config=config,
        )
        print("  [OK] Prerequisites verified")

        verify_remote_payload(
            ssh_client=ssh_client,
            config=config,
            payload=payload,
        )
        print("  [OK] Staged payload found")

        configure_network_manager(
            ssh_client=ssh_client,
            config=config,
        )
        print("  [OK] NetworkManager prepared")

        configure_firewall(
            ssh_client=ssh_client,
            config=config,
            role="agent",
        )
        print("  [OK] Firewall configured")

        install_from_staged_payload(
            ssh_client=ssh_client,
            config=config,
            payload=payload,
            role="agent",
        )
        print("  [OK] RKE2 agent installed from payload")

        write_root_file(
            ssh_client=ssh_client,
            config=config,
            destination="/etc/rancher/rke2/config.yaml",
            content=build_agent_config(
                node=node,
                server_node=server_node,
                token=token,
            ),
            mode="0600",
        )
        print("  [OK] Agent configuration written")

        start_service(
            ssh_client=ssh_client,
            config=config,
            service_name="rke2-agent",
        )

        wait_for_service(
            ssh_client=ssh_client,
            config=config,
            service_name="rke2-agent",
        )
        print("  [OK] rke2-agent is active")

        return InstallResult(
            hostname=node.hostname,
            ip_address=node.desired_ip,
            role="agent",
            success=True,
            message="Agent installation completed.",
        )

    except (
        paramiko.AuthenticationException,
        paramiko.SSHException,
        socket.timeout,
        TimeoutError,
        OSError,
        RuntimeError,
    ) as error:
        return InstallResult(
            hostname=node.hostname,
            ip_address=node.desired_ip,
            role="agent",
            success=False,
            message=str(error),
        )

    finally:
        if ssh_client is not None:
            ssh_client.close()


def wait_for_cluster(
    server_node: ClusterNode,
    nodes: list[ClusterNode],
    config: ApplicationConfig,
) -> str:
    """
    Wait until every configured node is registered and reports Ready.

    The previous implementation only checked whether all expected hostnames
    appeared in "kubectl get nodes". A newly joined node may already be listed
    while still reporting NotReady.

    This version requires both conditions:

    1. Every hostname from cluster.json appears in Kubernetes.
    2. Every expected node has a Ready condition whose status is True.

    Returns:
        Final output from:

            kubectl get nodes -o wide

    Raises:
        RuntimeError:
            Raised if all nodes do not become Ready before the configured
            cluster-join timeout expires.
    """

    expected_hostnames = {
        node.hostname
        for node in nodes
    }

    ssh_client = create_ssh_client(
        config=config,
        ip_address=server_node.current_ip,
    )

    try:
        deadline = (
            time.monotonic()
            + CLUSTER_JOIN_TIMEOUT
        )

        while time.monotonic() < deadline:
            # The custom-columns output produces one concise line per node:
            #
            # node-1 True
            # node-2 True
            # node-3 True
            #
            # The Ready condition is selected from the node's status
            # conditions rather than inferred from the human-readable table.
            result = execute_sudo_shell(
                ssh_client=ssh_client,
                config=config,
                shell_command=(
                    "/var/lib/rancher/rke2/bin/kubectl "
                    "--kubeconfig "
                    "/etc/rancher/rke2/rke2.yaml "
                    "get nodes "
                    "-o custom-columns="
                    "'NAME:.metadata.name,"
                    "READY:.status.conditions[?"
                    "(@.type==\"Ready\")].status' "
                    "--no-headers"
                ),
                timeout=45,
            )

            if result.exit_status == 0:
                node_readiness: dict[str, str] = {}

                for line in result.stdout.splitlines():
                    columns = line.split()

                    if len(columns) < 2:
                        continue

                    hostname = columns[0]
                    ready_status = columns[1]

                    node_readiness[hostname] = ready_status

                discovered_hostnames = set(
                    node_readiness.keys()
                )

                all_registered = (
                    expected_hostnames.issubset(
                        discovered_hostnames
                    )
                )

                all_ready = all(
                    node_readiness.get(hostname) == "True"
                    for hostname in expected_hostnames
                )

                if all_registered and all_ready:
                    final_result = execute_sudo_shell(
                        ssh_client=ssh_client,
                        config=config,
                        shell_command=(
                            "/var/lib/rancher/rke2/bin/kubectl "
                            "--kubeconfig "
                            "/etc/rancher/rke2/rke2.yaml "
                            "get nodes -o wide"
                        ),
                        timeout=45,
                    )

                    if final_result.exit_status != 0:
                        raise RuntimeError(
                            final_result.stderr
                            or "Could not retrieve the final node list."
                        )

                    return final_result.stdout

            time.sleep(POLL_INTERVAL_SECONDS)

        # Gather useful diagnostics if the cluster does not become healthy.
        node_result = execute_sudo_shell(
            ssh_client=ssh_client,
            config=config,
            shell_command=(
                "/var/lib/rancher/rke2/bin/kubectl "
                "--kubeconfig "
                "/etc/rancher/rke2/rke2.yaml "
                "get nodes -o wide"
            ),
            timeout=45,
        )

        pod_result = execute_sudo_shell(
            ssh_client=ssh_client,
            config=config,
            shell_command=(
                "/var/lib/rancher/rke2/bin/kubectl "
                "--kubeconfig "
                "/etc/rancher/rke2/rke2.yaml "
                "get pods -A -o wide"
            ),
            timeout=45,
        )

        raise RuntimeError(
            "Not all configured nodes became Ready before timeout.\n\n"
            "Current nodes:\n"
            f"{node_result.stdout or node_result.stderr}\n\n"
            "Current system pods:\n"
            f"{pod_result.stdout or pod_result.stderr}"
        )

    finally:
        ssh_client.close()


def display_plan(
    cluster_name: str,
    payload: RKE2Payload,
    server_node: ClusterNode,
    agent_nodes: list[ClusterNode],
) -> None:
    """
    Display the installation plan before making changes.
    """

    print_heading("Staged RKE2 Installation Plan")

    print(f"Cluster:         {cluster_name}")
    print(f"RKE2 version:    {payload.version}")
    print(
        f"Artifact folder: "
        f"{get_remote_payload_directory(payload)}"
    )

    print()
    print("Server:")
    print(
        f"  {server_node.hostname} "
        f"({server_node.current_ip})"
    )

    print()
    print("Agents:")

    for node in agent_nodes:
        print(
            f"  {node.hostname} "
            f"({node.current_ip})"
        )


def display_results(
    results: list[InstallResult],
) -> None:
    """
    Display the result for every attempted installation.
    """

    print_heading("RKE2 Installation Results")

    for result in results:
        status = (
            "SUCCESS"
            if result.success
            else "FAILED"
        )

        print(
            f"[{status}] {result.hostname} "
            f"({result.ip_address}) [{result.role}]"
        )
        print(f"          {result.message}")


def main() -> int:
    """
    Run the staged-payload RKE2 installation workflow.
    """

    try:
        config = load_config()

        cluster_name, nodes = load_cluster_nodes(
            CLUSTER_CONFIG_FILE
        )

        server_node, agent_nodes = select_cluster_roles(
            nodes
        )

        print("Discovering and validating local payloads...")

        payloads = discover_payloads()

        if not payloads:
            print(
                "No RKE2 payloads were found.",
                file=sys.stderr,
            )
            return 1

        for index, payload in enumerate(
            payloads,
            start=1,
        ):
            display_payload(
                payload=payload,
                index=index,
            )

        if not any(
            payload.ready
            for payload in payloads
        ):
            print(
                "No validated RKE2 payload is available.",
                file=sys.stderr,
            )
            return 1

        selected_payload = choose_payload(
            payloads
        )

        display_plan(
            cluster_name=cluster_name,
            payload=selected_payload,
            server_node=server_node,
            agent_nodes=agent_nodes,
        )

        print()
        print(
            "This operation installs RKE2 and starts services "
            "on all configured nodes."
        )

        if not prompt_yes_no(
            "Install RKE2 from the staged payload?",
            default=False,
        ):
            print("Installation cancelled.")
            return 0

        results: list[InstallResult] = []

        print_heading("Installing Bootstrap Server")

        server_result, token = install_server(
            node=server_node,
            payload=selected_payload,
            config=config,
        )

        results.append(server_result)

        if not server_result.success or not token:
            display_results(results)

            print()
            print(
                "The server installation failed. "
                "Agents were not installed."
            )

            return 1

        print_heading("Installing Agent Nodes")

        for agent_node in agent_nodes:
            result = install_agent(
                node=agent_node,
                server_node=server_node,
                token=token,
                payload=selected_payload,
                config=config,
            )

            results.append(result)

        display_results(results)

        failed_results = [
            result
            for result in results
            if not result.success
        ]

        if failed_results:
            print()
            print(
                f"{len(failed_results)} node(s) failed installation."
            )
            return 1

        print_heading("Verifying Kubernetes Cluster")

        final_nodes = wait_for_cluster(
            server_node=server_node,
            nodes=nodes,
            config=config,
        )

        print(final_nodes)

        print()
        print(
            "RKE2 installation completed successfully."
        )

        print()
        print(
            "Server kubeconfig:"
        )
        print(
            "  /etc/rancher/rke2/rke2.yaml"
        )

        return 0

    except KeyboardInterrupt:
        print()
        print("Operation cancelled.")
        return 130

    except RuntimeError as error:
        print(
            f"Installation error: {error}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())