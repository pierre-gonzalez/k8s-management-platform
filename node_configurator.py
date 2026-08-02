#!/usr/bin/env python3

"""
Remote Linux node configuration utility.

This program reads the cluster plan saved by main.py and applies the basic
Linux configuration required before RKE2 installation.

Current responsibilities:

1. Read inventory/cluster.json.
2. Connect to each configured node over SSH.
3. Verify that the shared SSH credentials work.
4. Verify that the SSH user can run commands through sudo.
5. Set each node's configured Linux hostname.
6. Add all cluster nodes to /etc/hosts on every machine.
7. Verify that every configured hostname resolves on every node.

This program does not install RKE2.

The /etc/hosts file is managed using a clearly marked section:

    # BEGIN K8S-MGMT MANAGED HOSTS
    192.168.1.121 node-2
    192.168.1.122 node-3
    192.168.1.120 node-1
    # END K8S-MGMT MANAGED HOSTS

Only the content between those markers is replaced. Existing system entries
such as localhost and any manually managed entries outside the block are
preserved.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import shlex
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import paramiko

# Reuse the existing .env configuration loader from vm_inventory.py.
#
# This gives us the shared SSH username, password, port, and timeout values
# without duplicating environment-variable parsing in multiple files.
from vm_inventory import ApplicationConfig, load_config


# Location of the configuration produced by main.py.
CLUSTER_CONFIG_FILE = Path("inventory/cluster.json")

# Markers used to identify the section that this program owns in /etc/hosts.
HOSTS_BEGIN_MARKER = "# BEGIN K8S-MGMT MANAGED HOSTS"
HOSTS_END_MARKER = "# END K8S-MGMT MANAGED HOSTS"


@dataclass
class ClusterNode:
    """
    Represents one node loaded from inventory/cluster.json.

    Only the values required during this configuration phase are modeled here.
    """

    vm_id: str
    vm_name: str
    current_ip: str
    desired_ip: str
    hostname: str
    prefix_length: int
    gateway: str
    dns_servers: list[str]
    role: str


@dataclass
class CommandResult:
    """
    Represents the result of a remote command.

    Fields:
        exit_status:
            The integer exit code returned by the remote shell.

        stdout:
            Text written to standard output.

        stderr:
            Text written to standard error.
    """

    exit_status: int
    stdout: str
    stderr: str


@dataclass
class NodeResult:
    """
    Stores the overall result for one configured node.
    """

    hostname: str
    ip_address: str
    success: bool
    message: str


def print_heading(title: str) -> None:
    """
    Print a consistent heading for a section of terminal output.
    """

    print()
    print(title)
    print("=" * len(title))


def prompt_yes_no(
    prompt_text: str,
    default: bool = False,
) -> bool:
    """
    Ask the operator a yes-or-no question.

    Args:
        prompt_text:
            Question displayed to the operator.

        default:
            Value returned when Enter is pressed without typing an answer.

    Returns:
        True when the operator chooses yes.
        False when the operator chooses no.
    """

    indicator = "Y/n" if default else "y/N"

    while True:
        response = input(
            f"{prompt_text} [{indicator}]: "
        ).strip().lower()

        if not response:
            return default

        if response in {"y", "yes"}:
            return True

        if response in {"n", "no"}:
            return False

        print("Please enter 'y' or 'n'.")


def load_cluster_nodes(
    config_file: Path,
) -> tuple[str, list[ClusterNode]]:
    """
    Load and validate the saved cluster configuration.

    Returns:
        cluster_name:
            Name of the cluster.

        nodes:
            List of configured cluster nodes.

    Raises:
        RuntimeError:
            Raised if the file is missing, malformed, or incomplete.
    """

    if not config_file.exists():
        raise RuntimeError(
            f"Cluster configuration was not found: {config_file}"
        )

    try:
        raw_data = json.loads(
            config_file.read_text(encoding="utf-8")
        )
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Cluster configuration contains invalid JSON: {error}"
        ) from error

    if not isinstance(raw_data, dict):
        raise RuntimeError(
            "Cluster configuration must contain a JSON object."
        )

    cluster_name = str(
        raw_data.get("cluster_name", "")
    ).strip()

    if not cluster_name:
        raise RuntimeError(
            "Cluster configuration is missing cluster_name."
        )

    raw_nodes = raw_data.get("nodes")

    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise RuntimeError(
            "Cluster configuration does not contain any nodes."
        )

    nodes: list[ClusterNode] = []

    required_fields = {
        "vm_id",
        "vm_name",
        "current_ip",
        "desired_ip",
        "hostname",
        "prefix_length",
        "gateway",
        "dns_servers",
        "role",
    }

    for node_number, raw_node in enumerate(
        raw_nodes,
        start=1,
    ):
        if not isinstance(raw_node, dict):
            raise RuntimeError(
                f"Node {node_number} is not a valid JSON object."
            )

        missing_fields = sorted(
            required_fields - raw_node.keys()
        )

        if missing_fields:
            raise RuntimeError(
                f"Node {node_number} is missing fields: "
                + ", ".join(missing_fields)
            )

        current_ip = str(
            raw_node["current_ip"]
        ).strip()

        desired_ip = str(
            raw_node["desired_ip"]
        ).strip()

        hostname = str(
            raw_node["hostname"]
        ).strip()

        try:
            ipaddress.ip_address(current_ip)
            ipaddress.ip_address(desired_ip)
        except ValueError as error:
            raise RuntimeError(
                f"Node {node_number} contains an invalid IP address."
            ) from error

        if not hostname:
            raise RuntimeError(
                f"Node {node_number} contains an empty hostname."
            )

        nodes.append(
            ClusterNode(
                vm_id=str(raw_node["vm_id"]),
                vm_name=str(raw_node["vm_name"]),
                current_ip=current_ip,
                desired_ip=desired_ip,
                hostname=hostname,
                prefix_length=int(
                    raw_node["prefix_length"]
                ),
                gateway=str(raw_node["gateway"]),
                dns_servers=[
                    str(server)
                    for server in raw_node["dns_servers"]
                ],
                role=str(raw_node["role"]),
            )
        )

    return cluster_name, nodes


def create_ssh_client(
    config: ApplicationConfig,
    ip_address: str,
) -> paramiko.SSHClient:
    """
    Connect to one Linux node using the shared SSH credentials.

    The function returns an active Paramiko SSHClient. The caller is
    responsible for closing it.

    AutoAddPolicy is convenient during initial lab development because these
    machines may not yet exist in the local known_hosts file.

    A production version should verify known host keys instead of accepting
    them automatically.
    """

    client = paramiko.SSHClient()

    client.set_missing_host_key_policy(
        paramiko.AutoAddPolicy()
    )

    client.connect(
        hostname=ip_address,
        port=config.ssh_port,
        username=config.ssh_username,
        password=config.ssh_password,
        timeout=config.ssh_connect_timeout,
        auth_timeout=config.ssh_auth_timeout,
        banner_timeout=config.ssh_auth_timeout,
        look_for_keys=False,
        allow_agent=False,
    )

    return client


def execute_command(
    ssh_client: paramiko.SSHClient,
    command: str,
    timeout: float,
    stdin_text: str | None = None,
) -> CommandResult:
    """
    Execute one command on a remote machine.

    Args:
        ssh_client:
            An established Paramiko SSH connection.

        command:
            Shell command to execute remotely.

        timeout:
            Maximum number of seconds to wait.

        stdin_text:
            Optional text sent to the remote process through standard input.
            This is used when sudo needs the user's password.

    Returns:
        A CommandResult containing the exit status, stdout, and stderr.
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


def execute_sudo_command(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    command: str,
) -> CommandResult:
    """
    Execute a command through sudo.

    The "-S" option tells sudo to read the password from standard input.

    The "-p ''" option suppresses the normal password prompt so the prompt
    text does not appear in captured error output.

    The password is sent through the SSH channel rather than being placed
    directly inside the shell command.
    """

    sudo_command = (
        "sudo -S -p '' -- "
        + command
    )

    return execute_command(
        ssh_client=ssh_client,
        command=sudo_command,
        timeout=config.ssh_auth_timeout,
        stdin_text=config.ssh_password + "\n",
    )


def verify_sudo_access(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
) -> CommandResult:
    """
    Confirm that the SSH account can successfully execute sudo commands.

    "sudo true" performs no modification. It simply returns success if sudo
    authentication and authorization are working.
    """

    return execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command="true",
    )


def get_remote_hosts_file(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
) -> str:
    """
    Read the current contents of the remote /etc/hosts file.
    """

    result = execute_command(
        ssh_client=ssh_client,
        command="cat /etc/hosts",
        timeout=config.ssh_auth_timeout,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr or "Could not read /etc/hosts."
        )

    return result.stdout + "\n"


def remove_managed_hosts_block(
    hosts_content: str,
) -> str:
    """
    Remove the block previously managed by this application.

    Content before and after the marked section is preserved.

    If no managed block exists, the original file is returned unchanged.
    """

    output_lines: list[str] = []
    inside_managed_block = False

    for line in hosts_content.splitlines():
        stripped_line = line.strip()

        if stripped_line == HOSTS_BEGIN_MARKER:
            inside_managed_block = True
            continue

        if stripped_line == HOSTS_END_MARKER:
            inside_managed_block = False
            continue

        if not inside_managed_block:
            output_lines.append(line)

    # Remove excessive empty lines from the end before adding the new block.
    while output_lines and not output_lines[-1].strip():
        output_lines.pop()

    return "\n".join(output_lines)


def build_managed_hosts_block(
    nodes: list[ClusterNode],
) -> str:
    """
    Create the managed /etc/hosts block for the complete cluster.
    """

    lines = [HOSTS_BEGIN_MARKER]

    for node in nodes:
        lines.append(
            f"{node.desired_ip} {node.hostname}"
        )

    lines.append(HOSTS_END_MARKER)

    return "\n".join(lines)


def build_new_hosts_file(
    current_content: str,
    nodes: list[ClusterNode],
) -> str:
    """
    Build the new /etc/hosts content.

    Existing unmanaged content is preserved, while the application's
    previously managed block is replaced.
    """

    unmanaged_content = remove_managed_hosts_block(
        current_content
    )

    managed_block = build_managed_hosts_block(nodes)

    if unmanaged_content:
        return (
            unmanaged_content
            + "\n\n"
            + managed_block
            + "\n"
        )

    return managed_block + "\n"


def write_remote_hosts_file(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    hosts_content: str,
) -> None:
    """
    Safely replace the remote /etc/hosts file.

    Workflow:

    1. Encode the generated file as Base64 locally.
    2. Write the decoded content to a temporary file as the SSH user.
    3. Back up the existing /etc/hosts file with sudo.
    4. Install the temporary file as /etc/hosts with root ownership.
    5. Remove the temporary file.

    Using a temporary file avoids attempting to redirect directly into
    /etc/hosts as a non-root user.
    """

    encoded_content = base64.b64encode(
        hosts_content.encode("utf-8")
    ).decode("ascii")

    temporary_file = "/tmp/k8s-mgmt-hosts"

    write_temp_command = (
        f"printf '%s' {shlex.quote(encoded_content)} "
        f"| base64 --decode > {shlex.quote(temporary_file)}"
    )

    write_result = execute_command(
        ssh_client=ssh_client,
        command=write_temp_command,
        timeout=config.ssh_auth_timeout,
    )

    if write_result.exit_status != 0:
        raise RuntimeError(
            write_result.stderr
            or "Could not create temporary hosts file."
        )

    # Save a backup before replacing the file. The backup can help recover
    # manually if a later network configuration mistake occurs.
    backup_result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command=(
            "cp --preserve=mode,ownership,timestamps "
            "/etc/hosts /etc/hosts.k8s-mgmt.bak"
        ),
    )

    if backup_result.exit_status != 0:
        raise RuntimeError(
            backup_result.stderr
            or "Could not back up /etc/hosts."
        )

    install_result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command=(
            f"install -o root -g root -m 0644 "
            f"{shlex.quote(temporary_file)} /etc/hosts"
        ),
    )

    if install_result.exit_status != 0:
        raise RuntimeError(
            install_result.stderr
            or "Could not install the new /etc/hosts file."
        )

    execute_command(
        ssh_client=ssh_client,
        command=f"rm -f {shlex.quote(temporary_file)}",
        timeout=config.ssh_auth_timeout,
    )


def set_remote_hostname(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    hostname: str,
) -> None:
    """
    Set the persistent Linux hostname using hostnamectl.
    """

    command = (
        "hostnamectl set-hostname "
        + shlex.quote(hostname)
    )

    result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command=command,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or f"Could not set hostname to {hostname}."
        )


def verify_remote_hostname(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    expected_hostname: str,
) -> None:
    """
    Confirm that hostnamectl reports the expected static hostname.
    """

    result = execute_command(
        ssh_client=ssh_client,
        command="hostnamectl --static",
        timeout=config.ssh_auth_timeout,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or "Could not verify the configured hostname."
        )

    actual_hostname = result.stdout.strip()

    if actual_hostname != expected_hostname:
        raise RuntimeError(
            f"Hostname verification failed. Expected "
            f"{expected_hostname}, but received {actual_hostname}."
        )


def verify_hosts_file_entries(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    nodes: list[ClusterNode],
) -> None:
    """
    Verify that every configured hostname resolves to its expected IPv4 address.

    A hostname may have both IPv4 and IPv6 addresses. The previous version used
    "getent hosts", which may return an IPv6 address first even when the correct
    IPv4 entry exists in /etc/hosts.

    "getent ahostsv4" restricts the lookup to IPv4 addresses.

    Example output:

        192.168.1.121 STREAM node-2
        192.168.1.121 DGRAM
        192.168.1.121 RAW

    Because the same address may appear multiple times for different socket
    types, this function collects all returned IPv4 addresses and confirms that
    the expected address is present.
    """

    for node in nodes:
        command = (
            "getent ahostsv4 "
            + shlex.quote(node.hostname)
        )

        result = execute_command(
            ssh_client=ssh_client,
            command=command,
            timeout=config.ssh_auth_timeout,
        )

        if result.exit_status != 0:
            raise RuntimeError(
                f"Could not resolve IPv4 address for "
                f"{node.hostname}."
            )

        resolved_addresses: set[str] = set()

        for line in result.stdout.splitlines():
            columns = line.split()

            if not columns:
                continue

            possible_address = columns[0]

            try:
                parsed_address = ipaddress.ip_address(
                    possible_address
                )
            except ValueError:
                continue

            if parsed_address.version == 4:
                resolved_addresses.add(
                    str(parsed_address)
                )

        if node.desired_ip not in resolved_addresses:
            addresses_text = (
                ", ".join(sorted(resolved_addresses))
                if resolved_addresses
                else "no IPv4 addresses"
            )

            raise RuntimeError(
                f"{node.hostname} resolved to "
                f"{addresses_text}, but {node.desired_ip} "
                f"was expected."
            )


def display_plan(
    cluster_name: str,
    nodes: list[ClusterNode],
) -> None:
    """
    Display all planned remote changes before they are applied.
    """

    print_heading("Planned Node Configuration")

    print(f"Cluster: {cluster_name}")

    for node in nodes:
        print()
        print(f"{node.vm_name}:")
        print(f"  Current connection IP: {node.current_ip}")
        print(f"  Desired hostname:      {node.hostname}")
        print(f"  Desired IP:            {node.desired_ip}")
        print(f"  RKE2 role:             {node.role}")
        print("  Changes:")
        print("    - Set persistent Linux hostname")
        print("    - Update managed /etc/hosts block")


def configure_node(
    node: ClusterNode,
    all_nodes: list[ClusterNode],
    config: ApplicationConfig,
) -> NodeResult:
    """
    Apply hostname and /etc/hosts configuration to one node.

    Each node is processed independently. A failure on one machine is recorded
    without immediately preventing the remaining nodes from being attempted.
    """

    print()
    print(
        f"Configuring {node.vm_name} "
        f"({node.current_ip})..."
    )

    ssh_client: paramiko.SSHClient | None = None

    try:
        ssh_client = create_ssh_client(
            config=config,
            ip_address=node.current_ip,
        )

        print("  [OK] SSH authentication successful")

        sudo_result = verify_sudo_access(
            ssh_client=ssh_client,
            config=config,
        )

        if sudo_result.exit_status != 0:
            raise RuntimeError(
                sudo_result.stderr
                or "The SSH account cannot use sudo."
            )

        print("  [OK] Sudo access verified")

        set_remote_hostname(
            ssh_client=ssh_client,
            config=config,
            hostname=node.hostname,
        )

        verify_remote_hostname(
            ssh_client=ssh_client,
            config=config,
            expected_hostname=node.hostname,
        )

        print(
            f"  [OK] Hostname set to {node.hostname}"
        )

        current_hosts_content = get_remote_hosts_file(
            ssh_client=ssh_client,
            config=config,
        )

        new_hosts_content = build_new_hosts_file(
            current_content=current_hosts_content,
            nodes=all_nodes,
        )

        write_remote_hosts_file(
            ssh_client=ssh_client,
            config=config,
            hosts_content=new_hosts_content,
        )

        print("  [OK] /etc/hosts updated")

        verify_hosts_file_entries(
            ssh_client=ssh_client,
            config=config,
            nodes=all_nodes,
        )

        print("  [OK] Cluster hostnames resolve correctly")

        return NodeResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=True,
            message="Configuration completed successfully.",
        )

    except paramiko.AuthenticationException:
        return NodeResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=False,
            message="SSH authentication failed.",
        )

    except (
        paramiko.SSHException,
        socket.timeout,
        TimeoutError,
        OSError,
    ) as error:
        return NodeResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=False,
            message=f"SSH connection failed: {error}",
        )

    except RuntimeError as error:
        return NodeResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=False,
            message=str(error),
        )

    finally:
        if ssh_client is not None:
            ssh_client.close()


def display_results(
    results: list[NodeResult],
) -> None:
    """
    Display the final result for all attempted nodes.
    """

    print_heading("Configuration Results")

    for result in results:
        status = "SUCCESS" if result.success else "FAILED"

        print(
            f"[{status}] {result.hostname} "
            f"({result.ip_address})"
        )

        print(f"          {result.message}")


def main() -> int:
    """
    Run the remote node configuration workflow.
    """

    try:
        config = load_config()

        cluster_name, nodes = load_cluster_nodes(
            CLUSTER_CONFIG_FILE
        )

        display_plan(
            cluster_name=cluster_name,
            nodes=nodes,
        )

        print()
        print(
            "This operation will modify the hostname and "
            "/etc/hosts file on every listed node."
        )

        if not prompt_yes_no(
            "Apply these changes?",
            default=False,
        ):
            print("No remote changes were made.")
            return 0

        results: list[NodeResult] = []

        print_heading("Applying Configuration")

        for node in nodes:
            result = configure_node(
                node=node,
                all_nodes=nodes,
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
                f"{len(failed_results)} node(s) failed configuration."
            )

            return 1

        print()
        print(
            "All node hostnames and /etc/hosts files were "
            "configured successfully."
        )

        print()
        print(
            "RKE2 has not been installed yet."
        )

        return 0

    except KeyboardInterrupt:
        print()
        print("Operation cancelled.")
        return 130

    except RuntimeError as error:
        print(
            f"Configuration error: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())