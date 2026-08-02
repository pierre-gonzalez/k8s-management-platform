#!/usr/bin/env python3

"""
Interactive Kubernetes cluster configuration utility.

This is the initial interactive entry point for the Kubernetes management
platform.

Current workflow:

1. Connect to the VMware Workstation REST API.
2. Retrieve all registered virtual machines.
3. Discover each VM's current IPv4 address using its MAC address.
4. Display a short numbered list containing only VM names and current state.
5. Allow the operator to select one or more VMs.
6. Collect the desired configuration for each selected VM:
   - Linux hostname
   - Static IPv4 address
   - Prefix length
   - Default gateway
   - DNS server
   - RKE2 role
7. Display a complete configuration preview.
8. Save the configuration to inventory/cluster.json.

Important:

This version does not modify the remote machines.

It only creates a configuration plan. Later stages will read cluster.json and
perform hostname configuration, network configuration, /etc/hosts updates, and
RKE2 installation.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import requests

# We reuse the VMware API and network-discovery code that already exists in
# vm_inventory.py. Because vm_inventory.py uses an "if __name__ == '__main__'"
# guard, importing it will not automatically run its report.
from vm_inventory import (
    ApplicationConfig,
    build_ip_map,
    get_primary_ip_address,
    get_virtual_machines,
    get_vm_network_adapters,
    get_vm_power_state,
    load_config,
)


# The inventory directory will contain saved cluster definitions.
INVENTORY_DIRECTORY = Path("inventory")

# This is the initial default configuration file used by the platform.
CLUSTER_CONFIG_FILE = INVENTORY_DIRECTORY / "cluster.json"


@dataclass
class DiscoveredVM:
    """
    Represents one VM discovered from VMware Workstation.

    This object contains only the information required by the interactive
    selection workflow.
    """

    vm_id: str
    vm_name: str
    vm_path: str
    power_state: str
    current_ip: str
    mac_addresses: list[str]


@dataclass
class NodeConfiguration:
    """
    Represents the desired configuration for one Kubernetes node.

    The current_ip is used to connect to the VM before networking is changed.

    The desired_ip is the address the machine should use after configuration.
    It may be the same as current_ip when the machine already has the correct
    address.
    """

    vm_id: str
    vm_name: str
    vm_path: str

    current_ip: str
    desired_ip: str

    hostname: str
    prefix_length: int
    gateway: str
    dns_servers: list[str]

    role: str
    power_state: str
    mac_addresses: list[str]


@dataclass
class ClusterConfiguration:
    """
    Represents the complete cluster plan saved to cluster.json.
    """

    cluster_name: str
    created_at: str
    nodes: list[NodeConfiguration]


def print_heading(title: str) -> None:
    """
    Print a visually consistent heading for an interactive section.
    """

    print()
    print(title)
    print("=" * len(title))


def prompt_with_default(
    prompt_text: str,
    default_value: str,
) -> str:
    """
    Prompt the user for text while offering a default value.

    Pressing Enter returns the supplied default.

    Example:

        Hostname [rke2-server-1]:

    If the user presses Enter, "rke2-server-1" is returned.
    """

    value = input(f"{prompt_text} [{default_value}]: ").strip()

    if not value:
        return default_value

    return value


def prompt_yes_no(
    prompt_text: str,
    default: bool = False,
) -> bool:
    """
    Ask a yes-or-no question.

    Args:
        prompt_text:
            Text displayed before the yes/no indicator.

        default:
            Value returned when the operator presses Enter without typing.

    Returns:
        True for yes.
        False for no.
    """

    indicator = "Y/n" if default else "y/N"

    while True:
        value = input(f"{prompt_text} [{indicator}]: ").strip().lower()

        if not value:
            return default

        if value in {"y", "yes"}:
            return True

        if value in {"n", "no"}:
            return False

        print("Please enter 'y' or 'n'.")


def extract_vm_name(vm_path: str) -> str:
    """
    Extract a human-friendly VM name from a Windows VMX path.

    Examples:

        F:\\VMs\\Dev.vmx
        becomes:
        Dev

        C:\\Virtual Machines\\node 2\\node 2.vmx
        becomes:
        node 2
    """

    normalized_path = vm_path.replace("\\", "/")
    filename = normalized_path.rsplit("/", maxsplit=1)[-1]

    if filename.lower().endswith(".vmx"):
        return filename[:-4]

    return filename


def discover_vms(
    config: ApplicationConfig,
) -> list[DiscoveredVM]:
    """
    Retrieve VMware inventory and resolve network information.

    The function performs one ARP scan, then associates each VMware MAC address
    with a discovered IP address.
    """

    print("Scanning VMware Workstation...")

    raw_vms = get_virtual_machines(config)

    print(
        f"Discovering IP addresses on "
        f"{config.network_interface}..."
    )

    mac_to_ip = build_ip_map(config.network_interface)

    discovered_vms: list[DiscoveredVM] = []

    for raw_vm in raw_vms:
        vm_id = str(raw_vm.get("id", ""))
        vm_path = str(raw_vm.get("path", ""))
        vm_name = extract_vm_name(vm_path)

        if not vm_id:
            # A VMware entry without an ID cannot be queried later, so it is
            # safer to skip it rather than creating an incomplete object.
            continue

        try:
            power_state = get_vm_power_state(
                config=config,
                vm_id=vm_id,
            )
        except requests.RequestException:
            power_state = "unavailable"

        try:
            network_adapters = get_vm_network_adapters(
                config=config,
                vm_id=vm_id,
            )
        except requests.RequestException:
            network_adapters = []

        current_ip = get_primary_ip_address(
            network_adapters=network_adapters,
            mac_to_ip=mac_to_ip,
        )

        mac_addresses = []

        for adapter in network_adapters:
            mac_address = str(
                adapter.get("macAddress", "")
            ).strip()

            if mac_address:
                mac_addresses.append(mac_address)

        discovered_vms.append(
            DiscoveredVM(
                vm_id=vm_id,
                vm_name=vm_name,
                vm_path=vm_path,
                power_state=power_state,
                current_ip=current_ip,
                mac_addresses=mac_addresses,
            )
        )

    return discovered_vms


def display_vm_list(
    discovered_vms: list[DiscoveredVM],
) -> None:
    """
    Display a compact numbered list of discovered VMs.

    The list intentionally avoids the full inventory detail shown by
    vm_inventory.py. It only shows enough information for VM selection.
    """

    print_heading("VMware Workstation VMs")

    for index, vm in enumerate(discovered_vms, start=1):
        print(
            f"[{index}] {vm.vm_name} "
            f"({vm.power_state}, {vm.current_ip})"
        )


def parse_vm_selection(
    selection_text: str,
    vm_count: int,
) -> list[int]:
    """
    Convert a comma-separated VM selection into zero-based list indexes.

    Supported input:

        1,2,5

        1 2 5

        1-3

        all

    Duplicate selections are removed while preserving the original order.
    """

    normalized = selection_text.strip().lower()

    if normalized == "all":
        return list(range(vm_count))

    if not normalized:
        raise ValueError("No VMs were selected.")

    # Accept either commas or whitespace as separators.
    tokens = re.split(r"[,\s]+", normalized)

    selected_numbers: list[int] = []

    for token in tokens:
        if not token:
            continue

        # Allow ranges such as 1-3.
        if "-" in token:
            range_parts = token.split("-", maxsplit=1)

            if len(range_parts) != 2:
                raise ValueError(
                    f"Invalid selection range: {token}"
                )

            try:
                range_start = int(range_parts[0])
                range_end = int(range_parts[1])
            except ValueError as error:
                raise ValueError(
                    f"Invalid selection range: {token}"
                ) from error

            if range_start > range_end:
                raise ValueError(
                    f"Selection range must be ascending: {token}"
                )

            selected_numbers.extend(
                range(range_start, range_end + 1)
            )

        else:
            try:
                selected_numbers.append(int(token))
            except ValueError as error:
                raise ValueError(
                    f"Invalid selection: {token}"
                ) from error

    selected_indexes: list[int] = []

    for number in selected_numbers:
        if number < 1 or number > vm_count:
            raise ValueError(
                f"VM number {number} is outside the valid range "
                f"1-{vm_count}."
            )

        zero_based_index = number - 1

        if zero_based_index not in selected_indexes:
            selected_indexes.append(zero_based_index)

    if not selected_indexes:
        raise ValueError("No valid VMs were selected.")

    return selected_indexes


def choose_vms(
    discovered_vms: list[DiscoveredVM],
) -> list[DiscoveredVM]:
    """
    Prompt the operator to select the VMs that will become cluster nodes.
    """

    while True:
        selection_text = input(
            "\nSelect Kubernetes VMs "
            "(example: 1,2,5 or 1-3): "
        )

        try:
            selected_indexes = parse_vm_selection(
                selection_text=selection_text,
                vm_count=len(discovered_vms),
            )
        except ValueError as error:
            print(f"Selection error: {error}")
            continue

        selected_vms = [
            discovered_vms[index]
            for index in selected_indexes
        ]

        print()
        print("Selected VMs:")

        for vm in selected_vms:
            print(f"  - {vm.vm_name}")

        if prompt_yes_no(
            "Use these VMs?",
            default=True,
        ):
            return selected_vms


def validate_hostname(hostname: str) -> str:
    """
    Validate a Linux hostname.

    This version permits letters, digits, hyphens, and dots. Individual labels
    cannot begin or end with a hyphen.
    """

    normalized = hostname.strip().lower()

    if not normalized:
        raise ValueError("Hostname cannot be empty.")

    if len(normalized) > 253:
        raise ValueError(
            "Hostname cannot exceed 253 characters."
        )

    labels = normalized.split(".")

    hostname_label_pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    for label in labels:
        if not hostname_label_pattern.fullmatch(label):
            raise ValueError(
                f"Invalid hostname label: {label}"
            )

    return normalized


def prompt_hostname(default_hostname: str) -> str:
    """
    Prompt repeatedly until a valid Linux hostname is provided.
    """

    while True:
        hostname = prompt_with_default(
            "Hostname",
            default_hostname,
        )

        try:
            return validate_hostname(hostname)
        except ValueError as error:
            print(f"Hostname error: {error}")


def prompt_ipv4_address(
    prompt_text: str,
    default_value: str,
) -> str:
    """
    Prompt repeatedly until a valid IPv4 address is provided.
    """

    while True:
        value = prompt_with_default(
            prompt_text,
            default_value,
        )

        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            print(f"Invalid IPv4 address: {value}")
            continue

        if address.version != 4:
            print("Only IPv4 addresses are currently supported.")
            continue

        return str(address)


def prompt_prefix_length(
    default_prefix: int,
) -> int:
    """
    Prompt for an IPv4 prefix length.

    Examples:

        24 corresponds to 255.255.255.0
        16 corresponds to 255.255.0.0
    """

    while True:
        value = prompt_with_default(
            "Prefix length",
            str(default_prefix),
        )

        try:
            prefix_length = int(value)
        except ValueError:
            print("Prefix length must be a number.")
            continue

        if not 0 <= prefix_length <= 32:
            print("Prefix length must be between 0 and 32.")
            continue

        return prefix_length


def prompt_dns_servers(
    default_dns_server: str,
) -> list[str]:
    """
    Prompt for one or more comma-separated IPv4 DNS server addresses.
    """

    while True:
        value = prompt_with_default(
            "DNS server(s), comma separated",
            default_dns_server,
        )

        raw_servers = [
            server.strip()
            for server in value.split(",")
            if server.strip()
        ]

        if not raw_servers:
            print("At least one DNS server is required.")
            continue

        validated_servers: list[str] = []
        invalid_server = None

        for server in raw_servers:
            try:
                address = ipaddress.ip_address(server)
            except ValueError:
                invalid_server = server
                break

            if address.version != 4:
                invalid_server = server
                break

            validated_servers.append(str(address))

        if invalid_server:
            print(
                f"Invalid IPv4 DNS server: {invalid_server}"
            )
            continue

        return validated_servers


def prompt_role(
    default_role: str = "server",
) -> str:
    """
    Prompt for an RKE2 node role.

    Supported values:

        server
            Runs the Kubernetes control plane and datastore responsibilities.

        agent
            Runs workloads but does not participate in the control plane.
    """

    while True:
        role = prompt_with_default(
            "RKE2 role (server/agent)",
            default_role,
        ).strip().lower()

        if role in {"server", "agent"}:
            return role

        print("RKE2 role must be either 'server' or 'agent'.")


def addresses_share_subnet(
    node_ip: str,
    gateway: str,
    prefix_length: int,
) -> bool:
    """
    Return True when the node IP and gateway are within the same IPv4 subnet.
    """

    network = ipaddress.ip_network(
        f"{node_ip}/{prefix_length}",
        strict=False,
    )

    return ipaddress.ip_address(gateway) in network


def collect_node_configuration(
    vm: DiscoveredVM,
    node_number: int,
    default_prefix: int,
    default_gateway: str,
    default_dns_server: str,
) -> NodeConfiguration:
    """
    Collect the desired configuration for one selected VM.
    """

    print_heading(f"Configuring VM: {vm.vm_name}")

    print(f"Power state: {vm.power_state}")
    print(f"Current IP:  {vm.current_ip}")

    default_hostname = f"rke2-server-{node_number}"

    hostname = prompt_hostname(default_hostname)

    # If the current IP was discovered, use it as the default desired address.
    # Otherwise, require the operator to provide an address.
    if vm.current_ip == "not discovered":
        desired_ip_default = "192.168.1.100"
    else:
        desired_ip_default = vm.current_ip

    desired_ip = prompt_ipv4_address(
        "Desired static IP",
        desired_ip_default,
    )

    prefix_length = prompt_prefix_length(default_prefix)

    while True:
        gateway = prompt_ipv4_address(
            "Default gateway",
            default_gateway,
        )

        if addresses_share_subnet(
            node_ip=desired_ip,
            gateway=gateway,
            prefix_length=prefix_length,
        ):
            break

        print(
            "The gateway is not inside the desired IP subnet. "
            "Please verify the IP, prefix, and gateway."
        )

        if prompt_yes_no(
            "Keep this gateway anyway?",
            default=False,
        ):
            break

    dns_servers = prompt_dns_servers(default_dns_server)
    role = prompt_role("server")

    return NodeConfiguration(
        vm_id=vm.vm_id,
        vm_name=vm.vm_name,
        vm_path=vm.vm_path,
        current_ip=vm.current_ip,
        desired_ip=desired_ip,
        hostname=hostname,
        prefix_length=prefix_length,
        gateway=gateway,
        dns_servers=dns_servers,
        role=role,
        power_state=vm.power_state,
        mac_addresses=vm.mac_addresses,
    )


def validate_cluster_nodes(
    nodes: list[NodeConfiguration],
) -> list[str]:
    """
    Validate the collected cluster configuration.

    Returns:
        A list of validation error strings.

    An empty list means validation succeeded.
    """

    errors: list[str] = []

    hostnames = [
        node.hostname
        for node in nodes
    ]

    desired_ips = [
        node.desired_ip
        for node in nodes
    ]

    duplicate_hostnames = {
        hostname
        for hostname in hostnames
        if hostnames.count(hostname) > 1
    }

    duplicate_ips = {
        desired_ip
        for desired_ip in desired_ips
        if desired_ips.count(desired_ip) > 1
    }

    for hostname in sorted(duplicate_hostnames):
        errors.append(
            f"Duplicate hostname: {hostname}"
        )

    for desired_ip in sorted(duplicate_ips):
        errors.append(
            f"Duplicate desired IP address: {desired_ip}"
        )

    server_count = sum(
        1
        for node in nodes
        if node.role == "server"
    )

    if server_count == 0:
        errors.append(
            "At least one node must have the RKE2 server role."
        )

    for node in nodes:
        if node.current_ip == "not discovered":
            errors.append(
                f"{node.vm_name} has no discovered current IP address."
            )

        if node.power_state != "poweredOn":
            errors.append(
                f"{node.vm_name} is not powered on."
            )

    return errors


def display_cluster_preview(
    cluster: ClusterConfiguration,
) -> None:
    """
    Print the proposed cluster plan before saving it.
    """

    print_heading("Cluster Configuration Preview")

    print(f"Cluster name: {cluster.cluster_name}")
    print(f"Node count:   {len(cluster.nodes)}")

    for index, node in enumerate(cluster.nodes, start=1):
        print()
        print(f"{index}. {node.hostname}")
        print(f"   VMware VM:   {node.vm_name}")
        print(f"   Role:        {node.role}")
        print(f"   Current IP:  {node.current_ip}")
        print(f"   Desired IP:  {node.desired_ip}")
        print(f"   Prefix:      /{node.prefix_length}")
        print(f"   Gateway:     {node.gateway}")
        print(
            f"   DNS:         "
            f"{', '.join(node.dns_servers)}"
        )


def save_cluster_configuration(
    cluster: ClusterConfiguration,
    output_file: Path,
) -> None:
    """
    Save the cluster plan as formatted JSON.

    The parent inventory directory is created automatically if it does not
    already exist.
    """

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    serialized_cluster = asdict(cluster)

    output_file.write_text(
        json.dumps(
            serialized_cluster,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def main() -> int:
    """
    Run the interactive cluster-planning workflow.
    """

    try:
        config = load_config()

        discovered_vms = discover_vms(config)

        if not discovered_vms:
            print(
                "No VMware Workstation VMs were discovered.",
                file=sys.stderr,
            )
            return 1

        display_vm_list(discovered_vms)

        selected_vms = choose_vms(discovered_vms)

        print_heading("Cluster Settings")

        cluster_name = prompt_with_default(
            "Cluster name",
            "lab-rke2",
        )

        default_prefix = 24

        default_gateway = prompt_ipv4_address(
            "Default gateway for the cluster",
            "192.168.1.254",
        )

        default_dns_server = prompt_ipv4_address(
            "Default DNS server",
            default_gateway,
        )

        configured_nodes: list[NodeConfiguration] = []

        for node_number, vm in enumerate(
            selected_vms,
            start=1,
        ):
            node = collect_node_configuration(
                vm=vm,
                node_number=node_number,
                default_prefix=default_prefix,
                default_gateway=default_gateway,
                default_dns_server=default_dns_server,
            )

            configured_nodes.append(node)

        validation_errors = validate_cluster_nodes(
            configured_nodes
        )

        if validation_errors:
            print_heading("Configuration Validation Failed")

            for error in validation_errors:
                print(f"- {error}")

            print()
            print(
                "No configuration file was written. "
                "Run the program again and correct the listed issues."
            )

            return 1

        cluster = ClusterConfiguration(
            cluster_name=cluster_name,
            created_at=datetime.now().astimezone().isoformat(),
            nodes=configured_nodes,
        )

        display_cluster_preview(cluster)

        if not prompt_yes_no(
            "Save this cluster configuration?",
            default=True,
        ):
            print("Configuration was not saved.")
            return 0

        save_cluster_configuration(
            cluster=cluster,
            output_file=CLUSTER_CONFIG_FILE,
        )

        print()
        print(
            f"Cluster configuration saved to "
            f"{CLUSTER_CONFIG_FILE}"
        )

        print()
        print(
            "No remote systems were modified. "
            "This file is now the proposed deployment plan."
        )

        return 0

    except KeyboardInterrupt:
        print()
        print("Operation cancelled.")
        return 130

    except requests.exceptions.HTTPError as error:
        status_code = error.response.status_code

        print(
            f"VMware API returned HTTP {status_code}.",
            file=sys.stderr,
        )

        return 1

    except requests.exceptions.RequestException as error:
        print(
            f"Could not communicate with VMware Workstation: {error}",
            file=sys.stderr,
        )

        return 1

    except RuntimeError as error:
        print(
            f"Configuration error: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())