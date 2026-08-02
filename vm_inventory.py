#!/usr/bin/env python3

"""
VMware Workstation inventory and Kubernetes-node readiness report.

This script performs several separate checks:

1. Connects to the VMware Workstation REST API.
2. Retrieves all VMs registered with VMware Workstation.
3. Collects each VM's:
   - Power state
   - CPU count
   - Memory allocation
   - VMX path
   - Virtual network adapters
   - MAC addresses
4. Uses arp-scan to map MAC addresses to IPv4 addresses.
5. Checks whether TCP port 22 is open.
6. For selected Kubernetes target VMs, authenticates over SSH.
7. Runs harmless remote commands to confirm that remote execution works.

Only these VM names are currently considered Kubernetes deployment targets:

    Rocky Linux 64-bit
    node 2
    node 3

Other VMs remain visible in the inventory, but the script will not attempt
SSH authentication or future Kubernetes deployment actions against them.
"""

import os
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any

import paramiko
import requests
from dotenv import load_dotenv


# These are the VMware Workstation VM names that this platform is currently
# allowed to manage as Kubernetes nodes.
#
# Keeping this allowlist explicit helps prevent deployment commands from
# accidentally running against unrelated systems such as the development VM
# or Windows Server VM.
MANAGED_VM_NAMES = {
    "Rocky Linux 64-bit",
    "node 2",
    "node 3",
}


@dataclass
class ApplicationConfig:
    """
    Stores all configuration values loaded from the .env file.

    Using a dataclass keeps the settings together and makes it clearer which
    values are being passed throughout the application.
    """

    vmware_api_url: str
    vmware_api_username: str
    vmware_api_password: str

    network_interface: str

    ssh_username: str
    ssh_password: str
    ssh_port: int
    ssh_connect_timeout: float
    ssh_auth_timeout: float


@dataclass
class SSHCheckResult:
    """
    Represents the result of an authenticated SSH check.

    Fields:
        status:
            A short summary such as:
                successful
                authentication failed
                connection failed
                not tested

        hostname:
            The hostname returned by the remote Linux machine.

        operating_system:
            A short operating-system description returned by the remote host.

        message:
            Additional information about an error or skipped test.
    """

    status: str
    hostname: str = "unknown"
    operating_system: str = "unknown"
    message: str = ""


def load_config() -> ApplicationConfig:
    """
    Load application settings from the project's .env file.

    Required VMware variables:
        VMWARE_API_URL
        VMWARE_API_USERNAME
        VMWARE_API_PASSWORD

    Required SSH variables:
        VM_SSH_USERNAME
        VM_SSH_PASSWORD

    Optional variables:
        NETWORK_INTERFACE
        SSH_CONNECT_TIMEOUT
        VM_SSH_PORT
        VM_SSH_AUTH_TIMEOUT
    """

    load_dotenv()

    vmware_api_url = os.getenv("VMWARE_API_URL")
    vmware_api_username = os.getenv("VMWARE_API_USERNAME")
    vmware_api_password = os.getenv("VMWARE_API_PASSWORD")

    ssh_username = os.getenv("VM_SSH_USERNAME")
    ssh_password = os.getenv("VM_SSH_PASSWORD")

    network_interface = os.getenv(
        "NETWORK_INTERFACE",
        "ens33",
    )

    ssh_port_value = os.getenv(
        "VM_SSH_PORT",
        "22",
    )

    ssh_connect_timeout_value = os.getenv(
        "SSH_CONNECT_TIMEOUT",
        "2",
    )

    ssh_auth_timeout_value = os.getenv(
        "VM_SSH_AUTH_TIMEOUT",
        "8",
    )

    required_variables = {
        "VMWARE_API_URL": vmware_api_url,
        "VMWARE_API_USERNAME": vmware_api_username,
        "VMWARE_API_PASSWORD": vmware_api_password,
        "VM_SSH_USERNAME": ssh_username,
        "VM_SSH_PASSWORD": ssh_password,
    }

    missing_variables = [
        variable_name
        for variable_name, variable_value in required_variables.items()
        if not variable_value
    ]

    if missing_variables:
        raise RuntimeError(
            "Missing required environment variables: "
            + ", ".join(missing_variables)
        )

    try:
        ssh_port = int(ssh_port_value)
    except ValueError as error:
        raise RuntimeError(
            "VM_SSH_PORT must be a valid integer."
        ) from error

    if not 1 <= ssh_port <= 65535:
        raise RuntimeError(
            "VM_SSH_PORT must be between 1 and 65535."
        )

    try:
        ssh_connect_timeout = float(ssh_connect_timeout_value)
    except ValueError as error:
        raise RuntimeError(
            "SSH_CONNECT_TIMEOUT must be a number."
        ) from error

    try:
        ssh_auth_timeout = float(ssh_auth_timeout_value)
    except ValueError as error:
        raise RuntimeError(
            "VM_SSH_AUTH_TIMEOUT must be a number."
        ) from error

    if ssh_connect_timeout <= 0:
        raise RuntimeError(
            "SSH_CONNECT_TIMEOUT must be greater than zero."
        )

    if ssh_auth_timeout <= 0:
        raise RuntimeError(
            "VM_SSH_AUTH_TIMEOUT must be greater than zero."
        )

    return ApplicationConfig(
        vmware_api_url=vmware_api_url.rstrip("/"),
        vmware_api_username=vmware_api_username,
        vmware_api_password=vmware_api_password,
        network_interface=network_interface,
        ssh_username=ssh_username,
        ssh_password=ssh_password,
        ssh_port=ssh_port,
        ssh_connect_timeout=ssh_connect_timeout,
        ssh_auth_timeout=ssh_auth_timeout,
    )


def api_get(
    config: ApplicationConfig,
    endpoint: str,
) -> Any:
    """
    Send an authenticated GET request to VMware Workstation.

    Args:
        config:
            Application configuration containing the VMware API connection
            details.

        endpoint:
            VMware REST API path beginning with a forward slash.

    Returns:
        The JSON response decoded into a Python object.
    """

    response = requests.get(
        f"{config.vmware_api_url}{endpoint}",
        auth=(
            config.vmware_api_username,
            config.vmware_api_password,
        ),
        timeout=10,
    )

    response.raise_for_status()

    return response.json()


def get_virtual_machines(
    config: ApplicationConfig,
) -> list[dict]:
    """
    Retrieve all VMs registered with VMware Workstation.
    """

    data = api_get(
        config=config,
        endpoint="/api/vms",
    )

    if not isinstance(data, list):
        raise RuntimeError(
            "VMware API returned an unexpected VM inventory response."
        )

    return data


def get_vm_power_state(
    config: ApplicationConfig,
    vm_id: str,
) -> str:
    """
    Retrieve the current power state for a VM.
    """

    data = api_get(
        config=config,
        endpoint=f"/api/vms/{vm_id}/power",
    )

    if isinstance(data, dict):
        return str(
            data.get(
                "power_state",
                data.get("state", "unknown"),
            )
        )

    return str(data)


def get_vm_details(
    config: ApplicationConfig,
    vm_id: str,
) -> dict:
    """
    Retrieve CPU and memory configuration for a VM.
    """

    data = api_get(
        config=config,
        endpoint=f"/api/vms/{vm_id}",
    )

    if not isinstance(data, dict):
        raise RuntimeError(
            f"VMware API returned unexpected details for VM {vm_id}."
        )

    return data


def get_vm_network_adapters(
    config: ApplicationConfig,
    vm_id: str,
) -> list[dict]:
    """
    Retrieve all network adapters configured on a VM.
    """

    data = api_get(
        config=config,
        endpoint=f"/api/vms/{vm_id}/nic",
    )

    if not isinstance(data, dict):
        raise RuntimeError(
            f"VMware API returned unexpected NIC data for VM {vm_id}."
        )

    network_adapters = data.get("nics", [])

    if not isinstance(network_adapters, list):
        raise RuntimeError(
            f"VMware API returned an invalid NIC list for VM {vm_id}."
        )

    return network_adapters


def normalize_mac(mac_address: str) -> str:
    """
    Normalize a MAC address to lowercase.

    VMware may return uppercase characters while arp-scan usually returns
    lowercase characters. Normalizing both prevents lookup failures.
    """

    return mac_address.strip().lower()


def get_local_interface_details(
    interface: str,
) -> tuple[str | None, str | None]:
    """
    Retrieve the Ubuntu management machine's IPv4 and MAC addresses.

    This is needed because arp-scan does not list the scanning machine itself.
    """

    try:
        ip_result = subprocess.run(
            [
                "ip",
                "-4",
                "-o",
                "addr",
                "show",
                "dev",
                interface,
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )

        mac_result = subprocess.run(
            [
                "cat",
                f"/sys/class/net/{interface}/address",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )

    except (
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        FileNotFoundError,
    ):
        return None, None

    ip_match = re.search(
        r"\binet\s+(\d+\.\d+\.\d+\.\d+)/",
        ip_result.stdout,
    )

    local_ip = ip_match.group(1) if ip_match else None
    local_mac = normalize_mac(mac_result.stdout)

    return local_ip, local_mac


def run_arp_scan(interface: str) -> dict[str, str]:
    """
    Run arp-scan and create a MAC-address-to-IP-address mapping.

    The command uses sudo non-interactively. Run "sudo -v" before launching
    this script so the cached sudo credential is available.
    """

    try:
        result = subprocess.run(
            [
                "sudo",
                "-n",
                "arp-scan",
                f"--interface={interface}",
                "--localnet",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )

    except FileNotFoundError as error:
        raise RuntimeError(
            "arp-scan is not installed. Install it using: "
            "sudo apt install arp-scan"
        ) from error

    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "arp-scan timed out while scanning the local network."
        ) from error

    except subprocess.CalledProcessError as error:
        stderr = error.stderr.strip()

        if "password is required" in stderr.lower():
            raise RuntimeError(
                "arp-scan requires sudo access. Run 'sudo -v' first."
            ) from error

        raise RuntimeError(
            f"arp-scan failed: {stderr or 'unknown error'}"
        ) from error

    mac_to_ip: dict[str, str] = {}

    # Device lines returned by arp-scan begin with an IP address and a MAC
    # address. Informational lines do not match this pattern and are ignored.
    device_line_pattern = re.compile(
        r"^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
        r"(?P<mac>[0-9a-fA-F:]{17})\s+"
    )

    for line in result.stdout.splitlines():
        match = device_line_pattern.match(line)

        if not match:
            continue

        ip_address = match.group("ip")
        mac_address = normalize_mac(match.group("mac"))

        # Duplicate ARP replies overwrite the same dictionary entry, which
        # prevents duplicate devices from appearing in the final mapping.
        mac_to_ip[mac_address] = ip_address

    return mac_to_ip


def build_ip_map(interface: str) -> dict[str, str]:
    """
    Build a complete mapping of MAC addresses to IP addresses.

    The mapping contains both:
    - The local Ubuntu management interface
    - Remote systems discovered using arp-scan
    """

    mac_to_ip: dict[str, str] = {}

    local_ip, local_mac = get_local_interface_details(interface)

    if local_ip and local_mac:
        mac_to_ip[local_mac] = local_ip

    try:
        discovered_hosts = run_arp_scan(interface)
        mac_to_ip.update(discovered_hosts)

    except RuntimeError as error:
        print(
            f"Warning: IP discovery unavailable: {error}",
            file=sys.stderr,
        )

    return mac_to_ip


def check_tcp_port(
    ip_address: str,
    port: int,
    timeout: float,
) -> bool:
    """
    Test whether a TCP port accepts a network connection.

    This proves that a service is listening but does not authenticate.
    """

    try:
        with socket.create_connection(
            (ip_address, port),
            timeout=timeout,
        ):
            return True

    except (
        TimeoutError,
        ConnectionRefusedError,
        OSError,
    ):
        return False


def run_remote_command(
    ssh_client: paramiko.SSHClient,
    command: str,
    timeout: float,
) -> tuple[int, str, str]:
    """
    Run one command through an established SSH connection.

    Returns:
        exit_status:
            The process exit code returned by the remote host.

        standard_output:
            Text written to stdout.

        standard_error:
            Text written to stderr.
    """

    standard_input, standard_output, standard_error = (
        ssh_client.exec_command(
            command,
            timeout=timeout,
        )
    )

    # No input is being sent to these commands, so stdin can be closed.
    standard_input.close()

    output_text = standard_output.read().decode(
        "utf-8",
        errors="replace",
    ).strip()

    error_text = standard_error.read().decode(
        "utf-8",
        errors="replace",
    ).strip()

    exit_status = standard_output.channel.recv_exit_status()

    return exit_status, output_text, error_text


def test_ssh_authentication(
    config: ApplicationConfig,
    ip_address: str,
) -> SSHCheckResult:
    """
    Authenticate to a remote Linux VM and run harmless discovery commands.

    Commands executed:

        hostname
            Confirms remote command execution and reports the host's name.

        source /etc/os-release && echo "$PRETTY_NAME"
            Returns the operating-system description.

    This function does not make any changes to the remote VM.
    """

    ssh_client = paramiko.SSHClient()

    # Automatically accepting unknown host keys is convenient during initial
    # lab development. For a production platform, host keys should be stored
    # and verified rather than accepted automatically.
    ssh_client.set_missing_host_key_policy(
        paramiko.AutoAddPolicy()
    )

    try:
        ssh_client.connect(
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

        hostname_exit, hostname, hostname_error = run_remote_command(
            ssh_client=ssh_client,
            command="hostname",
            timeout=config.ssh_auth_timeout,
        )

        if hostname_exit != 0:
            return SSHCheckResult(
                status="command failed",
                message=hostname_error or (
                    "The hostname command returned a nonzero exit code."
                ),
            )

        os_exit, operating_system, os_error = run_remote_command(
            ssh_client=ssh_client,
            command=(
                "if [ -r /etc/os-release ]; then "
                ". /etc/os-release && printf '%s\\n' \"$PRETTY_NAME\"; "
                "else uname -s; fi"
            ),
            timeout=config.ssh_auth_timeout,
        )

        if os_exit != 0:
            operating_system = "unknown"

        return SSHCheckResult(
            status="successful",
            hostname=hostname or "unknown",
            operating_system=operating_system or "unknown",
            message=os_error if os_exit != 0 else "",
        )

    except paramiko.AuthenticationException:
        return SSHCheckResult(
            status="authentication failed",
            message="The SSH username or password was rejected.",
        )

    except paramiko.BadHostKeyException:
        return SSHCheckResult(
            status="host key failed",
            message="The remote SSH host key did not match.",
        )

    except paramiko.SSHException as error:
        return SSHCheckResult(
            status="SSH error",
            message=str(error),
        )

    except (
        TimeoutError,
        socket.timeout,
    ):
        return SSHCheckResult(
            status="connection timed out",
            message="The SSH connection did not complete before timeout.",
        )

    except OSError as error:
        return SSHCheckResult(
            status="connection failed",
            message=str(error),
        )

    finally:
        ssh_client.close()


def format_memory(memory_value: Any) -> str:
    """
    Format VMware's memory value into megabytes and, where appropriate,
    whole gigabytes.
    """

    if memory_value is None:
        return "unknown"

    try:
        memory_mb = int(memory_value)
    except (TypeError, ValueError):
        return str(memory_value)

    if memory_mb >= 1024 and memory_mb % 1024 == 0:
        memory_gb = memory_mb // 1024
        return f"{memory_mb} MB ({memory_gb} GB)"

    return f"{memory_mb} MB"


def get_processor_count(details: dict) -> Any:
    """
    Extract the CPU count from VMware's nested CPU object.
    """

    cpu_details = details.get("cpu", {})

    if not isinstance(cpu_details, dict):
        return "unknown"

    return cpu_details.get("processors", "unknown")


def get_primary_ip_address(
    network_adapters: list[dict],
    mac_to_ip: dict[str, str],
) -> str:
    """
    Find the first discovered IP address belonging to a VM.

    Most current lab VMs have only one network adapter. This function is
    still written to support multiple adapters later.
    """

    for adapter in network_adapters:
        mac_address = str(
            adapter.get("macAddress", "")
        )

        normalized_mac = normalize_mac(mac_address)

        if normalized_mac in mac_to_ip:
            return mac_to_ip[normalized_mac]

    return "not discovered"


def print_network_adapters(
    network_adapters: list[dict],
    mac_to_ip: dict[str, str],
) -> None:
    """
    Print each VM network adapter and its discovered IP address.
    """

    if not network_adapters:
        print("   Network:     No adapters found")
        return

    for adapter_number, adapter in enumerate(
        network_adapters,
        start=1,
    ):
        adapter_index = adapter.get(
            "index",
            adapter_number,
        )

        adapter_type = adapter.get(
            "type",
            "unknown",
        )

        vmnet = adapter.get(
            "vmnet",
            "unknown",
        )

        mac_address = str(
            adapter.get(
                "macAddress",
                "unknown",
            )
        )

        normalized_mac = normalize_mac(mac_address)

        ip_address = mac_to_ip.get(
            normalized_mac,
            "not discovered",
        )

        print(f"   NIC {adapter_index}:")
        print(f"      Type:     {adapter_type}")
        print(f"      Network:  {vmnet}")
        print(f"      MAC:      {mac_address}")
        print(f"      IP:       {ip_address}")


def print_managed_target_status(
    vm_name: str,
    power_state: str,
    ip_address: str,
    config: ApplicationConfig,
) -> None:
    """
    Print Kubernetes management and SSH readiness information.

    SSH authentication is only attempted against VMs listed in
    MANAGED_VM_NAMES.
    """

    is_managed_target = vm_name in MANAGED_VM_NAMES

    print(
        f"   Managed target: "
        f"{'yes' if is_managed_target else 'no'}"
    )

    if not is_managed_target:
        print("   SSH login:      not tested")
        return

    if power_state != "poweredOn":
        print("   SSH port:       not tested")
        print("   SSH login:      VM is powered off")
        return

    if ip_address == "not discovered":
        print("   SSH port:       not tested")
        print("   SSH login:      IP address not discovered")
        return

    ssh_port_open = check_tcp_port(
        ip_address=ip_address,
        port=config.ssh_port,
        timeout=config.ssh_connect_timeout,
    )

    print(
        f"   SSH port:       "
        f"{'reachable' if ssh_port_open else 'unavailable'}"
    )

    if not ssh_port_open:
        print("   SSH login:      not tested")
        return

    ssh_result = test_ssh_authentication(
        config=config,
        ip_address=ip_address,
    )

    print(f"   SSH login:      {ssh_result.status}")

    if ssh_result.status == "successful":
        print(f"   Hostname:       {ssh_result.hostname}")
        print(
            f"   Operating OS:   "
            f"{ssh_result.operating_system}"
        )

    elif ssh_result.message:
        print(f"   SSH message:    {ssh_result.message}")


def print_inventory(
    virtual_machines: list[dict],
    config: ApplicationConfig,
    mac_to_ip: dict[str, str],
) -> None:
    """
    Print the complete VMware and SSH readiness report.
    """

    if not virtual_machines:
        print("No registered virtual machines were found.")
        return

    print()
    print(
        f"Registered VMware Workstation VMs: "
        f"{len(virtual_machines)}"
    )
    print("=" * 90)

    for index, vm in enumerate(
        virtual_machines,
        start=1,
    ):
        vm_id = str(
            vm.get(
                "id",
                "Unknown",
            )
        )

        vm_path = str(
            vm.get(
                "path",
                "Unknown",
            )
        )

        if vm_path != "Unknown":
            vm_name = PureWindowsPath(vm_path).stem
        else:
            vm_name = "Unknown"

        try:
            power_state = get_vm_power_state(
                config=config,
                vm_id=vm_id,
            )
        except (
            requests.RequestException,
            RuntimeError,
        ):
            power_state = "unavailable"

        try:
            details = get_vm_details(
                config=config,
                vm_id=vm_id,
            )

            processors = get_processor_count(details)
            memory = format_memory(
                details.get("memory")
            )

        except (
            requests.RequestException,
            RuntimeError,
        ):
            processors = "unavailable"
            memory = "unavailable"

        try:
            network_adapters = get_vm_network_adapters(
                config=config,
                vm_id=vm_id,
            )

        except (
            requests.RequestException,
            RuntimeError,
        ):
            network_adapters = []

        primary_ip_address = get_primary_ip_address(
            network_adapters=network_adapters,
            mac_to_ip=mac_to_ip,
        )

        print(f"{index}. {vm_name}")
        print(f"   ID:             {vm_id}")
        print(f"   Power state:    {power_state}")
        print(f"   CPUs:           {processors}")
        print(f"   Memory:         {memory}")
        print(f"   Path:           {vm_path}")

        print_network_adapters(
            network_adapters=network_adapters,
            mac_to_ip=mac_to_ip,
        )

        print_managed_target_status(
            vm_name=vm_name,
            power_state=power_state,
            ip_address=primary_ip_address,
            config=config,
        )

        print()


def main() -> int:
    """
    Main application entry point.

    Returns:
        0 when inventory collection completes.
        1 when a fatal configuration, API, or network error occurs.
    """

    try:
        config = load_config()

        virtual_machines = get_virtual_machines(
            config=config,
        )

        mac_to_ip = build_ip_map(
            interface=config.network_interface,
        )

        print_inventory(
            virtual_machines=virtual_machines,
            config=config,
            mac_to_ip=mac_to_ip,
        )

        return 0

    except requests.exceptions.ConnectTimeout:
        print(
            "Error: Connection to the VMware API timed out.",
            file=sys.stderr,
        )

    except requests.exceptions.ConnectionError:
        print(
            "Error: Could not connect to the VMware API. "
            "Verify vmrest, the Windows port proxy, and the firewall.",
            file=sys.stderr,
        )

    except requests.exceptions.HTTPError as error:
        status_code = error.response.status_code

        if status_code == 401:
            print(
                "Error: VMware API authentication failed.",
                file=sys.stderr,
            )

        elif status_code == 404:
            print(
                "Error: The requested VMware API endpoint was not found.",
                file=sys.stderr,
            )

        else:
            print(
                f"Error: VMware API returned HTTP {status_code}.",
                file=sys.stderr,
            )

    except requests.exceptions.JSONDecodeError:
        print(
            "Error: VMware API returned invalid JSON.",
            file=sys.stderr,
        )

    except RuntimeError as error:
        print(
            f"Error: {error}",
            file=sys.stderr,
        )

    return 1


if __name__ == "__main__":
    raise SystemExit(main())