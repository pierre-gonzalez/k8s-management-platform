#!/usr/bin/env python3

"""
RKE2 payload transfer utility.

This program performs the transfer stage between local payload validation
and actual RKE2 installation.

Workflow:

1. Read the cluster nodes from inventory/cluster.json.
2. Discover locally stored RKE2 payload versions.
3. Validate each local payload using payload_manager.py.
4. Let the operator select a ready payload.
5. Connect to every configured cluster node over SSH.
6. Create a versioned remote artifact directory.
7. Upload the four required RKE2 files through SFTP.
8. Calculate SHA-256 hashes on each remote node.
9. Compare remote hashes to the already validated local hashes.
10. Report whether each node is ready for offline installation.

This program does not install or start RKE2.

The resulting remote layout will resemble:

    /var/tmp/k8s-mgmt/rke2/v1.36.2+rke2r1/
    ├── install.sh
    ├── rke2.linux-amd64.tar.gz
    ├── rke2-images.linux-amd64.tar.gz
    └── sha256sum-amd64.txt

Later, rke2_installer.py will use this directory as:

    INSTALL_RKE2_ARTIFACT_PATH=/var/tmp/k8s-mgmt/rke2/<version>
"""

from __future__ import annotations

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
from vm_inventory import ApplicationConfig, load_config


# Root directory used to stage RKE2 payloads on every remote node.
REMOTE_PAYLOAD_ROOT = "/var/tmp/k8s-mgmt/rke2"

# Files transferred from every selected local payload.
#
# The dictionary keys match the logical file names used by payload_manager.py.
TRANSFER_FILE_KEYS = (
    "installer",
    "binary_archive",
    "image_archive",
    "checksums",
)

# Size of each SFTP read/write chunk is controlled internally by Paramiko.
# This value is used only when calculating transfer progress.
MEBIBYTE = 1024 * 1024


@dataclass
class TransferResult:
    """
    Stores the final payload-transfer result for one cluster node.

    Attributes:
        hostname:
            Desired Linux hostname from cluster.json.

        ip_address:
            Address used for the SSH connection.

        success:
            True when every file was uploaded and verified.

        message:
            Human-readable status or failure description.
    """

    hostname: str
    ip_address: str
    success: bool
    message: str


@dataclass
class UploadProgress:
    """
    Tracks display state for one SFTP upload.

    Paramiko invokes an upload callback repeatedly. This class prevents the
    utility from printing an excessive number of updates by displaying
    progress only when the percentage meaningfully changes.
    """

    filename: str
    last_percentage: int = -1
    started_at: float = 0.0

    def __post_init__(self) -> None:
        """Record the upload start time."""

        self.started_at = time.monotonic()

    def callback(
        self,
        transferred_bytes: int,
        total_bytes: int,
    ) -> None:
        """
        Display upload progress.

        Args:
            transferred_bytes:
                Number of bytes uploaded so far.

            total_bytes:
                Total size of the file.
        """

        if total_bytes <= 0:
            return

        percentage = int(
            transferred_bytes * 100 / total_bytes
        )

        # Print at 5-percent intervals and always print completion.
        should_display = (
            percentage == 100
            or percentage >= self.last_percentage + 5
        )

        if not should_display:
            return

        self.last_percentage = percentage

        elapsed_seconds = max(
            time.monotonic() - self.started_at,
            0.001,
        )

        transferred_mib = transferred_bytes / MEBIBYTE
        total_mib = total_bytes / MEBIBYTE
        speed_mib = transferred_mib / elapsed_seconds

        print(
            f"\r      {self.filename}: "
            f"{percentage:3d}% "
            f"({transferred_mib:.1f}/{total_mib:.1f} MiB, "
            f"{speed_mib:.1f} MiB/s)",
            end="",
            flush=True,
        )

        if percentage == 100:
            print()


def print_heading(title: str) -> None:
    """Print a consistently formatted terminal heading."""

    print()
    print(title)
    print("=" * len(title))


def get_remote_payload_directory(
    payload: RKE2Payload,
) -> str:
    """
    Return the versioned remote artifact directory.

    Example:

        /var/tmp/k8s-mgmt/rke2/v1.36.2+rke2r1
    """

    return (
        f"{REMOTE_PAYLOAD_ROOT}/"
        f"{payload.version}"
    )


def display_transfer_plan(
    cluster_name: str,
    nodes: list[ClusterNode],
    payload: RKE2Payload,
) -> None:
    """
    Display the payload version, destination, and target nodes.
    """

    remote_directory = get_remote_payload_directory(
        payload
    )

    print_heading("RKE2 Payload Transfer Plan")

    print(f"Cluster:          {cluster_name}")
    print(f"Payload version:  {payload.version}")
    print(f"Local directory:  {payload.directory}")
    print(f"Remote directory: {remote_directory}")

    print()
    print("Target nodes:")

    for node in nodes:
        print(
            f"  - {node.hostname} "
            f"({node.current_ip}) [{node.role}]"
        )

    print()
    print("Files:")

    for logical_name in TRANSFER_FILE_KEYS:
        validation = payload.files[logical_name]

        size_mib = validation.size_bytes / MEBIBYTE

        print(
            f"  - {validation.filename} "
            f"({size_mib:.1f} MiB)"
        )


def prepare_remote_directory(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    payload: RKE2Payload,
) -> str:
    """
    Create the remote version directory and give the SSH user ownership.

    SFTP runs under the unprivileged SSH account. Therefore, the directory is
    first created using sudo and then assigned to that account.

    Only the versioned staging directory is changed. No RKE2 system paths are
    modified during this transfer stage.
    """

    remote_directory = get_remote_payload_directory(
        payload
    )

    quoted_directory = shlex.quote(
        remote_directory
    )

    # Obtain the remote SSH user's numeric UID and primary GID.
    identity_result = execute_command(
        ssh_client=ssh_client,
        command="printf '%s:%s' \"$(id -u)\" \"$(id -g)\"",
        timeout=config.ssh_auth_timeout,
    )

    if identity_result.exit_status != 0:
        raise RuntimeError(
            identity_result.stderr
            or "Could not determine the remote SSH user identity."
        )

    identity = identity_result.stdout.strip()

    if ":" not in identity:
        raise RuntimeError(
            "Remote user identity returned an unexpected value."
        )

    uid, gid = identity.split(":", maxsplit=1)

    if not uid.isdigit() or not gid.isdigit():
        raise RuntimeError(
            "Remote UID or GID was not numeric."
        )

    # mkdir is safe to rerun. Existing payload directories are retained so
    # subsequent transfers can overwrite individual files.
    create_result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command=(
            f"mkdir -p {quoted_directory}"
        ),
    )

    if create_result.exit_status != 0:
        raise RuntimeError(
            create_result.stderr
            or "Could not create the remote payload directory."
        )

    ownership_result = execute_sudo_command(
        ssh_client=ssh_client,
        config=config,
        command=(
            f"chown {uid}:{gid} "
            f"{quoted_directory}"
        ),
    )

    if ownership_result.exit_status != 0:
        raise RuntimeError(
            ownership_result.stderr
            or "Could not assign ownership of the payload directory."
        )

    return remote_directory


def remote_file_matches(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    remote_file: str,
    expected_hash: str,
    expected_size: int,
) -> bool:
    """
    Determine whether a remote file already matches the local file.

    Both size and SHA-256 are checked. This allows reruns to skip uploading
    the large image archive when it is already present and correct.
    """

    quoted_file = shlex.quote(remote_file)

    size_result = execute_command(
        ssh_client=ssh_client,
        command=(
            f"if [ -f {quoted_file} ]; then "
            f"stat -c '%s' {quoted_file}; "
            "else exit 1; fi"
        ),
        timeout=config.ssh_auth_timeout,
    )

    if size_result.exit_status != 0:
        return False

    try:
        remote_size = int(
            size_result.stdout.strip()
        )
    except ValueError:
        return False

    if remote_size != expected_size:
        return False

    hash_result = execute_command(
        ssh_client=ssh_client,
        command=(
            f"sha256sum {quoted_file} "
            "| awk '{print $1}'"
        ),
        timeout=300,
    )

    if hash_result.exit_status != 0:
        return False

    return (
        hash_result.stdout.strip().lower()
        == expected_hash.lower()
    )


def upload_file(
    sftp_client: paramiko.SFTPClient,
    local_file: Path,
    remote_file: str,
) -> None:
    """
    Upload one file using SFTP and display progress.

    Paramiko's put method writes to a temporary remote filename first only if
    the caller supplies one. This utility uses a ".part" suffix and renames
    the file after the transfer completes so an interrupted upload is not
    mistaken for a completed artifact.
    """

    temporary_remote_file = (
        remote_file + ".part"
    )

    progress = UploadProgress(
        filename=local_file.name
    )

    try:
        sftp_client.put(
            localpath=str(local_file),
            remotepath=temporary_remote_file,
            callback=progress.callback,
            confirm=True,
        )

        # Replace an older completed file atomically where supported.
        try:
            sftp_client.posix_rename(
                temporary_remote_file,
                remote_file,
            )
        except OSError:
            # Some SFTP servers do not support the POSIX rename extension.
            # Fall back to removing the old file and performing a standard
            # SFTP rename.
            try:
                sftp_client.remove(remote_file)
            except FileNotFoundError:
                pass
            except OSError:
                pass

            sftp_client.rename(
                temporary_remote_file,
                remote_file,
            )

    except Exception:
        # Attempt to remove an incomplete transfer before propagating the
        # original error.
        try:
            sftp_client.remove(
                temporary_remote_file
            )
        except OSError:
            pass

        raise


def verify_remote_file(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    remote_file: str,
    expected_hash: str,
) -> None:
    """
    Calculate the remote SHA-256 digest and compare it with the local value.

    Raises:
        RuntimeError:
            Raised when sha256sum fails or the hashes differ.
    """

    result = execute_command(
        ssh_client=ssh_client,
        command=(
            f"sha256sum {shlex.quote(remote_file)} "
            "| awk '{print $1}'"
        ),
        timeout=300,
    )

    if result.exit_status != 0:
        raise RuntimeError(
            result.stderr
            or f"Could not hash remote file {remote_file}."
        )

    remote_hash = result.stdout.strip().lower()

    if remote_hash != expected_hash.lower():
        raise RuntimeError(
            f"Checksum mismatch for {Path(remote_file).name}. "
            f"Expected {expected_hash}, received {remote_hash}."
        )


def set_remote_file_permissions(
    ssh_client: paramiko.SSHClient,
    config: ApplicationConfig,
    remote_directory: str,
    payload: RKE2Payload,
) -> None:
    """
    Apply suitable permissions after all files are uploaded.

    install.sh:
        Executable by the owner and readable by others.

    Archives and checksum file:
        Readable by the installer but not writable by other users.
    """

    installer_remote_path = (
        f"{remote_directory}/"
        f"{payload.files['installer'].filename}"
    )

    permission_result = execute_command(
        ssh_client=ssh_client,
        command=(
            f"chmod 0755 "
            f"{shlex.quote(installer_remote_path)} && "
            f"chmod 0644 "
            f"{shlex.quote(remote_directory)}"
            "/*.tar.gz "
            f"{shlex.quote(remote_directory)}"
            "/sha256sum-amd64.txt"
        ),
        timeout=config.ssh_auth_timeout,
    )

    if permission_result.exit_status != 0:
        raise RuntimeError(
            permission_result.stderr
            or "Could not set remote payload permissions."
        )


def transfer_payload_to_node(
    node: ClusterNode,
    payload: RKE2Payload,
    config: ApplicationConfig,
) -> TransferResult:
    """
    Transfer and verify one complete RKE2 payload on one node.

    Existing files with matching size and SHA-256 digest are skipped.
    This makes rerunning the transfer stage significantly faster.
    """

    print()
    print(
        f"Transferring to {node.hostname} "
        f"({node.current_ip})..."
    )

    ssh_client: paramiko.SSHClient | None = None
    sftp_client: paramiko.SFTPClient | None = None

    try:
        ssh_client = create_ssh_client(
            config=config,
            ip_address=node.current_ip,
        )

        print("  [OK] SSH authentication successful")

        sudo_test = execute_sudo_command(
            ssh_client=ssh_client,
            config=config,
            command="true",
        )

        if sudo_test.exit_status != 0:
            raise RuntimeError(
                sudo_test.stderr
                or "The SSH account cannot use sudo."
            )

        print("  [OK] Sudo access verified")

        remote_directory = prepare_remote_directory(
            ssh_client=ssh_client,
            config=config,
            payload=payload,
        )

        print(
            f"  [OK] Remote directory ready: "
            f"{remote_directory}"
        )

        sftp_client = ssh_client.open_sftp()

        for logical_name in TRANSFER_FILE_KEYS:
            validation = payload.files[
                logical_name
            ]

            local_file = (
                payload.directory
                / validation.filename
            )

            remote_file = (
                f"{remote_directory}/"
                f"{validation.filename}"
            )

            # payload_manager calculates hashes for the archives and checksum
            # document. install.sh is intentionally not hashed there, so
            # calculate its SHA-256 here before transfer.
            expected_hash = (
                validation.calculated_sha256
            )

            if not expected_hash:
                from payload_manager import calculate_sha256

                expected_hash = calculate_sha256(
                    local_file
                )

            if remote_file_matches(
                ssh_client=ssh_client,
                config=config,
                remote_file=remote_file,
                expected_hash=expected_hash,
                expected_size=validation.size_bytes,
            ):
                print(
                    f"  [SKIP] {validation.filename} "
                    "already matches"
                )
                continue

            print(
                f"  [UPLOAD] {validation.filename}"
            )

            upload_file(
                sftp_client=sftp_client,
                local_file=local_file,
                remote_file=remote_file,
            )

            verify_remote_file(
                ssh_client=ssh_client,
                config=config,
                remote_file=remote_file,
                expected_hash=expected_hash,
            )

            print(
                f"  [OK] {validation.filename} "
                "checksum verified"
            )

        set_remote_file_permissions(
            ssh_client=ssh_client,
            config=config,
            remote_directory=remote_directory,
            payload=payload,
        )

        print("  [OK] Remote permissions configured")

        return TransferResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=True,
            message=(
                f"Payload staged at {remote_directory}"
            ),
        )

    except paramiko.AuthenticationException:
        return TransferResult(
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
        RuntimeError,
    ) as error:
        return TransferResult(
            hostname=node.hostname,
            ip_address=node.current_ip,
            success=False,
            message=str(error),
        )

    finally:
        if sftp_client is not None:
            sftp_client.close()

        if ssh_client is not None:
            ssh_client.close()


def display_results(
    results: list[TransferResult],
) -> None:
    """Display transfer results for all nodes."""

    print_heading("Payload Transfer Results")

    for result in results:
        status = (
            "SUCCESS"
            if result.success
            else "FAILED"
        )

        print(
            f"[{status}] {result.hostname} "
            f"({result.ip_address})"
        )
        print(f"          {result.message}")


def main() -> int:
    """
    Run the complete payload-selection and transfer workflow.
    """

    try:
        config = load_config()

        cluster_name, nodes = load_cluster_nodes(
            CLUSTER_CONFIG_FILE
        )

        print("Discovering and validating local payloads...")

        payloads = discover_payloads()

        if not payloads:
            print(
                "No local RKE2 payloads were discovered.",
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

        ready_payloads = [
            payload
            for payload in payloads
            if payload.ready
        ]

        if not ready_payloads:
            print(
                "No validated RKE2 payload is available.",
                file=sys.stderr,
            )
            return 1

        selected_payload = choose_payload(
            payloads
        )

        display_transfer_plan(
            cluster_name=cluster_name,
            nodes=nodes,
            payload=selected_payload,
        )

        print()
        print(
            "This operation will copy files to every configured "
            "cluster node, but it will not install RKE2."
        )

        if not prompt_yes_no(
            "Transfer this payload now?",
            default=False,
        ):
            print("Payload transfer cancelled.")
            return 0

        results: list[TransferResult] = []

        print_heading("Transferring RKE2 Payload")

        # Nodes are processed sequentially for now. This is slower than
        # parallel transfer, but the logs are much easier to understand and
        # failures are easier to troubleshoot during initial development.
        for node in nodes:
            result = transfer_payload_to_node(
                node=node,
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
                f"{len(failed_results)} node(s) failed payload transfer."
            )
            return 1

        print()
        print(
            "The selected RKE2 payload was transferred and "
            "verified on every node."
        )

        print()
        print(
            "RKE2 has not been installed or started yet."
        )

        return 0

    except KeyboardInterrupt:
        print()
        print("Operation cancelled.")
        return 130

    except RuntimeError as error:
        print(
            f"Transfer error: {error}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())