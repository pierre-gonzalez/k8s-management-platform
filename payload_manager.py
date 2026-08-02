#!/usr/bin/env python3

"""
RKE2 payload discovery and validation utility.

The Kubernetes management platform stores RKE2 releases beneath:

    payloads/rke2/<version>/

For example:

    payloads/rke2/v1.36.2+rke2r1/

Each payload directory should contain:

    install.sh
    rke2.linux-amd64.tar.gz
    rke2-images.linux-amd64.tar.gz
    sha256sum-amd64.txt

This utility performs only local operations on the Ubuntu management machine.

It does not connect to VMware and does not modify remote nodes.

Responsibilities:

1. Discover available RKE2 version directories.
2. Check whether each required artifact exists.
3. Calculate local SHA-256 hashes.
4. Compare the two RKE2 archives against the official checksum file.
5. Display whether each payload is ready for deployment.
6. Allow other Python modules to import the validated payload information.

The installer will later use the returned RKE2Payload object to transfer the
selected files to each remote node using SFTP.
"""

from __future__ import annotations

import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path


# All locally stored RKE2 releases live beneath this directory.
RKE2_PAYLOAD_ROOT = Path("payloads/rke2")

# These files must exist before a payload can be used by the remote installer.
REQUIRED_PAYLOAD_FILES = {
    "installer": "install.sh",
    "binary_archive": "rke2.linux-amd64.tar.gz",
    "image_archive": "rke2-images.linux-amd64.tar.gz",
    "checksums": "sha256sum-amd64.txt",
}


@dataclass
class FileValidation:
    """
    Stores validation information for one payload file.

    Attributes:
        filename:
            File name inside the version directory.

        exists:
            True when the file is present.

        size_bytes:
            File size in bytes.

        calculated_sha256:
            SHA-256 hash calculated locally.

        expected_sha256:
            SHA-256 hash read from the official checksum file, when present.

        checksum_valid:
            True when calculated and expected hashes match.

            None means that the checksum file did not contain an entry for
            this particular file.
    """

    filename: str
    exists: bool
    size_bytes: int = 0
    calculated_sha256: str = ""
    expected_sha256: str = ""
    checksum_valid: bool | None = None


@dataclass
class RKE2Payload:
    """
    Represents one versioned RKE2 payload.

    Attributes:
        version:
            Directory name, such as v1.36.2+rke2r1.

        directory:
            Full local path to the payload directory.

        files:
            Validation results keyed by logical artifact name.

        ready:
            True only when every required file exists and the binary/image
            checksums validate successfully.
    """

    version: str
    directory: Path
    files: dict[str, FileValidation]
    ready: bool

    @property
    def installer_path(self) -> Path:
        """Return the local install.sh path."""

        return self.directory / REQUIRED_PAYLOAD_FILES["installer"]

    @property
    def binary_archive_path(self) -> Path:
        """Return the local RKE2 binary archive path."""

        return self.directory / REQUIRED_PAYLOAD_FILES["binary_archive"]

    @property
    def image_archive_path(self) -> Path:
        """Return the local RKE2 image archive path."""

        return self.directory / REQUIRED_PAYLOAD_FILES["image_archive"]

    @property
    def checksum_path(self) -> Path:
        """Return the local checksum document path."""

        return self.directory / REQUIRED_PAYLOAD_FILES["checksums"]


def format_file_size(size_bytes: int) -> str:
    """
    Convert a byte count into a readable size.

    Examples:

        1024            -> 1.0 KiB
        1048576         -> 1.0 MiB
        1073741824      -> 1.0 GiB
    """

    size = float(size_bytes)

    units = [
        "B",
        "KiB",
        "MiB",
        "GiB",
        "TiB",
    ]

    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} {unit}"

            return f"{size:.1f} {unit}"

        size /= 1024

    return f"{size_bytes} B"


def calculate_sha256(
    file_path: Path,
    chunk_size: int = 1024 * 1024,
) -> str:
    """
    Calculate a SHA-256 digest without loading the entire file into memory.

    RKE2 image archives can be several gigabytes, so reading the file in
    one-megabyte chunks keeps memory usage low.
    """

    digest = hashlib.sha256()

    with file_path.open("rb") as file_handle:
        while True:
            chunk = file_handle.read(chunk_size)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def parse_checksum_file(
    checksum_path: Path,
) -> dict[str, str]:
    """
    Parse a standard SHA-256 checksum file.

    Expected line examples:

        abc123...  rke2.linux-amd64.tar.gz
        abc123... *rke2-images.linux-amd64.tar.gz

    The result maps file names to lowercase SHA-256 values.
    """

    checksums: dict[str, str] = {}

    if not checksum_path.is_file():
        return checksums

    checksum_pattern = re.compile(
        r"^(?P<checksum>[0-9a-fA-F]{64})\s+[* ]?"
        r"(?P<filename>.+?)\s*$"
    )

    for line in checksum_path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        match = checksum_pattern.match(line)

        if not match:
            continue

        checksum = match.group("checksum").lower()
        filename = Path(match.group("filename")).name

        checksums[filename] = checksum

    return checksums


def validate_file(
    file_path: Path,
    official_checksums: dict[str, str],
    calculate_hash: bool = True,
) -> FileValidation:
    """
    Validate one local payload file.

    The script calculates hashes for all required files by default. However,
    checksum comparison is possible only when the official checksum document
    contains a matching file entry.
    """

    if not file_path.is_file():
        return FileValidation(
            filename=file_path.name,
            exists=False,
        )

    size_bytes = file_path.stat().st_size

    calculated_sha256 = ""

    if calculate_hash:
        calculated_sha256 = calculate_sha256(file_path)

    expected_sha256 = official_checksums.get(
        file_path.name,
        "",
    )

    checksum_valid: bool | None = None

    if expected_sha256 and calculated_sha256:
        checksum_valid = (
            calculated_sha256.lower()
            == expected_sha256.lower()
        )

    return FileValidation(
        filename=file_path.name,
        exists=True,
        size_bytes=size_bytes,
        calculated_sha256=calculated_sha256,
        expected_sha256=expected_sha256,
        checksum_valid=checksum_valid,
    )


def validate_payload(
    version_directory: Path,
) -> RKE2Payload:
    """
    Validate one RKE2 version directory.

    A payload is considered ready when:

    - Every required file exists.
    - The official checksum file contains entries for the binary archive and
      image archive.
    - Both archives match their expected hashes.

    install.sh itself may not be listed in the RKE2 release checksum file.
    Its existence is required, but checksum comparison is not required here.
    """

    checksum_path = (
        version_directory
        / REQUIRED_PAYLOAD_FILES["checksums"]
    )

    official_checksums = parse_checksum_file(
        checksum_path
    )

    file_results: dict[str, FileValidation] = {}

    for logical_name, filename in REQUIRED_PAYLOAD_FILES.items():
        file_path = version_directory / filename

        # Avoid hashing install.sh unnecessarily. It is small, but it generally
        # does not have an entry in the RKE2 release checksum document.
        calculate_hash = logical_name != "installer"

        file_results[logical_name] = validate_file(
            file_path=file_path,
            official_checksums=official_checksums,
            calculate_hash=calculate_hash,
        )

    all_files_exist = all(
        result.exists
        for result in file_results.values()
    )

    binary_valid = (
        file_results["binary_archive"].checksum_valid
        is True
    )

    image_valid = (
        file_results["image_archive"].checksum_valid
        is True
    )

    ready = (
        all_files_exist
        and binary_valid
        and image_valid
    )

    return RKE2Payload(
        version=version_directory.name,
        directory=version_directory,
        files=file_results,
        ready=ready,
    )


def discover_payloads(
    payload_root: Path = RKE2_PAYLOAD_ROOT,
) -> list[RKE2Payload]:
    """
    Discover and validate all RKE2 version directories.

    Hidden directories are ignored.

    Results are sorted alphabetically by version directory name.
    """

    if not payload_root.exists():
        return []

    version_directories = sorted(
        directory
        for directory in payload_root.iterdir()
        if directory.is_dir()
        and not directory.name.startswith(".")
    )

    payloads: list[RKE2Payload] = []

    for version_directory in version_directories:
        print(
            f"Validating payload {version_directory.name}...",
            flush=True,
        )

        payloads.append(
            validate_payload(version_directory)
        )

    return payloads


def display_payload(
    payload: RKE2Payload,
    index: int,
) -> None:
    """
    Display validation information for one RKE2 payload.
    """

    readiness = (
        "READY"
        if payload.ready
        else "INCOMPLETE"
    )

    print()
    print(
        f"[{index}] {payload.version} "
        f"[{readiness}]"
    )

    for logical_name, validation in payload.files.items():
        display_name = logical_name.replace("_", " ").title()

        if not validation.exists:
            print(
                f"    {display_name}: "
                f"MISSING ({validation.filename})"
            )
            continue

        size_text = format_file_size(
            validation.size_bytes
        )

        if validation.checksum_valid is True:
            checksum_text = "checksum OK"

        elif validation.checksum_valid is False:
            checksum_text = "CHECKSUM FAILED"

        else:
            checksum_text = "checksum not listed"

        print(
            f"    {display_name}: "
            f"{validation.filename}, "
            f"{size_text}, "
            f"{checksum_text}"
        )


def choose_payload(
    payloads: list[RKE2Payload],
) -> RKE2Payload:
    """
    Prompt the operator to select one ready payload.

    Incomplete payloads are displayed but cannot be selected for deployment.
    """

    while True:
        response = input(
            "\nSelect an RKE2 payload number: "
        ).strip()

        try:
            selection = int(response)
        except ValueError:
            print("Please enter a numeric selection.")
            continue

        if selection < 1 or selection > len(payloads):
            print(
                f"Selection must be between "
                f"1 and {len(payloads)}."
            )
            continue

        selected_payload = payloads[selection - 1]

        if not selected_payload.ready:
            print(
                "That payload is not ready for deployment. "
                "Correct the missing or invalid files first."
            )
            continue

        return selected_payload


def main() -> int:
    """
    Discover, validate, and optionally select an RKE2 payload.
    """

    print("RKE2 Payload Manager")
    print("====================")

    payloads = discover_payloads()

    if not payloads:
        print()
        print(
            f"No RKE2 payload directories were found beneath "
            f"{RKE2_PAYLOAD_ROOT}."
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
        print()
        print(
            "No deployable RKE2 payloads were found."
        )

        return 1

    selected_payload = choose_payload(payloads)

    print()
    print("Selected payload:")
    print(f"  Version:   {selected_payload.version}")
    print(f"  Directory: {selected_payload.directory}")
    print()
    print(
        "The payload is ready for transfer to remote nodes."
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())