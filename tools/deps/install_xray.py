#!/usr/bin/env python3
# ------------------------------------------------------------------------------
# Windscribe Build System
# Copyright (c) 2020-2026, Windscribe Limited. All rights reserved.
# ------------------------------------------------------------------------------
"""Fetch and install the pinned Xray-core helper used by the Linux client.

The Windows and macOS builds do not bundle Xray yet, so this script intentionally
supports Linux only. The download is verified against the SHA-256 digest from the
release's published .dgst asset before the binary is installed.
"""

import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

XRAY_VERSION = "26.11.9"
RELEASE_BASE_URL = f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}"
# Map uname -m values to (asset name, expected SHA-256).
ASSETS = {
    "x86_64": ("Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"),
    "amd64": ("Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"),
    "aarch64": ("Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"),
    "arm64": ("Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"),
}


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def binary_version(path):
    try:
        result = subprocess.run([path, "version"], capture_output=True, text=True, check=False)
    except OSError:
        return None
    if result.returncode != 0:
        return None
    first_line = result.stdout.splitlines()[0] if result.stdout else ""
    marker = "Xray "
    if first_line.startswith(marker):
        return first_line[len(marker):].split()[0]
    return None


def download(url, destination):
    request = urllib.request.Request(url, headers={"User-Agent": f"windscribe-build/{XRAY_VERSION}"})
    with urllib.request.urlopen(request, timeout=120) as response, open(destination, "wb") as output:
        shutil.copyfileobj(response, output)


def install(asset_name, expected_sha256, destination, force):
    if not force and os.path.exists(destination) and binary_version(destination) == XRAY_VERSION:
        print(f"Xray {XRAY_VERSION} already installed at {destination}")
        return 0

    url = f"{RELEASE_BASE_URL}/{asset_name}"
    destination_dir = os.path.dirname(os.path.abspath(destination))
    os.makedirs(destination_dir, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="windscribe-xray-")
    try:
        archive = os.path.join(workdir, asset_name)
        print(f"Downloading {url}")
        try:
            download(url, archive)
        except Exception as error:
            raise RuntimeError(
                f"Failed to download Xray {XRAY_VERSION} from {url}: {error}\n"
                f"Install Xray {XRAY_VERSION} manually and pass WINDSCRIBE_XRAY_BINARY=/path/to/xray instead."
            ) from error

        actual_sha256 = sha256_file(archive)
        if actual_sha256.lower() != expected_sha256.lower():
            raise RuntimeError(
                f"SHA-256 mismatch for {asset_name}: expected {expected_sha256}, got {actual_sha256}"
            )

        extracted = os.path.join(workdir, "xray")
        try:
            with zipfile.ZipFile(archive) as bundle:
                member = next((name for name in bundle.namelist() if os.path.basename(name) == "xray"), None)
                if member is None:
                    raise RuntimeError(f"{asset_name} does not contain an xray binary")
                with bundle.open(member) as source, open(extracted, "wb") as target:
                    shutil.copyfileobj(source, target)
        except zipfile.BadZipFile as error:
            raise RuntimeError(f"Downloaded {asset_name} is not a valid zip archive: {error}") from error

        os.chmod(extracted, 0o755)
        actual_version = binary_version(extracted)
        if actual_version != XRAY_VERSION:
            raise RuntimeError(
                f"Downloaded xray reported version {actual_version!r}, expected {XRAY_VERSION}"
            )

        temp_destination = destination + ".tmp"
        shutil.copyfile(extracted, temp_destination)
        os.chmod(temp_destination, 0o755)
        os.replace(temp_destination, destination)
        print(f"Installed Xray {XRAY_VERSION} to {destination} (sha256 {actual_sha256})")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dest", default="", help="Destination path for the xray executable")
    parser.add_argument("--product", default="windscribe", help="Product subdirectory under build-libs/")
    parser.add_argument("--force", action="store_true", help="Re-download even when the pinned version is cached")
    args = parser.parse_args()

    if platform.system() != "Linux":
        parser.error("Xray bundling is currently supported on Linux only.")

    machine = platform.machine().lower()
    if machine not in ASSETS:
        parser.error(f"Unsupported Linux architecture: {machine} (supported: x86_64, aarch64)")

    asset_name, expected_sha256 = ASSETS[machine]
    destination = args.dest or os.path.join(root_dir, "build-libs", args.product, "xray", "xray")
    try:
        return install(asset_name, expected_sha256, destination, args.force)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
