#!/usr/bin/env python3
"""Install the external scanners DockSec runs: Trivy and Hadolint.

Both are pinned to the versions in the Dockerfile and every download is checked
against the sha256 published with the release, so a moved or tampered asset is
refused instead of installed and executed.
"""

import hashlib
import io
import os
import platform
import re
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

# Pinned to the Dockerfile's versions. An unpinned "latest" lets an upstream
# release change scan results, or ship code nobody reviewed, without a DockSec
# change.
TRIVY_VERSION = "0.74.0"
HADOLINT_VERSION = "2.15.1"

_RELEASE = "https://github.com/{repo}/releases/download/{tag}/{asset}"

# Release asset names, keyed by (os type, architecture alias).
_HADOLINT_ASSET = {
    ("linux", "x86_64"): "hadolint-linux-x86_64",
    ("linux", "arm64"): "hadolint-linux-arm64",
    ("mac", "x86_64"): "hadolint-macos-x86_64",
    ("mac", "arm64"): "hadolint-macos-arm64",
    ("windows", "x86_64"): "hadolint-windows-x86_64.exe",
}
_TRIVY_ASSET = {
    ("linux", "x86_64"): "Linux-64bit.tar.gz",
    ("linux", "arm64"): "Linux-ARM64.tar.gz",
    ("mac", "x86_64"): "macOS-64bit.tar.gz",
    ("mac", "arm64"): "macOS-ARM64.tar.gz",
    ("windows", "x86_64"): "windows-64bit.zip",
}
_ARCH_ALIAS = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "arm64",
    "arm64": "arm64",
}


def get_os_type():
    """Return "linux", "mac" or "windows" for the current platform."""
    system = platform.system().lower()
    return "mac" if system == "darwin" else system


def tool_version(command):
    """Return the version line of a tool, or "" if it will not run."""
    try:
        result = subprocess.run(
            [command, "--version"], capture_output=True, text=True, check=False
        )
    except OSError:
        # A missing or non-executable binary is "will not run", not a crash.
        return ""
    return result.stdout.strip()


def names_version(line, pinned):
    """Whether a version line names `pinned`, not a 2.15.10 for 2.15.1."""
    pattern = rf"(?<![\d.]){re.escape(pinned)}(?![\d.])"
    return re.search(pattern, line) is not None


def running_version(target, name):
    """The version line of `name` in `target` or on PATH, else "".

    A tool this installer put in a directory that is not on PATH yet answers no
    to a PATH check, so `target` is asked first, by its full path.
    """
    binary = target / name
    in_target = tool_version(str(binary)) if binary.exists() else ""
    return in_target or tool_version(name)


def install_dir():
    """Return a directory this user can write the binaries to.

    /usr/local/bin needs root on most systems; writing there unconditionally
    failed with a bare permission error and no hint of what to do instead.
    """
    if get_os_type() == "windows":
        # %LOCALAPPDATA%\Programs needs no elevation; ~/.local/bin is not a
        # location Windows puts on PATH.
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local else Path.home() / "AppData" / "Local"
        user_bin = base / "Programs" / "docksec" / "bin"
    else:
        system_bin = Path("/usr/local/bin")
        if os.access(system_bin, os.W_OK):
            return system_bin
        user_bin = Path.home() / ".local" / "bin"
    user_bin.mkdir(parents=True, exist_ok=True)
    return user_bin


def _fetch(url):
    """Download a URL and return its bytes."""
    print(f"  downloading {url}", flush=True)
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read()


def _published_hashes(checksums_url):
    """Return {asset name: sha256} from a release's checksums file."""
    hashes = {}
    for line in _fetch(checksums_url).decode().splitlines():
        parts = line.split()
        # "<sha256> *<name>" (hadolint) or "<sha256>  <name>" (trivy).
        if len(parts) == 2 and len(parts[0]) == 64:
            hashes[parts[1].lstrip("*")] = parts[0]
    return hashes


def download_verified(url, checksums_url, asset):
    """Return the asset's bytes, or None when it does not match its sha256."""
    expected = _published_hashes(checksums_url).get(asset)
    data = _fetch(url)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        print(
            f"  refusing {asset}: sha256 {actual} does not match the "
            f"published {expected or 'checksums file'}",
            file=sys.stderr,
            flush=True,
        )
        return None
    return data


def _release_url(repo, tag, asset):
    """Build the download URL of a release asset."""
    return _RELEASE.format(repo=repo, tag=tag, asset=asset)


def _unsupported(tool, machine):
    """Report a platform no release asset is published for."""
    platform_name = f"{platform.system()} {machine}"
    print(f"No {tool} build for {platform_name}", file=sys.stderr)
    return False


def _install(name, install, target):
    """Run one installer, reporting a failed download instead of a traceback.

    urllib.error.URLError and HTTPError are OSError subclasses, so this covers
    a dead connection, a 404 and an unwritable directory alike. An archive that
    is corrupt rather than missing a member raises outside OSError --
    tarfile.TarError covers ReadError and CompressionError, and BadZipFile and
    KeyError are separate -- so those are reported the same way rather than
    crashing main and skipping the other tool.
    """
    try:
        return install(target)
    except (OSError, tarfile.TarError, zipfile.BadZipFile, KeyError) as error:
        print(f"  error: {name} install failed: {error}", file=sys.stderr)
        return False


def install_hadolint(target):
    """Install Hadolint into `target` from a verified release."""
    name = "hadolint.exe" if get_os_type() == "windows" else "hadolint"
    found = running_version(target, name)
    if names_version(found, HADOLINT_VERSION):
        print(f"Hadolint {found} is already installed")
        return True
    if found:
        print(
            f"Hadolint {found} is installed but not {HADOLINT_VERSION}; "
            f"installing {HADOLINT_VERSION} into {target}"
        )

    machine = platform.machine().lower()
    asset = _HADOLINT_ASSET.get((get_os_type(), _ARCH_ALIAS.get(machine, "")))
    if asset is None:
        return _unsupported("Hadolint", machine)

    tag = f"v{HADOLINT_VERSION}"
    print(f"Installing Hadolint v{HADOLINT_VERSION}...")
    data = download_verified(
        _release_url("hadolint/hadolint", tag, asset),
        _release_url("hadolint/hadolint", tag, "checksums.sha256"),
        asset,
    )
    if data is None:
        return False

    name = "hadolint.exe" if get_os_type() == "windows" else "hadolint"
    binary = target / name
    binary.write_bytes(data)
    binary.chmod(0o755)
    print(f"Hadolint v{HADOLINT_VERSION} installed to {binary}")
    return True


def install_trivy(target):
    """Install Trivy from a verified release into `target`. Returns success."""
    name = "trivy.exe" if get_os_type() == "windows" else "trivy"
    found = running_version(target, name)
    if names_version(found, TRIVY_VERSION):
        print(f"Trivy {found} is already installed")
        return True
    if found:
        print(
            f"Trivy {found} is installed but not {TRIVY_VERSION}; "
            f"installing {TRIVY_VERSION} into {target}"
        )

    machine = platform.machine().lower()
    suffix = _TRIVY_ASSET.get((get_os_type(), _ARCH_ALIAS.get(machine, "")))
    if suffix is None:
        return _unsupported("Trivy", machine)

    # The release archive, as the Dockerfile uses: no apt repository and no
    # apt-key, which current Debian and Ubuntu no longer ship.
    tag = f"v{TRIVY_VERSION}"
    asset = f"trivy_{TRIVY_VERSION}_{suffix}"
    checksums = f"trivy_{TRIVY_VERSION}_checksums.txt"
    print(f"Installing Trivy v{TRIVY_VERSION}...")
    data = download_verified(
        _release_url("aquasecurity/trivy", tag, asset),
        _release_url("aquasecurity/trivy", tag, checksums),
        asset,
    )
    if data is None:
        return False

    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            binary_name = "trivy.exe"
            try:
                data = archive.read(binary_name)
            except KeyError:
                print(
                    f"  error: {binary_name} is missing from the archive",
                    file=sys.stderr,
                )
                return False
    else:
        binary_name = "trivy"
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            try:
                member = archive.extractfile(binary_name)
            except KeyError:
                # extractfile raises for a name the archive does not hold; the
                # None it returns is only for a member with no content.
                member = None
            if member is None:
                print(
                    f"  error: {binary_name} is missing from the archive",
                    file=sys.stderr,
                )
                return False
            data = member.read()

    binary = target / binary_name
    binary.write_bytes(data)
    binary.chmod(0o755)
    print(f"Trivy v{TRIVY_VERSION} installed to {binary}")
    return True


def main():
    """Install both tools. Returns a non-zero exit code if either fails."""
    target = install_dir()
    path = os.environ.get("PATH", "")
    if str(target) not in path.split(os.pathsep):
        # Only this process sees the change, so the hint below is still needed.
        os.environ["PATH"] = f"{target}{os.pathsep}{path}" if path else str(target)
        print(f"{target} is not on PATH; add it with:")
        if get_os_type() == "windows":
            print(
                '  [Environment]::SetEnvironmentVariable("Path", '
                f'[Environment]::GetEnvironmentVariable("Path", "User") + ";{target}", "User")'
            )
            print("  (run in PowerShell, then open a new terminal)")
        else:
            print(f'  export PATH="{target}:$PATH"')

    print("Checking and installing required tools...")
    installed = [
        _install("Hadolint", install_hadolint, target),
        _install("Trivy", install_trivy, target),
    ]
    if not all(installed):
        print("Failed to install all required tools.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
