"""Tests for the external tool installer.

Every network call and subprocess is mocked: the suite must never install
anything, and must not depend on a release still being published.
"""

import hashlib
import io
import os
import subprocess
import tarfile
import urllib.error
import urllib.request
import zipfile

import pytest

from docksec import setup_external_tools as installer


@pytest.fixture(autouse=True)
def _own_path(monkeypatch):
    """Give each test its own PATH, because main() changes it."""
    monkeypatch.setenv("PATH", "existing-dir")


class _FakeResponse(io.BytesIO):
    """Minimal urlopen() result: a context manager over the payload bytes."""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def _serve(monkeypatch, files):
    """Route urlopen to a {url: bytes} map, returning the URLs used."""
    requested = []

    def fake_urlopen(url, *args, **kwargs):
        requested.append(url)
        if url not in files:
            raise AssertionError(f"unexpected download: {url}")
        return _FakeResponse(files[url])

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return requested


def _url(asset, repo="hadolint/hadolint", tag=None):
    """The release URL the installer builds for an asset."""
    if tag is None:
        tag = f"v{installer.HADOLINT_VERSION}"
    return installer._release_url(repo, tag, asset)


def _tar_gz(name, payload):
    """A release-style tar.gz holding a single file."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _no_tool_installed(monkeypatch, system, machine):
    """Pretend nothing is installed on a given platform."""
    monkeypatch.setattr(installer, "tool_version", lambda tool: "")
    monkeypatch.setattr(installer.platform, "system", lambda: system)
    monkeypatch.setattr(installer.platform, "machine", lambda: machine)


def test_install_hadolint_downloads_the_arm64_asset(monkeypatch, tmp_path):
    _no_tool_installed(monkeypatch, "Linux", "aarch64")
    binary = b"#!/bin/sh\necho hadolint\n"
    checksums = f"{hashlib.sha256(binary).hexdigest()} *hadolint-linux-arm64"
    requested = _serve(
        monkeypatch,
        {
            _url("hadolint-linux-arm64"): binary,
            _url("checksums.sha256"): checksums.encode(),
        },
    )

    assert installer.install_hadolint(tmp_path) is True

    assert _url("hadolint-linux-arm64") in requested
    installed = tmp_path / "hadolint"
    assert installed.read_bytes() == binary
    if installer.os.name != "nt":
        assert installed.stat().st_mode & 0o111


def test_install_hadolint_names_the_windows_binary_exe(monkeypatch, tmp_path):
    _no_tool_installed(monkeypatch, "Windows", "AMD64")
    binary = b"MZ hadolint"
    digest = hashlib.sha256(binary).hexdigest()
    checksums = f"{digest} *hadolint-windows-x86_64.exe"
    _serve(
        monkeypatch,
        {
            _url("hadolint-windows-x86_64.exe"): binary,
            _url("checksums.sha256"): checksums.encode(),
        },
    )

    assert installer.install_hadolint(tmp_path) is True

    assert (tmp_path / "hadolint.exe").read_bytes() == binary
    assert not (tmp_path / "hadolint").exists()


def test_checksum_mismatch_is_refused(monkeypatch, tmp_path, capsys):
    _no_tool_installed(monkeypatch, "Linux", "aarch64")
    binary = b"#!/bin/sh\ntampered\n"
    checksums = f"{'0' * 64} *hadolint-linux-arm64"
    _serve(
        monkeypatch,
        {
            _url("hadolint-linux-arm64"): binary,
            _url("checksums.sha256"): checksums.encode(),
        },
    )

    assert installer.install_hadolint(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert "refusing hadolint-linux-arm64" in capsys.readouterr().err


def test_install_hadolint_refuses_an_asset_missing_from_the_checksums(
    monkeypatch, tmp_path, capsys
):
    _no_tool_installed(monkeypatch, "Linux", "x86_64")
    _serve(
        monkeypatch,
        {
            _url("hadolint-linux-x86_64"): b"binary",
            _url("checksums.sha256"): b"",
        },
    )

    assert installer.install_hadolint(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert "published checksums file" in capsys.readouterr().err


def test_install_trivy_unpacks_the_archive(monkeypatch, tmp_path):
    _no_tool_installed(monkeypatch, "Linux", "aarch64")
    binary = b"#!/bin/sh\necho trivy\n"
    archive = _tar_gz("trivy", binary)
    asset = f"trivy_{installer.TRIVY_VERSION}_Linux-ARM64.tar.gz"
    tag = f"v{installer.TRIVY_VERSION}"
    # The checksums file also lists assets we are not downloading.
    checksums = (
        f"{hashlib.sha256(archive).hexdigest()}  {asset}\n"
        f"{'0' * 64}  trivy_0.0.1_Linux-ARM.tar.gz\n"
    )
    requested = _serve(
        monkeypatch,
        {
            _url(asset, "aquasecurity/trivy", tag): archive,
            _url(
                f"trivy_{installer.TRIVY_VERSION}_checksums.txt",
                "aquasecurity/trivy",
                tag,
            ): checksums.encode(),
        },
    )

    assert installer.install_trivy(tmp_path) is True

    assert _url(asset, "aquasecurity/trivy", tag) in requested
    assert (tmp_path / "trivy").read_bytes() == binary


def test_install_trivy_unpacks_the_windows_zip(monkeypatch, tmp_path):
    _no_tool_installed(monkeypatch, "Windows", "AMD64")
    binary = b"MZ trivy"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("trivy.exe", binary)
    archive_bytes = buffer.getvalue()
    asset = f"trivy_{installer.TRIVY_VERSION}_windows-64bit.zip"
    tag = f"v{installer.TRIVY_VERSION}"
    checksums = f"{hashlib.sha256(archive_bytes).hexdigest()}  {asset}"
    _serve(
        monkeypatch,
        {
            _url(asset, "aquasecurity/trivy", tag): archive_bytes,
            _url(
                f"trivy_{installer.TRIVY_VERSION}_checksums.txt",
                "aquasecurity/trivy",
                tag,
            ): checksums.encode(),
        },
    )

    assert installer.install_trivy(tmp_path) is True

    assert (tmp_path / "trivy.exe").read_bytes() == binary


def _serve_trivy(monkeypatch, asset, payload):
    """Serve `payload` as the Trivy `asset`, with a checksums file for it."""
    tag = f"v{installer.TRIVY_VERSION}"
    checksums = f"{hashlib.sha256(payload).hexdigest()}  {asset}"
    return _serve(
        monkeypatch,
        {
            _url(asset, "aquasecurity/trivy", tag): payload,
            _url(
                f"trivy_{installer.TRIVY_VERSION}_checksums.txt",
                "aquasecurity/trivy",
                tag,
            ): checksums.encode(),
        },
    )


def test_missing_archive_member_fails_install(monkeypatch, tmp_path, capsys):
    """A tar without `trivy` is reported, not raised as KeyError."""
    _no_tool_installed(monkeypatch, "Linux", "aarch64")
    asset = f"trivy_{installer.TRIVY_VERSION}_Linux-ARM64.tar.gz"
    _serve_trivy(monkeypatch, asset, _tar_gz("NOT-trivy", b"x"))

    assert installer.install_trivy(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert "trivy is missing from the archive" in capsys.readouterr().err


def test_a_windows_zip_without_the_exe_is_a_failed_install(
    monkeypatch, tmp_path, capsys
):
    """A zip without `trivy.exe` is reported, not raised as KeyError."""
    _no_tool_installed(monkeypatch, "Windows", "AMD64")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("NOT-trivy.exe", b"MZ")
    asset = f"trivy_{installer.TRIVY_VERSION}_windows-64bit.zip"
    _serve_trivy(monkeypatch, asset, buffer.getvalue())

    assert installer.install_trivy(tmp_path) is False

    assert "trivy.exe is missing from the archive" in capsys.readouterr().err


def test_trivy_checksum_mismatch_is_refused(monkeypatch, tmp_path, capsys):
    _no_tool_installed(monkeypatch, "Linux", "x86_64")
    asset = f"trivy_{installer.TRIVY_VERSION}_Linux-64bit.tar.gz"
    tag = f"v{installer.TRIVY_VERSION}"
    checksums = f"trivy_{installer.TRIVY_VERSION}_checksums.txt"
    _serve(
        monkeypatch,
        {
            _url(asset, "aquasecurity/trivy", tag): _tar_gz("trivy", b"tampered"),
            _url(checksums, "aquasecurity/trivy", tag): (
                f"{'0' * 64}  {asset}".encode()
            ),
        },
    )

    assert installer.install_trivy(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert f"refusing {asset}" in capsys.readouterr().err


def test_pinned_trivy_is_not_downloaded(monkeypatch, tmp_path):
    version = f"Version: {installer.TRIVY_VERSION}"
    monkeypatch.setattr(installer, "tool_version", lambda command: version)
    requested = _serve(monkeypatch, {})

    assert installer.install_trivy(tmp_path) is True

    assert requested == []


def test_another_trivy_version_is_replaced_by_the_pinned_one(
    monkeypatch, tmp_path, capsys
):
    _no_tool_installed(monkeypatch, "Linux", "x86_64")
    monkeypatch.setattr(installer, "tool_version", lambda command: "Version: 0.1.0")
    asset = f"trivy_{installer.TRIVY_VERSION}_Linux-64bit.tar.gz"
    _serve_trivy(monkeypatch, asset, _tar_gz("trivy", b"pinned"))

    assert installer.install_trivy(tmp_path) is True

    assert (tmp_path / "trivy").read_bytes() == b"pinned"
    assert "Version: 0.1.0 is installed but not" in capsys.readouterr().out


def test_a_corrupt_archive_fails_the_install(monkeypatch, tmp_path, capsys):
    """A payload that is not an archive fails the install, not crashes."""
    _no_tool_installed(monkeypatch, "Linux", "aarch64")
    asset = f"trivy_{installer.TRIVY_VERSION}_Linux-ARM64.tar.gz"
    _serve_trivy(monkeypatch, asset, b"not a tar archive")

    failed = installer._install("Trivy", installer.install_trivy, tmp_path)

    assert failed is False

    assert "Trivy install failed" in capsys.readouterr().err


def test_another_version_on_path_gets_the_pinned_one_beside_it(
    monkeypatch, tmp_path, capsys
):
    """A 2.12.0 on PATH is not taken for the pinned 2.15.1."""
    monkeypatch.setattr(installer.platform, "system", lambda: "Linux")
    monkeypatch.setattr(installer.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(
        installer,
        "tool_version",
        lambda command: "Haskell Dockerfile Linter 2.12.0",
    )
    binary = b"#!/bin/sh\necho hadolint\n"
    asset = "hadolint-linux-arm64"
    tag = f"v{installer.HADOLINT_VERSION}"
    checksums = f"{hashlib.sha256(binary).hexdigest()} *{asset}"
    requested = _serve(
        monkeypatch,
        {
            _url(asset, tag=tag): binary,
            _url("checksums.sha256", tag=tag): checksums.encode(),
        },
    )

    assert installer.install_hadolint(tmp_path) is True

    assert requested, "the pinned build should have been downloaded"
    assert (tmp_path / "hadolint").read_bytes() == binary
    printed = capsys.readouterr().out
    assert "2.12.0" in printed
    assert installer.HADOLINT_VERSION in printed


def test_pinned_version_on_path_is_not_downloaded(monkeypatch, tmp_path):
    monkeypatch.setattr(installer.platform, "system", lambda: "Linux")
    monkeypatch.setattr(installer.platform, "machine", lambda: "aarch64")
    pinned = installer.HADOLINT_VERSION
    monkeypatch.setattr(
        installer,
        "tool_version",
        lambda command: f"Haskell Dockerfile Linter {pinned}",
    )
    downloads = []
    monkeypatch.setattr(
        installer, "download_verified", lambda *args: downloads.append(args)
    )

    assert installer.install_hadolint(tmp_path) is True

    assert downloads == []


def test_names_version_needs_the_whole_version():
    installed = "Haskell Dockerfile Linter 2.15.1"
    newer = "Haskell Dockerfile Linter 2.15.10"
    assert installer.names_version(installed, "2.15.1")
    assert not installer.names_version(newer, "2.15.1")
    assert not installer.names_version("", "2.15.1")


def test_unsupported_arch_installs_nothing(monkeypatch, tmp_path, capsys):
    _no_tool_installed(monkeypatch, "Linux", "ppc64le")

    assert installer.install_hadolint(tmp_path) is False
    assert installer.install_trivy(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert "No Hadolint build for Linux ppc64le" in capsys.readouterr().err


def test_installed_tool_is_not_downloaded_again(monkeypatch, tmp_path):
    downloads = []
    monkeypatch.setattr(installer, "tool_version", lambda tool: "v2.15.1")
    monkeypatch.setattr(
        installer, "download_verified", lambda *args: downloads.append(args)
    )

    assert installer.install_hadolint(tmp_path) is True
    assert downloads == []


def test_tool_in_the_install_dir_is_kept(monkeypatch, tmp_path):
    """A tool this installer wrote where PATH does not reach is installed."""
    monkeypatch.setattr(installer, "get_os_type", lambda: "linux")
    (tmp_path / "hadolint").write_bytes(b"#!/bin/sh\n")
    downloads = []
    asked = []

    def fake_version(command):
        asked.append(command)
        # On PATH: nothing. By path: the version of the binary in the dir.
        return "v2.15.1" if command == str(tmp_path / "hadolint") else ""

    monkeypatch.setattr(installer, "tool_version", fake_version)
    monkeypatch.setattr(
        installer, "download_verified", lambda *args: downloads.append(args)
    )

    assert installer.install_hadolint(tmp_path) is True
    assert downloads == []
    assert asked == [str(tmp_path / "hadolint")]


def test_tool_version_of_a_missing_binary_is_empty(monkeypatch):
    """`tool_version` answers "" for a binary that will not run."""
    monkeypatch.setattr(installer.platform, "system", lambda: "Linux")

    def missing(*args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(installer.subprocess, "run", missing)
    assert installer.tool_version("hadolint") == ""


def test_tool_version_returns_the_printed_version(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="Version: 1.2.3\n")

    monkeypatch.setattr(installer.subprocess, "run", fake_run)

    assert installer.tool_version("trivy") == "Version: 1.2.3"
    assert commands == [["trivy", "--version"]]


def test_published_hashes_skips_lines_that_are_not_checksums(monkeypatch):
    digest = "a" * 64
    listing = f"# release checksums\n\nshort  trivy.zip\n{digest}  trivy.tar.gz\n"
    _serve(monkeypatch, {"https://example.test/sums": listing.encode()})

    hashes = installer._published_hashes("https://example.test/sums")

    assert hashes == {"trivy.tar.gz": digest}


def test_install_dir_uses_the_system_bin_when_writable(monkeypatch):
    monkeypatch.setattr(installer, "get_os_type", lambda: "linux")
    monkeypatch.setattr(installer.os, "access", lambda path, mode: True)

    assert installer.install_dir() == installer.Path("/usr/local/bin")


def test_install_dir_falls_back_to_the_user_bin(monkeypatch, tmp_path):
    monkeypatch.setattr(installer, "get_os_type", lambda: "linux")
    monkeypatch.setattr(installer.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(installer.os, "access", lambda path, mode: False)

    assert installer.install_dir() == tmp_path / ".local" / "bin"


def test_install_dir_uses_localappdata_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(installer, "get_os_type", lambda: "windows")
    # Even if /usr/local/bin reports writable, Windows must still use %LOCALAPPDATA%.
    monkeypatch.setattr(installer.os, "access", lambda path, mode: True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    assert installer.install_dir() == tmp_path / "Programs" / "docksec" / "bin"


def test_main_prints_safe_windows_path_hint_without_setx(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(installer, "get_os_type", lambda: "windows")
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", lambda target: True)
    monkeypatch.setattr(installer, "install_trivy", lambda target: True)
    monkeypatch.setenv("PATH", "")

    assert installer.main() == 0

    out = capsys.readouterr().out
    assert "SetEnvironmentVariable" in out
    assert "setx" not in out


def test_main_exits_zero_when_both_tools_install(monkeypatch, tmp_path):
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", lambda target: True)
    monkeypatch.setattr(installer, "install_trivy", lambda target: True)

    assert installer.main() == 0


def test_main_exits_non_zero_when_a_tool_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", lambda target: True)
    monkeypatch.setattr(installer, "install_trivy", lambda target: False)

    assert installer.main() == 1


def test_main_keeps_going_when_hadolint_fails(monkeypatch, tmp_path, capsys):
    attempted = []

    def failing_hadolint(target):
        attempted.append("hadolint")
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", failing_hadolint)

    def fake_trivy(target):
        attempted.append("trivy")
        return True

    monkeypatch.setattr(installer, "install_trivy", fake_trivy)

    assert installer.main() == 1

    assert attempted == ["hadolint", "trivy"]
    assert "no route to host" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("system", "hint"),
    [
        ("Windows", "SetEnvironmentVariable"),
        ("Linux", "export PATH="),
        ("Darwin", "export PATH="),
    ],
)
def test_main_puts_the_install_dir_on_path_for_this_process(
    monkeypatch, tmp_path, capsys, system, hint
):
    """The tools are found right away, without a new terminal."""
    seen = []

    def record_path(target):
        seen.append(os.environ["PATH"].split(os.pathsep))
        return True

    monkeypatch.setattr(installer.platform, "system", lambda: system)
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", record_path)
    monkeypatch.setattr(installer, "install_trivy", record_path)

    assert installer.main() == 0

    assert seen == [[str(tmp_path), "existing-dir"]] * 2
    assert hint in capsys.readouterr().out


def test_main_leaves_path_alone_when_the_install_dir_is_on_it(
    monkeypatch, tmp_path, capsys
):
    path = os.pathsep.join(["existing-dir", str(tmp_path)])
    monkeypatch.setenv("PATH", path)
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", lambda target: True)
    monkeypatch.setattr(installer, "install_trivy", lambda target: True)

    assert installer.main() == 0

    assert os.environ["PATH"] == path
    assert "is not on PATH" not in capsys.readouterr().out


def test_main_does_not_add_an_empty_path_entry(monkeypatch, tmp_path):
    """An empty entry means the current directory on Linux and macOS."""
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(installer, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(installer, "install_hadolint", lambda target: True)
    monkeypatch.setattr(installer, "install_trivy", lambda target: True)

    assert installer.main() == 0

    assert os.environ["PATH"] == str(tmp_path)
