"""Tests for the external tool installer.

Every network call and subprocess is mocked: the suite must never install
anything, and must not depend on a release still being published.
"""

import hashlib
import io
import subprocess
import tarfile
import urllib.request

from docksec import setup_external_tools as installer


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
    monkeypatch.setattr(installer, "check_command_exists", lambda tool: False)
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
    assert installed.stat().st_mode & 0o111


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


def test_unsupported_arch_installs_nothing(monkeypatch, tmp_path, capsys):
    _no_tool_installed(monkeypatch, "Linux", "ppc64le")

    assert installer.install_hadolint(tmp_path) is False
    assert installer.install_trivy(tmp_path) is False

    assert list(tmp_path.iterdir()) == []
    assert "No Hadolint build for Linux ppc64le" in capsys.readouterr().err


def test_installed_tool_is_not_downloaded_again(monkeypatch, tmp_path):
    downloads = []
    monkeypatch.setattr(installer, "check_command_exists", lambda tool: True)
    monkeypatch.setattr(installer, "tool_version", lambda tool: "v2.15.1")
    monkeypatch.setattr(
        installer, "download_verified", lambda *args: downloads.append(args)
    )

    assert installer.install_hadolint(tmp_path) is True
    assert downloads == []


def test_run_command_streams_instead_of_capturing(monkeypatch):
    seen = {}

    def fake_run(command, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(installer.subprocess, "run", fake_run)

    assert installer.run_command(["apt-get", "update"], shell=False) is False
    # No pipes: output must reach the terminal while the command runs.
    assert "stdout" not in seen
    assert "stderr" not in seen


def test_install_dir_falls_back_to_the_user_bin(monkeypatch, tmp_path):
    monkeypatch.setattr(installer.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(installer.os, "access", lambda path, mode: False)

    assert installer.install_dir() == tmp_path / ".local" / "bin"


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
