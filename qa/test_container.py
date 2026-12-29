"""The published container image starts and scans.

Set DOCKSEC_QA_IMAGE_UNDER_TEST to the image to test, for example
ghcr.io/owasp/docksec:2026.12.28.1. Without it these tests are skipped.
"""

import os
import subprocess

import pytest

from support import REPO

IMAGE = os.environ.get("DOCKSEC_QA_IMAGE_UNDER_TEST")
pytestmark = [pytest.mark.needs_docker,
              pytest.mark.skipif(not IMAGE, reason="DOCKSEC_QA_IMAGE_UNDER_TEST is not set")]


def _run(*args, timeout=600):
    return subprocess.run(["docker", "run", "--rm", *args], capture_output=True, text=True,
                          timeout=timeout)


def test_container_prints_its_version():
    res = _run(IMAGE, "--version")
    assert res.returncode == 0, res.stdout + res.stderr
    expected = os.environ.get("DOCKSEC_QA_EXPECT_VERSION")
    if expected:
        assert expected in res.stdout


def test_container_forwards_arguments():
    res = _run(IMAGE, "--definitely-not-a-flag")
    assert res.returncode == 2, "arguments must reach the CLI\n" + res.stdout + res.stderr


def test_container_scans_a_mounted_dockerfile():
    res = _run("-v", f"{REPO}/examples:/work:ro", "-w", "/work", IMAGE,
               "dockerfile/Dockerfile.node-hardened", "--scan-only", "--offline", "--no-cache",
               "--output-dir", "/tmp/out")
    assert res.returncode == 0, res.stdout + res.stderr
