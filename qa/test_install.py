"""A clean install works and reports the version that was built.

DOCKSEC_QA_SPEC chooses what to install: a path (default: this checkout), or a
requirement such as `docksec==2026.12.28.1` to test the published package.
"""

import os
import subprocess
import sys
import venv
from pathlib import Path

import pytest

from support import REPO, index_args

SPEC = os.environ.get("DOCKSEC_QA_SPEC", str(REPO))


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    root = tmp_path_factory.mktemp("venv")
    venv.create(root, with_pip=True)
    py = root / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    proc = subprocess.run([str(py), "-m", "pip", "install", "--quiet",
                           *index_args(), SPEC],
                          capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-3000:]
    return root


def _exe(root: Path, name: str) -> str:
    return str(root / ("Scripts" if sys.platform == "win32" else "bin") / name)


@pytest.mark.slow
def test_version_runs_after_a_clean_install(installed):
    proc = subprocess.run([_exe(installed, "docksec"), "--version"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    expected = os.environ.get("DOCKSEC_QA_EXPECT_VERSION")
    if expected:
        assert expected in proc.stdout, proc.stdout


@pytest.mark.slow
def test_doctor_runs_after_a_clean_install(installed):
    proc = subprocess.run([_exe(installed, "docksec"), "doctor"], capture_output=True, text=True)
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.slow
def test_a_scan_runs_after_a_clean_install(installed, tmp_path):
    proc = subprocess.run(
        [_exe(installed, "docksec"), str(REPO / "examples/dockerfile/Dockerfile.node-hardened"),
         "--scan-only", "--offline", "--no-config", "--no-cache", "--output-dir", str(tmp_path)],
        capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
