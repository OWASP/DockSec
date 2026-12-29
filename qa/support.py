"""Helpers shared by the end-to-end suite.

These tests drive the installed `docksec` command the way a user does, as a
subprocess, so they test the released artifact and not the source tree. Point
the suite at a different build with DOCKSEC_QA_BIN, and set
DOCKSEC_QA_EXPECT_VERSION to assert which version is installed.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List


REPO = Path(__file__).resolve().parents[1]
DEFAULT_TIMEOUT = 300

# A small image keeps the image-scan cases fast. Override for another one.
QA_IMAGE = os.environ.get("DOCKSEC_QA_IMAGE", "alpine:3.20")


def docksec_command() -> List[str]:
    explicit = os.environ.get("DOCKSEC_QA_BIN")
    if explicit:
        return explicit.split()
    sibling = Path(sys.executable).with_name("docksec")
    if sibling.exists():
        return [str(sibling)]
    found = shutil.which("docksec")
    if found:
        return [found]
    return [sys.executable, "-m", "docksec.cli"]


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(
            ["docker", "info"], capture_output=True, timeout=30
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


class Result:
    def __init__(self, proc: subprocess.CompletedProcess, args: List[str]):
        self.args = args
        self.code = proc.returncode
        self.out = proc.stdout or ""
        self.err = proc.stderr or ""

    @property
    def text(self) -> str:
        return self.out + "\n" + self.err

    def describe(self) -> str:
        return (f"command: docksec {' '.join(self.args)}\nexit: {self.code}\n"
                f"--- stdout\n{self.out[-3000:]}\n--- stderr\n{self.err[-3000:]}")


# The arguments every local scan in this suite shares: no network lookups that
# could make a result depend on the day, no config discovery, no cache.
LOCAL = ["--scan-only", "--offline", "--no-config", "--no-cache"]
INSECURE = "examples/dockerfile/Dockerfile.node-insecure"
HARDENED = "examples/dockerfile/Dockerfile.node-hardened"
COMPOSE_INSECURE = "examples/compose/docker-compose-insecure.yml"
COMPOSE_SECURE = "examples/compose/docker-compose-secure.yml"


# Resolve published versions from PyPI itself, not from whatever mirror the
# machine is configured with: a mirror can lag a release by hours or be missing it.
INDEX_URL = os.environ.get("DOCKSEC_QA_INDEX_URL", "https://pypi.org/simple/")


def index_args() -> List[str]:
    """pip arguments choosing the index; empty when DOCKSEC_QA_INDEX_URL is set to nothing."""
    return ["--index-url", INDEX_URL] if INDEX_URL else []


def hadolint_version():
    """The installed Hadolint as a tuple such as (2, 15, 1), or () when unavailable."""
    try:
        out = subprocess.run(["hadolint", "--version"], capture_output=True, text=True,
                             timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ()
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(g) for g in match.groups()) if match else ()


# Hadolint 2.15 added DL3025 and DL3066 findings that the examples were not
# written for. Tracked in #309, with the fix in #319. Remove the dependent xfails
# when those land.
HADOLINT_NEW_RULES = hadolint_version() >= (2, 15, 0)
