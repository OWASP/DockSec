"""Fixtures and hooks for the end-to-end suite (helpers live in support.py)."""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional

import pytest

from support import (DEFAULT_TIMEOUT, QA_IMAGE, REPO, Result, docker_available,
                     docksec_command, tool_available)


def pytest_configure(config):
    config.addinivalue_line("markers", "needs_docker: needs a running Docker daemon")
    config.addinivalue_line("markers", "needs_image: scans a real image (Docker, Trivy)")
    config.addinivalue_line("markers", "slow: takes more than about a minute")


def pytest_collection_modifyitems(config, items):
    docker_ok = docker_available()
    for item in items:
        if (item.get_closest_marker("needs_docker")
                or item.get_closest_marker("needs_image")) and not docker_ok:
            item.add_marker(pytest.mark.skip(reason="Docker is not available"))
        if item.get_closest_marker("needs_image") and not tool_available("trivy"):
            item.add_marker(pytest.mark.skip(reason="Trivy is not installed"))


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """A scratch directory holding copies of the bundled examples.

    Dockerfile and docker-compose.yml sit at the top level, because the docs
    run commands such as `docksec Dockerfile` and `docksec --compose`.
    """
    shutil.copytree(REPO / "examples", tmp_path / "examples")
    shutil.copy(REPO / "examples/dockerfile/Dockerfile.python-insecure", tmp_path / "Dockerfile")
    shutil.copy(REPO / "examples/compose/docker-compose-insecure.yml",
                tmp_path / "docker-compose.yml")
    (tmp_path / ".docksec-ignore.yml").write_text(
        "ignores:\n  - id: CVE-2099-0001\n    reason: not reachable in this image\n"
        "    expires: 2099-01-01\n    status: not_affected\n"
        "    justification: vulnerable_code_not_in_execute_path\n")
    (tmp_path / "results").mkdir()
    return tmp_path


@pytest.fixture
def run(workspace: Path) -> Callable[..., Result]:
    """Run docksec in the workspace and capture everything."""

    def _run(args: List[str], cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None,
             timeout: int = DEFAULT_TIMEOUT, path: Optional[str] = None) -> Result:
        full_env = {k: v for k, v in os.environ.items()
                    if not k.endswith("_API_KEY")}
        full_env.update({
            "NO_COLOR": "1",
            "DOCKSEC_RESULTS_DIR": str(workspace / "results"),
        })
        if path is not None:
            full_env["PATH"] = path
        if env:
            full_env.update(env)
        proc = subprocess.run(
            docksec_command() + args, cwd=str(cwd or workspace), env=full_env,
            capture_output=True, text=True, timeout=timeout,
        )
        return Result(proc, args)

    return _run




@pytest.fixture(scope="session", autouse=True)
def _pull_images(request):
    """Pull the images the cases scan once, because --offline forbids pulling them.

    That is the image the image cases use, plus every image the compose examples
    name: a compose scan scans each service's image, and fails with exit 3 when it
    is not already on the machine.

    Trivy's vulnerability database is downloaded once for the same reason:
    --offline passes --skip-db-update, which Trivy refuses on a machine that has
    never downloaded it, so every image scan would fail.
    """
    if not docker_available():
        return
    images = set()
    if any(item.get_closest_marker("needs_image") and not item.get_closest_marker("skip")
           for item in request.session.items):
        images.add(QA_IMAGE)
    for compose in sorted((REPO / "examples/compose").glob("*.yml")):
        for line in compose.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("image:"):
                images.add(stripped.split(":", 1)[1].strip().strip("'\""))
    for image in sorted(images):
        subprocess.run(["docker", "pull", "-q", image], capture_output=True, timeout=900)
    if tool_available("trivy"):
        subprocess.run(["trivy", "image", "--download-db-only", "--no-progress"],
                       capture_output=True, timeout=900)


def _shim_dir(root: Path, link_tools: bool) -> str:
    """A PATH directory whose `docker` always fails, so no command pulls an image.

    With link_tools the real trivy and hadolint are linked in, so Dockerfile
    scans still work. Without it nothing is on the PATH, so no scanner can run.
    """
    root.mkdir(parents=True, exist_ok=True)
    docker = root / "docker"
    docker.write_text("#!/bin/sh\nexit 1\n")
    docker.chmod(0o755)
    if link_tools:
        for tool in ("trivy", "hadolint"):
            found = shutil.which(tool)
            if found and not (root / tool).exists():
                (root / tool).symlink_to(found)
    return str(root)


@pytest.fixture(scope="session")
def path_without_docker(tmp_path_factory) -> str:
    return _shim_dir(tmp_path_factory.mktemp("nodocker"), link_tools=True)


@pytest.fixture(scope="session")
def path_without_scanners(tmp_path_factory) -> str:
    return _shim_dir(tmp_path_factory.mktemp("noscanners"), link_tools=False)
