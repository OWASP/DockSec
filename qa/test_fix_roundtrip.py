"""`--fix` must leave an image that still builds and starts.

A fix that reports success and breaks the image is the worst result `--fix` can
produce (it did once: USER root was rewritten to a user that did not exist).
Each case applies the fix to a copy, builds both versions, and starts both.
"""

import subprocess
import uuid

import pytest

from support import LOCAL

DOCKERFILES = {
    "explicit-root": 'FROM alpine:3.20\nUSER root\nCMD ["sleep", "1"]\n',
    "no-user": 'FROM alpine:3.20\nRUN echo hello > /hello\nCMD ["sleep", "1"]\n',
    "numeric-root": 'FROM alpine:3.20\nUSER 0\nCMD ["sleep", "1"]\n',
}


def _docker(*args, timeout=600):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _builds_and_starts(context, tag):
    build = _docker("build", "-q", "-t", tag, str(context))
    assert build.returncode == 0, f"build failed\n{build.stderr[-2000:]}"
    run = _docker("run", "--rm", "--network=none", "--entrypoint", "/bin/true", tag)
    assert run.returncode == 0, f"container did not start (exit {run.returncode})\n{run.stderr[-2000:]}"


@pytest.mark.needs_docker
@pytest.mark.slow
@pytest.mark.parametrize("name", sorted(DOCKERFILES))
def test_the_fixed_image_builds_and_starts(name, run, workspace):
    ctx = workspace / name
    ctx.mkdir()
    (ctx / "Dockerfile").write_text(DOCKERFILES[name])
    suffix = uuid.uuid4().hex[:8]
    before, after = f"qa-fix-before-{suffix}", f"qa-fix-after-{suffix}"
    try:
        _builds_and_starts(ctx, before)
        res = run([str(ctx / "Dockerfile")] + LOCAL + ["--fix", "--force"])
        assert res.code in (0, 1), res.describe()
        _builds_and_starts(ctx, after)
    finally:
        for tag in (before, after):
            _docker("rmi", "-f", tag)


def test_fix_dry_run_writes_nothing(run, workspace):
    original = (workspace / "Dockerfile").read_text()
    res = run(["Dockerfile"] + LOCAL + ["--fix", "--dry-run"])
    assert res.code in (0, 1), res.describe()
    assert (workspace / "Dockerfile").read_text() == original
    assert not (workspace / "Dockerfile.bak").exists()
