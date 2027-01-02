"""A release must not lose what the previous one found.

Set DOCKSEC_QA_COMPARE_WITH to a requirement for the older build, for example
`docksec==2026.12.26`. It is installed into a clean environment and both builds
scan the bundled examples with the same Trivy and Hadolint. A rule finding that
disappears, changes severity, or an exploit chain that vanishes, or a different
exit code, fails. New findings are reported but do not fail.

A deliberate change is listed in qa/known_changes.json under the example's name
(token examples: "-DS002", "~DS001:HIGH->MEDIUM", "exit:1->0", "-chain:<id>").
Each entry needs a reason, so the file is a record of why behaviour changed.
"""

import json
import os
import subprocess
import sys
import venv
from pathlib import Path

import pytest

import regression
from support import REPO, index_args, docksec_command

SPEC = os.environ.get("DOCKSEC_QA_COMPARE_WITH")
KNOWN = json.loads((Path(__file__).parent / "known_changes.json").read_text())

pytestmark = pytest.mark.skipif(not SPEC, reason="DOCKSEC_QA_COMPARE_WITH is not set")

CORPUS = sorted(
    [f"examples/dockerfile/{p.name}" for p in (REPO / "examples/dockerfile").iterdir()]
    + [f"examples/compose/{p.name}" for p in (REPO / "examples/compose").iterdir()])


@pytest.fixture(scope="module")
def older(tmp_path_factory):
    root = tmp_path_factory.mktemp("older")
    venv.create(root, with_pip=True)
    bindir = root / ("Scripts" if sys.platform == "win32" else "bin")
    proc = subprocess.run([str(bindir / "python"), "-m", "pip", "install", "--quiet",
                           *index_args(), SPEC],
                          capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return [str(bindir / "docksec")]


def _scan(command, target, workspace):
    args = ["--compose", target] if "compose" in target else [target]
    env = {**os.environ, "NO_COLOR": "1", "DOCKSEC_RESULTS_DIR": str(workspace / "results")}
    proc = subprocess.run(
        command + args + ["--scan-only", "--offline", "--no-config", "--no-cache", "--json"],
        cwd=str(workspace), env=env, capture_output=True, text=True, timeout=600)
    assert proc.stdout.strip().startswith("{"), \
        f"no JSON from {command[0]} {args}\nexit {proc.returncode}\n{proc.stderr[-1500:]}"
    return regression.normalise(regression.parse(proc.stdout), proc.returncode)


@pytest.mark.parametrize("target", CORPUS)
def test_nothing_the_previous_release_found_was_lost(target, older, workspace):
    before = _scan(older, target, workspace)
    after = _scan(docksec_command(), target, workspace)
    regressions, additions = regression.diff(before, after)
    if additions:
        print(f"{target}: new in this build: {', '.join(additions)}")
    allowed = set(KNOWN.get(target, {}))
    unexplained = [r for r in regressions if r not in allowed]
    assert not unexplained, (
        f"{target} changed against {SPEC}: {', '.join(unexplained)}.\n"
        "If this is deliberate, add each token to qa/known_changes.json with a reason.")
    stale = sorted(allowed - set(regressions))
    assert not stale, (
        f"{target}: qa/known_changes.json lists changes that no longer happen: {stale}. "
        "Remove them.")
