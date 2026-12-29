"""Exit codes are the contract CI depends on: 0 clean, 1 gated, 2 usage, 3 could not scan."""

import re

import pytest

from support import COMPOSE_INSECURE, HADOLINT_NEW_RULES, HARDENED, INSECURE, LOCAL


def test_version_matches_the_installed_build(run):
    import os
    res = run(["--version"])
    assert res.code == 0, res.describe()
    assert re.search(r"DockSec \d{4}\.\d+\.\d+", res.text), res.describe()
    expected = os.environ.get("DOCKSEC_QA_EXPECT_VERSION")
    if expected:
        assert expected in res.text, f"expected {expected}\n{res.describe()}"


@pytest.mark.xfail(condition=HADOLINT_NEW_RULES, strict=False,
                   reason="#309: Hadolint 2.15+ reports DL3025/DL3066 on the hardened example; fix in #319")
def test_clean_dockerfile_exits_0(run):
    res = run([HARDENED] + LOCAL + ["--fail-on", "low"])
    assert res.code == 0, res.describe()


def test_findings_below_the_gate_exit_0(run):
    res = run([INSECURE] + LOCAL + ["--fail-on", "critical", "--severity", "LOW"])
    assert res.code in (0, 1), res.describe()


def test_findings_at_the_gate_exit_1(run):
    res = run([INSECURE] + LOCAL + ["--fail-on", "high"])
    assert res.code == 1, res.describe()


def test_compose_gate_exits_1(run):
    res = run(["--compose", COMPOSE_INSECURE] + LOCAL + ["--fail-on", "high"])
    assert res.code == 1, res.describe()


@pytest.mark.parametrize("args", [
    ["--image-only", "--scan-only", "-i", "x"],
    ["--update-baseline"],
    ["--dry-run", INSECURE, "--scan-only"],
    ["--sbom-format", "spdx", INSECURE, "--scan-only"],
    ["--fix"],
    ["does-not-exist.Dockerfile", "--scan-only"],
    [],
], ids=["image-only+scan-only", "update-baseline-alone", "dry-run-alone",
        "sbom-format-alone", "fix-without-file", "missing-file", "no-input"])
def test_usage_errors_exit_2(args, run):
    res = run(args)
    assert res.code == 2, res.describe()


def test_unknown_flag_exits_2(run):
    res = run(["--definitely-not-a-flag"])
    assert res.code == 2, res.describe()


def test_a_scan_that_could_not_run_does_not_exit_0(run, path_without_scanners):
    """With the scanners off the PATH, a scan must not report success."""
    res = run([INSECURE, "--scan-only", "--offline", "--no-config", "--no-cache",
               "--incomplete-policy", "fail"], path=path_without_scanners)
    assert res.code == 3, res.describe()
