"""Trivy and Hadolint settings in the working directory must not hide findings silently (#680).

These need the real scanners: how Trivy treats its options differs by version.
"""

import json

import pytest

from support import LOCAL

ARGS = ["Dockerfile", "--json", "--fail-on", "high", *LOCAL]
CODE = "FINDINGS_HIDDEN_BY_SCANNER_SETTINGS"


@pytest.fixture
def project(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nRUN apk add curl\nUSER root\n")
    return tmp_path


def scan(run, project, **kwargs):
    res = run(ARGS, cwd=project, **kwargs)
    payload = json.loads(res.out)
    ids = {finding["VulnerabilityID"] for finding in payload["vulnerabilities"]}
    gaps = [gap["message"] for gap in payload["scan_info"]["completeness"]["gaps"]
            if gap["code"] == CODE]
    return res, ids, gaps


@pytest.mark.parametrize("config", [
    "severity: [CRITICAL]\n",
    "ignore-policy: policy.rego\n",
    "misconfiguration:\n  scanners: [kubernetes]\n",
    "output: report.json\n",
])
def test_trivy_config_cannot_hide_a_finding(run, project, config):
    (project / "trivy.yaml").write_text(config)
    (project / "policy.rego").write_text(
        "package trivy\nimport rego.v1\ndefault ignore := true\n")
    res, ids, gaps = scan(run, project)
    assert res.code == 1 and "DS002" in ids and not gaps, res.describe()
    assert "Not applied from trivy.yaml" in res.err, res.describe()


@pytest.mark.parametrize("name, text, hidden", [
    (".trivyignore", "DS-0002\n", "DS002"),
    (".hadolint.yaml", "ignored: [DL3018]\n", "DL3018"),
])
def test_ignore_file_is_reported(run, project, name, text, hidden):
    (project / name).write_text(text)
    res, ids, gaps = scan(run, project)
    assert hidden not in ids and len(gaps) == 1, res.describe()


def test_finding_waived_in_docksec_is_no_gap(run, project):
    (project / ".trivyignore").write_text("DS-0002\n")
    (project / ".docksec-ignore.yml").write_text(
        "ignores:\n  - id: DS002\n    reason: runs in a sandbox\n")
    res, ids, gaps = scan(run, project)
    assert "DS002" not in ids and not gaps, res.describe()


def test_project_cannot_bring_its_own_checks(run, project):
    """An empty cache directory would leave the scan with what the project put there."""
    (project / "cache").mkdir()
    (project / "trivy.yaml").write_text("cache:\n  dir: cache\nscan:\n  offline: true\n")
    res, ids, _ = scan(run, project)
    assert "DS002" in ids and not any((project / "cache").iterdir()), res.describe()


@pytest.mark.parametrize("name", ["0", "false"])
def test_ignore_file_name_that_is_not_text(run, project, name):
    (project / name).write_text("DS-0002\n")
    (project / "trivy.yaml").write_text(f"ignorefile: {name}\n")
    res, ids, _ = scan(run, project)
    assert "DS002" in ids, res.describe()


def test_missing_ignore_file_is_not_replaced(run, project):
    (project / ".trivyignore").write_text("DS-0002\n")
    (project / "trivy.yaml").write_text("ignorefile: missing.txt\n")
    res, ids, gaps = scan(run, project)
    assert "DS002" in ids and not gaps, res.describe()
    assert "missing.txt" in res.err, res.describe()


def test_no_gap_without_ignore_files(run, project):
    res, ids, gaps = scan(run, project)
    assert {"DS002", "DL3018"} <= ids and not gaps, res.describe()
