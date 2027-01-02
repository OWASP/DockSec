"""Findings the scanners' own ignore files remove are reported, not lost (#680)."""

import json
import os
import subprocess
from unittest.mock import Mock, patch

import pytest

from docksec import cli, completeness
from docksec.compose_scanner import ComposeOrchestrator
from docksec.docker_scanner import DockerSecurityScanner
from docksec.findings import scan_dockerfile_findings

CODE = "FINDINGS_HIDDEN_BY_SCANNER_SETTINGS"
TRIVYIGNORE = {"VulnerabilityID": "CVE-2026-0001", "HiddenBy": ".trivyignore"}
HADOLINT = {"VulnerabilityID": "DL3018", "HiddenBy": "Hadolint settings"}


@pytest.fixture(autouse=True)
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # The console binds to the stream of the test that first prints.
    monkeypatch.setattr("docksec.output._console", None)
    for name in [n for n in os.environ if n.startswith(("TRIVY_", "HADOLINT_"))]:
        monkeypatch.delenv(name)
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nRUN apk add curl\nUSER root\n")
    return tmp_path


def trivy_report(*rule_ids):
    return json.dumps({"Results": [{"Target": "Dockerfile", "Misconfigurations": [
        {"ID": rule, "Severity": "HIGH", "Title": rule, "Status": "FAIL",
         "CauseMetadata": {"StartLine": 3}}
        for rule in rule_ids
    ]}]})


def hadolint_report(**levels):
    return json.dumps([
        {"code": code, "level": level, "line": 2, "message": code, "file": "Dockerfile", "column": 1}
        for code, level in levels.items()
    ])


def scan(trivy, trivy_all, hadolint, hadolint_all, ignore_file=".trivyignore", **kwargs):
    """Scan with each scanner's output under its own settings and without them."""
    def fake_run(cmd, **run_kwargs):
        if cmd[0] == "hadolint":
            neutral = "--config" in cmd
            assert not neutral or "HADOLINT_IGNORE" not in run_kwargs["env"]
            out = hadolint_all if neutral else hadolint
        else:
            neutral = "--ignorefile" in cmd and ignore_file not in cmd
            assert ("--skip-check-update" in cmd) is bool(kwargs.get("offline"))
            out = trivy_all if neutral else trivy
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    hidden = []
    with patch("subprocess.run", side_effect=fake_run) as run:
        findings, errors = scan_dockerfile_findings("Dockerfile", hidden=hidden, **kwargs)
    return {f["VulnerabilityID"] for f in findings}, errors, hidden, run


def test_nothing_hidden(workdir):
    report, lint = trivy_report("DS-0002"), hadolint_report(DL3018="warning")
    found, errors, hidden, run = scan(report, report, lint, lint)
    assert found == {"DS002", "DL3018"}
    assert (errors, hidden) == ([], [])
    # Without an ignore file there is nothing to compare Trivy with.
    assert [call.args[0][0] for call in run.call_args_list].count("trivy") == 1


def test_trivyignore_is_counted(workdir):
    (workdir / ".trivyignore").write_text("DS-0002\n")
    lint = hadolint_report(DL3018="warning")
    found, errors, hidden, _ = scan(trivy_report(), trivy_report("DS-0002"), lint, lint)
    assert found == {"DL3018"}
    assert (errors, hidden) == ([], [{"VulnerabilityID": "DS002", "HiddenBy": ".trivyignore"}])


def test_ignore_file_is_named_as_trivy_names_it(workdir, monkeypatch):
    """Otherwise an image scan and a Dockerfile scan report two files."""
    (workdir / "w.txt").write_text("DS-0002\n")
    monkeypatch.setenv("TRIVY_IGNOREFILE", "./w.txt")
    lint = hadolint_report()
    _, _, hidden, _ = scan(
        trivy_report(), trivy_report("DS-0002"), lint, lint, ignore_file="./w.txt")
    assert hidden == [{"VulnerabilityID": "DS002", "HiddenBy": "w.txt"}]


def test_hadolint_settings_are_counted(monkeypatch):
    monkeypatch.setenv("HADOLINT_IGNORE", "DL3018")
    report = trivy_report("DS-0002")
    _, errors, hidden, _ = scan(
        report, report, hadolint_report(), hadolint_report(DL3018="warning"))
    assert (errors, hidden) == ([], [HADOLINT])


def test_lowered_severity_is_counted():
    report = trivy_report()
    _, _, hidden, _ = scan(
        report, report, hadolint_report(DL3018="info"), hadolint_report(DL3018="error"))
    assert hidden == [HADOLINT]


def test_raised_severity_and_extra_rules_are_not_hidden():
    report = trivy_report()
    _, _, hidden, _ = scan(
        report, report, hadolint_report(DL3018="error", DL3026="error"),
        hadolint_report(DL3018="info"))
    assert hidden == []


def test_finding_still_reported_by_trivy_is_not_hidden():
    """DL3002 and DS002 are the same finding, and DockSec shows only one."""
    report = trivy_report("DS-0002")
    _, _, hidden, _ = scan(
        report, report, hadolint_report(), hadolint_report(DL3002="warning"))
    assert hidden == []


def test_rule_excluded_by_docksec_is_not_hidden(workdir):
    (workdir / ".trivyignore").write_text("DS-0026\n")
    lint = hadolint_report()
    _, _, hidden, _ = scan(
        trivy_report(), trivy_report("DS-0026"), lint, lint, ignored_ids={"DS026"})
    assert hidden == []


def test_failed_comparison_is_an_error(workdir):
    (workdir / ".trivyignore").write_text("DS-0002\n")
    report, lint = trivy_report(), hadolint_report()
    _, errors, _, _ = scan(report, "broken", lint, "broken")
    assert len(errors) == 2
    assert "Hadolint's settings hide" in errors[0] and ".trivyignore hides" in errors[1]


def test_comparison_stays_offline(workdir):
    (workdir / ".trivyignore").write_text("DS-0002\n")
    report, lint = trivy_report(), hadolint_report()
    assert scan(report, report, lint, lint, offline=True)[1] == []


def image_report():
    ignored = {"Type": "vulnerability", "Status": "ignored", "Source": ".trivyignore"}
    return json.dumps({"Metadata": {"OS": {"Family": "alpine"}}, "Results": [{
        "Target": "app", "Class": "os-pkgs",
        "ExperimentalModifiedFindings": [
            {**ignored, "Finding": {"VulnerabilityID": "CVE-2026-0001", "PkgName": "a"}},
            {**ignored, "Finding": {"VulnerabilityID": "CVE-2026-0001", "PkgName": "a"}},
            {**ignored, "Finding": {"VulnerabilityID": "CVE-2026-0001", "PkgName": "b"}},
            *({**ignored, "Finding": {
                "VulnerabilityID": "CVE-2026-0001", "PkgName": "c", "InstalledVersion": version,
                "PkgPath": path,
            }} for version, path in [("1", "x"), ("2", "x"), ("2", "y")]),
            # DockSec does not report these for an image, so they are not missing.
            {**ignored, "Type": "secret", "Finding": {"RuleID": "private-key"}},
        ],
    }]})


def image_scan(report, **kwargs):
    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
    scanner.image_name = "app:1"
    scanner.dockerfile_path = kwargs.get("dockerfile_path")
    scanner.use_cache = False
    done = subprocess.CompletedProcess([], 0, stdout=report, stderr="")
    with patch("subprocess.run", return_value=done) as run:
        results = scanner.run_image_only_scan("HIGH")
    return results, run


def test_image_findings_hidden_by_trivyignore_are_counted_once():
    results, run = image_scan(image_report())
    assert results["hidden_findings"] == [TRIVYIGNORE] * 5
    assert any("--show-suppressed" in call.args[0] for call in run.call_args_list)


def test_hidden_findings_are_a_detection_gap():
    results, _ = image_scan(image_report())
    record = completeness.build(results)
    [gap] = [g for g in record.gaps if g["code"] == CODE]
    assert record.has_detection_gap
    assert "5 finding(s)" in gap["message"] and ".trivyignore: 5" in gap["message"]


def test_no_gap_without_hidden_findings():
    results, _ = image_scan('{"Metadata": {"OS": {"Family": "alpine"}}, "Results": []}')
    assert results["hidden_findings"] == []
    assert completeness.build(results).gaps == []


def test_full_scan_adds_up_dockerfile_and_image():
    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
    scanner.image_name, scanner.dockerfile_path, scanner.use_cache = "app:1", "Dockerfile", False

    def dockerfile_scan(path, hidden=None, **kwargs):
        hidden.append({"VulnerabilityID": "DS002", "HiddenBy": ".trivyignore"})
        return [], []

    done = subprocess.CompletedProcess([], 0, stdout=image_report(), stderr="")
    with patch("docksec.findings.scan_dockerfile_findings", side_effect=dockerfile_scan), \
            patch("subprocess.run", return_value=done):
        results = scanner.run_full_scan("HIGH")
    [gap] = [g for g in completeness.build(results).gaps if g["code"] == CODE]
    assert ".trivyignore: 6" in gap["message"]


def test_compose_scan_keeps_the_count_of_every_service(workdir):
    compose = workdir / "compose.yml"
    compose.write_text("services:\n  a:\n    image: a:1\n  b:\n    image: b:1\n")
    with patch("docksec.compose_scanner.DockerSecurityScanner") as scanner:
        scanner.return_value.run_image_only_scan.side_effect = lambda severity: {
            "image_scan": {"success": True, "output": ""}, "json_data": [],
            "hidden_findings": [TRIVYIGNORE] * 2,
        }
        results = ComposeOrchestrator(str(compose), scan_only=True).run_full_scan("HIGH")
    [gap] = [g for g in completeness.build(results).gaps if g["code"] == CODE]
    assert "4 finding(s)" in gap["message"]


@pytest.mark.parametrize("before, after, same", [
    (hadolint_report(DL3018="warning"), hadolint_report(DL3018="warning"), True),
    (hadolint_report(DL3018="warning"), hadolint_report(), False),
    (hadolint_report(DL3018="warning"), hadolint_report(DL3018="error"), False),
])
def test_cached_full_scan_depends_on_what_hadolint_reports(before, after, same):
    keys = []
    for output in (before, after):
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name, scanner.dockerfile_path, scanner.use_cache = "a:1", "Dockerfile", True
        scanner.cache = Mock(**{"get.return_value": {"results": {}}})
        done = subprocess.CompletedProcess([], 0, stdout=output, stderr="")
        with patch("subprocess.run", return_value=done):
            scanner.run_full_scan("HIGH")
        keys.append(scanner.cache.get.call_args.kwargs["extra"])
    assert (keys[0] == keys[1]) is same


@pytest.mark.parametrize("extra, accepted", [
    (["--no-config"], False),
    (["--no-config", "--ignore-file", "waivers.yml"], True),
    (["--config", "docksec.yml"], True),
])
def test_finding_accepted_in_docksec_is_no_gap(workdir, capsys, mocker, extra, accepted):
    """Otherwise the gap tells users to do something that does not help."""
    (workdir / "waivers.yml").write_text("ignores:\n  - id: CVE-2026-0001\n    reason: x\n")
    (workdir / "docksec.yml").write_text("rules:\n  disabled: [CVE-2026-0001]\n")
    mocker.patch("docksec.docker_scanner.DockerSecurityScanner._check_tools", return_value=[])
    mocker.patch("subprocess.run", return_value=subprocess.CompletedProcess(
        [], 0, stdout=image_report(), stderr=""))
    mocker.patch.dict("os.environ")
    mocker.patch.dict("docksec.output._state")
    mocker.patch("sys.argv", [
        "docksec", "--image-only", "-i", "app:1", "--offline", "--no-kev", "--json",
        "--no-cache", "--output-dir", str(workdir), *extra])
    cli.main()
    completeness_record = json.loads(capsys.readouterr().out)["scan_info"]["completeness"]
    codes = [gap["code"] for gap in completeness_record["gaps"]]
    assert (CODE not in codes) is accepted
