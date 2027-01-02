"""A scan that failed must not look clean in the score or in a saved report.

The terminal and the JSON payload already named the failure, but the report
files that people pass on said "No vulnerabilities found" with a score of 100.
"""

import csv
import io
import json
from pathlib import Path

import pytest

from docksec import completeness, output
from docksec.report_generator import ReportGenerator
from docksec.score_calculator import SecurityScoreCalculator

IMAGE_GAP = "The image vulnerability scan failed"
HADOLINT_ERROR = "Hadolint timed out"


def _results(image="ok", dockerfile=None, errors=(), findings=(), mode="full"):
    """Scanner results. ``image`` is ok, failed or skipped."""
    results = {
        "scan_mode": mode,
        "timestamp": "2026-01-01 00:00:00",
        "dockerfile_path": str(dockerfile) if dockerfile else "N/A - Image-only scan",
        "dockerfile_scan": {
            "success": True,
            "output": "",
            "skipped": dockerfile is None,
        },
        "image_scan": {
            "success": image != "failed",
            "output": None,
            "skipped": image == "skipped",
        },
        "json_data": list(findings),
    }
    if errors:
        results["dockerfile_scan_errors"] = list(errors)
    return results


def _with_completeness(results):
    results["completeness"] = completeness.build(
        results, dockerfile_errors=results.get("dockerfile_scan_errors")
    ).to_dict()
    return results


@pytest.fixture
def clean_dockerfile(tmp_path):
    path = tmp_path / "Dockerfile"
    path.write_text("FROM alpine:3.22\nHEALTHCHECK CMD true\nUSER 1000\n", encoding="utf-8")
    return path


@pytest.fixture
def write_reports(tmp_path, monkeypatch):
    from fpdf import FPDF

    class PlainPDF(FPDF):
        def __init__(self):
            super().__init__()
            self.set_compression(False)

    monkeypatch.setattr("docksec.report_generator.FPDF", PlainPDF)

    def write(results):
        generator = ReportGenerator("app:1", str(tmp_path / "reports"))
        (tmp_path / "reports").mkdir(exist_ok=True)
        generator.set_analysis_score(SecurityScoreCalculator().calculate_score(results))
        paths = generator.generate_all_reports(
            results, formats=["json", "csv", "pdf", "html", "markdown"]
        )
        paths["sarif"] = generator.generate_sarif_report(results)
        return {
            name: Path(path).read_text(encoding="latin-1" if name == "pdf" else "utf-8")
            for name, path in paths.items()
        }

    return write


def _score(results):
    return SecurityScoreCalculator().get_score_breakdown(results)


# ---------- score ----------


def test_no_score_when_nothing_was_checked():
    breakdown = _score(_results(image="failed", mode="image_only"))
    assert breakdown["overall"] is None
    assert breakdown["measured_axes"] == []


def test_a_clean_image_still_scores_full_marks():
    assert _score(_results(mode="image_only"))["overall"] == 100.0


def test_a_failed_image_scan_is_not_a_measured_axis(clean_dockerfile):
    breakdown = _score(_results(image="failed", dockerfile=clean_dockerfile))
    assert breakdown["measured_axes"] == ["configuration", "dockerfile"]


def test_a_failed_image_scan_keeps_the_findings_that_exist(clean_dockerfile):
    finding = {"VulnerabilityID": "DL3018", "Severity": "MEDIUM", "PkgName": "dockerfile"}
    failed = _score(_results("failed", clean_dockerfile, findings=[finding]))
    assert "vulnerabilities" in failed["measured_axes"]
    assert failed["overall"] < 100


def test_a_failed_dockerfile_scan_is_not_a_measured_axis(clean_dockerfile):
    breakdown = _score(_results(dockerfile=clean_dockerfile, errors=[HADOLINT_ERROR]))
    assert "dockerfile" not in breakdown["measured_axes"]


def test_an_unreadable_dockerfile_has_no_score(tmp_path):
    results = _results("failed", tmp_path / "missing", errors=[HADOLINT_ERROR])
    assert _score(results)["overall"] is None


# ---------- terminal ----------


@pytest.fixture
def terminal(monkeypatch):
    """What DockSec prints. The shared console is put back afterwards."""
    stream = io.StringIO()
    monkeypatch.setitem(output._state, "quiet", False)
    monkeypatch.setattr(
        output, "_console",
        output.DockSecConsole(file=stream, no_color=True, highlight=False, width=100),
    )
    return stream


@pytest.mark.parametrize("value", [100, 75, 55])
def test_terminal_does_not_praise_an_incomplete_scan(value, terminal):
    output.score(value, incomplete=True)
    text = terminal.getvalue()
    assert f"{value} / 100" in text
    assert "INCOMPLETE" in text
    assert not any(word in text for word in ("EXCELLENT", "GOOD", "FAIR"))


def test_terminal_keeps_poor_for_an_incomplete_scan(terminal):
    # Missing findings can only make a poor result worse.
    output.score(10, incomplete=True)
    assert "POOR" in terminal.getvalue()


# ---------- reports ----------


def test_every_report_names_a_failed_image_scan(write_reports):
    reports = write_reports(_with_completeness(_results("failed", mode="image_only")))

    for name in ("json", "pdf", "html", "markdown", "sarif"):
        assert IMAGE_GAP in reports[name], name
        assert "No vulnerabilities found" not in reports[name], name
    assert "N/A" in reports["pdf"] and "(None)" not in reports["pdf"]
    assert "N/A/100" not in reports["html"]
    assert ">Excellent<" not in reports["html"]
    assert "**Analysis Score:** N/A" in reports["markdown"]
    assert json.loads(reports["json"])["scan_info"]["analysis_score"] is None


def test_sarif_marks_a_failed_scan_as_unsuccessful(write_reports):
    reports = write_reports(_with_completeness(_results("failed", mode="image_only")))
    (invocation,) = json.loads(reports["sarif"])["runs"][0]["invocations"]
    assert invocation["executionSuccessful"] is False
    (notification,) = invocation["toolExecutionNotifications"]
    assert notification["descriptor"] == {"id": "IMAGE_SCAN_FAILED"}
    assert notification["level"] == "error"


def test_csv_stays_one_row_per_finding(write_reports):
    # A row that is not a finding would break the documented format.
    reports = write_reports(_with_completeness(_results("failed", mode="image_only")))
    assert len(list(csv.reader(reports["csv"].splitlines()))) == 1


def test_html_does_not_rate_an_incomplete_scan(write_reports, clean_dockerfile):
    html = write_reports(_with_completeness(_results("failed", clean_dockerfile)))["html"]
    assert ">Incomplete<" in html
    assert ">Excellent<" not in html


def test_reports_do_not_call_an_unchecked_dockerfile_clean(write_reports, clean_dockerfile):
    results = _results("skipped", clean_dockerfile, errors=[HADOLINT_ERROR])
    reports = write_reports(_with_completeness(results))
    for name in ("pdf", "html"):
        assert HADOLINT_ERROR in reports[name], name
        assert "No Dockerfile linting issues found" not in reports[name], name


def test_reports_written_without_the_cli_name_the_failure_too(write_reports):
    # A caller of ReportGenerator may not have built the completeness record.
    reports = write_reports(_results("failed", mode="image_only"))
    for name in ("pdf", "html", "markdown", "sarif"):
        assert IMAGE_GAP in reports[name], name


def test_a_complete_clean_scan_still_reads_as_clean(write_reports, clean_dockerfile):
    results = _with_completeness(_results(dockerfile=clean_dockerfile))
    reports = write_reports(results)
    for name in ("pdf", "html", "markdown"):
        assert "No vulnerabilities found" in reports[name], name
        assert "ncomplete" not in reports[name].split("</style>")[-1], name
    assert ">Excellent<" in reports["html"]
    assert "invocations" not in json.loads(reports["sarif"])["runs"][0]


def test_a_remediation_gap_is_not_an_incomplete_scan(write_reports):
    finding = {"VulnerabilityID": "CVE-2026-0001", "Severity": "LOW", "PkgName": "zlib"}
    results = _with_completeness(_results(findings=[finding], mode="image_only"))
    assert results["completeness"]["has_remediation_gap"]
    reports = write_reports(results)
    assert "Incomplete scan" not in reports["markdown"]
    assert "invocations" not in json.loads(reports["sarif"])["runs"][0]


def test_gap_text_is_escaped_in_html(write_reports, clean_dockerfile):
    results = _results("skipped", clean_dockerfile, errors=["<script>alert(1)</script>"])
    assert "<script>alert(1)" not in write_reports(_with_completeness(results))["html"]


@pytest.mark.parametrize("image, rating", [("failed", "INCOMPLETE"), ("skipped", "EXCELLENT")])
def test_cli_passes_the_gap_to_the_score(image, rating, clean_dockerfile, terminal):
    from argparse import Namespace
    from types import SimpleNamespace

    from docksec import cli

    results = _with_completeness(_results(image, clean_dockerfile))
    results["tool_versions"] = {}
    scanner = SimpleNamespace(image_name="app:1", analysis_score=100.0)
    args = Namespace(dockerfile=str(clean_dockerfile), image="app:1", compose=None, image_only=False)
    cli._render_scan_summary(output, args, scanner, results, {}, False, False)
    score_line = next(
        line for line in terminal.getvalue().splitlines() if "Security Score" in line
    )
    assert rating in score_line


@pytest.mark.parametrize("policy, exit_code", [("warn", 0), ("fail", 3)])
@pytest.mark.parametrize("as_json", [True, False])
def test_whole_run_without_a_score(policy, exit_code, as_json, tmp_path, monkeypatch, capsys):
    """Only Trivy and Docker are replaced, so every user of the score gets None."""
    from unittest.mock import Mock

    from docksec import cli, docker_scanner

    scanner = docker_scanner.DockerSecurityScanner
    monkeypatch.setattr(scanner, "_check_tools", lambda self: [])
    monkeypatch.setattr(scanner, "scan_image", lambda self, severity: (False, None))
    monkeypatch.setattr(scanner, "scan_image_json", lambda self, severity: (False, []))
    monkeypatch.setattr(docker_scanner.subprocess, "run", Mock(return_value=Mock(returncode=0, stdout="")))
    monkeypatch.setattr(completeness, "tool_versions", lambda: {})
    # Put the shared console back after the run.
    monkeypatch.setattr(output, "_console", None)
    for key, value in list(output._state.items()):
        monkeypatch.setitem(output._state, key, value)
    monkeypatch.chdir(tmp_path)
    argv = [
        "docksec", "--image-only", "-i", "app:1", "--offline", "--no-config", "--no-cache",
        "--fail-on", "low", "--incomplete-policy", policy, "--sarif",
        "--format", "json,csv,pdf,html,markdown",
        "--output-dir", str(tmp_path / "out"), "--audit-log", str(tmp_path / "audit.ndjson"),
    ]
    monkeypatch.setattr("sys.argv", argv + (["--json"] if as_json else []))

    try:
        cli.main()
        code = 0
    except SystemExit as stop:
        code = stop.code or 0

    assert code == exit_code
    printed = capsys.readouterr().out
    if as_json:
        info = json.loads(printed)["scan_info"]
        assert info["analysis_score"] is None
        assert info["completeness"]["has_detection_gap"] is True
    else:
        assert "Security Score  N/A" in printed
    record = json.loads((tmp_path / "audit.ndjson").read_text(encoding="utf-8"))
    assert record["score"] is None
    assert record["exit_code"] == exit_code
    assert {path.suffix for path in (tmp_path / "out").iterdir()} >= {
        ".json", ".csv", ".pdf", ".html", ".md", ".sarif",
    }
