"""Unit tests for the terminal output layer (docksec.output)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from docksec import output


def _capture(fn, *args, no_color=True, quiet=False):
    """Run an output helper and return what it printed to the console."""
    output.configure(quiet=quiet, no_color=no_color)
    console = output.get_console()
    with console.capture() as cap:
        fn(*args)
    return cap.get()


def test_count_by_severity_counts_each_level():
    vulns = [
        {"Severity": "CRITICAL"},
        {"Severity": "critical"},  # case-insensitive
        {"Severity": "HIGH"},
        {"Severity": "LOW"},
        {},  # missing -> UNKNOWN
    ]
    counts = output.count_by_severity(vulns)
    assert counts["CRITICAL"] == 2
    assert counts["HIGH"] == 1
    assert counts["LOW"] == 1
    assert counts["MEDIUM"] == 0
    assert counts["UNKNOWN"] == 1


def test_count_by_severity_empty():
    assert output.count_by_severity([])["CRITICAL"] == 0
    assert output.count_by_severity(None)["HIGH"] == 0


def test_severity_table_shows_headers_and_counts():
    counts = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 0, "LOW": 1}
    rendered = _capture(output.severity_table, counts)
    for header in ("Critical", "High", "Medium", "Low"):
        assert header in rendered
    assert "3" in rendered and "2" in rendered and "1" in rendered


def test_severity_table_shows_unrated_only_when_there_are_any():
    assert "Unrated" not in _capture(output.severity_table, {"HIGH": 2, "UNKNOWN": 0})
    rendered = _capture(output.severity_table, {"HIGH": 2, "UNKNOWN": 7})
    assert "Unrated" in rendered and "7" in rendered


def test_score_band_thresholds():
    assert output._score_band(95)[0] == "EXCELLENT"
    assert output._score_band(75)[0] == "GOOD"
    assert output._score_band(55)[0] == "FAIR"
    assert output._score_band(20)[0] == "POOR"


def test_score_renders_band_label():
    assert "GOOD" in _capture(output.score, 73.5)
    assert "POOR" in _capture(output.score, 10)


def test_score_handles_non_numeric():
    assert "N/A" in _capture(output.score, None)


def test_quiet_suppresses_info_but_not_error():
    assert _capture(output.info, "hello", quiet=True) == ""
    assert "boom" in _capture(output.error, "boom", quiet=True)


def test_quiet_keeps_severity_table_and_score():
    assert "Critical" in _capture(output.severity_table, {"CRITICAL": 1}, quiet=True)
    assert "GOOD" in _capture(output.score, 80, quiet=True)


def test_no_color_strips_ansi_escapes():
    rendered = _capture(output.severity_table, {"CRITICAL": 1}, no_color=True)
    assert "\x1b[" not in rendered


def test_report_results_lists_written_formats():
    rendered = _capture(
        output.report_results, {"json": "a.json", "csv": "", "pdf": "c.pdf"}, "/tmp/out"
    )
    assert "JSON" in rendered and "PDF" in rendered
    assert "CSV" not in rendered  # empty path is not listed
    assert "/tmp/out" in rendered


def test_fix_plan_names_the_image_of_each_command_in_compose_runs():
    """The same package can need a different version in each image (#388)."""
    from docksec.remediation import build_plan

    def vuln(image, fixed):
        return {
            "VulnerabilityID": "CVE-0000-0001", "PkgName": "busybox",
            "InstalledVersion": "1.37.0-r31", "FixedVersion": fixed,
            "Severity": "HIGH", "Target": f"svc ({image} (alpine))", "Image": image,
        }

    text = _capture(output.fix_plan, build_plan([
        vuln("umami:latest", "1.37.0-r35"), vuln("postgres:15-alpine", "1.38.0-r12"),
    ]))
    assert "apk add --no-cache busybox=1.37.0-r35  (umami:latest)" in text
    assert "apk add --no-cache busybox=1.38.0-r12  (postgres:15-alpine)" in text


def test_fix_plan_names_every_service_and_line_of_a_rule():
    """Only the first one was named, and the total left out the rest (#391)."""
    from docksec.remediation import build_plan

    text = _capture(output.fix_plan, build_plan([
        {"VulnerabilityID": rule, "Severity": "LOW", "Line": line, "Target": target}
        for rule, line, target in (
            ("compose-no-non-root-user", None, "docker-compose.yml:web:3"),
            ("compose-no-non-root-user", None, "docker-compose.yml:db:6"),
            ("DL3059", 20, "Dockerfile"),
            ("DL3059", 22, "Dockerfile"),
            ("DL3009", 9, "Dockerfile"),
            ("DS026", None, "Dockerfile"),
        )
    ]))
    assert "on the service (web, db)" in text
    assert "into one layer (lines 20, 22)" in text
    assert "after installing packages (line 9)" in text
    assert "the application is ready\n" in text
    assert "resolves all 6 finding(s)" in text


def test_fix_plan_names_no_image_for_a_single_image_scan():
    from docksec.remediation import build_plan

    finding = {
        "VulnerabilityID": "CVE-0000-0001", "PkgName": "busybox",
        "InstalledVersion": "1.37.0-r31", "FixedVersion": "1.37.0-r35",
        "Severity": "HIGH", "Target": "alpine:3.21 (alpine 3.21.3)",
    }
    text = _capture(output.fix_plan, build_plan([finding]))
    command_line = next(line for line in text.splitlines() if "apk add" in line)
    assert command_line.strip() == "> apk add --no-cache busybox=1.37.0-r35"


def test_fix_plan_names_service_and_file_of_dockerfile_edits_in_compose_runs():
    """Two Dockerfiles hitting the same rule were one unattributed line (#763)."""
    from docksec.remediation import build_plan

    text = _capture(output.fix_plan, build_plan([
        {
            "VulnerabilityID": "DS002", "Severity": "HIGH", "Line": 12,
            "Target": target, "PkgName": "dockerfile",
        }
        for target in ("web (web/Dockerfile)", "api (api/Dockerfile)")
    ], dockerfile_path="docker-compose.yml"))
    assert "docker-compose.yml" not in text
    assert "(web, web/Dockerfile, line 12)" in text
    assert "(api, api/Dockerfile, line 12)" in text
    assert text.count("Add a non-root USER before CMD/ENTRYPOINT") == 2
    assert "resolves all 2 finding(s)" in text


def test_fix_plan_keeps_single_dockerfile_edits_to_line_numbers():
    from docksec.remediation import build_plan

    text = _capture(output.fix_plan, build_plan([
        {
            "VulnerabilityID": "DS002", "Severity": "HIGH", "Line": 7,
            "Target": "Dockerfile", "PkgName": "dockerfile",
        }
    ], dockerfile_path="Dockerfile"))
    assert "[HIGH] Add a non-root USER before CMD/ENTRYPOINT (line 7)" in text
    assert "Dockerfile, line" not in text
