# tests/test_report_generator.py
"""Unit tests for ReportGenerator covering JSON, CSV, PDF, and HTML report generation."""

import csv
import json
import os
import re
import zlib

import pytest

from docksec.report_generator import ReportGenerator


def make_results(vulnerabilities, scan_info=None):
    """Helper to construct a minimal results dict for ReportGenerator methods."""
    if scan_info is None:
        scan_info = {
            "image": "python:3.9-slim",
            "scan_date": "2024-01-01T00:00:00",
            "scanner": "trivy",
        }
    return {
        "json_data": vulnerabilities,
        "dockerfile_path": "Dockerfile",
        "timestamp": "2024-01-01T00:00:00",
        "scan_mode": "full",
        "dockerfile_scan": {"skipped": True, "success": True, "output": ""},
    }


# ---------- JSON REPORT TESTS ----------


def test_json_report_file_is_created(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_json_report(results)
    assert os.path.exists(output_path)
    # Verify it's in the correct directory
    assert os.path.dirname(output_path) == str(tmp_path)


def test_json_report_has_required_keys(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_json_report(results)
    with open(output_path) as f:
        data = json.load(f)
    for key in ["scan_info", "vulnerabilities", "severity_counts"]:
        assert key in data


def test_json_severity_counts_are_correct(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_json_report(results)
    with open(output_path) as f:
        data = json.load(f)
    counts = data["severity_counts"]
    assert counts.get("CRITICAL", 0) == 1
    for sev in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        assert counts.get(sev, 0) == 0


def test_json_empty_vulnerabilities_no_crash(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([], sample_scan_info)
    output_path = rg.generate_json_report(results)
    assert os.path.exists(output_path)
    with open(output_path) as f:
        data = json.load(f)
    assert data["vulnerabilities"] == []


# ---------- CSV REPORT TESTS ----------


def test_csv_report_file_is_created(tmp_path, sample_vulnerabilities, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_csv_report(results)
    assert os.path.exists(output_path)


def test_csv_header_row_is_correct(tmp_path, sample_vulnerabilities, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_csv_report(results)
    with open(output_path, newline="") as csvfile:
        reader = csv.reader(csvfile)
        header = next(reader)
    expected = [
        "ID",
        "Severity",
        "Package",
        "Version",
        "Title",
        "CVSS",
        "Status",
        "Target",
        "URL",
        "KEV",
        "KEV Due Date",
    ]
    assert header == expected


def test_csv_vulnerability_data_maps_correctly(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_csv_report(results)
    with open(output_path, newline="") as csvfile:
        reader = csv.DictReader(csvfile)
        rows = list(reader)
    assert len(rows) == 1
    row = rows[0]
    assert row["ID"] == "CVE-2023-1234"
    assert row["Severity"] == "CRITICAL"
    assert row["Package"] == "openssl"


def test_csv_empty_input_header_only(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([], sample_scan_info)
    output_path = rg.generate_csv_report(results)
    assert os.path.exists(output_path)
    with open(output_path, newline="") as csvfile:
        reader = csv.reader(csvfile)
        rows = list(reader)
    assert len(rows) == 1
    expected = [
        "ID",
        "Severity",
        "Package",
        "Version",
        "Title",
        "CVSS",
        "Status",
        "Target",
        "URL",
        "KEV",
        "KEV Due Date",
    ]
    assert rows[0] == expected


# ---------- PDF REPORT TESTS ----------


def test_pdf_report_file_is_created(tmp_path, sample_vulnerabilities, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_pdf_report(results)
    assert os.path.exists(output_path)


def test_pdf_file_is_non_empty(tmp_path, sample_vulnerabilities, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_pdf_report(results)
    assert os.path.getsize(output_path) > 0


def test_pdf_no_exception_on_valid_input(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    rg.generate_pdf_report(results)


def test_pdf_handles_non_latin1_characters(tmp_path, sample_scan_info):
    """Core fpdf fonts only encode latin-1; report text must be sanitized so
    bullets, smart quotes, em dashes, and emoji never raise UnicodeEncodeError."""
    tricky = [
        {
            "VulnerabilityID": "CVE-2024-9999",
            "Severity": "CRITICAL",
            "PkgName": "openssl",
            "InstalledVersion": "1.0.0",
            "Title": "Heap overflow — smart quotes ‘x’ bullet • emoji \U0001f525",
            "CVSS": 9.8,
            "Status": "affected",
            "Target": "image",
            "PrimaryURL": "",
        }
    ]
    results = make_results(tricky, sample_scan_info)
    results["dockerfile_scan"] = {
        "skipped": False,
        "success": False,
        "output": "Dockerfile line with unicode ✓ and accent é",
    }
    results["config_analysis"] = {
        "high_risk": ["Running as root • privileged"],
        "medium_risk": [],
        "low_risk": [],
    }
    results["ai_findings"] = {
        "vulnerabilities": ["Hardcoded key — leaked"],
        "best_practices": [],
        "security_risks": [],
        "exposed_credentials": [],
        "remediation": ["Use secrets…"],
    }
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    rg.set_analysis_score(75.0)
    output_path = rg.generate_pdf_report(results)
    assert output_path, "PDF generation returned empty path (it likely raised)"
    assert os.path.getsize(output_path) > 0


# ---------- HTML REPORT TESTS ----------


def test_html_report_file_is_created(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_html_report(results)
    assert os.path.exists(output_path)


def test_html_no_unfilled_placeholders(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_html_report(results)
    with open(output_path) as f:
        content = f.read()
    assert "{{" not in content
    assert "}}" not in content


def test_html_shows_an_unrated_box_only_when_needed(tmp_path):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    for severity, shown in (("UNKNOWN", True), ("LOW", False)):
        path = rg.generate_html_report(make_results([{"Severity": severity}]))
        with open(path, encoding="utf-8") as f:
            assert ('severity-label">Unrated' in f.read()) is shown


def test_reports_mention_unlisted_unrated_findings(tmp_path, monkeypatch):
    from fpdf import FPDF

    class PlainPDF(FPDF):
        def __init__(self):
            super().__init__()
            self.set_compression(False)

    monkeypatch.setattr("docksec.report_generator.FPDF", PlainPDF)
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    gap = {"code": "NO_SEVERITY_RATING", "message": "29 unrated findings"}
    results = {**make_results([]), "completeness": {"gaps": [gap]}}
    paths = rg.generate_all_reports(
        results, formats=["json", "pdf", "html", "markdown"]
    )
    for path in paths.values():
        with open(path, "rb") as f:
            content = f.read()
        assert gap["message"].encode() in content, path
        assert b"No vulnerabilities found" not in content, path


def test_html_special_characters_are_escaped(tmp_path):
    vuln = {
        "VulnerabilityID": "CVE-2023-9999",
        "Severity": "HIGH",
        "PkgName": "example",
        "InstalledVersion": "1.2.3",
        "Title": "<script>alert('xss')</script>",
        "CVSS": 5.0,
        "Status": "fixed",
        "Target": "python:3.9-slim",
        "PrimaryURL": "https://example.com",
    }
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([vuln])
    output_path = rg.generate_html_report(results)
    with open(output_path) as f:
        content = f.read()
    assert "<script>alert('xss')</script>" not in content.lower()

    match = re.search(
        r'<table class="vulnerability-table">.*?<tbody>(.*?)</tbody>',
        content,
        re.DOTALL,
    )
    assert match is not None
    tbody = match.group(1)
    assert "<script" not in tbody.lower()
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in tbody


def test_html_handles_string_epss_gracefully(tmp_path):
    vulns = [
        {
            "VulnerabilityID": "CVE-2026-0003",
            "Severity": "HIGH",
            "PkgName": "openssl",
            "InstalledVersion": "3.0.0",
            "Title": "String EPSS value",
            "CVSS": 7.5,
            "EPSS": "0.125",
            "EPSSPercentile": "0.873",
            "Status": "affected",
        }
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(make_results(vulns))
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<th>EPSS</th>" in content
    assert "N/A" in content
    assert "12.5%" not in content
    assert "0.125" not in content
    assert "Percentile:" not in content


def test_html_links_vulnerability_id_to_primary_url(tmp_path):
    vuln = {
        "VulnerabilityID": "compose-privileged",
        "Severity": "CRITICAL",
        "PkgName": "docker-compose",
        "InstalledVersion": "N/A",
        "Title": "Privileged Container",
        "CVSS": "N/A",
        "Status": "affected",
        "Target": "compose.yml:web:5",
        "PrimaryURL": "https://github.com/OWASP/DockSec/blob/main/docs/rules/compose-privileged.md",
    }
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(make_results([vuln]))
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert (
        '<a href="https://github.com/OWASP/DockSec/blob/main/docs/rules/compose-privileged.md"'
        in content
    )
    assert ">compose-privileged</a>" in content


def test_html_renders_full_ai_findings(tmp_path):
    # AI-only runs have no Trivy vulnerabilities; the AI findings must still
    # appear in full in the HTML (the terminal shows only a truncated preview).
    results = make_results([])
    results["scan_mode"] = "ai_only"
    vulns = [f"AI vuln {i}" for i in range(1, 11)]
    results["ai_findings"] = {
        "vulnerabilities": vulns,
        "best_practices": ["Pin the base image"],
        "security_risks": ["Runs as root"],
        "exposed_credentials": ["API_KEY=sk-prod-abc123"],
        "remediation": ["Rotate the leaked key"],
    }
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<h2>AI Dockerfile Analysis</h2>" in content
    assert "Vulnerabilities (10)" in content
    # Every finding is rendered, not just the terminal preview's first few.
    for vuln in vulns:
        assert vuln in content
    assert "Pin the base image" in content
    assert "API_KEY=sk-prod-abc123" in content
    assert "Rotate the leaked key" in content


def test_html_ai_findings_are_escaped(tmp_path):
    results = make_results([])
    results["scan_mode"] = "ai_only"
    results["ai_findings"] = {
        "vulnerabilities": ["<script>alert('xss')</script>"],
        "best_practices": [],
        "security_risks": [],
        "exposed_credentials": [],
        "remediation": [],
    }
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert "<script>alert" not in content
    assert "&lt;script&gt;" in content


def test_html_shows_score_rating_fixed_version_and_waivers(tmp_path):
    vulns = [
        {
            "VulnerabilityID": "CVE-2023-1234",
            "Severity": "CRITICAL",
            "PkgName": "openssl",
            "InstalledVersion": "1.0.0",
            "FixedVersion": "1.0.2",
            "Title": "Buffer overflow in openssl",
            "CVSS": 9.8,
            "Status": "fixed",
            "Target": "python:3.9-slim",
        },
        {
            "VulnerabilityID": "CVE-2023-9999",
            "Severity": "HIGH",
            "PkgName": "zlib",
            "InstalledVersion": "1.2.0",
            "Title": "zlib issue",
            "CVSS": 7.0,
            "Status": "affected",
            "Target": "python:3.9-slim",
        },
    ]
    results = make_results(vulns)
    results["suppressed_count"] = 3
    results["ignore_file"] = ".docksec-ignore.yml"
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    rg.set_analysis_score(55)
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert 'class="score-rating rating-fair">Fair<' in content
    assert "Fixed In" in content
    assert '<span class="fixed-version">1.0.2</span>' in content
    assert '<span class="no-fix">none yet</span>' in content
    assert "1 of 2 findings have a fixed version upstream" in content
    assert "3 triaged finding(s) suppressed via ignore file .docksec-ignore.yml" in content


def test_html_waiver_note_shown_when_all_findings_suppressed(tmp_path):
    results = make_results([])
    results["suppressed_count"] = 5
    results["ignore_file"] = ".docksec-ignore.yml"
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert "No vulnerabilities found" in content
    assert "5 triaged finding(s) suppressed" in content


def test_html_omits_ai_section_without_findings(tmp_path):
    results = make_results([])  # no ai_findings key
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert "<h2>AI Dockerfile Analysis</h2>" not in content


def test_html_renders_vulnerabilities_table_and_truncation(tmp_path):
    vulns = [
        {
            "VulnerabilityID": f"CVE-2024-{1000 + i}",
            "Severity": "CRITICAL" if i % 2 == 0 else "HIGH",
            "PkgName": f"package-{i}",
            "InstalledVersion": f"1.0.{i}",
            "Title": f"Vulnerability title for issue {i}",
            "CVSS": 8.5,
            "Status": "fixed" if i % 2 == 0 else "affected",
        }
        for i in range(60)
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(vulns)
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<h2>Detailed Vulnerabilities</h2>" in content
    assert "Total vulnerabilities:</strong> 60" in content
    assert "CVE-2024-1000" in content
    assert "CVE-2024-1058" in content
    assert "CVE-2024-1059" in content
    assert 'id="pagination-controls"' in content


def test_html_empty_vulnerabilities_renders_success_state(tmp_path):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([])
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "No vulnerabilities found" in content
    assert "<h2>Detailed Vulnerabilities</h2>" not in content


def test_html_renders_image_info_and_config_analysis(tmp_path):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([])
    results["image_info"] = {
        "size": 104857600,  # 100 MB
        "created": "2026-01-01T12:00:00Z",
        "architecture": "arm64",
        "os": "alpine",
    }
    results["config_analysis"] = {
        "high_risk": ["Root user configured"],
        "medium_risk": ["Missing HEALTHCHECK"],
        "low_risk": ["No label provided"],
    }
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<h2>Image Information</h2>" in content
    assert "100.0 MB" in content
    assert "arm64" in content
    assert "alpine" in content
    assert "<h2>Configuration Analysis</h2>" in content
    assert "Root user configured" in content
    assert "Missing HEALTHCHECK" in content
    assert "No label provided" in content


def test_html_renders_dockerfile_scan_results(tmp_path):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([])
    results["dockerfile_scan"] = {
        "skipped": False,
        "success": False,
        "output": "DL3006 Always tag the version of an image explicitly",
    }
    output_path = rg.generate_html_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<h2>Dockerfile Scan Results</h2>" in content
    assert "DL3006 Always tag the version of an image explicitly" in content


def test_html_renders_epss_score_and_percentile_tooltip(tmp_path):
    vulns = [
        {
            "VulnerabilityID": "CVE-2026-0001",
            "Severity": "HIGH",
            "PkgName": "openssl",
            "InstalledVersion": "3.0.0",
            "FixedVersion": "3.0.1",
            "Title": "Example vuln with EPSS",
            "CVSS": 7.5,
            "EPSS": 0.125,
            "EPSSPercentile": 0.873,
            "Status": "fixed",
        }
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(make_results(vulns))
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<th>EPSS</th>" in content
    assert "12.5%" in content
    assert 'title="Percentile: 87.3%"' in content


def test_html_renders_na_when_epss_missing(tmp_path):
    vulns = [
        {
            "VulnerabilityID": "CVE-2026-0002",
            "Severity": "MEDIUM",
            "PkgName": "curl",
            "InstalledVersion": "8.0.0",
            "Title": "Example vuln without EPSS",
            "Status": "affected",
        }
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(make_results(vulns))
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    assert "<th>EPSS</th>" in content
    assert "N/A" in content
    assert "Percentile:" not in content


def test_html_renders_all_rows_with_pagination_controls(tmp_path):
    vulns = [
        {
            "VulnerabilityID": f"CVE-2026-{i:04d}",
            "Severity": "HIGH",
            "PkgName": f"pkg-{i}",
            "InstalledVersion": "1.0.0",
            "Title": f"Finding {i}",
            "Status": "affected",
        }
        for i in range(60)
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_html_report(make_results(vulns))
    with open(output_path, encoding="utf-8") as f:
        content = f.read()

    # All 60 rows must be present in the HTML for client-side pagination to work
    assert "CVE-2026-0000" in content
    assert "CVE-2026-0059" in content
    assert 'id="pagination-controls"' in content
    assert 'id="page-size"' in content
    assert 'id="prev-page"' in content
    assert 'id="next-page"' in content


# ---------- MARKDOWN REPORT TESTS ----------


def test_markdown_report_file_is_created(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_markdown_report(results)
    assert os.path.exists(output_path)
    assert output_path.endswith(".md")
    # Verify it's in the correct directory
    assert os.path.dirname(output_path) == str(tmp_path)


def test_markdown_report_has_severity_counts(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_markdown_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert "## Severity Summary" in content
    assert "| CRITICAL | 1 |" in content
    # Zero-count severities are omitted.
    assert "| HIGH | 0 |" not in content


def test_markdown_report_table_includes_fixed_versions(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    vulns = [dict(sample_vulnerabilities[0], FixedVersion="1.1.0")]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(vulns, sample_scan_info)
    output_path = rg.generate_markdown_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert (
        "| ID | Severity | KEV | Package | Installed Version | Fixed Version | Title |"
        in content
    )
    assert "CVE-2023-1234" in content
    assert "openssl" in content
    assert "1.1.0" in content


def test_markdown_report_escapes_table_special_characters(
    tmp_path, sample_scan_info
):
    vulns = [
        {
            "VulnerabilityID": "CVE-2024-0001",
            "Severity": "HIGH",
            "PkgName": "libfoo",
            "InstalledVersion": "1.0",
            "FixedVersion": "1.1",
            "Title": "RCE in parser | remote execution",
        }
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(vulns, sample_scan_info)
    output_path = rg.generate_markdown_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    # The pipe in the title must be escaped so the table row stays intact.
    assert "RCE in parser \\| remote execution" in content


def test_markdown_report_empty_vulnerabilities(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([], sample_scan_info)
    output_path = rg.generate_markdown_report(results)
    with open(output_path, encoding="utf-8") as f:
        content = f.read()
    assert "No vulnerabilities found." in content


def _markdown_with_waivers(tmp_path, vulns, suppressed):
    results = make_results(vulns)
    if suppressed:
        results["suppressed_count"] = suppressed
        results["ignore_file"] = ".docksec-ignore.yml"
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    with open(rg.generate_markdown_report(results), encoding="utf-8") as f:
        return f.read()


def test_markdown_waiver_note_shown_when_findings_remain(
    tmp_path, sample_vulnerabilities
):
    content = _markdown_with_waivers(tmp_path, sample_vulnerabilities, 3)
    # Above the table, with the blank lines that Markdown needs around a quote.
    assert (
        f"**Total vulnerabilities:** {len(sample_vulnerabilities)}\n\n"
        "> **Waived:** 3 triaged finding(s) suppressed via ignore file "
        "`.docksec-ignore.yml`\n\n"
        "| ID | Severity |"
    ) in content


def test_markdown_waiver_note_shown_when_all_findings_suppressed(tmp_path):
    content = _markdown_with_waivers(tmp_path, [], 5)
    assert (
        "No vulnerabilities found.\n\n"
        "> **Waived:** 5 triaged finding(s) suppressed via ignore file "
        "`.docksec-ignore.yml`\n"
    ) in content


def test_markdown_has_no_waiver_note_without_waivers(tmp_path, sample_vulnerabilities):
    for vulns in (sample_vulnerabilities, []):
        assert "Waived" not in _markdown_with_waivers(tmp_path, vulns, 0)


# ---------- FORMAT SELECTION TESTS ----------


def test_generate_all_reports_default_writes_all_formats(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    paths = rg.generate_all_reports(results)
    assert set(paths) == {"json", "csv", "pdf", "html"}
    for path in paths.values():
        assert os.path.exists(path)


def test_generate_all_reports_writes_only_requested_formats(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    paths = rg.generate_all_reports(results, formats=["json", "html"])
    assert set(paths) == {"json", "html"}
    # The unrequested formats must not be written to disk.
    written = {p.rsplit(".", 1)[-1] for p in os.listdir(tmp_path)}
    assert "csv" not in written
    assert "pdf" not in written


def test_generate_all_reports_empty_formats_writes_nothing(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([], sample_scan_info)
    paths = rg.generate_all_reports(results, formats=[])
    assert paths == {}


def test_generate_all_reports_markdown_is_opt_in(tmp_path):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([])

    # The default bundle keeps the original four formats: markdown is opt-in.
    default_paths = rg.generate_all_reports(results)
    assert set(default_paths) == {"json", "csv", "pdf", "html"}

    # Markdown is written only when explicitly requested, alone or alongside
    # the other formats.
    md_paths = rg.generate_all_reports(results, formats=["markdown"])
    assert set(md_paths) == {"markdown"}
    combined = rg.generate_all_reports(results, formats=["json", "markdown"])
    assert set(combined) == {"json", "markdown"}


# ---------- SARIF REPORT TESTS ----------


def test_sarif_report_file_is_created(tmp_path, sample_vulnerabilities, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    assert os.path.exists(output_path)
    assert output_path.endswith(".sarif")


def test_sarif_report_has_valid_2_1_0_structure(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    with open(output_path) as f:
        doc = json.load(f)

    assert doc["version"] == "2.1.0"
    assert "$schema" in doc
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "DockSec"
    assert run["tool"]["driver"]["version"] == "1.2.3"


def test_sarif_report_maps_one_result_per_vulnerability(
    tmp_path, sample_vulnerabilities, sample_scan_info
):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(sample_vulnerabilities, sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    with open(output_path) as f:
        doc = json.load(f)

    run = doc["runs"][0]
    assert len(run["results"]) == len(sample_vulnerabilities)
    result = run["results"][0]
    assert result["ruleId"] == sample_vulnerabilities[0]["VulnerabilityID"]
    assert result["level"] == "error"  # CRITICAL -> error
    assert sample_vulnerabilities[0]["PkgName"] in result["message"]["text"]
    assert (
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "Dockerfile"
    )


def test_sarif_report_dedupes_rules_by_vulnerability_id(tmp_path, sample_scan_info):
    vulns = [
        {
            "VulnerabilityID": "CVE-2023-0001",
            "Severity": "HIGH",
            "PkgName": "openssl",
            "InstalledVersion": "1.0.0",
            "Title": "Issue A",
            "Target": "img (pkg)",
        },
        {
            "VulnerabilityID": "CVE-2023-0001",
            "Severity": "HIGH",
            "PkgName": "openssl",
            "InstalledVersion": "1.0.1",
            "Title": "Issue A",
            "Target": "img (pkg)",
        },
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results(vulns, sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    with open(output_path) as f:
        doc = json.load(f)

    run = doc["runs"][0]
    # Same VulnerabilityID -> one rule, but each finding still gets its own result.
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2


def test_sarif_report_uses_final_stage_severity_for_eol_rule(tmp_path):
    vulns = [
        {"VulnerabilityID": "DOCKSEC-EOL-BASE", "Severity": "LOW", "Line": 1},
        {"VulnerabilityID": "DL3008", "Severity": "LOW", "Line": 2},
        {"VulnerabilityID": "DOCKSEC-EOL-BASE", "Severity": "HIGH", "Line": 3},
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_sarif_report(make_results(vulns))
    with open(output_path) as f:
        run = json.load(f)["runs"][0]

    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["DOCKSEC-EOL-BASE", "DL3008"]
    assert rules[0]["defaultConfiguration"]["level"] == "error"
    assert rules[0]["properties"]["security-severity"] == "7.0"
    assert [result["level"] for result in run["results"]] == ["note", "note", "error"]


@pytest.mark.parametrize("higher_first", [False, True])
def test_sarif_report_uses_highest_numeric_cvss_for_duplicate_cve(tmp_path, higher_first):
    vulns = [
        {"VulnerabilityID": "CVE-2023-0001", "Severity": "MEDIUM", "CVSS": 4.2},
        {"VulnerabilityID": "CVE-2023-0001", "Severity": "CRITICAL", "CVSS": "10.0"},
    ]
    expected_levels = ["warning", "error"]
    if higher_first:
        vulns.reverse()
        expected_levels.reverse()

    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_sarif_report(make_results(vulns))
    with open(output_path) as f:
        run = json.load(f)["runs"][0]

    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["properties"]["security-severity"] == "10.0"
    assert [result["level"] for result in run["results"]] == expected_levels


@pytest.mark.parametrize("severity, score", [("HIGH", "7.0"), ("UNKNOWN", None)])
def test_sarif_report_merges_kev_from_later_duplicate(tmp_path, severity, score):
    vulns = [
        {"VulnerabilityID": "CVE-2023-0001", "Severity": severity, "KEV": False},
        {"VulnerabilityID": "CVE-2023-0001", "Severity": "UNKNOWN", "KEV": True},
    ]
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    output_path = rg.generate_sarif_report(make_results(vulns))
    with open(output_path) as f:
        run = json.load(f)["runs"][0]

    (rule,) = run["tool"]["driver"]["rules"]
    tags = ["kev", "known-exploited"]
    assert rule["properties"]["tags"] == tags
    assert rule["properties"].get("security-severity") == score
    first_result, second_result = run["results"]
    assert first_result["properties"] == {"kev": False}
    assert second_result["properties"]["kev"] is True
    assert second_result["properties"]["tags"] == tags


def test_sarif_report_empty_vulnerabilities_no_crash(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))
    results = make_results([], sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    with open(output_path) as f:
        doc = json.load(f)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_severity_level_mapping():
    assert ReportGenerator._sarif_level("CRITICAL") == "error"
    assert ReportGenerator._sarif_level("HIGH") == "error"
    assert ReportGenerator._sarif_level("MEDIUM") == "warning"
    assert ReportGenerator._sarif_level("LOW") == "note"
    assert ReportGenerator._sarif_level("UNKNOWN") == "note"
    assert ReportGenerator._sarif_level(None) == "note"
    assert ReportGenerator._sarif_level("not-a-real-severity") == "note"


def test_sarif_region_parses_compose_target_line_number():
    assert ReportGenerator._sarif_region("docker-compose.yml:web:12") == {"startLine": 12}
    assert ReportGenerator._sarif_region("deploy/docker-compose.yml:web:8") == {"startLine": 8}


def test_sarif_region_none_for_non_numeric_target():
    # Trivy image-vulnerability targets carry a package path, not a line number.
    assert ReportGenerator._sarif_region("python:3.9-slim (debian 11)") is None
    assert ReportGenerator._sarif_region(None) is None
    assert ReportGenerator._sarif_region("") is None


@pytest.mark.parametrize(
    "target",
    [
        "postgres:16",
        "ubuntu:2204",
        "localhost:5000/app:16",
        "registry.example.com:5000/org/app:2024",
        "repo:1@sha256:1234",
        "http://example.com:8080",
        "docker-compose.yml:web:0",
        "docker-compose.yml::12",
        ":web:12",
    ],
)
def test_sarif_region_ignores_image_tags_and_invalid_targets(target):
    assert ReportGenerator._sarif_region(target) is None


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "Dockerfile",
        "my service (Dockerfile)",
        "web (   )",
    ],
)
def test_extract_service_target_path_rejects_non_service_targets(target):
    assert ReportGenerator._extract_service_target_path(target) is None


@pytest.mark.parametrize(
    ("path_str", "base_dir"),
    [
        ("", None),
        ("   ", None),
        ("file:///etc/passwd", None),
        ("/repo/services/web/Dockerfile", None),
        (r"C:\repo\services\web\Dockerfile", "/repo"),
        ("C:Dockerfile", None),
        ("postgres:16", None),
        ("localhost:5000/app:16", None),
        ("../outside/Dockerfile", None),
        (".", None),
    ],
)
def test_normalize_sarif_uri_rejects_unsafe_paths(path_str, base_dir):
    assert ReportGenerator._normalize_sarif_uri(path_str, base_dir=base_dir) is None


def test_normalize_sarif_uri_handles_relpath_value_error(monkeypatch):
    def _raise_value_error(_path, _start):
        raise ValueError("paths are on different drives")

    monkeypatch.setattr(os.path, "relpath", _raise_value_error)
    assert (
        ReportGenerator._normalize_sarif_uri(
            "/repo/services/web/Dockerfile", base_dir="/repo"
        )
        is None
    )


def test_sarif_compose_context_handles_image_only_and_escaping_paths():
    assert ReportGenerator._sarif_compose_context(
        {"dockerfile_path": "N/A - Image-only scan"}
    ) == (None, "")
    assert ReportGenerator._sarif_compose_context({}) == (None, "")
    _, prefix = ReportGenerator._sarif_compose_context(
        {"dockerfile_path": "../outside/docker-compose.yml"}
    )
    assert prefix == ""
    _, root_prefix = ReportGenerator._sarif_compose_context(
        {"dockerfile_path": "docker-compose.yml"}
    )
    assert root_prefix == ""
    _, subdir_prefix = ReportGenerator._sarif_compose_context(
        {"dockerfile_path": "deploy/docker-compose.yml"}
    )
    assert subdir_prefix == "deploy"


@pytest.mark.parametrize("line", [True, False, 0, -5])
def test_sarif_region_rejects_booleans_and_non_positive_lines(line):
    assert ReportGenerator._sarif_region("Dockerfile", line) is None


def test_sarif_report_provenance_numeric_tag_and_bool_line(tmp_path):
    vulns = [
        {
            "VulnerabilityID": "image-unsigned",
            "Target": "postgres:16",
            "PkgName": "postgres",
            "InstalledVersion": "16",
            "Severity": "MEDIUM",
            "Title": "Image is not signed",
            "Line": None,
        },
        {
            "VulnerabilityID": "image-unsigned",
            "Target": "ubuntu:2204",
            "PkgName": "ubuntu",
            "InstalledVersion": "2204",
            "Severity": "MEDIUM",
            "Title": "Image is not signed",
            "Line": None,
        },
        {
            "VulnerabilityID": "DL3008",
            "Target": "Dockerfile",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "MEDIUM",
            "Title": "Pin versions in apt get install",
            "Line": True,
        },
    ]
    rg = ReportGenerator(image_name="postgres:16", results_dir=str(tmp_path))
    output_path = rg.generate_sarif_report(make_results(vulns), tool_version="1.2.3")
    with open(output_path) as f:
        results = json.load(f)["runs"][0]["results"]

    for result in results:
        phys = result["locations"][0]["physicalLocation"]
        assert "region" not in phys


def test_sarif_report_compose_service_dockerfile_locations(tmp_path):
    compose_dir = tmp_path / "workspace"
    compose_dir.mkdir()
    compose_file = compose_dir / "docker-compose.yml"
    abs_service_df = compose_dir / "services" / "api" / "Dockerfile"
    outside_df = tmp_path / "outside" / "Dockerfile"

    vulns = [
        {
            "VulnerabilityID": "compose-privileged",
            "Target": "docker-compose.yml:web:8",
            "PkgName": "docker-compose",
            "InstalledVersion": "N/A",
            "Severity": "CRITICAL",
            "Title": "Privileged Container",
        },
        {
            "VulnerabilityID": "DL3008",
            "Target": "web (./services/web/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "MEDIUM",
            "Title": "Pin versions in apt get install",
            "Line": 12,
        },
        {
            "VulnerabilityID": "DL3009",
            "Target": r"worker (services\worker\Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "LOW",
            "Title": "Delete apt-get lists",
            "Line": 4,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": f"api ({abs_service_df})",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 9,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": "escape (../outside/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 7,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": f"outside ({outside_df})",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 11,
        },
        {
            "VulnerabilityID": "CVE-2025-0001",
            "Target": "db (postgres:16)",
            "PkgName": "openssl",
            "InstalledVersion": "3.0.0",
            "Severity": "HIGH",
            "Title": "OpenSSL issue",
        },
    ]

    rg = ReportGenerator(image_name="Multiple Services", results_dir=str(tmp_path))
    scan_results = make_results(vulns)
    scan_results["dockerfile_path"] = str(compose_file)
    scan_results["scan_mode"] = "compose"
    output_path = rg.generate_sarif_report(scan_results, tool_version="1.2.3")
    with open(output_path) as f:
        locations = [
            r["locations"][0]["physicalLocation"]
            for r in json.load(f)["runs"][0]["results"]
        ]

    assert locations == [
        {"artifactLocation": {"uri": "docker-compose.yml"}, "region": {"startLine": 8}},
        {"artifactLocation": {"uri": "services/web/Dockerfile"}, "region": {"startLine": 12}},
        {"artifactLocation": {"uri": "services/worker/Dockerfile"}, "region": {"startLine": 4}},
        {"artifactLocation": {"uri": "services/api/Dockerfile"}, "region": {"startLine": 9}},
        {"artifactLocation": {"uri": "docker-compose.yml"}},
        {"artifactLocation": {"uri": "docker-compose.yml"}},
        {"artifactLocation": {"uri": "docker-compose.yml"}},
    ]


def test_sarif_report_compose_subdirectory_prefixes_service_uris(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    deploy = workspace / "deploy"
    web_df = deploy / "services" / "web" / "Dockerfile"
    outside_df = tmp_path / "outside" / "Dockerfile"
    deploy.mkdir(parents=True)
    monkeypatch.chdir(workspace)

    vulns = [
        {
            "VulnerabilityID": "compose-privileged",
            "Target": "deploy/docker-compose.yml:web:8",
            "PkgName": "docker-compose",
            "InstalledVersion": "N/A",
            "Severity": "CRITICAL",
            "Title": "Privileged Container",
        },
        {
            "VulnerabilityID": "DL3008",
            "Target": f"web ({web_df})",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "MEDIUM",
            "Title": "Pin versions in apt get install",
            "Line": 12,
        },
        {
            "VulnerabilityID": "DL3009",
            "Target": "web (./services/web/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "LOW",
            "Title": "Delete apt-get lists",
            "Line": 10,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": "api (deploy/services/api/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 5,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": "shared (../shared/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 3,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": f"outside ({outside_df})",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 7,
        },
        {
            "VulnerabilityID": "DS002",
            "Target": "escape (../../outside/Dockerfile)",
            "PkgName": "dockerfile",
            "InstalledVersion": "N/A",
            "Severity": "HIGH",
            "Title": "Image runs as root",
            "Line": 9,
        },
    ]

    rg = ReportGenerator(image_name="Multiple Services", results_dir=str(tmp_path))
    scan_results = make_results(vulns)
    scan_results["dockerfile_path"] = "deploy/docker-compose.yml"
    scan_results["scan_mode"] = "compose"
    output_path = rg.generate_sarif_report(scan_results, tool_version="1.2.3")
    with open(output_path) as f:
        locations = [
            r["locations"][0]["physicalLocation"]
            for r in json.load(f)["runs"][0]["results"]
        ]

    assert locations == [
        {"artifactLocation": {"uri": "deploy/docker-compose.yml"}, "region": {"startLine": 8}},
        {"artifactLocation": {"uri": "deploy/services/web/Dockerfile"}, "region": {"startLine": 12}},
        {"artifactLocation": {"uri": "deploy/services/web/Dockerfile"}, "region": {"startLine": 10}},
        {"artifactLocation": {"uri": "deploy/services/api/Dockerfile"}, "region": {"startLine": 5}},
        {"artifactLocation": {"uri": "shared/Dockerfile"}, "region": {"startLine": 3}},
        {"artifactLocation": {"uri": "deploy/docker-compose.yml"}},
        {"artifactLocation": {"uri": "deploy/docker-compose.yml"}},
    ]


def test_sarif_location_does_not_rewrite_non_dockerfile_service_targets():
    # Non-dockerfile findings with a Line and "service (image:tag)" Target must
    # stay anchored to the default artifact URI and keep their region.
    vuln = {
        "VulnerabilityID": "image-unsigned",
        "Target": "db (postgres:16)",
        "PkgName": "postgres",
        "Severity": "MEDIUM",
        "Line": 12,
    }
    uri, region = ReportGenerator._sarif_location(vuln, "docker-compose.yml")
    assert uri == "docker-compose.yml"
    assert region == {"startLine": 12}

    # Even with PkgName == "dockerfile", an image reference with a colon must
    # not be emitted as a SARIF artifact URI.
    bad_df_vuln = {
        "VulnerabilityID": "DL3008",
        "Target": "web (postgres:16)",
        "PkgName": "dockerfile",
        "Severity": "MEDIUM",
        "Line": 12,
    }
    uri, region = ReportGenerator._sarif_location(bad_df_vuln, "docker-compose.yml")
    assert uri == "docker-compose.yml"
    assert region is None


def test_sarif_artifact_uri_uses_dockerfile_basename(tmp_path, sample_scan_info):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    results = {"dockerfile_path": "/some/deep/path/Dockerfile"}
    assert rg._sarif_artifact_uri(results) == "Dockerfile"


@pytest.mark.parametrize("absolute", [True, False])
@pytest.mark.parametrize(
    "path, expected",
    [
        ("Dockerfile", "Dockerfile"),
        ("services/api/Dockerfile", "services/api/Dockerfile"),
        ("./deploy/docker-compose.yml", "deploy/docker-compose.yml"),
        ("../other/Dockerfile", "Dockerfile"),
    ],
)
def test_sarif_results_point_at_the_file_in_its_subfolder(
    tmp_path, monkeypatch, path, expected, absolute
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    results = make_results([{
        "VulnerabilityID": "DS002",
        "Target": path,
        "PkgName": "dockerfile",
        "Severity": "HIGH",
        "Title": "Image runs as root",
        "Line": 3,
    }])
    # The scanner stores the resolved path, a Compose scan the one it was given.
    results["dockerfile_path"] = os.path.abspath(path) if absolute else path
    rg = ReportGenerator(image_name="docksec_report", results_dir=str(tmp_path))
    with open(rg.generate_sarif_report(results)) as f:
        (result,) = json.load(f)["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": expected},
        "region": {"startLine": 3},
    }


def test_sarif_artifact_uri_falls_back_to_image_name_for_image_only_scans(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    results = {"dockerfile_path": "N/A - Image-only scan"}
    assert rg._sarif_artifact_uri(results) == "myapp:latest"


def test_sarif_rule_includes_help_uri_when_primary_url_present():
    vuln = {
        "VulnerabilityID": "CVE-2023-0001",
        "Severity": "HIGH",
        "Title": "Issue",
        "PrimaryURL": "https://nvd.nist.gov/vuln/CVE-2023-0001",
    }
    rule = ReportGenerator._sarif_rule("CVE-2023-0001", vuln)
    assert rule["helpUri"] == "https://nvd.nist.gov/vuln/CVE-2023-0001"


def test_sarif_rule_omits_help_uri_when_no_primary_url():
    vuln = {"VulnerabilityID": "compose-x", "Severity": "LOW", "Title": "Issue"}
    rule = ReportGenerator._sarif_rule("compose-x", vuln)
    assert "helpUri" not in rule


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("CRITICAL", "9.0"),
        ("HIGH", "7.0"),
        ("MEDIUM", "5.0"),
        ("LOW", "3.0"),
    ],
)
def test_sarif_rule_falls_back_when_cvss_is_na(severity, expected):
    vuln = {
        "VulnerabilityID": "compose-docker-socket-mount",
        "Severity": severity,
        "Title": "Docker socket mounted into container",
        "CVSS": "N/A",
    }
    rule = ReportGenerator._sarif_rule(vuln["VulnerabilityID"], vuln)
    assert rule["properties"]["security-severity"] == expected


def test_sarif_rule_omits_security_severity_for_unknown_with_na_cvss():
    vuln = {
        "VulnerabilityID": "compose-unknown",
        "Severity": "UNKNOWN",
        "Title": "Unknown severity finding",
        "CVSS": "N/A",
    }
    rule = ReportGenerator._sarif_rule(vuln["VulnerabilityID"], vuln)
    assert "security-severity" not in rule["properties"]


@pytest.mark.parametrize(
    ("cvss", "expected"),
    [
        ("9.8", "9.8"),
        (7.5, "7.5"),
        (" 5.3 ", "5.3"),
        (0.0, "0.0"),
        ("0.0", "0.0"),
        ("10.0", "10.0"),
        ("N/A", "7.0"),
        ("none", "7.0"),
        ("", "7.0"),
        (None, "7.0"),
        (True, "7.0"),
        (False, "7.0"),
        ("nan", "7.0"),
        ("inf", "7.0"),
        ("-inf", "7.0"),
        ("-0.1", "7.0"),
        ("10.1", "7.0"),
    ],
)
def test_sarif_security_severity_validates_numeric_range(cvss, expected):
    vuln = {"Severity": "HIGH", "CVSS": cvss}
    assert ReportGenerator._sarif_security_severity(vuln) == expected


def test_sarif_report_compose_rules_emit_numeric_security_severity(tmp_path, sample_scan_info):
    compose_findings = [
        {
            "VulnerabilityID": "compose-docker-socket-mount",
            "Target": "docker-compose.yml:web:5",
            "PkgName": "docker-compose",
            "InstalledVersion": "N/A",
            "FixedVersion": None,
            "Severity": "CRITICAL",
            "Title": "Docker socket mounted into container",
            "Description": "Mounting the Docker socket grants host root access.",
            "Status": "affected",
            "CVSS": "N/A",
            "PrimaryURL": "https://github.com/OWASP/DockSec/blob/main/docs/rules/compose-docker-socket-mount.md",
        },
        {
            "VulnerabilityID": "compose-no-read-only-rootfs",
            "Target": "docker-compose.yml:web:3",
            "PkgName": "docker-compose",
            "InstalledVersion": "N/A",
            "FixedVersion": None,
            "Severity": "MEDIUM",
            "Title": "Container root filesystem is writable",
            "Description": "Set read_only: true.",
            "Status": "affected",
            "CVSS": "N/A",
            "PrimaryURL": "https://github.com/OWASP/DockSec/blob/main/docs/rules/compose-no-read-only-rootfs.md",
        },
    ]
    rg = ReportGenerator(image_name="compose-stack", results_dir=str(tmp_path))
    results = make_results(compose_findings, sample_scan_info)
    output_path = rg.generate_sarif_report(results, tool_version="1.2.3")
    with open(output_path) as f:
        doc = json.load(f)
    rules_by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert rules_by_id["compose-docker-socket-mount"]["properties"]["security-severity"] == "9.0"
    assert rules_by_id["compose-no-read-only-rootfs"]["properties"]["security-severity"] == "5.0"


# ---------- CYCLONEDX SBOM TESTS ----------


def test_cyclonedx_report_writes_file_and_stamps_docksec(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    trivy_bom = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"tools": {"components": []}},
        "components": [{"type": "library", "name": "openssl", "version": "1.1.1"}],
    })
    path = rg.generate_cyclonedx_report(trivy_bom, tool_version="9.9.9")
    assert os.path.exists(path)
    assert path.endswith(".cdx.json")
    with open(path, encoding="utf-8") as f:
        written = json.load(f)
    assert written["bomFormat"] == "CycloneDX"
    # DockSec stamped into the 1.5-style tools.components list.
    names = [c.get("name") for c in written["metadata"]["tools"]["components"]]
    assert "DockSec" in names


def test_cyclonedx_report_handles_1_4_tools_list(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    trivy_bom = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "metadata": {"tools": [{"vendor": "aquasecurity", "name": "trivy", "version": "0.68"}]},
        "components": [],
    })
    path = rg.generate_cyclonedx_report(trivy_bom, tool_version="1.0")
    with open(path, encoding="utf-8") as f:
        written = json.load(f)
    vendors = [t.get("name") for t in written["metadata"]["tools"]]
    assert "trivy" in vendors and "DockSec" in vendors


def test_cyclonedx_report_rejects_invalid_json(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    assert rg.generate_cyclonedx_report("not json {", tool_version="1.0") == ""


# ---------- SPDX SBOM TESTS ----------


def test_spdx_report_writes_file_and_credits_docksec(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    trivy_sbom = {
        "spdxVersion": "SPDX-2.3",
        "creationInfo": {
            "creators": ["Organization: aquasecurity", "Tool: trivy-0.77.0"],
            "created": "2026-01-01T00:00:00Z",
        },
        "packages": [{"name": "openssl", "versionInfo": "1.1.1"}],
    }
    path = rg.generate_spdx_report(json.dumps(trivy_sbom), "9.9.9")
    assert path.endswith(".spdx.json")
    with open(path, encoding="utf-8") as f:
        written = json.load(f)
    # DockSec is the only addition; the rest of Trivy's document is untouched.
    trivy_sbom["creationInfo"]["creators"].append("Tool: DockSec-9.9.9")
    assert written == trivy_sbom


def test_spdx_report_rejects_invalid_json(tmp_path):
    rg = ReportGenerator(image_name="myapp:latest", results_dir=str(tmp_path))
    assert rg.generate_spdx_report("not json {", tool_version="1.0") == ""
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("report", ["html", "markdown", "pdf"])
def test_short_reports_list_the_most_urgent_findings_first(tmp_path, report):
    # Trivy orders by package name, so the worst findings can come last.
    vulns = [
        {"VulnerabilityID": f"CVE-2024-{1000 + i}", "Severity": "HIGH", "PkgName": "apt"}
        for i in range(60)
    ]
    vulns.append({"VulnerabilityID": "CVE-2024-2000", "Severity": "CRITICAL", "PkgName": "zlib"})
    vulns.append(
        {"VulnerabilityID": "CVE-2024-3000", "Severity": "LOW", "PkgName": "zstd", "KEV": True}
    )
    scan_order = list(vulns)
    rg = ReportGenerator(image_name="test-image", results_dir=str(tmp_path))

    with open(getattr(rg, f"generate_{report}_report")(make_results(vulns)), "rb") as f:
        content = f.read()
    if report == "pdf":
        streams = re.findall(rb"stream\n(.*?)\nendstream", content, re.DOTALL)
        content = b"".join(zlib.decompress(s) for s in streams if s[:1] == b"x")

    found = re.findall(rb"CVE-2024-\d+", content)
    assert found[:3] == [b"CVE-2024-3000", b"CVE-2024-2000", b"CVE-2024-1000"]
    # JSON, CSV and SARIF list everything and keep the scan order.
    assert vulns == scan_order
