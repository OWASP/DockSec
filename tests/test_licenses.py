import json
from unittest.mock import MagicMock, patch

import pytest

from docksec.cli import _findings_at_or_above, build_parser
from docksec.docker_scanner import DockerSecurityScanner
from docksec.project_config import DocksecFileConfig
from docksec.report_generator import ReportGenerator

FIXTURE = {
    "Results": [
        {
            "Target": "fixture (debian 12)",
            "Licenses": [
                {
                    "Name": "AGPL-3.0-only",
                    "PkgName": "agpl-pkg",
                    "Category": "restricted",
                },
                {
                    "Name": "GPL-3.0-only",
                    "PkgName": "gpl-pkg",
                    "Category": "restricted",
                },
                {"Name": "MIT", "PkgName": "mit-pkg", "Category": "permissive"},
            ],
        }
    ]
}


def make_scanner():
    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
    scanner.image_name = "fixture:latest"
    scanner.offline = False
    scanner.licenses_enabled = True
    scanner.license_deny = ("AGPL-3.0-only",)
    scanner.license_warn = ("GPL-3.0-only",)
    scanner.last_licenses = []
    scanner.last_license_findings = []
    return scanner


def test_config_policy_enables_and_rejects_overlap():
    config = DocksecFileConfig(
        licenses={"deny": ["AGPL-3.0-only"], "warn": ["GPL-3.0-only"]}
    )
    assert config.licenses.is_enabled
    assert not DocksecFileConfig(
        licenses={"enabled": False, "deny": ["AGPL-3.0-only"]}
    ).licenses.is_enabled
    with pytest.raises(ValueError):
        DocksecFileConfig(licenses={"deny": ["MIT"], "warn": ["MIT"]})


def test_exact_spdx_matching_case_and_suffix():
    scanner = make_scanner()
    assert scanner._license_policy("AGPL-3.0-only") == "deny"
    assert scanner._license_policy("agpl-3.0-only") == "allow"
    assert scanner._license_policy("AGPL-3.0-or-later") == "allow"
    assert scanner._license_policy("AGPL-3.0") == "allow"


def test_fixture_denied_finding_gates_and_warned_is_summary_only():
    scanner = make_scanner()
    entries = scanner._extract_licenses(FIXTURE)
    summary = scanner._summarize_licenses(entries)
    findings = scanner._license_findings(entries)
    assert [(x["Name"], x["Policy"]) for x in summary] == [
        ("AGPL-3.0-only", "deny"),
        ("GPL-3.0-only", "warn"),
        ("MIT", "allow"),
    ]
    assert len(findings) == 1
    assert findings[0]["VulnerabilityID"] == "DOCKSEC-LICENSE-DENIED"
    assert _findings_at_or_above({"json_data": findings}, "HIGH") == findings


def test_license_scan_uses_trivy_license_scanner():
    scanner = make_scanner()
    completed = MagicMock(stdout=json.dumps(FIXTURE), stderr="", returncode=0)
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed) as run:
        assert scanner._scan_licenses()
    cmd = run.call_args.args[0]
    assert cmd[cmd.index("--scanners") + 1] == "license"
    assert scanner.last_licenses[0]["Name"] == "AGPL-3.0-only"


def test_default_scan_does_not_run_license_scanner():
    scanner = make_scanner()
    scanner.licenses_enabled = False
    with patch("docksec.docker_scanner.subprocess.run") as run:
        assert scanner._scan_licenses()
    run.assert_not_called()


def test_cli_flag_and_reports(tmp_path):
    assert build_parser().parse_args(["--licenses"]).licenses is True
    scanner = make_scanner()
    entries = scanner._extract_licenses(FIXTURE)
    results = {
        "json_data": scanner._license_findings(entries),
        "licenses": scanner._summarize_licenses(entries),
        "dockerfile_path": "Dockerfile",
        "timestamp": "2026-12-26 00:00:00",
    }
    generator = ReportGenerator("fixture:latest", str(tmp_path))
    with open(generator.generate_json_report(results)) as handle:
        assert json.load(handle)["licenses"][0]["Policy"] == "deny"
    with open(generator.generate_markdown_report(results)) as handle:
        text = handle.read()
    assert "## Licences" in text and "AGPL-3.0-only" in text
    with open(generator.generate_html_report(results)) as handle:
        assert "AGPL-3.0-only" in handle.read()
