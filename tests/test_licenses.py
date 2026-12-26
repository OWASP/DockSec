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


@pytest.mark.parametrize("completed", [
    MagicMock(stdout="", stderr="boom", returncode=1),
    MagicMock(stdout="", stderr="", returncode=0),
    MagicMock(stdout="not json", stderr="", returncode=0),
    MagicMock(stdout="[]", stderr="", returncode=0),
])
def test_license_scan_failure_paths(completed):
    scanner = make_scanner()
    scanner.last_licenses = [{"Name": "stale"}]
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed):
        assert not scanner._scan_licenses()
    assert scanner.last_license_scan_failed
    assert scanner.last_licenses == []
    assert scanner.last_license_findings == []


def test_license_scan_timeout_and_oserror():
    import subprocess
    for exc in (subprocess.TimeoutExpired("trivy", 600), FileNotFoundError("trivy")):
        scanner = make_scanner()
        with patch("docksec.docker_scanner.subprocess.run", side_effect=exc):
            assert not scanner._scan_licenses()
        assert scanner.last_license_scan_failed


def test_license_failure_recorded_in_completeness():
    from docksec import completeness
    record = completeness.build({
        "image_scan": {"success": True, "skipped": False},
        "license_scan": {"success": False, "error": "boom"},
        "json_data": [],
    })
    assert record.has_detection_gap
    assert record.gaps[0]["code"] == "LICENSE_SCAN_FAILED"


def test_license_cache_key_includes_policy():
    scanner = make_scanner()
    first = scanner._license_cache_extra()
    scanner.license_deny = ("GPL-3.0-only",)
    assert scanner._license_cache_extra() != first
    scanner.licenses_enabled = False
    assert scanner._license_cache_extra() == ""


def test_failed_license_scan_not_cached_and_no_stale():
    scanner = make_scanner()
    scanner.dockerfile_path = None
    scanner.use_cache = True
    scanner.cache = MagicMock()
    scanner.cache.get.return_value = None
    scanner._cache_image_id = lambda: "img"
    scanner.scan_image = lambda severity: (True, "")
    def fake_json(severity):
        scanner.last_licenses = []
        scanner.last_license_findings = []
        scanner.last_license_scan_failed = True
        scanner.last_license_error = "boom"
        return False, []
    scanner.scan_image_json = fake_json
    results = scanner.run_image_only_scan()
    assert results["license_scan"] == {"success": False, "error": "boom"}
    assert results["licenses"] == []
    scanner.cache.set.assert_not_called()


def test_cached_licenses_restore_without_stale():
    scanner = make_scanner()
    scanner.last_licenses = [{"Name": "stale"}]
    scanner._restore_cached_licenses({"licenses": [{"Name": "MIT"}], "json_data": []})
    assert scanner.last_licenses == [{"Name": "MIT"}]
    assert not scanner.last_license_scan_failed
