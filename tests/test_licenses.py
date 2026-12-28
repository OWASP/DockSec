import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from docksec.ai_analysis import build_context
from docksec.baseline import fingerprint
from docksec.cli import _findings_at_or_above, build_parser
from docksec.completeness import DETECTION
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


def test_license_scan_uses_trivy_license_scanner(monkeypatch):
    import os

    scanner = make_scanner()
    monkeypatch.setenv("TRIVY_IGNORED_LICENSES", "AGPL-3.0-only")
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/tmp/trivy-cache")
    completed = MagicMock(stdout=json.dumps(FIXTURE), stderr="", returncode=0)
    seen = {}

    def fake_run(cmd, **kwargs):
        # The pinned files must exist (and be empty) while Trivy runs:
        # an empty-string flag value is not a reliable "no config".
        for flag in ("--config", "--ignorefile"):
            path = cmd[cmd.index(flag) + 1]
            seen[flag] = (path, os.path.exists(path), os.path.getsize(path))
        seen["env"] = kwargs["env"]
        return completed

    with patch("docksec.docker_scanner.subprocess.run", side_effect=fake_run) as run:
        assert scanner._scan_licenses()
    cmd = run.call_args.args[0]
    assert cmd[cmd.index("--scanners") + 1] == "license"
    assert cmd[cmd.index("--severity") + 1] == "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
    for flag in ("--config", "--ignorefile"):
        path, exists, size = seen[flag]
        assert path and exists and size == 0
        # Cleaned up with the temp directory after the scan.
        assert not os.path.exists(path)
    # Ambient ignored-licences filtering is stripped; unrelated Trivy
    # settings (cache location) survive.
    assert "TRIVY_IGNORED_LICENSES" not in seen["env"]
    assert seen["env"]["TRIVY_CACHE_DIR"] == "/tmp/trivy-cache"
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
    # Distinct signal: a licence failure is not an image-scan failure.
    assert [gap["code"] for gap in record.gaps] == ["LICENSE_SCAN_FAILED"]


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
        # Vulnerability scan succeeded; only the licence scan failed.
        return True, []
    scanner.scan_image_json = fake_json
    results = scanner.run_image_only_scan()
    assert results["license_scan"] == {
        "success": False, "skipped": False, "error": "boom", "note": None,
    }
    assert results["image_scan"]["success"] is True
    assert results["licenses"] == []
    scanner.cache.set.assert_not_called()


def test_cached_licenses_restore_without_stale():
    scanner = make_scanner()
    scanner.last_licenses = [{"Name": "stale"}]
    scanner._restore_cached_licenses({"licenses": [{"Name": "MIT"}], "json_data": []})
    assert scanner.last_licenses == [{"Name": "MIT"}]
    assert not scanner.last_license_scan_failed


def test_cache_hit_reapplies_fail_on_gate():
    scanner = make_scanner()
    scanner.dockerfile_path = None
    scanner.use_cache = True
    scanner.cache = MagicMock()
    scanner.cache.get.return_value = None
    scanner._cache_image_id = lambda: "img"
    scanner.scan_image = lambda severity: (True, "")

    def fake_json(severity):
        entries = scanner._extract_licenses(FIXTURE)
        scanner.last_licenses = scanner._summarize_licenses(entries)
        scanner.last_license_findings = scanner._license_findings(entries)
        scanner.last_license_scan_failed = False
        scanner.last_license_error = None
        return True, []

    scanner.scan_image_json = fake_json
    first = scanner.run_image_only_scan()
    assert _findings_at_or_above(first, "HIGH")
    cached_results = scanner.cache.set.call_args.args[1]

    # Second run is a cache hit: no rescanning, but the denied finding is
    # still in json_data so --fail-on HIGH gates exactly as on a fresh scan.
    hit = make_scanner()
    hit.dockerfile_path = None
    hit.use_cache = True
    hit.cache = MagicMock()
    hit.cache.get.return_value = {"results": cached_results, "timestamp": "t"}
    hit._cache_image_id = lambda: "img"
    hit.scan_image = MagicMock(side_effect=AssertionError("rescanned"))
    hit.scan_image_json = MagicMock(side_effect=AssertionError("rescanned"))
    second = hit.run_image_only_scan()
    triggering = _findings_at_or_above(second, "HIGH")
    assert [f["VulnerabilityID"] for f in triggering] == ["DOCKSEC-LICENSE-DENIED"]
    assert second["license_scan"]["success"] is True


def test_license_findings_honour_severity_filter():
    scanner = make_scanner()
    completed = MagicMock(stdout=json.dumps(FIXTURE), stderr="", returncode=0)
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed):
        assert scanner._scan_licenses("CRITICAL")
    # Summary still reports the denied licence; the HIGH finding is filtered
    # out like any other finding outside --severity.
    assert scanner.last_licenses[0]["Policy"] == "deny"
    assert scanner.last_license_findings == []
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed):
        assert scanner._scan_licenses("CRITICAL,HIGH")
    assert len(scanner.last_license_findings) == 1
    # When included (the CLI widens severity to cover --fail-on), the gate
    # interaction is preserved.
    assert _findings_at_or_above(
        {"json_data": scanner.last_license_findings}, "HIGH"
    ) == scanner.last_license_findings


def test_scan_image_json_licence_failure_keeps_vuln_success():
    scanner = make_scanner()
    completed = MagicMock(stdout='{"Results": []}', stderr="", returncode=0)

    def fail_licenses(severity):
        scanner.last_license_scan_failed = True
        scanner.last_license_error = "boom"
        return False

    scanner._scan_licenses = fail_licenses
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed):
        success, data = scanner.scan_image_json("CRITICAL,HIGH")
    assert success is True
    assert data == []
    assert scanner.last_license_scan_failed


def test_scan_image_json_empty_stdout_licences_off_unchanged():
    # Pre-licence default: empty Trivy stdout is (True, []), and the
    # licence scanner is not consulted at all.
    scanner = make_scanner()
    scanner.licenses_enabled = False
    scanner._scan_licenses = MagicMock(
        side_effect=AssertionError("licence scan ran with licences off")
    )
    completed = MagicMock(stdout="", stderr="", returncode=0)
    with patch("docksec.docker_scanner.subprocess.run", return_value=completed):
        success, data = scanner.scan_image_json("CRITICAL,HIGH")
    assert success is True
    assert data == []


def test_scan_image_json_empty_stdout_licences_on_fails_closed():
    # Empty vulnerability stdout does not skip the licence policy: the
    # licence scan still runs, and its failure is recorded (exit 3 via
    # license_scan) rather than reported as a clean scan.
    scanner = make_scanner()
    empty = MagicMock(stdout="", stderr="", returncode=0)
    licence_fail = MagicMock(stdout="", stderr="boom", returncode=1)
    with patch(
        "docksec.docker_scanner.subprocess.run",
        side_effect=[empty, licence_fail],
    ):
        success, data = scanner.scan_image_json("CRITICAL,HIGH")
    assert success is True  # vulnerability signal stays distinct
    assert data == []
    assert scanner.last_license_scan_failed
    assert scanner.last_license_findings == []

    # And when the licence scan succeeds, denied findings still surface
    # even though the vulnerability scan produced no output.
    scanner = make_scanner()
    licence_ok = MagicMock(stdout=json.dumps(FIXTURE), stderr="", returncode=0)
    with patch(
        "docksec.docker_scanner.subprocess.run",
        side_effect=[empty, licence_ok],
    ):
        success, data = scanner.scan_image_json("CRITICAL,HIGH")
    assert success is True
    assert data == []
    assert not scanner.last_license_scan_failed
    assert len(scanner.last_license_findings) == 1


def test_no_image_config_policy_skips_explicit_fails():
    for explicit, success, skipped in [(False, True, True), (True, False, False)]:
        scanner = make_scanner()
        scanner.dockerfile_path = None
        scanner.image_name = None
        scanner.use_cache = False
        scanner.licenses_explicit = explicit
        results = scanner.run_full_scan()
        assert results["license_scan"]["success"] is success
        assert results["license_scan"]["skipped"] is skipped
        if skipped:
            assert "no image was scanned" in results["license_scan"]["note"]
            assert results["license_scan"]["error"] is None
        else:
            assert "--licenses requires an image" in results["license_scan"]["error"]


def test_restore_cached_licenses_does_not_share_mutation():
    cached = {
        "licenses": [{"Name": "AGPL-3.0-only", "Packages": ["agpl-pkg"]}],
        "json_data": [{
            "VulnerabilityID": "DOCKSEC-LICENSE-DENIED",
            "Target": "fixture (debian 12)",
        }],
        "license_scan": {"success": True, "error": None},
    }
    scanner = make_scanner()
    scanner._restore_cached_licenses(cached)
    scanner.last_licenses[0]["Packages"].append("mutated")
    scanner.last_license_findings[0]["Target"] = "web (fixture (debian 12))"
    assert cached["licenses"][0]["Packages"] == ["agpl-pkg"]
    assert cached["json_data"][0]["Target"] == "fixture (debian 12)"


def test_denied_licenses_do_not_move_security_score():
    from docksec.score_calculator import SecurityScoreCalculator

    scanner = make_scanner()
    denied = scanner._license_findings(scanner._extract_licenses(FIXTURE))
    assert denied and denied[0]["Source"] == "trivy-license"
    cve = {
        "VulnerabilityID": "CVE-2024-0001", "Severity": "HIGH",
        "PkgName": "pkg", "InstalledVersion": "1.0", "Source": "trivy",
    }
    calc = SecurityScoreCalculator()
    base = {"dockerfile_path": "", "image_scan": {"skipped": False}}
    # Enabling the policy / denying a licence: score identical.
    assert calc.calculate_score({**base, "json_data": []}) == \
        calc.calculate_score({**base, "json_data": denied})
    assert calc.calculate_score({**base, "json_data": [cve]}) == \
        calc.calculate_score({**base, "json_data": [cve, *denied]})
    breakdown = calc.get_score_breakdown({**base, "json_data": denied})
    assert breakdown["vulnerabilities"] == 100.0


def test_sarif_license_finding_is_not_cve_shaped():
    scanner = make_scanner()
    finding = scanner._license_findings(scanner._extract_licenses(FIXTURE))[0]
    rule = ReportGenerator._sarif_rule("DOCKSEC-LICENSE-DENIED", finding)
    # No fabricated CVSS-equivalent security-severity for a policy finding.
    assert "security-severity" not in rule["properties"]
    assert rule["properties"]["tags"] == ["license", "policy"]
    result = ReportGenerator._sarif_result(
        "DOCKSEC-LICENSE-DENIED", finding, "fixture:latest"
    )
    assert result["level"] == "error"  # HIGH gate severity still surfaces
    assert result["properties"]["license"] == "AGPL-3.0-only"
    assert result["properties"]["licensePolicy"] == "deny"
    # No partialFingerprints: GitHub keys alert identity on them, so
    # adding them would duplicate/reopen existing alerts. That is a
    # separate change from licence reporting.
    assert "partialFingerprints" not in result


def test_skipped_image_scan_licence_only_axis_unmeasured():
    from docksec.score_calculator import SecurityScoreCalculator

    scanner = make_scanner()
    denied = scanner._license_findings(scanner._extract_licenses(FIXTURE))
    calc = SecurityScoreCalculator()
    skipped = {"dockerfile_path": "", "image_scan": {"skipped": True}}
    # Licence findings do not measure vulnerabilities: with the image scan
    # skipped the axis stays unmeasured, exactly as with no findings, and
    # is not reported as a measured-clean 100.
    breakdown = calc.get_score_breakdown({**skipped, "json_data": denied})
    assert "vulnerabilities" not in breakdown["measured_axes"]
    assert calc.calculate_score({**skipped, "json_data": denied}) == \
        calc.calculate_score({**skipped, "json_data": []})
    # An image scan that ran and found only denied licences is measured.
    ran = {"dockerfile_path": "", "image_scan": {"skipped": False}}
    breakdown = calc.get_score_breakdown({**ran, "json_data": denied})
    assert "vulnerabilities" in breakdown["measured_axes"]
    assert breakdown["vulnerabilities"] == 100.0


def test_license_cache_key_distinguishes_explicit_from_config():
    scanner = make_scanner()
    scanner.licenses_explicit = False
    config_key = scanner._license_cache_extra()
    scanner.licenses_explicit = True
    explicit_key = scanner._license_cache_extra()
    assert config_key != explicit_key


@pytest.mark.parametrize("explicit", [False, True])
def test_skipped_license_result_never_replayed_or_cached(explicit):
    # A cached config-style skipped outcome must not stand in for a fresh
    # run, explicit or not: the scan runs again instead of replaying it.
    scanner = make_scanner()
    scanner.dockerfile_path = None
    scanner.licenses_explicit = explicit
    scanner.use_cache = True
    scanner.cache = MagicMock()
    scanner.cache.get.return_value = {
        "results": {
            "json_data": [],
            "licenses": [],
            "license_scan": {
                "success": True, "skipped": True,
                "error": None, "note": "skipped: no image was scanned",
            },
            "image_scan": {"success": True, "skipped": True},
        },
        "timestamp": "t",
    }
    scanner._cache_image_id = lambda: "img"
    scanner.scan_image = MagicMock(return_value=(True, ""))

    def fake_json(severity):
        scanner.last_licenses = []
        scanner.last_license_findings = []
        scanner.last_license_scan_failed = False
        scanner.last_license_scan_skipped = False
        scanner.last_license_error = None
        scanner.last_license_note = None
        return True, []

    scanner.scan_image_json = MagicMock(side_effect=fake_json)
    results = scanner.run_image_only_scan()
    scanner.scan_image.assert_called_once()
    scanner.scan_image_json.assert_called_once()
    assert results["license_scan"]["skipped"] is False
    assert results["license_scan"]["success"] is True
    # The cache lookup/write used this run's explicit/config key.
    get_extra = scanner.cache.get.call_args.kwargs["extra"]
    set_extra = scanner.cache.set.call_args.kwargs["extra"]
    assert get_extra == set_extra == scanner._license_cache_extra()

    # And a skipped outcome is never written to the cache in the first
    # place, so there is nothing stale to replay later.
    skipped = make_scanner()
    skipped.dockerfile_path = None
    skipped.licenses_explicit = explicit
    skipped.use_cache = True
    skipped.cache = MagicMock()
    skipped.cache.get.return_value = None
    skipped._cache_image_id = lambda: "img"
    skipped.scan_image = lambda severity: (True, "")

    def skipped_json(severity):
        skipped.last_licenses = []
        skipped.last_license_findings = []
        skipped.last_license_scan_failed = False
        skipped.last_license_scan_skipped = True
        skipped.last_license_error = None
        skipped.last_license_note = "skipped: no image was scanned"
        return True, []

    skipped.scan_image_json = skipped_json
    results = skipped.run_image_only_scan()
    assert results["license_scan"]["skipped"] is True
    skipped.cache.set.assert_not_called()


def test_compound_spdx_expressions():
    # make_scanner: AGPL-3.0-only denied, GPL-3.0-only warned, MIT allowed.
    # One coherent evaluation: AND takes the worse component (both apply),
    # OR takes the better (recipient chooses), WITH keeps the base
    # licence's classification (the exception is a modifier, not a
    # second licence).
    scanner = make_scanner()
    assert scanner._license_policy("MIT AND AGPL-3.0-only") == "deny"
    assert scanner._license_policy("MIT AND GPL-3.0-only") == "warn"
    assert scanner._license_policy("AGPL-3.0-only AND GPL-3.0-only") == "deny"
    assert scanner._license_policy("(AGPL-3.0-only)") == "deny"
    assert scanner._license_policy("AGPL-3.0-only OR MIT") == "allow"
    assert scanner._license_policy("GPL-3.0-only OR MIT") == "allow"
    # Mixed deny/warn: choosing the warned licence is coherent - warn,
    # neither a deny gate nor a silent allow.
    assert scanner._license_policy("AGPL-3.0-only OR GPL-3.0-only") == "warn"
    assert scanner._license_policy("(AGPL-3.0-only OR GPL-3.0-only) AND MIT") == "warn"
    # AND binds tighter than OR: MIT OR (AGPL AND GPL) lets the
    # recipient pick MIT outright.
    assert scanner._license_policy("MIT OR AGPL-3.0-only AND GPL-3.0-only") == "allow"
    assert scanner._license_policy("AGPL-3.0-only WITH Classpath-exception-2.0") == "deny"
    assert scanner._license_policy("GPL-3.0-only WITH Classpath-exception-2.0") == "warn"
    # The exception identifier itself is never classified as a licence.
    scanner.license_deny = ("AGPL-3.0-only", "Classpath-exception-2.0")
    assert scanner._license_policy("MIT WITH Classpath-exception-2.0") == "allow"


def test_malformed_spdx_expression_fails_closed():
    scanner = make_scanner()
    # A denied identifier inside unparseable output still gates.
    assert scanner._license_policy("AGPL-3.0-only OR") == "deny"
    assert scanner._license_policy("AGPL-3.0-only MIT") == "deny"
    assert scanner._license_policy("(AGPL-3.0-only") == "deny"
    assert scanner._license_policy("GPL-3.0-only WITH") == "warn"
    assert scanner._license_policy("MIT AND") == "allow"
    assert scanner._license_policy("") == "allow"


def test_baseline_fingerprint_includes_licence():
    from docksec.baseline import fingerprint
    base = {"VulnerabilityID": "DOCKSEC-LICENSE-DENIED", "Target": "t", "PkgName": "p"}
    assert fingerprint({**base, "License": "AGPL-3.0-only"}) != fingerprint({**base, "License": "GPL-3.0-only"})


def test_malformed_licence_payload_fails_closed():
    scanner = make_scanner()
    with pytest.raises(ValueError):
        scanner._extract_licenses({"SchemaVersion": 2})
    with pytest.raises(ValueError):
        scanner._extract_licenses({"Results": [{"Licenses": ["MIT"]}]})


def test_cache_key_no_separator_collision():
    scanner = make_scanner()
    scanner.license_deny = ("A,B",)
    scanner.license_warn = ()
    a = scanner._license_cache_extra()
    scanner.license_deny = ("A", "B")
    assert a != scanner._license_cache_extra()


@pytest.mark.parametrize("enabled", [False, True])
def test_empty_vuln_output_judged_the_same_with_licences_on(enabled):
    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
    scanner.image_name = "img"
    scanner.offline = False
    scanner.licenses_enabled = enabled
    empty = subprocess.CompletedProcess([], 0, stdout="", stderr="")
    with patch("docksec.docker_scanner.subprocess.run", return_value=empty):
        assert scanner.scan_image_json() == (True, [])


def test_licence_change_is_a_new_baseline_finding():
    old = {"VulnerabilityID": "DOCKSEC-LICENSE-DENIED", "Target": "t",
           "PkgName": "p", "License": "GPL-2.0-only"}
    new = dict(old, License="AGPL-3.0-only")
    assert fingerprint(old) != fingerprint(new)


def test_licence_data_is_redacted_and_bounded_before_reaching_the_model():
    token = "ghp_" + "a" * 36
    finding = {"VulnerabilityID": "DOCKSEC-LICENSE-DENIED", "Severity": "HIGH",
               "PkgName": token, "Source": "trivy-license", "Title": token}
    results = {
        "json_data": [finding],
        "licenses": [{"Name": f"{token}\n=== FAKE ===", "Policy": "deny",
                      "Count": 500, "Packages": [token, "x" * 5000] * 250}]
        + [{"Name": f"L{i}", "Policy": "allow"} for i in range(500)],
        "license_scan": {"success": False, "error": f"token={token} " + "e" * 5000},
        "completeness": {"gaps": [{"impact": DETECTION, "message": f"failed: {token}"}]},
    }
    context = build_context("FROM x", "dockerfile", results)
    assert token not in context
    assert "\n=== FAKE" not in context
    assert "more licences not listed" in context
    assert "Licence scan FAILED" in context
    assert len(context) < 6000
