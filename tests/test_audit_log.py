"""Tests for the append-only --audit-log NDJSON record."""

import json
import os
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

import docksec.cli as cli
from docksec import audit_log
from docksec.cli import main
from docksec.redact import REDACTED


def _read_records(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _scanner(results, score=87.5):
    scanner = Mock()
    scanner.run_image_only_scan.return_value = results
    scanner.run_full_scan.return_value = results
    scanner.get_security_score.return_value = score
    scanner.generate_all_reports.return_value = {}
    scanner.RESULTS_DIR = "/tmp"
    scanner.image_name = "test:latest"
    return scanner


def _results(findings=None, **extra):
    results = {
        "json_data": findings or [],
        "dockerfile_scan": {"skipped": True},
        "image_scan": {"skipped": False, "success": True},
        "scan_mode": "image_only",
        "timestamp": "2026-12-26 00:00:00",
        "image_name": "test:latest",
        "dockerfile_path": "N/A - Image-only scan",
    }
    results.update(extra)
    return results


def _run(tmp_path, monkeypatch, argv, scanner):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", argv)
    with patch.dict(os.environ, {}, clear=True):
        scanner_patch = patch(
            "docksec.docker_scanner.DockerSecurityScanner",
            return_value=scanner,
        )
        with scanner_patch:
            main()


def test_append_record_creates_parents_and_never_rewrites(tmp_path):
    path = tmp_path / "nested" / "audit.ndjson"
    path.parent.mkdir()
    # No trailing newline: the append must not corrupt this record.
    path.write_text('{"previous": true}', encoding="utf-8")

    audit_log.append_record(str(path), {"exit_code": 0})
    audit_log.append_record(str(path), {"exit_code": 1})

    lines = path.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0]) == {"previous": True}
    assert [json.loads(line)["exit_code"] for line in lines[1:]] == [0, 1]


def test_build_record_never_contains_secret_values():
    record = audit_log.build_record(
        version="2026.12.25",
        scan_mode="image_only",
        targets={
            "dockerfile": None,
            "image": "https://user:hunter2secret@registry.example/app:latest",
            "compose_file": None,
        },
        exit_code=3,
        findings=[
            {
                "VulnerabilityID": "DS031",
                "Severity": "HIGH",
                "Title": "ENV API_KEY=supersecretvalue123",
            }
        ],
        error="scan failed: API_KEY=supersecretvalue123",
    )

    serialized = json.dumps(record)
    assert "hunter2secret" not in serialized
    assert "supersecretvalue123" not in serialized
    # Userinfo is stripped outright and the raw error text is reduced
    # to a fixed category, so nothing secret-shaped survives to mask.
    assert record["targets"]["image"] == "https://registry.example/app:latest"
    assert record["error"] == "Run failed (details omitted from audit record)"
    assert record["severity_counts"]["HIGH"] == 1
    assert record["completeness"]["complete"] is False


def test_normal_scan_appends_one_record_per_run(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    findings = [
        {
            "VulnerabilityID": "CVE-2026-0001",
            "Severity": "CRITICAL",
            "FixedVersion": "1.0",
        },
        {
            "VulnerabilityID": "CVE-2026-0002",
            "Severity": "HIGH",
            "FixedVersion": "1.0",
        },
        {
            "VulnerabilityID": "CVE-2026-0003",
            "Severity": "HIGH",
            "FixedVersion": "1.0",
        },
    ]
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        # No KEV lookup: an unavailable catalog is a completeness gap,
        # and this test asserts a complete record.
        "--no-kev",
        "--audit-log",
        str(audit_path),
    ]

    _run(tmp_path, monkeypatch, argv, _scanner(_results(findings)))
    _run(tmp_path, monkeypatch, argv, _scanner(_results(findings)))

    records = _read_records(audit_path)
    assert len(records) == 2
    record = records[0]
    assert record["audit_log_version"] == audit_log.AUDIT_LOG_VERSION
    assert record["docksec_version"]
    assert record["timestamp"].endswith("Z")
    assert record["scan_mode"] == "image_only"
    assert record["targets"] == {
        "dockerfile": None,
        "image": "test:latest",
        "compose_file": None,
    }
    assert record["severity_counts"] == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }
    assert record["findings_total"] == 3
    assert record["score"] == 87.5
    assert record["score_version"] is not None
    assert record["waivers"] == {
        "count": 0,
        "ids": [],
        "configured_ids": [],
        "ignore_file": None,
    }
    assert record["disabled_rules"] == {
        "count": 0,
        "ids": [],
        "configured": [],
    }
    assert record["completeness"]["complete"] is True
    assert record["fix"] is None
    assert record["exit_code"] == 0
    assert record["error"] is None


def test_failed_scan_still_writes_record_with_exit_code(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    scanner = _scanner(_results())
    scanner.run_image_only_scan.side_effect = ValueError(
        "image not found; API_KEY=supersecretvalue123"
    )
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "missing:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)

    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 3
    assert records[0]["score"] is None
    assert records[0]["completeness"]["has_detection_gap"] is True
    assert "supersecretvalue123" not in audit_path.read_text(encoding="utf-8")


def test_fail_on_gate_records_exit_code_1(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    findings = [{"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"}]
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--fail-on",
        "high",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results(findings)))

    assert raised.value.code == 1
    assert _read_records(audit_path)[0]["exit_code"] == 1


def test_waivers_and_disabled_rules_are_recorded(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    ignore_path = tmp_path / ".docksec-ignore.yml"
    ignore_path.write_text(
        "ignores:\n" "  - id: CVE-2026-0001\n" "    reason: accepted risk\n",
        encoding="utf-8",
    )
    config_path = tmp_path / ".docksec.yml"
    config_path.write_text(
        "rules:\n  disabled:\n    - DS002\n",
        encoding="utf-8",
    )
    findings = [
        {"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"},
        {"VulnerabilityID": "DS002", "Severity": "MEDIUM"},
        {"VulnerabilityID": "CVE-2026-0002", "Severity": "LOW"},
    ]
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--config",
        str(config_path),
        "--ignore-file",
        str(ignore_path),
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    results = _results(findings)
    _run(tmp_path, monkeypatch, argv, _scanner(results))

    # Audit-only IDs must not leak into the shared results dict, where
    # report/--json writers could pick them up.
    assert "waived_ids" not in results
    assert "disabled_rule_ids" not in results
    record = _read_records(audit_path)[0]
    assert record["waivers"]["count"] == 1
    assert record["waivers"]["ids"] == ["CVE-2026-0001"]
    assert record["disabled_rules"]["count"] == 1
    assert record["disabled_rules"]["ids"] == ["DS002"]
    assert record["disabled_rules"]["configured"] == ["DS002"]
    assert record["findings_total"] == 1
    assert record["severity_counts"]["LOW"] == 1


def test_fix_run_records_files_edited_and_finding_delta(tmp_path, monkeypatch):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        'FROM ubuntu:22.04\nCMD ["/opt/app/start"]\n', encoding="utf-8"
    )
    audit_path = tmp_path / "audit.ndjson"
    finding = {
        "VulnerabilityID": "DS002",
        "Severity": "HIGH",
        "Title": "Container runs as root",
        "Target": str(dockerfile),
    }
    results = _results(
        [finding],
        scan_mode="full",
        dockerfile_path=str(dockerfile),
        dockerfile_findings=[finding],
        image_scan={"skipped": True, "success": True},
    )
    argv = [
        "docksec",
        str(dockerfile),
        "--scan-only",
        "--fix",
        "--force",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with patch("docksec.autofix.rescan", return_value=0):
        _run(tmp_path, monkeypatch, argv, _scanner(results))

    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 0
    assert record["fix"]["status"] == "applied"
    # Paths are recorded as base names only (see audit_log).
    assert record["fix"]["files_edited"] == ["Dockerfile"]
    assert record["fix"]["findings_before"] == 1
    assert record["fix"]["findings_after"] == 0
    assert record["fix"]["rules"] == ["DS002"]
    assert "USER" in dockerfile.read_text(encoding="utf-8")


def test_unwritable_audit_log_path_exits_2(tmp_path, monkeypatch):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--audit-log",
        str(blocker / "audit.ndjson"),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 2


def test_usage_error_still_writes_record(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--severity",
        "BOGUS",
        "--no-config",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 2
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 2
    assert record["error"] == "Usage error"


def test_append_failure_at_end_of_clean_run_exits_3(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with patch(
        "docksec.audit_log.append_record", side_effect=OSError("disk full")
    ) as append:
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 3
    # One follow-up attempt, then give up: no record may be left
    # claiming exit 0 for a run that finished with exit 3.
    assert append.call_count == 2
    assert _read_records(audit_path) == []


def test_append_failure_once_records_follow_up_with_exit_3(tmp_path, monkeypatch):
    # The first append fails, the follow-up succeeds: the log must
    # carry exit_code 3 (what CI saw), not the clean run's 0.
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    real_append = audit_log.append_record
    attempts = []

    def fail_once(path, record, **kwargs):
        attempts.append(record)
        if len(attempts) == 1:
            raise OSError("disk full")
        return real_append(path, record, **kwargs)

    with patch("docksec.audit_log.append_record", side_effect=fail_once):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 3
    assert "Audit log write failed" in records[0]["error"]


def test_append_failure_once_keeps_gated_record_exit_1(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    findings = [{"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"}]
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--fail-on",
        "high",
        "--audit-log",
        str(audit_path),
    ]
    real_append = audit_log.append_record
    attempts = []

    def fail_once(path, record, **kwargs):
        attempts.append(record)
        if len(attempts) == 1:
            raise OSError("disk full")
        return real_append(path, record, **kwargs)

    with patch("docksec.audit_log.append_record", side_effect=fail_once):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results(findings)))

    assert raised.value.code == 1
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 1
    assert "Audit log write failed" in records[0]["error"]


def test_append_failure_keeps_gated_exit_code_1(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    findings = [{"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"}]
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--fail-on",
        "high",
        "--audit-log",
        str(audit_path),
    ]

    with patch(
        "docksec.audit_log.append_record", side_effect=OSError("disk full")
    ) as append:
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results(findings)))

    assert raised.value.code == 1
    assert append.call_count == 2
    assert _read_records(audit_path) == []


def test_unexpected_audit_error_at_end_of_clean_run_exits_3(tmp_path, monkeypatch):
    # A non-OSError from record building/redaction must not escape as a
    # traceback replacing the run's exit code.
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with patch("docksec.audit_log.append_record", side_effect=RuntimeError("boom")):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 3


def test_audit_scan_mode_branches():
    from types import SimpleNamespace

    from docksec.cli import _audit_scan_mode

    def args(**kw):
        base = dict(compose=None, image_only=False, ai_only=False, scan_only=False)
        base.update(kw)
        return SimpleNamespace(**base)

    assert _audit_scan_mode(args(), {"scan_mode": "compose"}) == "compose"
    assert _audit_scan_mode(args(compose="docker-compose.yml"), None) == "compose"
    assert _audit_scan_mode(args(image_only=True), None) == "image_only"
    assert _audit_scan_mode(args(ai_only=True), None) == "ai_only"
    assert _audit_scan_mode(args(scan_only=True), None) == "scan_only"
    assert _audit_scan_mode(args(), None) == "full"


def test_fix_requested_but_not_run_is_recorded(tmp_path, monkeypatch):
    # A usage error after --fix was requested still records fix: not_run.
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--fix",
        "--dry-run",
        "--severity",
        "BOGUS",
        "--no-config",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 2
    record = _read_records(audit_path)[0]
    assert record["fix"]["status"] == "not_run"
    assert record["fix"]["dry_run"] is True
    assert record["fix"]["edits_applied"] == 0
    assert record["fix"]["rules"] == []


def test_unexpected_exception_still_writes_record(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    scanner = _scanner(_results())
    scanner.run_image_only_scan.side_effect = KeyboardInterrupt()
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, monkeypatch, argv, scanner)

    record = _read_records(audit_path)[0]
    # A shell reports an uncaught Ctrl-C as 130; the record must match.
    assert record["exit_code"] == 130
    assert "KeyboardInterrupt" in record["error"]


def test_uncaught_exception_records_exit_code_3(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    scanner = _scanner(_results())
    # An uncaught exception becomes the documented runtime-error
    # exit code 3 and is recorded as exactly that. (GeneratorExit
    # and friends are deliberately not caught: they are interpreter
    # control flow, not scan failures.)
    scanner.run_image_only_scan.side_effect = RuntimeError("boom")
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)

    assert raised.value.code == 3
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 3
    assert record["error"]


def test_unrecognised_severities_fold_into_unknown():
    findings = [
        {"Severity": "HIGH"},
        {"Severity": "INFO"},
        {"Severity": "style"},
        {"Severity": None},
        {},
    ]
    assert audit_log.count_by_severity(findings) == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 4,
    }


def test_record_schema_keys_are_fixed():
    # Partial caller input still emits the full waivers/disabled_rules
    # shape, so consumers can rely on audit_log_version alone.
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code=0,
        waivers={"count": 2, "ids": ["CVE-2026-0001"]},
        disabled_rules={"count": 1},
    )
    assert record["waivers"] == {
        "count": 2,
        "ids": ["CVE-2026-0001"],
        "configured_ids": [],
        "ignore_file": None,
    }
    assert record["disabled_rules"] == {
        "count": 1,
        "ids": [],
        "configured": [],
    }


def test_sequential_runs_do_not_leak_audit_state(tmp_path, monkeypatch):
    # Run 1 waives/disables findings; run 2 (same process, no ignore
    # file or config) must record none of it, and must still write
    # its own record (the written flag must not leak either).
    audit_path = tmp_path / "audit.ndjson"
    ignore_path = tmp_path / ".docksec-ignore.yml"
    ignore_path.write_text(
        "ignores:\n  - id: CVE-2026-0001\n    reason: accepted risk\n",
        encoding="utf-8",
    )
    config_path = tmp_path / ".docksec.yml"
    config_path.write_text("rules:\n  disabled:\n    - DS002\n", encoding="utf-8")
    findings = [
        {"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"},
        {"VulnerabilityID": "DS002", "Severity": "MEDIUM"},
    ]
    argv1 = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--config",
        str(config_path),
        "--ignore-file",
        str(ignore_path),
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    _run(tmp_path, monkeypatch, argv1, _scanner(_results(findings)))

    ignore_path.unlink()
    config_path.unlink()
    argv2 = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    _run(tmp_path, monkeypatch, argv2, _scanner(_results([])))

    records = _read_records(audit_path)
    assert len(records) == 2
    assert records[0]["waivers"]["ids"] == ["CVE-2026-0001"]
    assert records[0]["disabled_rules"]["ids"] == ["DS002"]
    assert records[1]["waivers"] == {
        "count": 0,
        "ids": [],
        "configured_ids": [],
        "ignore_file": None,
    }
    assert records[1]["disabled_rules"] == {
        "count": 0,
        "ids": [],
        "configured": [],
    }
    assert records[1]["error"] is None
    assert records[1]["exit_code"] == 0


def test_disabled_rules_without_audit_log_record_nothing():
    # No audit state passed (programmatic caller): findings are still
    # dropped, and nothing is written to any shared/global state.
    from docksec.cli import _AuditState, _apply_disabled_rules

    results = {
        "json_data": [
            {"VulnerabilityID": "DS002", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-2026-0002", "Severity": "LOW"},
        ]
    }
    output = Mock()
    removed = _apply_disabled_rules(results, ["DS002"], output)
    assert removed == 1
    assert [f["VulnerabilityID"] for f in results["json_data"]] == ["CVE-2026-0002"]

    # A disabled (no --audit-log) state also records nothing.
    state = _AuditState()
    state.update(disabled_rule_ids=["DS002"])
    state.set_error("boom")
    assert state.disabled_rule_ids == []
    assert state.error is None


def test_build_record_strips_bare_secrets_from_free_text_fields():
    """Bare secrets (no KEY= prefix) must not survive structural fields."""
    secret = "bare" + "secretvalue" + "1234567890"
    record = audit_log.build_record(
        version="2026.12.26",
        scan_mode="compose",
        targets={
            "dockerfile": f"/home/user/{secret}/Dockerfile",
            "image": f"user:{secret}@registry.example/app:latest",
            "compose_file": f"/srv/{secret}/docker-compose.yml",
        },
        exit_code=3,
        waivers={
            "count": 2,
            "ids": [secret + "abcdef", "CVE-2026-0001"],
            "configured_ids": [f"token={secret}"],
            "ignore_file": f"/home/user/{secret}/.docksec-ignore.yml",
        },
        disabled_rules={
            "count": 1,
            "ids": ["DS002"],
            "configured": [f"https://user:{secret}@example.com/rule"],
        },
        completeness={
            "complete": False,
            "has_detection_gap": True,
            "has_remediation_gap": False,
            "gaps": [
                {
                    "impact": "detection",
                    "code": "DOCKERFILE_SCANNER_FAILED",
                    "message": f"Dockerfile analysis is incomplete: {secret}",
                }
            ],
        },
        fix={
            "status": "applied",
            "dry_run": False,
            "files_edited": [f"/home/user/{secret}/Dockerfile"],
            "findings_before": 1,
            "findings_after": 0,
            "rules": ["DS002"],
        },
        error=f"RuntimeError: scanner output contained {secret}",
    )

    serialized = json.dumps(record)
    assert secret not in serialized
    assert record["targets"] == {
        "dockerfile": "Dockerfile",
        "image": "registry.example/app:latest",
        "compose_file": "docker-compose.yml",
    }
    assert record["waivers"]["ids"] == [REDACTED, "CVE-2026-0001"]
    assert record["waivers"]["configured_ids"] == [REDACTED]
    assert record["waivers"]["ignore_file"] == ".docksec-ignore.yml"
    assert record["disabled_rules"]["configured"] == [REDACTED]
    assert record["completeness"]["gaps"][0]["message"] == (
        "Dockerfile analysis is incomplete."
    )
    assert record["fix"]["files_edited"] == ["Dockerfile"]
    assert record["error"] == "RuntimeError: run failed"


def test_incomplete_scan_records_nonzero_exit_code(tmp_path, monkeypatch):
    """A scan that finishes incomplete without raising SystemExit in the
    body must still record the non-zero code the process exits with."""
    audit_path = tmp_path / "audit.ndjson"
    results = _results(
        failed_services=[{"service": "api"}],
        total_services=2,
    )
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(results))

    assert raised.value.code == 3
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 3
    assert record["error"] == "One or more services could not be scanned"


def test_image_userinfo_stripped_up_to_last_at_before_path():
    # A password containing '@' must not leave its tail recorded as
    # part of the host: strip up to the LAST '@' before the first '/'.
    record = audit_log.build_record(
        version="test",
        scan_mode="image_only",
        targets={"image": "user:p@ss@registry.example/app:latest"},
        exit_code=0,
    )
    assert record["targets"]["image"] == "registry.example/app:latest"

    record = audit_log.build_record(
        version="test",
        scan_mode="image_only",
        targets={"image": "https://user:p@ss@registry.example/app"},
        exit_code=0,
    )
    assert record["targets"]["image"] == "https://registry.example/app"


def test_image_digest_kept_only_when_exact_sha256():
    digest = "a" * 64
    record = audit_log.build_record(
        version="test",
        scan_mode="image_only",
        targets={"image": f"user:pass@registry.example/app@sha256:{digest}"},
        exit_code=0,
    )
    assert record["targets"]["image"] == (f"registry.example/app@sha256:{digest}")

    for fake in (
        "registry.example/app@sha256:not-a-digest",
        "registry.example/app@sha256:" + "A" * 64,
        "registry.example/app@sha256:" + "a" * 63,
        "registry.example/app@sha256:" + "a" * 65,
    ):
        record = audit_log.build_record(
            version="test",
            scan_mode="image_only",
            targets={"image": fake},
            exit_code=0,
        )
        assert record["targets"]["image"] == (f"registry.example/app@{REDACTED}"), fake


def test_fix_object_always_has_edits_applied_and_rules():
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code=0,
        fix={"status": "no_changes", "dry_run": True},
    )
    assert record["fix"] == {
        "status": "no_changes",
        "dry_run": True,
        "files_edited": [],
        "findings_before": None,
        "findings_after": None,
        "edits_applied": 0,
        "rules": [],
    }


def test_print_config_schema_with_audit_log_writes_record(
    tmp_path, monkeypatch, capsys
):
    audit_path = tmp_path / "audit.ndjson"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "docksec",
            "--print-config-schema",
            "--audit-log",
            str(audit_path),
        ],
    )
    main()
    # Schema still printed, and the run left an audit record.
    assert json.loads(capsys.readouterr().out)
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 0
    # A utility run, not a scan with a detection gap.
    assert records[0]["scan_mode"] == "utility"
    assert records[0]["completeness"]["complete"] is True
    assert records[0]["completeness"]["gaps"] == []
    assert records[0]["error"] is None


def test_export_vex_with_audit_log_writes_utility_record(
    tmp_path, monkeypatch
):
    (tmp_path / ".docksec-ignore.yml").write_text(
        "ignores:\n"
        "  - id: CVE-2023-45853\n"
        "    reason: zlib vendor fix pending\n"
        "    expires: 2027-01-31\n"
        "    justification: vulnerable_code_not_present\n",
        encoding="utf-8",
    )
    audit_path = tmp_path / "audit.ndjson"
    vex_path = tmp_path / "waivers.vex.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "docksec",
            "--export-vex",
            str(vex_path),
            "-i",
            "nginx:latest",
            "--audit-log",
            str(audit_path),
        ],
    )
    main()
    assert json.loads(vex_path.read_text(encoding="utf-8"))["statements"]
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 0
    # A utility run, not a full scan that found nothing.
    assert records[0]["scan_mode"] == "utility"
    assert records[0]["completeness"]["complete"] is True
    assert records[0]["error"] is None


def test_build_record_coerces_and_validates_types():
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code="3",
        score=float("nan"),
        score_version="2",
        findings=[{"Severity": "HIGH"}, "not-a-dict"],
        waivers={"count": "bogus", "ids": ["CVE-2026-0001"]},
        disabled_rules={"count": -5, "ids": ["DS002"]},
        fix={
            "status": "applied",
            "findings_before": "4",
            "findings_after": float("inf"),
            "edits_applied": -2,
        },
        timestamp="not-a-timestamp",
    )
    assert record["exit_code"] == 3
    assert record["score"] is None
    assert record["score_version"] == 2
    assert record["findings_total"] == 2
    assert sum(record["severity_counts"].values()) == 2
    assert record["waivers"]["count"] == 1
    assert record["disabled_rules"]["count"] == 1
    assert record["fix"]["findings_before"] == 4
    assert record["fix"]["findings_after"] is None
    assert record["fix"]["edits_applied"] == 0
    # Invalid timestamp is replaced with a generated ISO 8601 UTC one.
    assert record["timestamp"].endswith("Z")
    assert "T" in record["timestamp"]
    json.dumps(record)

    for bad_code, expected in ((None, 1), (True, 1), (-1, 1), (999, 255)):
        record = audit_log.build_record(
            version="test", scan_mode="full", targets={}, exit_code=bad_code
        )
        assert record["exit_code"] == expected, bad_code

    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code=0,
        score=float("inf"),
        timestamp="2026-12-26T00:00:00+00:00",
    )
    assert record["score"] is None
    assert record["timestamp"] == "2026-12-26T00:00:00Z"


def test_windows_paths_reduce_to_basename():
    record = audit_log.build_record(
        version="test",
        scan_mode="compose",
        targets={
            "dockerfile": r"C:\Users\someone\project\Dockerfile",
            "compose_file": r"\\server\share\docker-compose.yml",
        },
        exit_code=0,
        waivers={"ignore_file": r"C:\secret-dir\.docksec-ignore.yml"},
    )
    assert record["targets"]["dockerfile"] == "Dockerfile"
    assert record["targets"]["compose_file"] == "docker-compose.yml"
    assert record["waivers"]["ignore_file"] == ".docksec-ignore.yml"


def test_main_impl_return_value_is_validated(monkeypatch):
    monkeypatch.setattr(cli, "_main_impl", lambda state: None)
    main()  # None means success; must not raise

    monkeypatch.setattr(cli, "_main_impl", lambda state: "bogus")
    with pytest.raises(SystemExit) as raised:
        main()
    assert raised.value.code == 3


def test_partial_append_is_not_retried(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    partial = audit_log.AuditAppendError("disk full", bytes_written=10)
    with patch("docksec.audit_log.append_record", side_effect=partial) as append:
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    assert raised.value.code == 3
    assert append.call_count == 1


def test_fsync_failure_exits_3_with_followup_record(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    real_append = audit_log.append_record

    calls = []

    def fsync_fails(path, record, **kwargs):
        calls.append(record)
        real_append(path, record, **kwargs)
        if len(calls) == 1:
            raise audit_log.AuditAppendError(
                "fsync failed",
                bytes_written=100,
                complete=True,
                fsync_failed=True,
            )

    with patch("docksec.audit_log.append_record", side_effect=fsync_fails) as append:
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    # Durability failure must not exit 0: follow-up record carries 3.
    assert raised.value.code == 3
    assert append.call_count == 2
    records = _read_records(audit_path)
    assert [r["exit_code"] for r in records] == [0, 3]


def test_append_record_partial_write_reports_bytes(tmp_path, monkeypatch):
    path = tmp_path / "audit.ndjson"
    real_write = os.write
    calls = []

    def flaky_write(fd, data):
        calls.append(data)
        if len(calls) == 1:
            return real_write(fd, data[:5])
        raise OSError("disk full")

    monkeypatch.setattr(os, "write", flaky_write)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    assert raised.value.bytes_written == 5
    assert not raised.value.complete


def test_append_record_write_only_file_gets_own_line(tmp_path):
    path = tmp_path / "audit.ndjson"
    path.write_text('{"previous": true}', encoding="utf-8")
    path.chmod(0o200)
    try:
        audit_log.append_record(str(path), {"exit_code": 0})
    finally:
        path.chmod(0o600)
    lines = [
        line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert json.loads(lines[0]) == {"previous": True}
    assert json.loads(lines[1]) == {"exit_code": 0}


def test_image_sanitizer_rejects_free_text_and_fake_digests():
    cases = {
        "user:pa/ss@registry.example/app": "registry.example/app",
        "app@SHA256:" + "a" * 64: f"app@{REDACTED}",
        "app@sha512:" + "a" * 128: f"app@{REDACTED}",
        "app%40sha256%3Asecretvalue": REDACTED,
        "ftp://registry.example/app": REDACTED,
        r"C:\secret\app:latest": REDACTED,
        "not an image at all": REDACTED,
        "registry.example/app@sha256:"
        + "a" * 64: "registry.example/app@sha256:"
        + "a" * 64,
    }
    for raw, expected in cases.items():
        record = audit_log.build_record(
            version="test",
            scan_mode="image_only",
            targets={"image": raw},
            exit_code=0,
        )
        assert record["targets"]["image"] == expected, raw


def test_dashed_token_ids_and_secret_basenames_redacted():
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={"dockerfile": "/srv/passwords.txt"},
        exit_code=0,
        waivers={"ids": ["abcd1234-efgh5678-ijkl9012", "CVE-2026-0001"]},
    )
    assert record["waivers"]["ids"] == [REDACTED, "CVE-2026-0001"]
    assert record["targets"]["dockerfile"] == REDACTED


def test_build_record_container_and_huge_value_guards():
    record = audit_log.build_record(
        version="x" * 100000,
        scan_mode="full",
        targets="not-a-dict",
        exit_code=10**30,
        score=10**30,
        waivers="not-a-dict",
        disabled_rules=["DS002"],
        completeness="not-a-dict",
        fix="not-a-dict",
        error="E" * 100000,
    )
    assert record["exit_code"] == 255
    assert record["score"] is None
    assert record["waivers"]["ids"] == []
    assert record["fix"] is None
    assert len(json.dumps(record)) < 5000
    # Surrogates never reach the JSON encoder.
    record = audit_log.build_record(
        version="test\ud800", scan_mode="full", targets={}, exit_code=0
    )
    json.dumps(record, allow_nan=False).encode("utf-8")


def test_empty_and_null_byte_audit_log_path_exit_2(tmp_path, monkeypatch):
    for bad in ("", "   ", "audit\x00.ndjson"):
        argv = [
            "docksec",
            "--image-only",
            "-i",
            "test:latest",
            "--no-config",
            "--offline",
            "--audit-log",
            bad,
        ]
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
        assert raised.value.code == 2, repr(bad)


def test_fix_rescan_failure_records_files_edited(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from docksec.cli import _AuditState, _apply_autofix

    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12\n", encoding="utf-8")
    args = SimpleNamespace(
        dockerfile=str(dockerfile),
        dry_run=False,
        force=True,
        offline=True,
    )
    results = {
        "json_data": [{"VulnerabilityID": "DS002"}],
        "dockerfile_findings": [{"VulnerabilityID": "DS002"}],
    }
    applied = SimpleNamespace(
        applied=[{"rule": "DS002"}],
        skipped=[],
        backup_path=None,
        diff=lambda name: "diff",
    )
    with (
        patch("docksec.remediation.build_plan", return_value={}),
        patch("docksec.autofix.plan_edits", return_value=([{"rule": "DS002"}], [])),
        patch("docksec.autofix.apply_to_dockerfile", return_value=applied),
        patch("docksec.autofix.rescan", side_effect=RuntimeError("boom")),
    ):
        state = _AuditState(path=str(tmp_path / "audit.ndjson"))
        status = _apply_autofix(MagicMock(), args, results, state)
    info = state.fix
    assert status is False
    assert info["status"] == "failed"
    assert info["files_edited"] == [str(dockerfile)]
    assert info["edits_applied"] == 1
    assert info["rules"] == ["DS002"]
    assert info["findings_after"] is None


def test_close_failure_after_complete_write_is_not_retried(tmp_path, monkeypatch):
    # Major 1: os.close() failing after a complete write+fsync must
    # not discard the complete flag and trigger a duplicate record.
    path = tmp_path / "audit.ndjson"
    real_close = os.close
    calls = []

    def flaky_close(fd):
        calls.append(fd)
        if len(calls) == 2:
            real_close(fd)
            raise OSError("close failed (delayed ENOSPC)")
        return real_close(fd)

    monkeypatch.setattr(os, "close", flaky_close)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    assert raised.value.complete
    assert raised.value.close_failed
    assert raised.value.bytes_written > 0
    assert _read_records(path) == [{"exit_code": 0}]


def test_close_failure_preserves_partial_write_error(tmp_path, monkeypatch):
    path = tmp_path / "audit.ndjson"
    real_write, real_close = os.write, os.close
    writes = []

    def flaky_write(fd, data):
        writes.append(data)
        if len(writes) == 1:
            return real_write(fd, data[:5])
        raise OSError("disk full")

    def flaky_close(fd):
        real_close(fd)
        raise OSError("close failed")

    monkeypatch.setattr(os, "write", flaky_write)
    monkeypatch.setattr(os, "close", flaky_close)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    # The partial-write error wins; close failure is only noted.
    assert raised.value.bytes_written == 5
    assert not raised.value.complete
    assert raised.value.close_failed


def test_non_regular_audit_files_rejected_up_front(tmp_path, monkeypatch):
    # Major 2: /dev/null must not silently discard evidence with
    # exit 0, and a FIFO must not hang the run.
    if os.path.exists("/dev/null"):
        with pytest.raises(OSError):
            audit_log.ensure_audit_file("/dev/null")
        with pytest.raises(OSError):
            audit_log.append_record("/dev/null", {"exit_code": 0})
        argv = [
            "docksec",
            "--image-only",
            "-i",
            "test:latest",
            "--no-config",
            "--offline",
            "--audit-log",
            "/dev/null",
        ]
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
        assert raised.value.code == 2
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "audit.fifo"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            audit_log.ensure_audit_file(str(fifo))
        with pytest.raises(OSError):
            audit_log.append_record(str(fifo), {"exit_code": 0})


def test_append_holds_flock_across_check_and_write(tmp_path, monkeypatch):
    # Major 3: newline check + write + fsync under one exclusive lock.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"
    path.write_text('{"previous": true}', encoding="utf-8")
    real_flock = fcntl.flock
    locked = []
    real_write = os.write

    def recording_flock(fd, operation):
        locked.append(operation)
        return real_flock(fd, operation)

    def write_while_locked(fd, data):
        assert locked == [fcntl.LOCK_EX | fcntl.LOCK_NB]
        return real_write(fd, data)

    monkeypatch.setattr(fcntl, "flock", recording_flock)
    monkeypatch.setattr(os, "write", write_while_locked)
    audit_log.append_record(str(path), {"exit_code": 0})
    assert locked == [fcntl.LOCK_EX | fcntl.LOCK_NB]
    assert _read_records(path)[1] == {"exit_code": 0}


def test_keyboard_interrupt_during_append_records_130(tmp_path, monkeypatch):
    # Major 4: Ctrl-C during the append, nothing landed -> one
    # record carrying 130, and the interrupt still propagates.
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    real_append = audit_log.append_record
    calls = []

    def interrupt_once(path, record, **kwargs):
        calls.append(record)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return real_append(path, record, **kwargs)

    with patch("docksec.audit_log.append_record", side_effect=interrupt_once):
        with pytest.raises(KeyboardInterrupt):
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 130


def test_system_exit_during_append_records_its_code(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    real_append = audit_log.append_record
    calls = []

    def exit_once(path, record, **kwargs):
        calls.append(record)
        if len(calls) == 1:
            raise SystemExit(0)
        return real_append(path, record, **kwargs)

    with patch("docksec.audit_log.append_record", side_effect=exit_once):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    assert raised.value.code == 0
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 0


def test_fix_failure_after_edit_records_files_edited(tmp_path):
    # Major 5: apply edits the file, then raises - the published
    # audit info must still show the edit.
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from docksec.cli import _AuditState, _apply_autofix

    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12\n", encoding="utf-8")
    args = SimpleNamespace(
        dockerfile=str(dockerfile),
        dry_run=False,
        force=True,
        offline=True,
    )
    results = {
        "json_data": [{"VulnerabilityID": "DS002"}],
        "dockerfile_findings": [{"VulnerabilityID": "DS002"}],
    }
    state = _AuditState(path=str(tmp_path / "audit.ndjson"))

    def edit_then_fail(path, plan, dry_run=False, backup=True):
        dockerfile.write_text("FROM python:3.12\nUSER app\n")
        raise OSError("disk full after edit")

    with (
        patch("docksec.remediation.build_plan", return_value={}),
        patch("docksec.autofix.plan_edits", return_value=([{"rule": "DS002"}], [])),
        patch("docksec.autofix.apply_to_dockerfile", side_effect=edit_then_fail),
    ):
        status = _apply_autofix(MagicMock(), args, results, state)
    info = state.fix
    assert status is False
    assert info["status"] == "failed"
    assert info["files_edited"] == [str(dockerfile)]
    assert state.fix is info
    assert state.fix["files_edited"] == [str(dockerfile)]

    # A RuntimeError out of apply (or diff rendering) propagates, but
    # the already-published audit info keeps the edit.
    dockerfile.write_text("FROM python:3.12\n", encoding="utf-8")
    state = _AuditState(path=str(tmp_path / "audit.ndjson"))

    def edit_then_crash(path, plan, dry_run=False, backup=True):
        dockerfile.write_text("FROM python:3.12\nUSER app\n")
        raise RuntimeError("boom")

    with (
        patch("docksec.remediation.build_plan", return_value={}),
        patch("docksec.autofix.plan_edits", return_value=([{"rule": "DS002"}], [])),
        patch("docksec.autofix.apply_to_dockerfile", side_effect=edit_then_crash),
    ):
        with pytest.raises(RuntimeError):
            _apply_autofix(MagicMock(), args, results, state)
    assert state.fix["files_edited"] == [str(dockerfile)]
    assert state.fix["edits_applied"] == 1
    assert state.fix["rules"] == ["DS002"]


def test_exit_code_normalization_matches_process(tmp_path, monkeypatch):
    # Major 6: bool/out-of-range codes normalize once, identically
    # for the record and the process exit.
    audit_path = tmp_path / "audit.ndjson"

    def impl_returning(value):
        def impl(state):
            state.path = str(audit_path)
            return value

        return impl

    monkeypatch.setattr(cli, "_main_impl", impl_returning(False))
    main()  # False is success, recorded as 0
    monkeypatch.setattr(cli, "_main_impl", impl_returning(256))
    main()  # wraps to 0 like a shell reports it
    for value, expected in ((300, 44), (-1, 255), (True, 1)):
        monkeypatch.setattr(cli, "_main_impl", impl_returning(value))
        with pytest.raises(SystemExit) as raised:
            main()
        assert raised.value.code == expected, value
    assert [r["exit_code"] for r in _read_records(audit_path)] == [
        0,
        0,
        44,
        255,
        1,
    ]

    # SystemExit carrying bool/out-of-range codes normalizes too.
    def impl_raising(value):
        def impl(state):
            state.path = str(audit_path)
            raise SystemExit(value)

        return impl

    monkeypatch.setattr(cli, "_main_impl", impl_raising(False))
    with pytest.raises(SystemExit) as raised:
        main()
    assert raised.value.code == 0
    assert type(raised.value.code) is int
    monkeypatch.setattr(cli, "_main_impl", impl_raising(300))
    with pytest.raises(SystemExit) as raised:
        main()
    assert raised.value.code == 44
    assert [r["exit_code"] for r in _read_records(audit_path)][-2:] == [0, 44]


def test_secret_bypasses_closed():
    # Major 7: separator/encoding/homoglyph-split basenames,
    # slash-split image tokens, @word digests, ? before @, and the
    # exception-type slot.
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={
            "dockerfile": "/srv/abcd1234:efgh5678:ijkl9012.yml",
            "compose_file": "/srv/abcd1234;efgh5678=ijkl9012.yml",
            "image": "abcd1234/efgh5678/ijkl9012",
        },
        exit_code=3,
        waivers={"ignore_file": "/srv/%61%62%63%64%65%66%67%68%69%6a.yml"},
        error="A" * 400 + "Error: hunter2secret",
    )
    assert record["targets"]["dockerfile"] == REDACTED
    assert record["targets"]["compose_file"] == REDACTED
    assert record["targets"]["image"] == REDACTED
    assert record["waivers"]["ignore_file"] == REDACTED
    assert "hunter2secret" not in json.dumps(record)
    assert record["error"] == ("Run failed (details omitted from audit record)")

    for raw, expected in {
        "app@blake2b:hunter2secretvalue": f"app@{REDACTED}",
        "app@hunter2secretvalue": f"app@{REDACTED}",
        "registry/app@hunter2secretvalue": f"registry/app@{REDACTED}",
        "user:hunter2secretvalue?@registry/app": REDACTED,
        "user:hunter2secretvalue#@registry/app": REDACTED,
        "registry.example/app:latest": "registry.example/app:latest",
        "myregistry/myapplication:latest": "myregistry/myapplication:latest",
    }.items():
        record = audit_log.build_record(
            version="test",
            scan_mode="image_only",
            targets={"image": raw},
            exit_code=0,
        )
        assert record["targets"]["image"] == expected, raw

    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code=3,
        error="Scanner failed (Abcd1234Efgh5678Ijkl9012Error)",
    )
    assert record["error"] == "Scanner failed"


def test_weird_input_guards():
    # Major 9: cap after sanitizing, no container materialization,
    # huge-score and extreme-timestamp overflow guards.
    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={
            # Long directory must not become the recorded basename;
            # the real basename survives.
            "dockerfile": "/" + "a" * 600 + "/Dockerfile",
            # Over-cap basename is redacted whole, not truncated.
            "compose_file": "/srv/" + "x" * 600,
            "image": "a" * 600,
        },
        exit_code=0,
        score=10**400,
        timestamp="9999-12-31T23:59:59-23:59",
    )
    assert record["targets"]["dockerfile"] == "Dockerfile"
    assert record["targets"]["compose_file"] == REDACTED
    assert record["targets"]["image"] == REDACTED
    assert record["score"] is None
    assert record["timestamp"].endswith("Z")

    record = audit_log.build_record(
        version="test",
        scan_mode="full",
        targets={},
        exit_code=0,
        timestamp="0001-01-01T00:00:00+23:59",
    )
    assert record["timestamp"].endswith("Z")

    # A container is never str()-materialized into a field.
    record = audit_log.build_record(
        version=["x" * 1_000_000] * 1000,
        scan_mode="full",
        targets={"dockerfile": ["Dockerfile"]},
        exit_code=0,
        waivers={"ids": [None, True, 123, "CVE-2026-0001"]},
    )
    assert record["docksec_version"] == REDACTED
    assert record["targets"]["dockerfile"] == REDACTED
    assert record["waivers"]["ids"][:3] == [REDACTED] * 3
    assert record["waivers"]["ids"][3] == "CVE-2026-0001"
    assert len(json.dumps(record)) < 5000


def test_install_skill_rejects_extra_arguments(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["docksec", "install-skill", "--audit-log", "x.ndjson"]
    )
    with patch("docksec.install_skill.install_skill") as install:
        with pytest.raises(SystemExit) as raised:
            main()
    assert raised.value.code == 2
    install.assert_not_called()


def _audit_argv(audit_path):
    return [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]


def test_followup_baseexception_never_false_zero(tmp_path, monkeypatch):
    # A: first append OSError, follow-up SystemExit(0) -> exit 3.
    audit_path = tmp_path / "audit.ndjson"
    calls = []

    def fail_then_exit(path, record, **kwargs):
        calls.append(record)
        if len(calls) == 1:
            raise OSError("disk full")
        raise SystemExit(0)

    with patch("docksec.audit_log.append_record", side_effect=fail_then_exit):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, _audit_argv(audit_path), _scanner(_results()))
    assert raised.value.code == 3


def test_followup_keyboard_interrupt_exits_130(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    calls = []

    def fail_then_interrupt(path, record, **kwargs):
        calls.append(record)
        if len(calls) == 1:
            raise OSError("disk full")
        raise KeyboardInterrupt

    with patch("docksec.audit_log.append_record", side_effect=fail_then_interrupt):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, _audit_argv(audit_path), _scanner(_results()))
    assert raised.value.code == 130


def test_report_error_baseexception_swallowed():
    from docksec.cli import _report_audit_error

    class BadOutput:
        def error(self, message):
            raise SystemExit(0)

    _report_audit_error(BadOutput(), "boom")  # must not raise


def test_close_interrupt_annotated_no_duplicate(tmp_path, monkeypatch):
    # B: KI during close after complete write carries landed state.
    path = tmp_path / "audit.ndjson"
    real_close = os.close
    calls = []

    def interrupt_close(fd):
        calls.append(fd)
        real_close(fd)
        if len(calls) == 2:  # parent-dir close is first
            raise KeyboardInterrupt

    monkeypatch.setattr(os, "close", interrupt_close)
    with pytest.raises(KeyboardInterrupt) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    assert raised.value.audit_complete is True
    assert raised.value.audit_bytes_written > 0
    assert _read_records(path) == [{"exit_code": 0}]


def test_write_interrupt_assumed_landed(tmp_path, monkeypatch):
    path = tmp_path / "audit.ndjson"

    def interrupt_write(fd, data):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "write", interrupt_write)
    with pytest.raises(KeyboardInterrupt) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    assert raised.value.audit_complete is True


def test_flush_failure_exits_3_and_records_3(tmp_path, monkeypatch):
    # C: broken pipe on stdout flush -> runtime failure, record agrees.
    audit_path = tmp_path / "audit.ndjson"
    real_stdout = sys.stdout

    class BrokenStdout:
        def write(self, text):
            return len(text)

        def flush(self):
            raise BrokenPipeError("pipe closed")

        def fileno(self):
            raise OSError("no fd")

        def isatty(self):
            return False

    monkeypatch.setattr(sys, "stdout", BrokenStdout())
    try:
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, _audit_argv(audit_path), _scanner(_results()))
    finally:
        monkeypatch.setattr(sys, "stdout", real_stdout)
    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert records[-1]["exit_code"] == 3


def test_homoglyph_token_basename_redacted():
    # D: fullwidth/Cyrillic tokens count toward the token length.
    fullwidth = "".join(chr(0xFF41 + (i % 26)) for i in range(32))
    cyrillic_mixed = ("abcd1234\u0435" * 4)[:32]
    for name in (fullwidth + ".yml", cyrillic_mixed + ".yml"):
        record = audit_log.build_record(
            version="2026.12.26",
            scan_mode="full",
            targets={"dockerfile": name, "image": None, "compose_file": None},
            exit_code=0,
        )
        assert record["targets"]["dockerfile"] == REDACTED


def test_image_split_token_chunk_sizes_redacted():
    # E: small mixed chunks, digit-only segments, behind a host.
    for image in (
        "abcd123/efgh567/ijkl901/mnop345:latest",
        "abcd1234/56789012/34567890:latest",
        "registry.example.com/abcd123/efgh567/ijkl901:latest",
        "12345678/90123456/78901234:latest",
    ):
        record = audit_log.build_record(
            version="2026.12.26",
            scan_mode="full",
            targets={"dockerfile": None, "image": image, "compose_file": None},
            exit_code=0,
        )
        assert record["targets"]["image"] == REDACTED, image
    legit = audit_log.build_record(
        version="2026.12.26",
        scan_mode="full",
        targets={
            "dockerfile": None,
            "image": "myregistry/myapplication:latest",
            "compose_file": None,
        },
        exit_code=0,
    )
    assert legit["targets"]["image"] == "myregistry/myapplication:latest"


def test_identity_swap_rejected(tmp_path):
    # F: file replaced after ensure -> append refuses, other file intact.
    path = tmp_path / "audit.ndjson"
    other = tmp_path / "other.txt"
    other.write_text("keep me", encoding="utf-8")
    identity = audit_log.ensure_audit_file(str(path))
    path.unlink()
    path.symlink_to(other)
    with pytest.raises(audit_log.AuditAppendError):
        audit_log.append_record(str(path), {"exit_code": 0}, expected_identity=identity)
    assert other.read_text(encoding="utf-8") == "keep me"


def test_identity_swap_to_dangling_symlink_does_not_create_target(tmp_path):
    path = tmp_path / "audit.ndjson"
    victim = tmp_path / "victim_created.txt"
    identity = audit_log.ensure_audit_file(str(path))
    path.unlink()
    path.symlink_to(victim)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0}, expected_identity=identity)
    assert not victim.exists()
    assert raised.value.bytes_written == 0
    assert raised.value.complete is False
    assert "changed identity" in str(raised.value)


def test_flock_timeout_bounded(tmp_path):
    # G: a held lock times out instead of hanging forever.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"
    path.write_text("", encoding="utf-8")
    fd = os.open(str(path), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(audit_log.AuditAppendError):
            audit_log.append_record(str(path), {"exit_code": 0}, lock_timeout=0.2)
    finally:
        os.close(fd)


def test_parent_dir_fsynced(tmp_path, monkeypatch):
    # H: parent directory fsync happens on append.
    path = tmp_path / "audit.ndjson"
    real_fsync = os.fsync
    synced = []

    def recording_fsync(fd):
        synced.append(os.fstat(fd).st_mode)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    audit_log.append_record(str(path), {"exit_code": 0})
    import stat as stat_mod

    assert any(stat_mod.S_ISDIR(mode) for mode in synced)


def test_decimal_exit_code_rejected_fast():
    # I: compact huge Decimal must not materialize a giant int.
    from decimal import Decimal
    from fractions import Fraction

    for value in (Decimal("1e999999"), Decimal("5.9"), Fraction(7, 2)):
        record = audit_log.build_record(
            version="2026.12.26",
            scan_mode="full",
            targets={"dockerfile": None, "image": None, "compose_file": None},
            exit_code=value,
        )
        assert record["exit_code"] == 1


def test_rich_broken_pipe_exits_3_and_records_3(tmp_path):
    # Real pipe, read end already closed: the first Rich render gets
    # BrokenPipeError mid-scan. Rich's default on_broken_pipe raised
    # SystemExit(1) - the --fail-on gate code - so a clean scan piped
    # to `head` exited 1 and the record corroborated a false gate
    # failure. Lost output is a runtime failure: exit 3, record 3.
    audit_path = tmp_path / "audit.ndjson"
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\nUSER app\n", encoding="utf-8"
    )
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (repo_root, env.get("PYTHONPATH", "")) if part
    )
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from docksec.cli import main; main()",
                "Dockerfile",
                "--scan-only",
                "--no-config",
                "--offline",
                "--audit-log",
                str(audit_path),
            ],
            cwd=tmp_path,
            stdout=write_fd,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=120,
        )
    finally:
        os.close(write_fd)
    assert proc.returncode == 3, proc.stderr
    records = _read_records(audit_path)
    assert [record["exit_code"] for record in records] == [3]


def test_scheme_token_userinfo_single_label_host_dropped():
    # With a scheme, '@' is the userinfo separator even when the
    # userinfo is a bare token and the host has no dot or path:
    # https://<token>@registry must not record the token as a name
    # with a redacted digest attempt.
    for image, expected in (
        (
            "https://glpat-abcdefghijklmnopqrst@registry",
            "https://registry",
        ),
        ("docker://token@host", "docker://host"),
        ("https://user@registry", "https://registry"),
        (
            "oci://user:pass@registry.example/app:latest",
            "oci://registry.example/app:latest",
        ),
    ):
        record = audit_log.build_record(
            version="2026.12.26",
            scan_mode="full",
            targets={"dockerfile": None, "image": image, "compose_file": None},
            exit_code=0,
        )
        assert record["targets"]["image"] == expected, image


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_new_audit_file_and_dirs_are_owner_only(tmp_path):
    # Audit evidence is sensitive: a newly created log is 0o600 and
    # directories created for it are 0o700 (umask can only narrow).
    audit_path = tmp_path / "evidence" / "audit.ndjson"
    audit_log.append_record(str(audit_path), {"exit_code": 0})
    assert audit_path.stat().st_mode & 0o777 == 0o600
    assert audit_path.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_existing_audit_file_mode_is_respected(tmp_path):
    # Appending never chmods an existing log the user set up.
    audit_path = tmp_path / "audit.ndjson"
    audit_path.write_text("{}\n", encoding="utf-8")
    audit_path.chmod(0o640)
    audit_log.append_record(str(audit_path), {"exit_code": 0})
    assert audit_path.stat().st_mode & 0o777 == 0o640


def test_long_rule_ids_gap_codes_and_standard_basenames_not_redacted():
    rule_ids = [
        "compose-missing-healthcheck",
        "compose-docker-socket-mount",
        "compose-dangerous-capabilities",
        "compose-disabled-security-opt",
        "compose-env-file-secret-risk",
        "compose-latest-or-untagged-image",
        "compose-no-network-segmentation",
        "compose-plaintext-secret-env",
        "compose-port-bound-all-interfaces",
        "compose-sensitive-host-mount",
        "dockerfile-ai-baked-credential",
        "dockerfile-ai-unverified-model-download",
        "image-unexpected-signer",
    ]
    gap_codes = [
        "COMPOSE_SERVICE_SCAN_FAILED",
        "COMPOSE_DOCKERFILE_NOT_FOUND",
        "COMPOSE_INCLUDE_NOT_SCANNED",
        "IMAGE_SIGNATURE_NOT_CHECKED",
    ]
    basenames = [
        "docker-compose.override.yml",
        "docker-compose.production.yml",
        "Dockerfile.production.linux",
        "docker-compose-insecure.yml",
        "Dockerfile.ai-serving-hardened",
        "Dockerfile.ai-serving-insecure",
        "Dockerfile.golang-multistage",
        "docker-compose.staging-v2.yml",
    ]

    record = audit_log.build_record(
        version="2026.12.29.1",
        scan_mode="compose",
        targets={
            "dockerfile": "/repo/examples/dockerfile/Dockerfile.ai-serving-hardened",
            "image": None,
            "compose_file": "/repo/docker-compose.production.yml",
        },
        exit_code=1,
        waivers={
            "count": len(rule_ids),
            "ids": rule_ids,
            "configured_ids": rule_ids,
            "ignore_file": "/repo/.docksec-ignore.production.yml",
        },
        disabled_rules={
            "count": len(rule_ids),
            "ids": rule_ids,
            "configured": rule_ids,
        },
        completeness={
            "complete": False,
            "has_detection_gap": True,
            "has_remediation_gap": False,
            "gaps": [
                {"impact": "detection", "code": code, "message": "raw detail"}
                for code in gap_codes
            ],
        },
        fix={
            "status": "applied",
            "dry_run": False,
            "files_edited": [f"/repo/{name}" for name in basenames],
            "findings_before": 1,
            "findings_after": 0,
            "edits_applied": 1,
            "rules": rule_ids,
        },
    )

    assert record["targets"]["dockerfile"] == "Dockerfile.ai-serving-hardened"
    assert record["targets"]["compose_file"] == "docker-compose.production.yml"
    assert record["waivers"]["ids"] == rule_ids
    assert record["waivers"]["configured_ids"] == rule_ids
    assert record["waivers"]["ignore_file"] == ".docksec-ignore.production.yml"
    assert record["disabled_rules"]["ids"] == rule_ids
    assert record["disabled_rules"]["configured"] == rule_ids
    assert record["fix"]["files_edited"] == basenames
    assert record["fix"]["rules"] == rule_ids
    assert [gap["code"] for gap in record["completeness"]["gaps"]] == gap_codes
    assert record["completeness"]["gaps"][0]["message"] == (
        "One or more compose services could not be scanned."
    )


def test_all_source_of_truth_rule_ids_and_gap_codes_pass_audit_sanitizer():
    import ast
    from pathlib import Path

    from docksec import eol, findings, provenance

    repo_root = Path(__file__).resolve().parent.parent

    completeness_tree = ast.parse(
        (repo_root / "docksec" / "completeness.py").read_text(encoding="utf-8")
    )
    gap_codes = {
        node.args[0].value
        for node in ast.walk(completeness_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("detection_gap", "remediation_gap")
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    }

    compose_tree = ast.parse(
        (repo_root / "docksec" / "compose_scanner.py").read_text(encoding="utf-8")
    )
    compose_ids = {
        node.value
        for node in ast.walk(compose_tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.startswith("compose-")
    }

    rules_dir = repo_root / "docs" / "rules"
    documented_ids = {
        path.stem for path in rules_dir.glob("*.md") if path.name != "README.md"
    }

    registry_ids = {
        findings.AI_PICKLE_MODEL_RULE,
        findings.AI_UNVERIFIED_DOWNLOAD_RULE,
        findings.AI_BAKED_CREDENTIAL_RULE,
        eol.RULE_ID,
        provenance.RULE_UNSIGNED,
        provenance.RULE_WRONG_SIGNER,
    }

    all_ids = (
        gap_codes
        | compose_ids
        | documented_ids
        | registry_ids
        | set(audit_log._GAP_MESSAGES)
    )
    assert gap_codes
    assert compose_ids
    assert documented_ids

    for identifier in sorted(all_ids):
        assert audit_log._sanitize_id(identifier) == identifier
        assert identifier.lower() in audit_log._KNOWN_AUDIT_IDS

    # Keep _KNOWN_AUDIT_IDS in exact sync with the real registries.
    assert audit_log._KNOWN_AUDIT_IDS == {item.lower() for item in all_ids}


def test_passphrase_and_token_secrets_still_redacted():
    secret_ids = [
        "correct-horse-battery-staple",
        "hunter-two-long-password-here",
        "my_database_root_password_value",
        "SOME_LONG_UPPERCASE_SECRET_VALUE",
        "baresecretvalue1234567890abcdef",
        "prefix-abcdefghijklmnopqrstuvwxyz",
        "abcd1234-efgh5678-ijkl9012",
        "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "12345678-90123456-78901234",
        "my-service-prod-1234567890abcdef",
        "AbCdEfGh-IjKlMnOp-QrStUvWx",
        "aBcDeFgH-iJkLmNoP-qRsTuVwX",
    ]
    secret_paths = [
        "/srv/correct-horse-battery-staple.yml",
        "/srv/Dockerfile.correct-horse-battery-staple",
        "/srv/docker-compose.correct-horse-battery-staple.yml",
        "/srv/AbCdEfGh-IjKlMnOp-QrStUvWx.yml",
        "/srv/my-service-prod-1234567890abcdef.yml",
    ]
    record = audit_log.build_record(
        version="2026.12.29.1",
        scan_mode="full",
        targets={
            "dockerfile": secret_paths[1],
            "image": None,
            "compose_file": secret_paths[2],
        },
        exit_code=0,
        waivers={
            "count": len(secret_ids),
            "ids": secret_ids,
            "ignore_file": secret_paths[0],
        },
        fix={
            "status": "applied",
            "dry_run": False,
            "files_edited": secret_paths,
            "findings_before": 1,
            "findings_after": 0,
            "edits_applied": 1,
            "rules": secret_ids,
        },
    )

    assert record["waivers"]["ids"] == [REDACTED] * len(secret_ids)
    assert record["waivers"]["ignore_file"] == REDACTED
    assert record["targets"]["dockerfile"] == REDACTED
    assert record["targets"]["compose_file"] == REDACTED
    assert record["fix"]["files_edited"] == [REDACTED] * len(secret_paths)
    assert record["fix"]["rules"] == [REDACTED] * len(secret_ids)
