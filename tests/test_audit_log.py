"""Tests for the append-only --audit-log NDJSON record."""

import json
import os
import sys
from unittest.mock import Mock, patch

import pytest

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
    assert REDACTED in serialized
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
    assert record["fix"]["files_edited"] == [str(dockerfile)]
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


def test_append_failure_once_records_follow_up_with_exit_3(
    tmp_path, monkeypatch
):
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

    def fail_once(path, record):
        attempts.append(record)
        if len(attempts) == 1:
            raise OSError("disk full")
        return real_append(path, record)

    with patch("docksec.audit_log.append_record", side_effect=fail_once):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 3
    assert "Audit log write failed" in records[0]["error"]


def test_append_failure_once_keeps_gated_record_exit_1(
    tmp_path, monkeypatch
):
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

    def fail_once(path, record):
        attempts.append(record)
        if len(attempts) == 1:
            raise OSError("disk full")
        return real_append(path, record)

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


def test_unexpected_audit_error_at_end_of_clean_run_exits_3(
    tmp_path, monkeypatch
):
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

    with patch(
        "docksec.audit_log.append_record", side_effect=RuntimeError("boom")
    ):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, _scanner(_results()))

    assert raised.value.code == 3


def test_audit_scan_mode_branches():
    from types import SimpleNamespace

    from docksec.cli import _audit_scan_mode

    def args(**kw):
        base = dict(
            compose=None, image_only=False, ai_only=False, scan_only=False
        )
        base.update(kw)
        return SimpleNamespace(**base)

    assert _audit_scan_mode(args(), {"scan_mode": "compose"}) == "compose"
    assert (
        _audit_scan_mode(args(compose="docker-compose.yml"), None) == "compose"
    )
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


def test_uncaught_exception_records_exit_code_1(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.ndjson"
    scanner = _scanner(_results())
    # A non-KeyboardInterrupt BaseException: not caught by the scan
    # body, so main() records it with exit code 1.
    scanner.run_image_only_scan.side_effect = GeneratorExit()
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

    with pytest.raises(GeneratorExit):
        _run(tmp_path, monkeypatch, argv, scanner)

    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 1
    assert "GeneratorExit" in record["error"]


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
    config_path.write_text(
        "rules:\n  disabled:\n    - DS002\n", encoding="utf-8"
    )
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
    assert [f["VulnerabilityID"] for f in results["json_data"]] == [
        "CVE-2026-0002"
    ]

    # A disabled (no --audit-log) state also records nothing.
    state = _AuditState()
    state.update(disabled_rule_ids=["DS002"])
    state.set_error("boom")
    assert state.disabled_rule_ids == []
    assert state.error is None
