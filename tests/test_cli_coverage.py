"""CLI exit-path tests: usage errors, audit-write interrupts, lost output,
AI/autofix failure handling, and the broken-pipe console.

These drive ``docksec.cli.main`` end to end (argument parsing, output
configuration, audit record) with only the external boundaries mocked -
the scanner, the AI provider, and filesystem failures - matching the
style of tests/test_audit_log.py.
"""

import json
import os
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

import docksec.cli as cli
from docksec import audit_log, output
from docksec.cli import main
from docksec.console import DockSecConsole


@pytest.fixture(autouse=True)
def _restore_output_state():
    """main() reconfigures the shared output layer; do not leak it."""
    state = dict(output._state)
    console = output._console
    yield
    output._state.clear()
    output._state.update(state)
    output._console = console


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


def _run(tmp_path, monkeypatch, argv, scanner=None, scanner_error=None):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", argv)
    if scanner_error is not None:
        scanner_patch = patch(
            "docksec.docker_scanner.DockerSecurityScanner",
            side_effect=scanner_error,
        )
    else:
        scanner_patch = patch(
            "docksec.docker_scanner.DockerSecurityScanner",
            return_value=scanner,
        )
    with patch.dict(os.environ, {}, clear=True):
        with scanner_patch:
            main()


def _image_argv(audit_path):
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


# ---------------------------------------------------------------------------
# Audit append interrupts and durability failures
# ---------------------------------------------------------------------------


def test_followup_append_reporting_complete_record_is_not_retried_again(
    tmp_path, monkeypatch, capsys
):
    # The first append landed a complete record but its fsync failed, so a
    # follow-up record carrying exit 3 is attempted. That follow-up also
    # reports a complete record with a durability failure: the run must
    # exit 3, report the failure, and not append a third record.
    audit_path = tmp_path / "audit.ndjson"
    durability = audit_log.AuditAppendError(
        "fsync failed", bytes_written=100, complete=True, fsync_failed=True
    )
    with patch(
        "docksec.audit_log.append_record", side_effect=[durability, durability]
    ) as append:
        with pytest.raises(SystemExit) as raised:
            _run(
                tmp_path,
                monkeypatch,
                _image_argv(audit_path),
                _scanner(_results()),
            )
    assert raised.value.code == 3
    assert append.call_count == 2
    assert "Cannot write to --audit-log" in capsys.readouterr().out


def test_interrupt_after_audit_record_landed_is_not_retried(
    tmp_path, monkeypatch
):
    # Ctrl-C during the append's close, after the record already landed
    # (append_record annotates the interrupt): a second append would
    # duplicate the record, so the interrupt propagates untouched.
    audit_path = tmp_path / "audit.ndjson"
    interrupt = KeyboardInterrupt()
    interrupt.audit_complete = True
    interrupt.audit_bytes_written = 100
    with patch(
        "docksec.audit_log.append_record", side_effect=interrupt
    ) as append:
        with pytest.raises(KeyboardInterrupt):
            _run(
                tmp_path,
                monkeypatch,
                _image_argv(audit_path),
                _scanner(_results()),
            )
    assert append.call_count == 1


def test_failed_followup_after_interrupt_keeps_original_interrupt(
    tmp_path, monkeypatch
):
    # Ctrl-C during the append before anything landed: one follow-up
    # record carrying 130 is attempted. If that write also fails, the
    # original interrupt - not the write error - is what the user sees.
    audit_path = tmp_path / "audit.ndjson"
    with patch(
        "docksec.audit_log.append_record",
        side_effect=[KeyboardInterrupt(), OSError("disk full")],
    ) as append:
        with pytest.raises(KeyboardInterrupt):
            _run(
                tmp_path,
                monkeypatch,
                _image_argv(audit_path),
                _scanner(_results()),
            )
    assert append.call_count == 2


# ---------------------------------------------------------------------------
# Lost output and uncaught failures in main()
# ---------------------------------------------------------------------------


def test_flush_failure_after_successful_run_exits_3_and_records_3(
    tmp_path, monkeypatch
):
    # The run itself succeeds (--print-config-schema returns 0) but its
    # buffered stdout cannot be flushed because the pipe is gone. Lost
    # output is a runtime failure: exit 3, and the record agrees.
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
            _run(
                tmp_path,
                monkeypatch,
                [
                    "docksec",
                    "--print-config-schema",
                    "--audit-log",
                    str(audit_path),
                ],
                _scanner(_results()),
            )
    finally:
        monkeypatch.setattr(sys, "stdout", real_stdout)
    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 3
    assert records[0]["error"] == "Scan failed"


def test_uncaught_failure_exits_3_and_records_3(tmp_path, monkeypatch):
    # An unexpected defect outside the scan block must not escape as a
    # traceback exiting 1 while the audit record claims something else:
    # main() converts it to the documented runtime-error code 3.
    audit_path = tmp_path / "audit.ndjson"

    def broken_config_load(args, output_module):
        raise RuntimeError("config loader defect")

    monkeypatch.setattr(cli, "_load_project_config", broken_config_load)
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, _image_argv(audit_path), _scanner(_results()))
    assert raised.value.code == 3
    records = _read_records(audit_path)
    assert len(records) == 1
    assert records[0]["exit_code"] == 3
    assert records[0]["error"] == "RuntimeError: run failed"


@pytest.mark.parametrize("json_mode", [False, True], ids=["text", "json"])
def test_uncaught_failure_prints_the_reason(
    tmp_path, monkeypatch, capsys, json_mode
):
    # Exit code 3 alone does not say what to fix. The terminal shows the
    # reason (on stderr with --json); the audit record keeps the type only.
    audit_path = tmp_path / "audit.ndjson"

    def broken_config_load(args, output_module):
        raise ValueError("Invalid llm_provider: gemini")

    monkeypatch.setattr(cli, "_load_project_config", broken_config_load)
    argv = _image_argv(audit_path) + (["--json"] if json_mode else [])
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    assert raised.value.code == 3
    captured = capsys.readouterr()
    shown, other = captured.out, captured.err
    if json_mode:
        shown, other = other, shown
    assert "ValueError: Invalid llm_provider: gemini" in shown
    assert other == ""
    assert "gemini" not in audit_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Config-file and argument-combination usage errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "config_text, message",
    [
        (None, "Config file not found"),
        ("severty: HIGH\n", "unknown setting"),
    ],
    ids=["missing-config-file", "invalid-config-file"],
)
def test_bad_config_file_exits_2_and_records_usage_error(
    tmp_path, monkeypatch, capsys, config_text, message
):
    # _load_project_config exits 2 itself for a missing or invalid
    # explicitly named config file; main() still records the usage error.
    config_path = tmp_path / ".docksec.yml"
    if config_text is not None:
        config_path.write_text(config_text, encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        "--image-only",
        "-i",
        "test:latest",
        "--config",
        str(config_path),
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, _scanner(_results()))
    assert raised.value.code == 2
    assert message in capsys.readouterr().out
    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 2
    assert records[0]["error"] == "Usage error"


@pytest.mark.parametrize(
    "extra_args, message",
    [
        (
            ["--fix", "--compose", "docker-compose.yml"],
            "compose changes alter runtime topology",
        ),
        (["--fix"], "--fix requires a Dockerfile path"),
        (["--dry-run"], "--dry-run applies to --fix"),
        (
            ["--image-only", "--ai-only", "-i", "test:latest"],
            "--image-only and --ai-only cannot be used together",
        ),
        (
            ["--image-only", "--scan-only", "-i", "test:latest"],
            "--image-only and --scan-only cannot be used together",
        ),
        (
            ["--ai-only", "--scan-only", "Dockerfile"],
            "--ai-only and --scan-only cannot be used together",
        ),
        (["MissingDockerfile"], "Dockerfile not found at MissingDockerfile"),
        (["--image-only"], "Image name is required for image-only scanning"),
        (
            ["--compose"],
            "Could not auto-detect a docker-compose file",
        ),
        (
            ["--compose", "missing-compose.yml"],
            "Compose file not found at missing-compose.yml",
        ),
    ],
    ids=[
        "fix-with-compose",
        "fix-without-dockerfile",
        "dry-run-without-fix",
        "image-only-with-ai-only",
        "image-only-with-scan-only",
        "ai-only-with-scan-only",
        "dockerfile-not-found",
        "image-only-without-image",
        "compose-auto-detect-fails",
        "compose-file-not-found",
    ],
)
def test_invalid_argument_combinations_exit_2(
    tmp_path, monkeypatch, capsys, extra_args, message
):
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        *extra_args,
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    scanner = _scanner(_results())
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)
    assert raised.value.code == 2
    assert message in capsys.readouterr().out
    # A usage error is rejected before any scanning happens.
    scanner.run_full_scan.assert_not_called()
    scanner.run_image_only_scan.assert_not_called()
    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 2
    assert records[0]["error"] == "Usage error"


def test_empty_dockerfile_for_ai_analysis_exits_2(
    tmp_path, monkeypatch, capsys
):
    # The default mode runs the AI pass over the Dockerfile; an empty
    # file gives it nothing to analyse, which is a usage error, not a
    # scan of nothing reported as success.
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("", encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"
    argv = [
        "docksec",
        str(dockerfile),
        "--no-config",
        "--audit-log",
        str(audit_path),
    ]
    scanner = _scanner(_results())
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)
    assert raised.value.code == 2
    assert "No Dockerfile content found." in capsys.readouterr().out
    scanner.run_full_scan.assert_not_called()
    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 2
    assert records[0]["error"] == "No input content found"


# ---------------------------------------------------------------------------
# Scanner / AI failures inside a run
# ---------------------------------------------------------------------------


def test_ai_failure_exits_3_but_scan_reports_still_written(
    tmp_path, monkeypatch, capsys
):
    # The AI correlation pass is optional analysis over the scanner
    # findings: when the provider is unavailable the findings and
    # reports still stand, but the run exits 3 and says why.
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12\nUSER app\n", encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"
    results = _results(
        [],
        scan_mode="full",
        dockerfile_path=str(dockerfile),
        dockerfile_findings=[],
        dockerfile_scan={"skipped": False, "success": True},
        image_scan={"skipped": True, "success": True},
    )
    scanner = _scanner(results)
    argv = [
        "docksec",
        str(dockerfile),
        "--no-config",
        "--no-eol",
        "--no-epss",
        "--no-kev",
        "--audit-log",
        str(audit_path),
    ]
    with patch(
        "docksec.utils.get_llm",
        side_effect=RuntimeError("no API key configured"),
    ):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, monkeypatch, argv, scanner)
    assert raised.value.code == 3
    assert "AI analysis failed: no API key configured" in capsys.readouterr().out
    scanner.generate_all_reports.assert_called_once()
    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 3
    assert records[0]["error"] == "AI analysis failed"



@pytest.mark.parametrize("failure_stage", ["volume_content", "topology"])
def test_compose_redaction_failure_skips_ai_and_exits_3(
    tmp_path, monkeypatch, mocker, failure_stage
):
    from docksec.redact import ComposeVolumeRedactionError

    compose_file = tmp_path / "compose.yaml"
    compose_file.write_text(
        "services:\n"
        "  web:\n"
        "    image: nginx:latest\n"
        "    volumes:\n"
        "      - /srv/app:/app\n",
        encoding="utf-8",
    )
    audit_path = tmp_path / "audit.ndjson"

    results = _results(
        [],
        scan_mode="compose",
        dockerfile_path=str(compose_file),
        dockerfile_scan={"skipped": False, "success": True},
        image_scan={"skipped": False, "success": True},
        total_services=1,
    )
    scanner = _scanner(results)

    orchestrator = mocker.patch(
        "docksec.compose_scanner.ComposeOrchestrator"
    )
    orchestrator.return_value.run_full_scan.return_value = results

    topology = {
        "services": {
            "web": {
                "image": "nginx:latest",
                "volumes": ["/srv/app:/app"],
            }
        }
    }
    mocker.patch(
        "docksec.cli._load_compose_topology",
        return_value=topology,
    )
    mocker.patch("docksec.chains.detect", return_value=[])

    ai_call = mocker.patch("docksec.cli._run_ai_correlation")

    if failure_stage == "volume_content":
        mocker.patch(
            "docksec.redact.redact_compose_volume_content",
            side_effect=ComposeVolumeRedactionError("unsupported YAML"),
        )
    else:
        mocker.patch(
            "docksec.redact.redact_compose_topology",
            side_effect=ComposeVolumeRedactionError("unsupported topology"),
        )

    argv = [
        "docksec",
        "--compose", str(compose_file),
        "--no-config",
        "--no-eol",
        "--no-epss",
        "--no-kev",
        "--audit-log", str(audit_path),
        "--output-dir", str(tmp_path),
    ]

    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)

    assert raised.value.code == 3
    ai_call.assert_not_called()
    scanner.generate_all_reports.assert_called_once()

    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 3
    assert records[0]["error"] == "AI analysis failed"

def test_scanner_import_error_exits_3(tmp_path, monkeypatch, capsys):
    # A scanner module that cannot be imported (broken install, missing
    # optional dependency) is a runtime error with its own message, not
    # a generic scan failure.
    audit_path = tmp_path / "audit.ndjson"
    with pytest.raises(SystemExit) as raised:
        _run(
            tmp_path,
            monkeypatch,
            _image_argv(audit_path),
            scanner_error=ImportError("No module named 'trivy'"),
        )
    assert raised.value.code == 3
    assert "Scanner modules not found" in capsys.readouterr().out
    records = _read_records(audit_path)
    assert records[0]["exit_code"] == 3
    assert records[0]["error"] == "Scanner modules not found"


# ---------------------------------------------------------------------------
# --fix outcomes
# ---------------------------------------------------------------------------

_DOCKERFILE_CONTENT = 'FROM ubuntu:22.04\nCMD ["/opt/app/start"]\n'


def _fix_run(tmp_path, monkeypatch, dockerfile, audit_path, extra_args):
    """Run --scan-only --fix against a DS002 (runs-as-root) finding."""
    finding = {
        "VulnerabilityID": "DS002",
        "Severity": "HIGH",
        "Title": "Container runs as root",
        "PkgName": "dockerfile",
        "Line": 1,
        "Target": str(dockerfile),
    }
    results = _results(
        [finding],
        scan_mode="full",
        dockerfile_path=str(dockerfile),
        dockerfile_findings=[finding],
        dockerfile_scan={"skipped": False, "success": True},
        image_scan={"skipped": True, "success": True},
    )
    scanner = _scanner(results)
    argv = [
        "docksec",
        str(dockerfile),
        "--scan-only",
        "--fix",
        *extra_args,
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    _run(tmp_path, monkeypatch, argv, scanner)
    return scanner


def test_fix_dry_run_shows_diff_and_changes_nothing(
    tmp_path, monkeypatch, capsys
):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(_DOCKERFILE_CONTENT, encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"

    _fix_run(tmp_path, monkeypatch, dockerfile, audit_path, ["--dry-run"])

    assert dockerfile.read_text(encoding="utf-8") == _DOCKERFILE_CONTENT
    assert not (tmp_path / "Dockerfile.bak").exists()
    out = capsys.readouterr().out
    assert "+USER" in out
    assert "Dry run: no files were changed." in out
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 0
    assert record["fix"]["status"] == "dry_run"
    assert record["fix"]["dry_run"] is True
    assert record["fix"]["files_edited"] == []
    assert record["fix"]["edits_applied"] == 1
    assert record["fix"]["rules"] == ["DS002"]


def test_fix_refuses_dirty_working_tree(tmp_path, monkeypatch, capsys):
    # git is the undo for --fix edits, so a Dockerfile with uncommitted
    # changes is refused unless --force: nothing is edited, the run
    # exits 3, and the record says the fix was refused.
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(_DOCKERFILE_CONTENT, encoding="utf-8")
    for command in (
        ["git", "init", "-q"],
        ["git", "config", "user.email", "t@t.t"],
        ["git", "config", "user.name", "t"],
        ["git", "add", "Dockerfile"],
        ["git", "-c", "commit.gpgsign=false", "commit", "-qm", "init"],
    ):
        subprocess.run(command, cwd=tmp_path, check=True)
    modified = "# local edit\n" + _DOCKERFILE_CONTENT
    dockerfile.write_text(modified, encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"

    with pytest.raises(SystemExit) as raised:
        _fix_run(tmp_path, monkeypatch, dockerfile, audit_path, [])

    assert raised.value.code == 3
    assert dockerfile.read_text(encoding="utf-8") == modified
    assert not (tmp_path / "Dockerfile.bak").exists()
    assert "has uncommitted changes" in capsys.readouterr().out
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 3
    assert record["error"] == "Automatic fixes could not be applied"
    assert record["fix"]["status"] == "refused_dirty_working_tree"
    assert record["fix"]["files_edited"] == []
    assert record["fix"]["edits_applied"] == 0


def test_fix_when_dockerfile_deleted_during_scan(tmp_path, monkeypatch, capsys):
    # The Dockerfile vanishes between the scan and the fix (another
    # process, a cleanup job): applying the planned edit fails, the
    # record must not claim any file was edited, and the run exits 3.
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(_DOCKERFILE_CONTENT, encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"

    finding = {
        "VulnerabilityID": "DS002",
        "Severity": "HIGH",
        "Title": "Container runs as root",
        "PkgName": "dockerfile",
        "Line": 1,
        "Target": str(dockerfile),
    }
    results = _results(
        [finding],
        scan_mode="full",
        dockerfile_path=str(dockerfile),
        dockerfile_findings=[finding],
        dockerfile_scan={"skipped": False, "success": True},
        image_scan={"skipped": True, "success": True},
    )
    scanner = _scanner(results)

    def delete_then_report(severity):
        dockerfile.unlink()
        return results

    scanner.run_full_scan.side_effect = delete_then_report
    argv = [
        "docksec",
        str(dockerfile),
        "--scan-only",
        "--fix",
        "--dry-run",
        "--no-config",
        "--offline",
        "--audit-log",
        str(audit_path),
    ]
    with pytest.raises(SystemExit) as raised:
        _run(tmp_path, monkeypatch, argv, scanner)

    assert raised.value.code == 3
    assert not dockerfile.exists()
    assert "Could not apply fixes" in capsys.readouterr().out
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 3
    assert record["error"] == "Automatic fixes could not be applied"
    assert record["fix"]["status"] == "failed"
    assert record["fix"]["files_edited"] == []
    assert record["fix"]["edits_applied"] == 0
    assert record["fix"]["rules"] == []


def test_fix_apply_permission_error_leaves_file_and_record_clean(
    tmp_path, monkeypatch, capsys
):
    # The edit cannot be written (read-only filesystem): the file keeps
    # its original content and the audit record claims no edit, rather
    # than the tentative applied state published before the attempt.
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(_DOCKERFILE_CONTENT, encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"

    with patch(
        "docksec.autofix.apply_to_dockerfile",
        side_effect=PermissionError("read-only file system"),
    ):
        with pytest.raises(SystemExit) as raised:
            _fix_run(
                tmp_path, monkeypatch, dockerfile, audit_path, ["--force"]
            )

    assert raised.value.code == 3
    assert dockerfile.read_text(encoding="utf-8") == _DOCKERFILE_CONTENT
    assert "Could not apply fixes" in capsys.readouterr().out
    record = _read_records(audit_path)[0]
    assert record["exit_code"] == 3
    assert record["fix"]["status"] == "failed"
    assert record["fix"]["files_edited"] == []
    assert record["fix"]["edits_applied"] == 0
    assert record["fix"]["rules"] == []


# ---------------------------------------------------------------------------
# Broken-pipe console and lazy console creation
# ---------------------------------------------------------------------------


def test_broken_pipe_redirects_streams_to_devnull_and_exits_3(
    tmp_path, monkeypatch
):
    # Rich calls on_broken_pipe when the reader of a pipe goes away.
    # The console's stream and stdout are redirected to /dev/null so
    # the shutdown flush cannot override the exit code, and the exit
    # is 3 (lost output), not Rich's default 1 (the --fail-on gate).
    console_path = tmp_path / "console.txt"
    stdout_path = tmp_path / "stdout.txt"
    console_file = open(console_path, "w+", encoding="utf-8")
    stdout_file = open(stdout_path, "w+", encoding="utf-8")
    try:
        console = DockSecConsole(file=console_file, no_color=True)
        monkeypatch.setattr(sys, "stdout", stdout_file)
        with pytest.raises(SystemExit) as raised:
            console.on_broken_pipe()
        assert raised.value.code == 3
        assert console.quiet is True
        # Both fds now point at /dev/null: further writes are discarded
        # instead of raising again at interpreter shutdown.
        console_file.write("lost\n")
        console_file.flush()
        stdout_file.write("lost\n")
        stdout_file.flush()
    finally:
        console_file.close()
        stdout_file.close()
    assert console_path.read_text(encoding="utf-8") == ""
    assert stdout_path.read_text(encoding="utf-8") == ""


def test_broken_pipe_exit_3_stands_when_redirect_fails(tmp_path, monkeypatch):
    # If /dev/null cannot even be opened (fd exhaustion), the redirect
    # is best-effort: the exit code is still 3.
    console_path = tmp_path / "console.txt"
    stdout_path = tmp_path / "stdout.txt"
    console_file = open(console_path, "w+", encoding="utf-8")
    stdout_file = open(stdout_path, "w+", encoding="utf-8")
    try:
        console = DockSecConsole(file=console_file, no_color=True)
        monkeypatch.setattr(sys, "stdout", stdout_file)
        with patch(
            "docksec.console.os.open", side_effect=OSError("too many open files")
        ):
            with pytest.raises(SystemExit) as raised:
                console.on_broken_pipe()
        assert raised.value.code == 3
        assert console.quiet is True
        # The redirect never happened, so the streams still work.
        console_file.write("still here\n")
        console_file.flush()
    finally:
        console_file.close()
        stdout_file.close()
    assert console_path.read_text(encoding="utf-8") == "still here\n"


@pytest.mark.parametrize("json_mode", [False, True], ids=["stdout", "stderr"])
def test_get_console_creates_default_console_on_first_use(monkeypatch, json_mode):
    # Before configure() runs (or after the shared console is dropped),
    # get_console() builds one from the current state: stdout normally,
    # stderr in JSON mode so stdout stays machine-readable. The same
    # instance is then reused.
    output.configure(quiet=False, no_color=True, json_mode=json_mode)
    monkeypatch.setattr(output, "_console", None)

    console = output.get_console()

    assert isinstance(console, DockSecConsole)
    assert console.file is (sys.stderr if json_mode else sys.stdout)
    assert output.get_console() is console
    assert output.is_json_mode() is json_mode


def test_disabled_rules_removed_from_dockerfile_findings():
    from docksec import cli as cli_mod

    df_finding = {
        "VulnerabilityID": "DS002",
        "Severity": "HIGH",
        "Title": "Image user should not be 'root'",
        "Target": "Dockerfile",
        "Line": 1,
        "PkgName": "dockerfile",
    }
    results = {
        "json_data": [df_finding],
        "dockerfile_findings": [df_finding],
        "dockerfile_scan": {"success": False, "output": "DS002 HIGH", "linted": True},
    }

    removed = cli_mod._apply_disabled_rules(results, {"ds002"}, output)

    assert removed == 1
    assert results["json_data"] == []
    assert results["dockerfile_findings"] == []
    quick_take = cli_mod._quick_take_lines(
        results, output.count_by_severity(results["json_data"]), False
    )
    assert not any("DS002" in line for line in quick_take)


def test_waived_rules_removed_from_dockerfile_findings(tmp_path, monkeypatch):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM alpine:3.20\n", encoding="utf-8")
    ignore_file = tmp_path / ".docksec-ignore.yml"
    ignore_file.write_text(
        'ignores:\n  - id: "DS002"\n    reason: "accepted"\n', encoding="utf-8"
    )
    df_finding = {
        "VulnerabilityID": "DS002",
        "Severity": "HIGH",
        "Title": "Image user should not be 'root'",
        "Target": str(dockerfile),
        "Line": 1,
        "PkgName": "dockerfile",
    }
    results = _results(
        json_data=[df_finding],
        dockerfile_findings=[df_finding],
    )
    scanner = _scanner(results)
    argv = [
        "docksec",
        str(dockerfile),
        "--scan-only",
        "--offline",
        "--no-config",
        "--ignore-file",
        str(ignore_file),
    ]

    _run(tmp_path, monkeypatch, argv, scanner)

    assert results["json_data"] == []
    assert results["dockerfile_findings"] == []
