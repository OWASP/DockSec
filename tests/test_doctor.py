"""Unit tests for the doctor subcommand. No test runs a real tool or network call."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from docksec import doctor
from docksec.project_config import DocksecFileConfig, load_config_file

ENV_VARIABLES = (
    "LLM_PROVIDER",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "OLLAMA_BASE_URL",
    "DOCKSEC_RESULTS_DIR",
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    for variable in ENV_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    monkeypatch.chdir(tmp_path)


def fake_tools(monkeypatch, stdout="", stderr="", returncode=0, installed=True):
    monkeypatch.setattr(
        doctor.shutil, "which", lambda tool: f"/usr/bin/{tool}" if installed else None
    )
    monkeypatch.setattr(
        doctor.subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, returncode, stdout, stderr
        ),
    )


def trivy_json(version="0.70.0", age_days=1):
    data = {"Version": version}
    if age_days is not None:
        # The extra hour keeps the age stable against sub-second truncation.
        updated = datetime.now(timezone.utc) - timedelta(days=age_days, hours=1)
        # Trivy writes nanosecond precision.
        data["VulnerabilityDB"] = {
            "UpdatedAt": updated.strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        }
    return json.dumps(data)


@pytest.mark.parametrize(
    "check", [doctor.check_trivy, doctor.check_hadolint, doctor.check_docker]
)
def test_missing_tool_fails_with_a_fix(monkeypatch, check):
    fake_tools(monkeypatch, installed=False)
    result = check()
    assert result.status == doctor.FAIL
    assert "https://" in result.fix


@pytest.mark.parametrize(
    "check", [doctor.check_trivy, doctor.check_hadolint, doctor.check_docker]
)
def test_hanging_tool_fails(monkeypatch, check):
    fake_tools(monkeypatch)

    def time_out(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 30)

    monkeypatch.setattr(doctor.subprocess, "run", time_out)
    assert check().status == doctor.FAIL


def test_trivy_with_recent_db_is_ok(monkeypatch):
    fake_tools(monkeypatch, stdout=trivy_json())
    result = doctor.check_trivy()
    assert result.status == doctor.OK
    assert "0.70.0" in result.message
    assert result.fix is None


@pytest.mark.parametrize("age_days", [8, None])
def test_trivy_with_old_or_missing_db_warns(monkeypatch, age_days):
    fake_tools(monkeypatch, stdout=trivy_json(age_days=age_days))
    result = doctor.check_trivy()
    assert result.status == doctor.WARN
    assert result.fix == doctor.DB_DOWNLOAD_COMMAND


@pytest.mark.parametrize("version", ["0.69.4", "0.69.5", "0.69.6"])
def test_compromised_trivy_fails(monkeypatch, version):
    fake_tools(monkeypatch, stdout=trivy_json(version=version))
    result = doctor.check_trivy()
    assert result.status == doctor.FAIL
    assert "compromised" in result.message


def test_unreadable_trivy_output_fails(monkeypatch):
    fake_tools(monkeypatch, stdout="not json")
    assert doctor.check_trivy().status == doctor.FAIL


def test_hadolint_reports_version(monkeypatch):
    fake_tools(monkeypatch, stdout="Haskell Dockerfile Linter 2.12.0\n")
    result = doctor.check_hadolint()
    assert (result.status, result.message) == (doctor.OK, "version 2.12.0")


def test_docker_reachable(monkeypatch):
    fake_tools(monkeypatch, stdout="27.3.1\n")
    result = doctor.check_docker()
    assert result.status == doctor.OK
    assert "27.3.1" in result.message


@pytest.mark.parametrize(
    "stderr, message",
    [
        ("permission denied while trying to connect", "permission denied"),
        (
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
            "not reachable",
        ),
    ],
)
def test_docker_daemon_problems(monkeypatch, stderr, message):
    fake_tools(monkeypatch, stderr=stderr, returncode=1)
    result = doctor.check_docker()
    assert result.status == doctor.FAIL
    assert message in result.message


def test_missing_key_for_default_provider_only_warns():
    result = doctor.check_ai_provider(DocksecFileConfig())
    assert result.status == doctor.WARN
    assert "OPENAI_API_KEY" in result.message


def test_missing_key_for_chosen_provider_fails():
    result = doctor.check_ai_provider(DocksecFileConfig(provider="anthropic"))
    assert result.status == doctor.FAIL
    assert "ANTHROPIC_API_KEY" in result.message


def test_set_key_is_never_printed(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "google")
    monkeypatch.setenv("GOOGLE_API_KEY", "super-secret-value")
    result = doctor.check_ai_provider(DocksecFileConfig())
    assert result.status == doctor.OK
    assert "super-secret-value" not in f"{result.message} {result.fix}"


def test_unknown_provider_fails(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "nope")
    assert doctor.check_ai_provider(DocksecFileConfig()).status == doctor.FAIL


@pytest.mark.parametrize("reachable, status", [(True, doctor.OK), (False, doctor.FAIL)])
def test_ollama_reachability(monkeypatch, reachable, status):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://user:hunter2@example.test:11434")
    monkeypatch.setattr(doctor, "_ollama_reachable", lambda url: reachable)
    result = doctor.check_ai_provider(DocksecFileConfig())
    assert result.status == status
    assert "example.test:11434" in result.message
    assert "hunter2" not in result.message


def test_results_dir_writable(monkeypatch, tmp_path):
    monkeypatch.setenv("DOCKSEC_RESULTS_DIR", str(tmp_path))
    assert doctor.check_results_dir(DocksecFileConfig()).status == doctor.OK


def test_results_dir_precedence(monkeypatch, tmp_path):
    """Flag, then env var, then config file: the same order a scan uses."""
    monkeypatch.setenv("DOCKSEC_RESULTS_DIR", str(tmp_path / "env"))
    config = DocksecFileConfig(output_dir=str(tmp_path / "file"))

    flag = doctor.check_results_dir(config, str(tmp_path / "flag"))
    assert str(tmp_path / "flag") in flag.message
    env = doctor.check_results_dir(config)
    assert str(tmp_path / "env") in env.message

    monkeypatch.setenv("DOCKSEC_RESULTS_DIR", "   ")
    blank_env = doctor.check_results_dir(config)
    assert str(tmp_path / "file") in blank_env.message

    monkeypatch.delenv("DOCKSEC_RESULTS_DIR", raising=False)
    from_file = doctor.check_results_dir(config)
    assert str(tmp_path / "file") in from_file.message


def test_output_dir_flag_reaches_the_check(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        doctor, "run_checks", lambda output_dir=None: seen.append(output_dir) or []
    )
    doctor.doctor(["--output-dir", str(tmp_path), "--json"])
    assert seen == [str(tmp_path)]


def test_results_dir_missing_warns_without_creating_it(tmp_path):
    target = tmp_path / "reports"
    result = doctor.check_results_dir(DocksecFileConfig(output_dir=str(target)))
    assert result.status == doctor.WARN
    assert not target.exists()


def test_results_dir_under_a_file_fails(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    result = doctor.check_results_dir(
        DocksecFileConfig(output_dir=str(blocker / "out"))
    )
    assert result.status == doctor.FAIL


def test_results_dir_not_writable_fails(monkeypatch, tmp_path):
    def deny(**kwargs):
        raise PermissionError

    monkeypatch.setattr(doctor.tempfile, "TemporaryFile", deny)
    result = doctor.check_results_dir(DocksecFileConfig(output_dir=str(tmp_path)))
    assert result.status == doctor.FAIL


def test_ignore_file_counts_expired_waivers(tmp_path):
    (tmp_path / ".docksec-ignore.yml").write_text(
        "ignores:\n"
        "  - id: CVE-2023-1\n    reason: accepted\n"
        "  - id: CVE-2023-2\n    reason: old\n    expires: 2020-01-01\n"
    )
    result = doctor.check_ignore_file(DocksecFileConfig())
    assert result.status == doctor.WARN
    assert "1 active, 1 expired" in result.message


@pytest.mark.parametrize(
    "content",
    [b"ignores: nope\n", b"- id: CVE-2023-1\n", b"", b"ignores: [\n", b"\xff\xfe\x00"],
    ids=["not-a-list", "no-top-level-key", "empty", "bad-yaml", "not-utf8"],
)
def test_broken_ignore_file_fails(tmp_path, content):
    (tmp_path / ".docksec-ignore.yml").write_bytes(content)
    assert doctor.check_ignore_file(DocksecFileConfig()).status == doctor.FAIL


def test_unreadable_ignore_file_fails(monkeypatch, tmp_path):
    (tmp_path / ".docksec-ignore.yml").write_text("ignores: []\n")

    def denied(*args, **kwargs):
        raise PermissionError("denied")

    # Shadow open() inside the loader only.
    monkeypatch.setattr("docksec.ignore.open", denied, raising=False)
    result = doctor.check_ignore_file(DocksecFileConfig())
    assert result.status == doctor.FAIL
    assert "denied" in result.message


def test_invalid_config_file_fails(monkeypatch, tmp_path):
    fake_tools(monkeypatch, installed=False)
    (tmp_path / ".docksec.yml").write_text("severty: HIGH\n")
    results = {r.name: r for r in doctor.run_checks()}
    assert results["Config file"].status == doctor.FAIL
    assert "severty" in results["Config file"].message


def stub_checks(monkeypatch, *statuses):
    results = [
        doctor.CheckResult(f"c{i}", s, "message", None if s == doctor.OK else "fix")
        for i, s in enumerate(statuses)
    ]
    monkeypatch.setattr(doctor, "run_checks", lambda output_dir=None: results)


@pytest.mark.parametrize(
    "statuses, code",
    [((doctor.OK,), 0), ((doctor.OK, doctor.WARN), 0), ((doctor.WARN, doctor.FAIL), 1)],
)
def test_exit_code(monkeypatch, statuses, code):
    stub_checks(monkeypatch, *statuses)
    assert doctor.doctor([]) == code


def test_json_output(monkeypatch, capsys):
    stub_checks(monkeypatch, doctor.OK, doctor.FAIL)
    assert doctor.doctor(["--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"] == {"ok": 1, "warn": 0, "fail": 1}
    assert payload["checks"][1]["fix"] == "fix"


def test_cli_dispatches_doctor(monkeypatch):
    from docksec import cli

    stub_checks(monkeypatch, doctor.FAIL)
    monkeypatch.setattr(sys, "argv", ["docksec", "doctor"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 1


def test_ignore_file_from_config_is_found_from_a_subfolder(monkeypatch, tmp_path):
    (tmp_path / ".docksec.yml").write_text("ignore_file: ignores.yml\n")
    (tmp_path / "ignores.yml").write_text("ignores:\n  - id: CVE-2024-1111\n    reason: test\n")
    nested = tmp_path / "services" / "api"
    nested.mkdir(parents=True)
    monkeypatch.chdir(nested)

    config, _ = load_config_file(str(tmp_path / ".docksec.yml"))
    result = doctor.check_ignore_file(config)

    assert result.status == doctor.OK, result


def test_run_checks_stays_readonly_when_default_results_dir_is_missing(monkeypatch, tmp_path):
    """Running doctor must not create ~/.docksec/results or ./docksec_results."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    fake_tools(monkeypatch, installed=False)
    # Remove docksec.config so check_ignore_file exercises a fresh import path.
    for mod in ("docksec.ignore", "docksec.utils", "docksec.config"):
        monkeypatch.delitem(sys.modules, mod, raising=False)

    first = {r.name: r for r in doctor.run_checks()}
    second = {r.name: r for r in doctor.run_checks()}

    assert first["Results directory"].status == doctor.WARN
    assert second["Results directory"].status == doctor.WARN
    assert not (fake_home / ".docksec").exists()
    assert not (tmp_path / "docksec_results").exists()


def test_doctor_with_output_dir_does_not_crash_on_readonly_home_and_cwd(
    monkeypatch, tmp_path
):
    """doctor --output-dir works even when HOME and CWD cannot be written to."""
    writable_out = tmp_path / "reports"
    writable_out.mkdir()
    fake_tools(monkeypatch, installed=False)
    for mod in ("docksec.ignore", "docksec.utils", "docksec.config"):
        monkeypatch.delitem(sys.modules, mod, raising=False)

    def fail_makedirs(*args, **kwargs):
        raise PermissionError("Read-only file system")

    monkeypatch.setattr("os.makedirs", fail_makedirs)
    results = {r.name: r for r in doctor.run_checks(output_dir=str(writable_out))}
    assert results["Results directory"].status == doctor.OK
