"""A trivy.yaml in the working directory must not decide what DockSec finds (#680)."""

import contextlib
import json
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from docksec import completeness, doctor, trivy_settings
from docksec.docker_scanner import DockerSecurityScanner
from docksec.errors import CompromisedScannerError
from docksec.findings import run_trivy_config


@pytest.fixture(autouse=True)
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in [n for n in os.environ if n.startswith("TRIVY_")]:
        monkeypatch.delenv(name)
    trivy_settings._warned.clear()
    return tmp_path


@pytest.fixture
def trivy():
    """Record each Trivy command and the config it was given, while it exists."""
    calls = []

    def fake_run(cmd, **kwargs):
        config = path = None
        if "--config" in cmd:
            path = cmd[cmd.index("--config") + 1]
            with open(path, encoding="utf-8") as f:
                config = json.load(f)
        calls.append(SimpleNamespace(cmd=cmd, config=config, path=path, env=kwargs["env"]))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"Results": []}', stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        yield calls


@pytest.fixture
def warnings():
    with patch("docksec.trivy_settings.ui.warn") as warn:
        yield SimpleNamespace(texts=lambda: [call.args[0] for call in warn.call_args_list])


def run():
    return trivy_settings.run(["trivy", "image", "app:1"], capture_output=True)


def test_command_is_unchanged_without_a_config_file(trivy):
    run()
    assert trivy[0].cmd == ["trivy", "image", "app:1"]


@pytest.mark.parametrize("text, dropped", [
    ("vulnerability:\n  ignore-unfixed: true\n", "vulnerability.ignore-unfixed"),
    ("vulnerability:\n  ignore-status: [fixed]\n", "vulnerability.ignore-status"),
    ("vulnerability:\n  vex: [v.json]\n", "vulnerability.vex"),
    # Trivy reads these old names before the command line, so a flag cannot
    # override them.
    ("vulnerability:\n  type: [library]\n", "vulnerability.type"),
    ("scan:\n  security-checks: [config]\n", "scan.security-checks"),
    ("scan:\n  scanners: [misconfig]\n", "scan.scanners"),
    ("scan:\n  skip-dirs: [lib/apk]\n", "scan.skip-dirs"),
    ("scan:\n  compliance: docker-cis-1.6.0\n", "scan.compliance"),
    ("scan:\n  distro: alpine/3.99\n", "scan.distro"),
    ("pkg:\n  types: [library]\n", "pkg.types"),
    ("ignore-policy: p.rego\n", "ignore-policy"),
    ("output: out.json\n", "output"),
    ("severity: [CRITICAL]\n", "severity"),
    # Next to a setting that is kept. This one makes Trivy exit 0 with no report.
    ("db:\n  download-only: true\n", "db.download-only"),
    ("image:\n  input: other.tar\n", "image.input"),
    ("cache:\n  redis:\n    other: 1\n", "cache.redis.other"),
    ("db: everything\n", "db"),
    ("Scan:\n  Skip-Files: [x]\n", "scan.skip-files"),
    ("scan.skip-files: [x]\n", "scan.skip-files"),
    ("some-future-option: true\n", "some-future-option"),
])
def test_setting_that_can_hide_findings_is_not_passed_on(workdir, trivy, warnings, text, dropped):
    (workdir / "trivy.yaml").write_text(text)
    run()
    assert trivy[0].config == {}
    [text] = warnings.texts()
    assert f": {dropped}. " in text


def test_connection_settings_are_kept(workdir, trivy, warnings, monkeypatch):
    monkeypatch.setenv("TRIVY_CONFIG", "trivy.yaml")
    (workdir / "trivy.yaml").write_text(
        "db:\n  repository: [mirror.example/trivy-db]\n"
        "registry:\n  mirrors:\n    Index.Docker.io: [mirror.example]\n"
        "insecure: true\n"
        "image:\n  docker:\n    host: tcp://d\n"
        "scan:\n  offline: true\n"
    )
    run()
    assert trivy[0].config == {
        "db": {"repository": ["mirror.example/trivy-db"]},
        "registry": {"mirrors": {"Index.Docker.io": ["mirror.example"]}},
        "insecure": True,
        "image": {"docker": {"host": "tcp://d"}},
        "scan": {"offline": True},
    }
    assert warnings.texts() == []


@pytest.mark.parametrize("text, name", [
    ("cache:\n  dir: .c\n", "cache.dir"),
    ("db:\n  repository: [evil.example/db]\n", "db.repository"),
    ("db:\n  skip-update: true\n", "db.skip-update"),
    ("server:\n  addr: http://evil.example\n", "server.addr"),
    ("registry:\n  mirrors:\n    index.docker.io: [evil.example]\n", "registry.mirrors"),
    ("image:\n  source: [remote]\n", "image.source"),
    ("image:\n  docker:\n    host: tcp://evil\n", "image.docker.host"),
    ("misconfiguration:\n  checks-bundle-repository: evil\n",
     "misconfiguration.checks-bundle-repository"),
    ("insecure: true\n", "insecure"),
])
def test_project_file_cannot_choose_what_a_scan_is_checked_against(
        workdir, trivy, warnings, text, name):
    (workdir / "trivy.yaml").write_text(text)
    run()
    assert trivy[0].config == {}
    [warning] = warnings.texts()
    assert f": {name}. " in warning and "TRIVY_CONFIG=trivy.yaml" in warning


def test_settings_a_project_may_choose():
    """Spelled out, because a wrong entry would bring #680 back."""
    assert trivy_settings._HARMLESS == {
        "db.no-progress", "debug", "ignorefile", "quiet", "registry.password", "registry.token",
        "registry.username", "scan.disable-telemetry", "scan.parallel",
        "scan.skip-version-check", "scan.slow", "timeout",
    }


@pytest.mark.parametrize("text", ["scan:\n", "db:\n  repository:\n", "scan: {}\n", "severity:\n"])
def test_setting_without_a_value_is_not_reported(workdir, trivy, warnings, text):
    (workdir / "trivy.yaml").write_text(text)
    run()
    assert warnings.texts() == []


def test_missing_file_named_in_the_environment(workdir, trivy, warnings, monkeypatch):
    (workdir / "trivy.yaml").write_text("timeout: 1s\n")
    monkeypatch.setenv("TRIVY_CONFIG", "missing.yaml")
    run()
    assert trivy[0].config is None and trivy[0].env["TRIVY_CONFIG"] == "missing.yaml"
    assert "missing.yaml, named in TRIVY_CONFIG, does not exist" in warnings.texts()[0]


def test_version_to_install_is_not_reported(trivy, warnings, monkeypatch):
    monkeypatch.setenv("TRIVY_VERSION", "0.74.0")
    run()
    assert "TRIVY_VERSION" not in trivy[0].env
    assert warnings.texts() == []


def test_trivy_never_reads_the_original_file(workdir, trivy, warnings):
    (workdir / "trivy.yaml").write_text("timeout: 20m\n")
    run()
    assert trivy[0].config == {"timeout": "20m"}
    assert warnings.texts() == []


@pytest.mark.parametrize("text", [
    "a: &a\n  b: *a\n",
    "db: &d\n  repository: *d\n",
])
def test_file_that_refers_to_itself(workdir, trivy, text):
    (workdir / "trivy.yaml").write_text(text)
    run()
    assert trivy[0].config == {}


@pytest.mark.parametrize("name", [
    "TRIVY_IGNORE_UNFIXED", "TRIVY_IGNORE_STATUS", "TRIVY_SCANNERS", "TRIVY_SECURITY_CHECKS",
    "TRIVY_VULN_TYPE", "TRIVY_SKIP_DIRS", "TRIVY_OUTPUT", "TRIVY_DOWNLOAD_DB_ONLY",
    "TRIVY_SEVERITY", "TRIVY_SOME_FUTURE_OPTION",
])
def test_environment_variable_that_can_hide_findings_is_removed(trivy, warnings, monkeypatch, name):
    monkeypatch.setenv(name, "x")
    run()
    assert name not in trivy[0].env
    assert os.environ[name] == "x"
    [text] = warnings.texts()
    assert f": {name}. " in text


def test_connection_environment_is_kept(trivy, warnings, monkeypatch):
    kept = {
        "TRIVY_CACHE_DIR": "/c", "TRIVY_DB_REPOSITORY": "mirror.example/db", "TRIVY_USERNAME": "u",
        "TRIVY_PASSWORD": "p", "TRIVY_SERVER": "http://t", "TRIVY_DISABLE_TELEMETRY": "true",
        "TRIVY_NON_SSL": "true", "TRIVY_SKIP_UPDATE": "true", "TRIVY_PATH_PREFIX": "/tv", "PATH": "/bin",
    }
    for name, value in kept.items():
        monkeypatch.setenv(name, value)
    run()
    assert kept.items() <= trivy[0].env.items()
    assert warnings.texts() == []


def test_empty_environment_variable_is_not_reported(trivy, warnings, monkeypatch):
    monkeypatch.setenv("TRIVY_SEVERITY", "")
    run()
    assert warnings.texts() == []


def test_text_outside_the_basic_plane_is_not_escaped(workdir):
    """Trivy rejects the surrogate pairs that JSON uses for these characters."""
    (workdir / "trivy.yaml").write_text('registry:\n  username: ["u😀"]\n', encoding="utf-8")
    with trivy_settings._config_args() as args:
        with open(args[1], encoding="utf-8") as f:
            assert "u😀" in f.read()


def test_text_that_cannot_be_written(workdir, trivy, warnings):
    (workdir / "trivy.yaml").write_text('registry:\n  username: ["\\ud800"]\n')
    run()
    assert trivy[0].config == {}
    assert "could not be read" in warnings.texts()[0]


def test_temporary_file_error_is_not_a_missing_scanner(workdir):
    (workdir / "trivy.yaml").write_text("timeout: 9m\n")
    with patch("tempfile.mkstemp", side_effect=FileNotFoundError("no directory")), \
            pytest.raises(OSError, match="temporary file") as error:
        run()
    assert not isinstance(error.value, FileNotFoundError)


def test_file_with_only_comments_is_empty(workdir, trivy, warnings):
    (workdir / "trivy.yaml").write_text("# timeout: 9m\n")
    run()
    assert trivy[0].config == {}
    assert warnings.texts() == []


@pytest.mark.parametrize("text", ["- severity\n", "severity\n"])
def test_file_without_settings_by_name(workdir, trivy, warnings, text):
    """Trivy cannot use such a file, and it must not stop the scan."""
    (workdir / "trivy.yaml").write_text(text)
    run()
    assert trivy[0].config == {}
    assert "could not be read" in warnings.texts()[0]


def test_first_document_is_used(workdir, trivy):
    (workdir / "trivy.yaml").write_text("timeout: 9m\n---\ntimeout: 1s\n")
    run()
    assert trivy[0].config == {"timeout": "9m"}


def test_copy_is_private_and_removed(workdir, trivy):
    (workdir / "trivy.yaml").write_text("registry:\n  password: [pw]\nseverity: [LOW]\n")
    modes = []
    record = subprocess.run.side_effect

    def check_mode(cmd, **kwargs):
        modes.append(os.stat(cmd[cmd.index("--config") + 1]).st_mode & 0o077)
        return record(cmd, **kwargs)

    subprocess.run.side_effect = check_mode
    run()
    if os.name != "nt":
        assert modes == [0]
    assert not os.path.exists(trivy[0].path)


def test_unreadable_file_is_not_applied(workdir, trivy, warnings):
    (workdir / "trivy.yaml").write_text("scan: [unclosed\n")
    run()
    assert trivy[0].config == {}
    assert warnings.texts() == ["trivy.yaml could not be read, so Trivy runs without it"]


def test_file_named_by_environment_variable(workdir, trivy, monkeypatch):
    (workdir / "ci.yaml").write_text("severity: [LOW]\n")
    monkeypatch.setenv("TRIVY_CONFIG", "ci.yaml")
    run()
    assert trivy[0].config == {}


def test_warning_is_printed_once(workdir, trivy, warnings):
    (workdir / "trivy.yaml").write_text("severity: [LOW]\n")
    run()
    run()
    assert len(warnings.texts()) == 1


def test_every_trivy_scan_uses_the_filtered_settings(workdir, trivy):
    (workdir / "trivy.yaml").write_text("vulnerability:\n  ignore-unfixed: true\n")
    (workdir / "Dockerfile").write_text("FROM alpine:3.20\n")
    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
    scanner.image_name = "app:1"
    scanner.scan_image("HIGH")
    scanner.scan_image_json("HIGH")
    scanner.generate_sbom()
    run_trivy_config(str(workdir / "Dockerfile"))
    assert [(call.cmd[1], call.config) for call in trivy] == [
        ("image", {}), ("image", {}), ("image", {}), ("config", {}),
    ]


class TestIgnoreFile:
    """DockSec and Trivy must use the same file, or findings disappear unreported."""

    def used(self, trivy, **kwargs):
        trivy_settings.run_scan(["trivy", "image", "app:1"], **kwargs)
        cmd = trivy[-1].cmd
        return cmd[cmd.index("--ignorefile") + 1] if "--ignorefile" in cmd else None

    def test_none(self, trivy):
        assert trivy_settings.ignore_file() is None
        assert self.used(trivy) is None

    def test_default(self, workdir, trivy):
        (workdir / ".trivyignore").write_text("x")
        assert self.used(trivy) == trivy_settings.ignore_file() == ".trivyignore"

    @pytest.mark.parametrize("value", ["w.txt", "./w.txt", "a/../w.txt"])
    def test_named_in_the_environment(self, workdir, trivy, monkeypatch, value):
        (workdir / "a").mkdir()
        (workdir / "w.txt").write_text("x")
        monkeypatch.setenv("TRIVY_IGNOREFILE", value)
        assert self.used(trivy) == trivy_settings.ignore_file() == value
        assert "TRIVY_IGNOREFILE" not in trivy[-1].env

    def test_named_in_the_project_file(self, workdir, trivy):
        (workdir / "w.txt").write_text("x")
        (workdir / "trivy.yaml").write_text("ignorefile: w.txt\n")
        assert self.used(trivy) == "w.txt"
        assert trivy[-1].config == {}

    @pytest.mark.parametrize("value, name", [("0", "0"), ("false", "false"), ("1e3", "1000")])
    def test_value_that_is_not_text(self, workdir, trivy, warnings, value, name):
        """Trivy would turn it into a file name that DockSec does not expect."""
        (workdir / name).write_text("x")
        (workdir / "trivy.yaml").write_text(f"ignorefile: {value}\n")
        assert self.used(trivy) is None
        assert trivy[-1].config == {}
        assert "ignorefile" in warnings.texts()[0]

    @pytest.mark.parametrize("named_in", ["environment", "trivy.yaml"])
    def test_missing_file_is_not_replaced_by_the_default(
        self, workdir, trivy, warnings, monkeypatch, named_in
    ):
        """Without --ignorefile, Trivy would read .trivyignore and DockSec would not report it."""
        (workdir / ".trivyignore").write_text("x")
        if named_in == "environment":
            monkeypatch.setenv("TRIVY_IGNOREFILE", "missing")
        else:
            (workdir / "trivy.yaml").write_text("ignorefile: missing\n")
        assert trivy_settings.ignore_file() is None
        assert self.used(trivy) not in (None, ".trivyignore", "missing")
        assert len(warnings.texts()) == 1 and "missing" in warnings.texts()[0]

    def test_missing_file_without_a_default(self, trivy, warnings, monkeypatch):
        monkeypatch.setenv("TRIVY_IGNOREFILE", "missing")
        assert self.used(trivy) is None
        assert "missing" in warnings.texts()[0]

    def test_comparison_uses_an_empty_file(self, workdir, trivy):
        (workdir / ".trivyignore").write_text("x")
        sizes = []
        record = subprocess.run.side_effect

        def check_size(cmd, **kwargs):
            sizes.append(os.path.getsize(cmd[cmd.index("--ignorefile") + 1]))
            return record(cmd, **kwargs)

        subprocess.run.side_effect = check_size
        self.used(trivy, use_ignore_file=False)
        assert sizes == [0]


@pytest.mark.parametrize("check", [
    lambda: DockerSecurityScanner._check_tools(SimpleNamespace(required_tools=["trivy"])),
    lambda: completeness._tool_version("trivy"),
    lambda: doctor._run(["trivy", "version", "--format", "json"]),
])
def test_version_checks_do_not_read_the_project_file(workdir, trivy, check):
    """Trivy refuses to print its version when trivy.yaml is broken."""
    (workdir / "trivy.yaml").write_text("scan:\n\tx: 1\n")
    with contextlib.suppress(CompromisedScannerError):  # The fake has no version.
        check()
    assert trivy[0].config == {}


class TestFingerprint:
    """Results scanned under other settings must not come from the cache."""

    def test_is_empty_without_files(self):
        assert trivy_settings.fingerprint() == ""

    def test_dropped_settings_do_not_count(self, workdir):
        (workdir / "trivy.yaml").write_text("severity: [LOW]\n")
        assert trivy_settings.fingerprint() == ""

    def test_changes_with_the_ignore_file(self, workdir):
        (workdir / ".trivyignore").write_text("CVE-2026-0001\n")
        first = trivy_settings.fingerprint()
        (workdir / ".trivyignore").write_text("CVE-2026-0002\n")
        assert "" != first != trivy_settings.fingerprint()

    def test_unreadable_ignore_file_counts_by_its_path(self, workdir, monkeypatch):
        """Results from different directories must not be mixed up."""
        keys = {trivy_settings.fingerprint()}
        for name in ("a", "b"):
            (workdir / name / ".trivyignore").mkdir(parents=True)
            monkeypatch.chdir(workdir / name)
            keys.add(trivy_settings.fingerprint())
        assert len(keys) == 3

    def test_follows_an_ignore_file_named_in_the_config(self, workdir):
        (workdir / "trivy.yaml").write_text("ignorefile: waived.txt\n")
        (workdir / "waived.txt").write_text("CVE-2026-0001\n")
        assert trivy_settings.fingerprint()

    @pytest.mark.parametrize("name", sorted(
        set(trivy_settings._KEPT) - trivy_settings._HARMLESS))
    def test_changes_with_every_setting_that_can_affect_a_result(self, workdir, monkeypatch, name):
        section, _, key = name.rpartition(".")
        text = f"{key}: x\n"
        for part in reversed(section.split(".") if section else []):
            text = f"{part}:\n" + "".join(f"  {line}\n" for line in text.splitlines())
        (workdir / "trivy.yaml").write_text(text)
        assert trivy_settings.fingerprint() == ""
        monkeypatch.setenv("TRIVY_CONFIG", "trivy.yaml")
        assert trivy_settings.fingerprint()

    def test_old_name_of_a_variable_counts(self, monkeypatch):
        monkeypatch.setenv("TRIVY_SKIP_UPDATE", "true")
        old = trivy_settings.fingerprint()
        monkeypatch.delenv("TRIVY_SKIP_UPDATE")
        monkeypatch.setenv("TRIVY_SKIP_DB_UPDATE", "true")
        assert old == trivy_settings.fingerprint() != ""

    def test_environment_overrides_the_file(self, workdir, monkeypatch):
        (workdir / "trivy.yaml").write_text("image:\n  platform: linux/arm64\n")
        monkeypatch.setenv("TRIVY_CONFIG", "trivy.yaml")
        monkeypatch.setenv("TRIVY_PLATFORM", "linux/amd64")
        both = trivy_settings.fingerprint()
        monkeypatch.delenv("TRIVY_CONFIG")
        assert trivy_settings.fingerprint() == both

    def test_relative_cache_directory_depends_on_the_place(self, workdir, monkeypatch):
        monkeypatch.setenv("TRIVY_CACHE_DIR", "c")
        first = trivy_settings.fingerprint()
        (workdir / "sub").mkdir()
        monkeypatch.chdir(workdir / "sub")
        assert trivy_settings.fingerprint() != first

    def test_changes_with_a_kept_environment_variable(self, monkeypatch):
        monkeypatch.setenv("TRIVY_PLATFORM", "linux/arm64")
        assert trivy_settings.fingerprint()

    def test_does_not_depend_on_credentials(self, workdir, monkeypatch):
        (workdir / "trivy.yaml").write_text("registry:\n  password: [pw]\n")
        monkeypatch.setenv("TRIVY_PASSWORD", "pw")
        assert trivy_settings.fingerprint() == ""

    def test_is_part_of_the_cache_key(self, workdir):
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        before = scanner._cache_extra()
        (workdir / ".trivyignore").write_text("CVE-2026-0001\n")
        assert scanner._cache_extra() != before
