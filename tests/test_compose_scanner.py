import json
import re
from copy import deepcopy
from pathlib import Path

import pytest
from docksec import chains, cli
from docksec.chains import SENSITIVE_SERVICE_PORTS
from docksec.compose_scanner import (
    RULE_DOC_BASE_URL,
    ComposeOrchestrator,
    ComposeScanner,
    expand_compose_defaults,
)

@pytest.fixture
def valid_compose_file(tmp_path):
    compose_content = """
version: '3'
services:
  web:
    image: nginx:1.21.0
    user: "1000:1000"
    ports:
      - "127.0.0.1:8080:80"
    read_only: true
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost"]
    deploy:
      resources:
        limits:
          cpus: '0.50'
          memory: 512M
    networks:
      - frontend
  db:
    image: postgres:13
    user: "999:999"
    read_only: true
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "pg_isready"]
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 1G
    networks:
      - backend

networks:
  frontend:
  backend:
"""
    p = tmp_path / "docker-compose.yml"
    p.write_text(compose_content)
    return str(p)

@pytest.fixture
def vulnerable_compose_file(tmp_path):
    compose_content = """
version: '3'
services:
  web:
    image: nginx:latest
    ports:
      - "80:80"
      - "3306:3306"
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
    environment:
      - MYSQL_ROOT_PASSWORD=secret
    network_mode: host
    pid: host
    cap_add:
      - ALL
    security_opt:
      - apparmor:unconfined
"""
    p = tmp_path / "docker-compose-vuln.yml"
    p.write_text(compose_content)
    return str(p)

def test_compose_scanner_valid(valid_compose_file):
    scanner = ComposeScanner(valid_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    # The valid file should have very few or no findings
    # We might have a few if our valid file isn't perfect, but let's check it doesn't have the critical ones
    finding_ids = [f['VulnerabilityID'] for f in findings]
    assert "compose-privileged" not in finding_ids
    assert "compose-docker-socket-mount" not in finding_ids
    assert "compose-no-network-segmentation" not in finding_ids

def test_compose_scanner_vulnerable(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    finding_ids = [f['VulnerabilityID'] for f in findings]
    
    # CRITICAL
    assert "compose-docker-socket-mount" in finding_ids
    assert "compose-privileged" in finding_ids
    assert "compose-host-network" in finding_ids
    assert "compose-host-namespace" in finding_ids
    assert "compose-dangerous-capabilities" in finding_ids
    assert "compose-sensitive-host-mount" in finding_ids
    
    # HIGH
    assert "compose-plaintext-secret-env" in finding_ids
    assert "compose-port-bound-all-interfaces" in finding_ids
    assert "compose-disabled-security-opt" in finding_ids

    # MEDIUM
    assert "compose-no-non-root-user" in finding_ids
    assert "compose-latest-or-untagged-image" in finding_ids

    # LOW
    assert "compose-no-resource-limits" in finding_ids
    assert "compose-writable-root-fs" in finding_ids
    assert "compose-no-new-privileges" in finding_ids
    assert "compose-missing-healthcheck" in finding_ids
    assert "compose-no-network-segmentation" in finding_ids

    # The port rule flags only sensitive ports: 3306 fires, plain HTTP 80
    # does not.
    port_findings = [f for f in findings if f['VulnerabilityID'] == 'compose-port-bound-all-interfaces']
    assert len(port_findings) == 1
    assert "3306" in port_findings[0]['Description']


def test_compose_findings_link_to_rule_docs(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    assert findings
    docs_dir = Path(__file__).resolve().parents[1] / "docs" / "rules"
    for finding in findings:
        rule_id = finding["VulnerabilityID"]
        assert finding["PrimaryURL"] == f"{RULE_DOC_BASE_URL}/{rule_id}.md", rule_id
        assert (docs_dir / f"{rule_id}.md").is_file(), rule_id


def test_every_compose_rule_id_has_a_documentation_page():
    source = (
        Path(__file__).resolve().parents[1] / "docksec" / "compose_scanner.py"
    ).read_text(encoding="utf-8")
    rule_ids = set(re.findall(r'"(compose-[a-z-]+)"', source))
    assert rule_ids
    docs_dir = Path(__file__).resolve().parents[1] / "docs" / "rules"
    missing = sorted(
        rule_id
        for rule_id in rule_ids
        if not (docs_dir / f"{rule_id}.md").is_file()
    )
    assert not missing, f"compose rules with no documentation page: {missing}"


def test_port_rule_sensitivity(tmp_path):
    compose_content = """
services:
  app:
    image: myapp:1.0
    ports:
      - "8080:80"
      - "6379"
      - "127.0.0.1:5432:5432"
      - "[::1]:5432:5432"
"""
    p = tmp_path / "docker-compose.yml"
    p.write_text(compose_content)
    scanner = ComposeScanner(str(p))
    assert scanner.parse() is True
    findings = scanner.scan()
    port_findings = [f for f in findings if f['VulnerabilityID'] == 'compose-port-bound-all-interfaces']
    # 8080:80 is a plain web port (not flagged); bare "6379" binds 0.0.0.0
    # (flagged); 127.0.0.1:5432 is localhost-only (not flagged).
    assert len(port_findings) == 1
    assert "6379" in port_findings[0]['Description']


@pytest.mark.parametrize(
    ("port", "expected_ports"),
    [
        pytest.param('"5432:5432"', ["5432"], id="single"),
        pytest.param('"5432-5433:5432-5433"', ["5432"], id="range-sensitive"),
        pytest.param('"8000-8010:8000-8010"', [], id="range-non-sensitive"),
        pytest.param('{target: 80, published: "5432-5433"}', ["5432"], id="long-range"),
        pytest.param('"127.0.0.1:5432-5433:5432-5433"', [], id="loopback-range"),
    ],
)
def test_port_rule_checks_published_port_ranges(tmp_path, port, expected_ports):
    """A sensitive port inside a published range is flagged too (#617)."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  db:\n    image: postgres:16\n    ports:\n      - {port}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    flagged = [
        f["Subject"] for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-port-bound-all-interfaces"
    ]
    assert flagged == expected_ports


@pytest.mark.parametrize(
    ("port", "expected_finding"),
    [
        ("127.0.0.2:5432:5432", False),
        ("[0:0:0:0:0:0:0:1]:5432:5432", False),
        ({"target": 5432, "published": 5432, "host_ip": "127.0.0.2"}, False),
        ("[::]:5432:5432", True),
        ("128.0.0.1:5432:5432", True),
        ("999.999.999.999:5432:5432", True),
    ],
)
def test_port_rule_loopback_addresses(tmp_path, port, expected_finding):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  db:\n    image: postgres:16\n    ports: {json.dumps([port])}\n")
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    rule_ids = {f["VulnerabilityID"] for f in scanner.scan()}
    assert ("compose-port-bound-all-interfaces" in rule_ids) is expected_finding


@pytest.mark.parametrize(
    ("setting", "expected_finding"),
    [
        ("cpus: 0.5", False),
        ("mem_limit: 512m", False),
        ("cpu_shares: 512", True),  # a weight, not a limit
    ],
)
def test_resource_limits_with_top_level_keys(tmp_path, setting, expected_finding):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n    image: myapp:1.0\n    {setting}\n")
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    rule_ids = {f["VulnerabilityID"] for f in scanner.scan()}
    assert ("compose-no-resource-limits" in rule_ids) is expected_finding


@pytest.mark.parametrize(
    ("image", "expected_finding"),
    [
        ("registry:5000/app", True),
        ("registry:5000/app:latest", True),
        ("registry:5000/app:1.2", False),
        ("app", True),
        ("app:latest", True),
        ("app:1.2", False),
        ("app@sha256:" + "a" * 64, False),
    ],
)
def test_latest_or_untagged_image_handles_registry_port(
    tmp_path, image, expected_finding
):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n    image: {image}\n")

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert ("compose-latest-or-untagged-image" in finding_ids) is expected_finding


@pytest.mark.parametrize(
    ("dockerfile", "expected_finding"),
    [
        (
            "FROM alpine:3.20\nUSER app\nCMD [\"sleep\", \"infinity\"]\n",
            False,
        ),
        (
            "FROM alpine:3.20\nUSER root\nCMD [\"sleep\", \"infinity\"]\n",
            True,
        ),
        (
            "FROM alpine:3.20\nCMD [\"sleep\", \"infinity\"]\n",
            True,
        ),
        (
            "FROM alpine:3.20 AS build\nUSER app\n"
            "FROM alpine:3.20\nCMD [\"sleep\", \"infinity\"]\n",
            True,
        ),
        (
            "FROM alpine:3.20 AS build\nUSER root\n"
            "FROM alpine:3.20\nUSER 1000:1000\nCMD [\"sleep\", \"infinity\"]\n",
            False,
        ),
        # A stage built on another stage keeps its user.
        ("FROM alpine:3.20 AS base\nUSER app\nFROM base\nCOPY . .\n", False),
        (
            "FROM alpine:3.20 AS base\nUSER app\nFROM base AS deps\nRUN true\n"
            "FROM deps\nCOPY . .\n",
            False,
        ),
        ("FROM alpine:3.20 AS base\nUSER app\nFROM base\nUSER root\n", True),
        # USER inside a heredoc is text, not an instruction.
        ("FROM alpine:3.20\nRUN cat <<EOF > /notes\nUSER app\nEOF\n", True),
        # A Dockerfile that cannot be read as instructions proves nothing.
        ("FROM alpine:3.20\nUSER app\nRUN cat <<EOF > /notes\n", True),
    ],
)
def test_compose_non_root_user_checks_build_dockerfile(
    tmp_path, dockerfile, expected_finding
):
    (tmp_path / "Dockerfile").write_text(dockerfile)
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n    build: .\n")

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert ("compose-no-non-root-user" in finding_ids) is expected_finding


@pytest.mark.parametrize(
    ("target", "expected_finding"),
    [
        ("dev", True),
        ("DEV", True),
        ("0", True),
        ("prod", False),
        ("1", False),
        # Built on a non-root stage, but switches back to root.
        ("debug", True),
        # The build fails without such a stage, so nothing shows a non-root user.
        ("missing", True),
        ("9", True),
    ],
)
def test_compose_non_root_user_checks_build_target(tmp_path, target, expected_finding):
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20 AS dev\nCMD [\"sleep\", \"infinity\"]\n"
        "FROM alpine:3.20 AS prod\nUSER app\n"
        "FROM prod AS debug\nUSER root\n"
        "FROM prod AS final\nCOPY . .\n"
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  app:\n    build:\n      context: .\n      target: {target}\n"
    )

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert ("compose-no-non-root-user" in finding_ids) is expected_finding


def test_compose_non_root_user_checks_build_dict_dockerfile(tmp_path):
    (tmp_path / "Dockerfile.app").write_text(
        "FROM alpine:3.20\nUSER app\nCMD [\"sleep\", \"infinity\"]\n"
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    build:\n"
        "      context: .\n"
        "      dockerfile: Dockerfile.app\n"
    )

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-no-non-root-user" not in finding_ids


@pytest.mark.parametrize(
    "build_yaml",
    [
        "build: https://example.com/repo.git\n",
        "build:\n      dockerfile_inline: \"FROM alpine:3.20\\nUSER app\\n\"\n",
        "build: 42\n",
        "build: .\n",
    ],
)
def test_compose_non_root_user_ignores_unusable_build(tmp_path, build_yaml):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n    " + build_yaml)

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-no-non-root-user" in finding_ids


def test_compose_non_root_user_ignores_dynamic_user(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nUSER $APP_USER\nCMD [\"sleep\", \"infinity\"]\n"
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n    build: .\n")

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    finding_ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-no-non-root-user" in finding_ids


def test_compose_non_root_user_ignores_unreadable_dockerfile(tmp_path, monkeypatch):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nUSER app\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n    build: .\n")

    scanner = ComposeScanner(str(compose))

    def raise_oserror(*args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr("builtins.open", raise_oserror)
    assert scanner._dockerfile_sets_non_root_user({"build": "."}) is False


def test_line_numbers(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    scanner.parse()
    findings = scanner.scan()
    
    # Find the privileged finding
    priv_finding = next((f for f in findings if f['VulnerabilityID'] == 'compose-privileged'), None)
    assert priv_finding is not None
    # In the vulnerable_compose_file, 'privileged: true' is on line 8 (1-indexed)
    # Actually, let's just check it has a line number > 0
    target = priv_finding['Target']
    assert target.startswith('docker-compose-vuln.yml:web:')
    line_num = int(target.split(':')[-1])
    assert line_num > 0

def test_compose_orchestrator_offline(valid_compose_file, mocker):
    # Mock DockerSecurityScanner to avoid needing Docker daemon running
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': 'Mock output'},
        'json_data': []
    }
    
    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()
    
    assert results['scan_mode'] == 'compose'
    assert results['dockerfile_scan']['success'] is True
    assert results['image_scan']['success'] is True 
    assert results["failed_services"] == []

def test_compose_orchestrator_reports_total_services(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': 'Mock output'},
        'json_data': []
    }

    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()

    # The quick take renders "N of M services could not be fully scanned", so the
    # denominator has to travel with failed_services.
    assert results['total_services'] == 2
    assert results['failed_services'] == []


def test_compose_orchestrator_records_failed_services(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': False, 'output': 'image not found locally'},
        'json_data': []
    }

    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()

    assert results['total_services'] == 2
    failed = {entry['service'] for entry in results['failed_services']}
    assert failed == {'web', 'db'}


def test_compose_orchestrator_unparseable_file_reports_zero_services(tmp_path):
    bad = tmp_path / "docker-compose.yml"
    bad.write_text("services: [this is not a mapping")

    orchestrator = ComposeOrchestrator(str(bad), scan_only=True)
    results = orchestrator.run_full_scan()

    assert results['failed_services'] == []
    assert results['total_services'] == 0


@pytest.mark.parametrize(
    "build, expected",
    [
        ("{context: ., dockerfile: Dockerfile.missing}", "Dockerfile.missing"),
        ("./api", str(Path("api", "Dockerfile"))),
        ("{context: ./api}", str(Path("api", "Dockerfile"))),
        ("{context: ./here}", None),
        ("./here", None),
        ("~/here", None),
        # Defaults are resolved before the path is used (#421).
        ("'${DIR:-./here}'", None),
        ("${APP_DIR:-./here}", None),
        # These have no Dockerfile of their own on this machine to look for.
        ("https://github.com/example/app.git#main", None),
        ("{context: 'git@github.com:example/app.git'}", None),
        ("{context: ., dockerfile_inline: FROM alpine}", None),
    ],
)
@pytest.mark.parametrize("image", ["", "    image: example/api:1.0\n"])
def test_missing_dockerfile_is_recorded(tmp_path, mocker, build, expected, image):
    mocker.patch("docksec.compose_scanner.DockerSecurityScanner")
    mocker.patch.dict("os.environ", HOME=str(tmp_path), USERPROFILE=str(tmp_path))
    (tmp_path / "here").mkdir()
    (tmp_path / "here" / "Dockerfile").write_text("FROM alpine:3.20\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  api:\n    build: {build}\n{image}")

    results = ComposeOrchestrator(str(compose), scan_only=True).run_full_scan()

    missing = [{"service": "api", "path": expected}] if expected else []
    assert results["missing_dockerfiles"] == missing


@pytest.mark.parametrize("image", [None, "example/api:1.0"])
def test_dockerfile_inline_is_not_replaced_by_the_file_in_the_context(tmp_path, mocker, image):
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner")
    (tmp_path / "Dockerfile").write_text("FROM other:1\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  api:\n    build:\n      context: .\n"
        "      dockerfile_inline: |\n        FROM alpine:3.20\n"
        + (f"    image: {image}\n" if image else "")
    )

    ComposeOrchestrator(str(compose), scan_only=True).run_full_scan()

    scanned = [
        (call.kwargs["dockerfile_path"], call.kwargs["image_name"])
        for call in scanner.call_args_list
    ]
    assert scanned == ([(None, image)] if image else [])


@pytest.mark.parametrize("image", ["", "    image: example/api:1.0\n"])
@pytest.mark.parametrize(
    "dockerfile, policy, expected_exit",
    [
        ("Dockerfile.missing", "fail", 3),
        ("Dockerfile.missing", "warn", 0),
        ("Dockerfile", "fail", 0),
    ],
)
def test_cli_reports_a_missing_dockerfile_as_a_gap(
    tmp_path, mocker, capsys, image, dockerfile, policy, expected_exit
):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  web:\n    image: nginx:1.27\n"
        f"  api:\n    build:\n      context: .\n      dockerfile: {dockerfile}\n{image}"
    )
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
        return_value=[],
    )
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner").return_value
    ok = {"success": True, "output": ""}
    scanner.run_image_only_scan.return_value = {"image_scan": ok, "json_data": []}
    scanner.run_full_scan.return_value = {
        "dockerfile_scan": ok, "image_scan": ok, "json_data": []
    }
    mocker.patch.dict("os.environ")
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    argv = ["docksec", "--compose", str(compose), "--scan-only", "--offline"]
    argv += ["--no-config", "--no-epss", "--json", "--fail-on", "critical"]
    argv += ["--incomplete-policy", policy, "--output-dir", str(tmp_path)]
    mocker.patch("sys.argv", argv)

    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code or 0

    completeness = json.loads(capsys.readouterr().out)["scan_info"]["completeness"]
    assert exit_code == expected_exit
    if dockerfile == "Dockerfile":
        assert completeness["complete"]
    else:
        (gap,) = completeness["gaps"]
        assert gap["impact"] == "detection"
        assert "api: Dockerfile.missing" in gap["message"]


@pytest.mark.parametrize("image", ["", "    image: example/api:1.0\n"])
@pytest.mark.parametrize(
    "build, reason",
    [
        ("{context: ., dockerfile_inline: FROM alpine}", "dockerfile_inline"),
        ("https://user:s3cret@example.com/app.git", "remote build context"),
        ("{context: 'git@github.com:example/app.git'}", "remote build context"),
        (".", None),
    ],
)
def test_cli_reports_a_build_without_a_local_dockerfile_as_a_gap(
    tmp_path, mocker, capsys, build, reason, image
):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  api:\n    build: {build}\n{image}")
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
        return_value=[],
    )
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner").return_value
    ok = {"success": True, "output": ""}
    scanner.run_image_only_scan.return_value = {"image_scan": ok, "json_data": []}
    scanner.run_full_scan.return_value = {
        "dockerfile_scan": ok, "image_scan": ok, "json_data": []
    }
    mocker.patch.dict("os.environ")
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    argv = ["docksec", "--compose", str(compose), "--scan-only", "--offline"]
    argv += ["--no-config", "--no-epss", "--json", "--fail-on", "critical"]
    argv += ["--incomplete-policy", "fail", "--output-dir", str(tmp_path)]
    mocker.patch("sys.argv", argv)

    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code or 0

    completeness = json.loads(capsys.readouterr().out)["scan_info"]["completeness"]
    if reason is None:
        assert exit_code == 0
        assert completeness["complete"]
        return
    assert exit_code == 3
    (gap,) = completeness["gaps"]
    assert gap["impact"] == "detection"
    assert gap["code"] == "COMPOSE_BUILD_NOT_SCANNED"
    assert f"api: {reason}" in gap["message"]
    # A URL can hold a token, so it is not repeated.
    assert "s3cret" not in gap["message"]


def test_compose_orchestrator_passes_offline_to_service_scanners(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_scanner.return_value.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': ''},
        'json_data': []
    }

    ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()

    assert mock_scanner.call_count == 2
    for call in mock_scanner.call_args_list:
        assert call.kwargs['offline'] is True


def test_compose_offline_never_pulls_missing_images(valid_compose_file, mocker):
    """--compose --offline used to pull every image missing locally, because
    the per-service scanners were built without the offline setting."""
    import subprocess

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd[:3] == ['docker', 'image', 'inspect']:
            raise subprocess.CalledProcessError(1, cmd, stderr="No such image")
        if '--version' in cmd:
            # The scanner reads this line, so a stand-in for a binary answers it.
            return subprocess.CompletedProcess(cmd, 0, stdout="Version: 0.60.0", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    mocker.patch('docksec.docker_scanner.subprocess.run', side_effect=fake_run)
    mocker.patch.dict('os.environ', {'DOCKSEC_PULL_MISSING_IMAGES': 'true'})

    results = ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()

    assert not [c for c in commands if c[:2] == ['docker', 'pull']]
    reasons = {entry['service']: entry['reason'] for entry in results['failed_services']}
    assert set(reasons) == {'web', 'db'}
    assert all('--offline forbids pulling' in r for r in reasons.values())


INCLUDE_ENTRY = "include:\n  - ./worker.yml\n"


@pytest.mark.parametrize(
    "include, expected",
    [
        ("", []),
        ("include: []\n", []),
        (INCLUDE_ENTRY, ["./worker.yml"]),
        ("include:\n  - path: ./worker.yml\n", ["./worker.yml"]),
        (
            "include:\n  - path: [./a.yml, ./b.yml]\n  - ./c.yml\n",
            ["./a.yml", "./b.yml", "./c.yml"],
        ),
    ],
)
def test_get_included_files(tmp_path, include, expected):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(include + "services:\n  web:\n    image: nginx:1.27\n")
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    assert scanner.get_included_files() == expected


@pytest.mark.parametrize(
    "include, policy, expected_exit",
    [
        (INCLUDE_ENTRY, "fail", 3),
        (INCLUDE_ENTRY, "warn", 0),
        ("", "fail", 0),
    ],
)
def test_cli_reports_included_files_as_a_gap(
    tmp_path, mocker, capsys, include, policy, expected_exit
):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(include + "services:\n  web:\n    image: nginx:1.27\n")
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
        return_value=[],
    )
    service_scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner")
    service_scanner.return_value.run_image_only_scan.return_value = {
        "image_scan": {"success": True, "output": ""},
        "json_data": [],
    }
    mocker.patch.dict("os.environ")
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    argv = ["docksec", "--compose", str(compose), "--scan-only", "--offline"]
    argv += ["--no-config", "--no-epss", "--json", "--fail-on", "critical"]
    argv += ["--incomplete-policy", policy, "--output-dir", str(tmp_path)]
    mocker.patch("sys.argv", argv)

    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code or 0

    completeness = json.loads(capsys.readouterr().out)["scan_info"]["completeness"]
    assert exit_code == expected_exit
    assert completeness["complete"] is not bool(include)
    if include:
        (gap,) = completeness["gaps"]
        assert gap["impact"] == "detection"
        assert "./worker.yml" in gap["message"]


@pytest.mark.parametrize(
    "inventory, success, build, expected",
    [
        (False, True, False, 3),
        (False, True, True, 3),
        (True, True, False, 0),
        (None, True, False, 0),
        # A failed scan is reported as such, not as a missing inventory.
        (False, False, False, 3),
    ],
)
def test_cli_reports_service_images_without_os_packages_as_a_gap(
    tmp_path, mocker, capsys, inventory, success, build, expected
):
    image = "gcr.io/distroless/static-debian12:nonroot"
    service = f"    image: {image}\n"
    if build:
        (tmp_path / "Dockerfile").write_text("FROM scratch\n")
        service += f"    build: {tmp_path}\n"
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n" + service)
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
        return_value=[],
    )
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner").return_value
    result = {
        "dockerfile_scan": {"success": True, "output": ""},
        "image_scan": {
            "success": success,
            "output": "",
            "os_package_inventory": inventory,
        },
        "json_data": [],
    }
    scanner.run_image_only_scan.return_value = result
    scanner.run_full_scan.return_value = result
    mocker.patch.dict("os.environ")
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    argv = ["docksec", "--compose", str(compose), "--scan-only", "--offline"]
    argv += ["--no-config", "--no-kev", "--json", "--incomplete-policy", "fail"]
    argv += ["--output-dir", str(tmp_path)]
    mocker.patch("sys.argv", argv)

    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code or 0

    completeness = json.loads(capsys.readouterr().out)["scan_info"]["completeness"]
    assert exit_code == expected
    messages = [
        gap["message"] for gap in completeness["gaps"]
        if gap["code"] == "NO_OS_PACKAGE_INVENTORY"
    ]
    if inventory is False and success:
        (message,) = messages
        assert f"app: {image}" in message
    else:
        assert messages == []


def test_compose_image_findings_name_their_image(tmp_path, mocker):
    """The fix plan keys package upgrades on the image, so each service's
    image findings must say which image they came from (#388)."""
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.21\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n    image: postgres:15-alpine\n"
        "  app:\n    build: .\n    image: umami:latest\n"
    )

    def finding():
        return {"VulnerabilityID": "CVE-0000-0001", "PkgName": "busybox",
                "FixedVersion": "1.0", "Target": "img (alpine)"}

    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner").return_value
    ok = {"success": True, "output": "out"}
    scanner.run_image_only_scan.side_effect = lambda *a, **k: {
        "image_scan": ok, "json_data": [finding()]}
    scanner.run_full_scan.side_effect = lambda *a, **k: {
        "dockerfile_scan": ok, "image_scan": ok, "json_data": [finding()]}

    results = ComposeOrchestrator(str(compose), scan_only=True).run_full_scan()

    tagged = {
        (f["Target"].split(" ")[0], f["Image"])
        for f in results["json_data"] if f.get("PkgName") == "busybox"
    }
    assert tagged == {("db", "postgres:15-alpine"), ("app", "umami:latest")}


def _rule_ids(tmp_path, service_yaml):
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text("services:\n  app: " + service_yaml + "\n")
    scanner = ComposeScanner(str(compose_file))
    assert scanner.parse()
    return [f["VulnerabilityID"] for f in scanner.scan()]


@pytest.mark.parametrize("volume, rule_id", [
    ("/:/host", "compose-sensitive-host-mount"),
    ("{type: bind, source: /, target: /host}", "compose-sensitive-host-mount"),
    ("{type: bind, source: /etc, target: /e, read_only: true}", "compose-sensitive-host-mount"),
    ("/etc/:/e", "compose-sensitive-host-mount"),
    ("/etc/passwd:/host-passwd:ro", "compose-sensitive-host-mount"),
    ("{type: bind, source: /etc/passwd, target: /host-passwd}", "compose-sensitive-host-mount"),
    ("/root/.ssh/id_rsa:/key:ro", "compose-sensitive-host-mount"),
    ("/run:/r", "compose-sensitive-host-mount"),
    ("{type: bind, source: /run/, target: /r}", "compose-sensitive-host-mount"),
    ("/var/run/docker.sock:/s", "compose-docker-socket-mount"),
    ("/run/docker.sock:/s", "compose-docker-socket-mount"),
    ("{type: bind, source: /run/docker.sock, target: /s}", "compose-docker-socket-mount"),
    ("/var/run//docker.sock:/s", "compose-docker-socket-mount"),
    ("/var/run/./docker.sock:/s", "compose-docker-socket-mount"),
    ("/var/run/x/../docker.sock:/s", "compose-docker-socket-mount"),
    ("{type: bind, source: /run//docker.sock, target: /s}", "compose-docker-socket-mount"),
    ("'${XDG_RUNTIME_DIR}/docker.sock:/var/run/docker.sock'", "compose-docker-socket-mount"),
])
def test_host_mount_is_found_in_every_spelling(tmp_path, volume, rule_id):
    """Only the short syntax was read, so the same mount could pass (#402)."""
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', volumes: [{volume}]}}")
    mounts = [i for i in ids if i.endswith("-mount")]
    assert mounts == [rule_id]


@pytest.mark.parametrize("volume", [
    "data:/etc",
    "{type: volume, source: data, target: /etc}",
    "{type: tmpfs, target: /etc}",
    "/etc",
    "./etc:/etc",
    "/srv/data:/data",
    "/srv/etc:/etc",
    "/srv/run:/r",
    "{type: bind, source: /etcetera, target: /e}",
    "{type: bind, source: /running, target: /r}",
])
def test_other_mounts_are_not_sensitive_host_mounts(tmp_path, volume):
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', volumes: [{volume}]}}")
    assert not [i for i in ids if i.endswith("-mount")]


def test_docker_socket_mount_emits_only_the_socket_rule(tmp_path):
    ids = _rule_ids(tmp_path, "{image: 'app:1', volumes: ['/var/run/docker.sock:/s']}")
    mounts = [i for i in ids if i.endswith("-mount")]
    assert mounts == ["compose-docker-socket-mount"]


@pytest.mark.parametrize("setting, rule_id", [
    ("cap_add: [SYS_ADMIN]", "compose-dangerous-capabilities"),
    ("cap_add: [CAP_SYS_ADMIN]", "compose-dangerous-capabilities"),
    ("cap_add: [cap_net_admin]", "compose-dangerous-capabilities"),
    ("cap_add: [SYS_MODULE]", "compose-dangerous-capabilities"),
    ("cap_add: [CAP_SYS_RAWIO]", "compose-dangerous-capabilities"),
    ("cap_add: [dac_read_search]", "compose-dangerous-capabilities"),
    ("security_opt: ['seccomp:unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['seccomp=unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['seccomp: unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['apparmor = unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['seccomp : unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['apparmor:unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['systempaths=unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['no-new-privileges:false']", "compose-no-new-privileges"),
    ("security_opt: ['no-new-privileges=false']", "compose-no-new-privileges"),
])
def test_every_spelling_of_an_option_is_found(tmp_path, setting, rule_id):
    """Only one spelling was compared, so the others could pass (#403)."""
    assert rule_id in _rule_ids(tmp_path, f"{{image: 'app:1', {setting}}}")


@pytest.mark.parametrize("setting, rule_id", [
    ("cap_add: [CAP_NET_BIND_SERVICE]", "compose-dangerous-capabilities"),
    ("security_opt: ['seccomp=./profile.json']", "compose-disabled-security-opt"),
    ("security_opt: ['no-new-privileges:true']", "compose-no-new-privileges"),
    ("security_opt: ['no-new-privileges=true']", "compose-no-new-privileges"),
    ("security_opt: [no-new-privileges]", "compose-no-new-privileges"),
])
def test_safe_options_are_not_reported(tmp_path, setting, rule_id):
    assert rule_id not in _rule_ids(tmp_path, f"{{image: 'app:1', {setting}}}")


AI_AND_NOTEBOOK_PORTS = [6006, 7860, 8265, 8888, 11434]


def test_sensitive_service_ports_are_all_known_to_sensitive_ports():
    # Every port named in chains.py must also be flagged by the compose port
    # rule, so the two lists cannot drift apart.
    missing = set(SENSITIVE_SERVICE_PORTS) - set(ComposeScanner.SENSITIVE_PORTS)
    assert not missing, f"missing from SENSITIVE_PORTS: {missing}"


@pytest.mark.parametrize("port", AI_AND_NOTEBOOK_PORTS)
def test_ai_and_notebook_ports_bound_to_all_interfaces_are_flagged(tmp_path, port):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f'services:\n  ai:\n    image: ollama/ollama:0.5.0\n    ports:\n      - "{port}:{port}"\n'
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    findings = [
        f for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-port-bound-all-interfaces"
    ]
    assert len(findings) == 1
    assert str(port) in findings[0]["Description"]


@pytest.mark.parametrize("port", AI_AND_NOTEBOOK_PORTS)
def test_ai_and_notebook_ports_on_localhost_are_not_flagged(tmp_path, port):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f'services:\n  ai:\n    image: ollama/ollama:0.5.0\n    ports:\n      - "127.0.0.1:{port}:{port}"\n'
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-port-bound-all-interfaces" not in ids


def test_flagged_ports_doc_matches_sensitive_ports():
    """The docs page spells out the flagged ports; it must match the code."""
    docs = (
        Path(__file__).resolve().parents[1]
        / "docs" / "rules" / "compose-port-bound-all-interfaces.md"
    )
    text = docs.read_text(encoding="utf-8")
    assert "Currently flagged ports:" in text
    section = text.split("Currently flagged ports:", 1)[1].split("\n\n", 1)[0]
    documented = {int(number) for number in re.findall(r"\d+", section)}
    assert documented == set(ComposeScanner.SENSITIVE_PORTS)


@pytest.mark.parametrize(
    ("env_block", "expected_finding"),
    [
        ("DATABASE_URL: postgres://user:hunter2@db/app", True),
        ("- DATABASE_URL=postgres://user:hunter2@db/app", True),
        ("REDIS_URL: redis://:hunter2@cache:6379", True),
        ("DATABASE_URL: postgres://user:${DB_PASSWORD}@db/app", False),
        ("DATABASE_URL: postgres://db/app", False),
        ("DATABASE_URL: postgres://user:@db/app", False),
    ],
)
def test_plaintext_secret_env_detects_url_passwords(tmp_path, env_block, expected_finding):
    """Issue #435: literal passwords embedded in connection URLs must be flagged without leaking them."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n    image: app:1.0\n    environment:\n      {env_block}\n")

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    findings = [
        f for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-plaintext-secret-env"
    ]
    assert bool(findings) is expected_finding
    if expected_finding:
        assert "hunter2" not in str(findings[0])


@pytest.mark.parametrize(
    "args, subjects",
    [
        ("{NPM_TOKEN: hunter2, NODE_ENV: production}", ["build.args.NPM_TOKEN"]),
        ("[NPM_TOKEN=hunter2, NODE_ENV=production]", ["build.args.NPM_TOKEN"]),
        ("{NPM_TOKEN: '${NPM_TOKEN:-hunter2}'}", ["build.args.NPM_TOKEN"]),
        ("{PIP_INDEX_URL: 'https://ci:hunter2@pypi.example.com'}", ["build.args.PIP_INDEX_URL"]),
        # The value comes from the shell.
        ("{NPM_TOKEN: '${NPM_TOKEN}', DB_PASSWORD: }", []),
        ("[NPM_TOKEN]", []),
    ],
)
def test_plaintext_secret_env_covers_build_args(tmp_path, args, subjects):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  web:\n    build:\n      context: .\n      args: {args}\n")

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    findings = [
        f for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-plaintext-secret-env"
    ]
    assert [f["Subject"] for f in findings] == subjects
    assert all(f["Severity"] == "HIGH" for f in findings)
    assert "hunter2" not in str(findings)


def test_a_refused_scanner_propagates_instead_of_failing_a_service(valid_compose_file, mocker):
    """A compromised Trivy is a refusal, not a per-service failure.

    The orchestrator wraps each service in `except Exception`, so without the
    re-raise a refusal would be collected as a failed service and the run would
    finish with a normal exit code instead of exit 3.
    """
    import subprocess

    from docksec.errors import CompromisedScannerError

    def fake_run(cmd, *args, **kwargs):
        if cmd[:3] == ['docker', 'image', 'inspect']:
            raise subprocess.CalledProcessError(1, cmd, stderr="No such image")
        if '--version' in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="Version: 0.69.5", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    mocker.patch('docksec.docker_scanner.subprocess.run', side_effect=fake_run)

    with pytest.raises(CompromisedScannerError):
        ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()


@pytest.mark.parametrize("image", ["", "    image: app:1.0\n"])
@pytest.mark.parametrize(
    "hc_block, expect_ds026",
    [
        ("    healthcheck:\n      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:3000/\"]\n", False),
        ("    healthcheck:\n      test: \"curl -f http://localhost:3000/\"\n", False),
        ("    healthcheck:\n      disable: \"false\"\n      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:3000/\"]\n", False),
        ("    healthcheck:\n      disable: true\n", True),
        ("    healthcheck:\n      disable: \"true\"\n      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:3000/\"]\n", True),
        ("    healthcheck:\n      interval: 10s\n", True),
        ("    healthcheck:\n      test: [\"NONE\"]\n", True),
        ("    healthcheck:\n      test: \"NONE\"\n", True),
        ("    healthcheck:\n      test: [\"CMD\"]\n", True),
        ("    healthcheck:\n      test: [\"CMD-SHELL\"]\n", True),
        ("    healthcheck:\n      test: [null]\n", True),
        ("", True),
    ],
)
def test_compose_healthcheck_suppresses_ds026(tmp_path, mocker, hc_block, expect_ds026, image):
    """Compose-defined active healthchecks cover Dockerfile DS026 (#397)."""
    from docksec.docker_scanner import DockerSecurityScanner

    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:3.21\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  app:\n    build: .\n{image}{hc_block}"
    )

    ds026 = {
        "VulnerabilityID": "DS026",
        "Severity": "LOW",
        "Title": "No HEALTHCHECK defined",
        "Description": "d",
        "Remediation": "Add HEALTHCHECK",
        "Target": "Dockerfile",
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Status": "affected",
        "CVSS": "N/A",
        "Line": 1,
    }
    import subprocess

    mocker.patch.dict("os.environ", {"DOCKSEC_USE_CACHE": "false"})
    mocker.patch("docksec.docker_scanner.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
    mocker.patch("docksec.findings.run_hadolint", return_value=(True, [], None))
    mocker.patch("docksec.findings.run_trivy_config", return_value=(True, [ds026], None))
    mocker.patch.object(DockerSecurityScanner, "scan_image", return_value=(True, "ok"))
    mocker.patch.object(DockerSecurityScanner, "scan_image_json", return_value=(True, []))
    mocker.patch("docksec.docker_scanner.DockerSecurityScanner._check_tools", return_value=[])

    results = ComposeOrchestrator(str(compose), scan_only=True, offline=True).run_full_scan()
    ds026_hits = [f for f in results["json_data"] if f.get("VulnerabilityID") == "DS026"]
    assert bool(ds026_hits) is expect_ds026


def test_standalone_dockerfile_scan_still_reports_ds026(tmp_path, mocker):
    """Standalone Dockerfile scans keep reporting DS026 (#397)."""
    import subprocess
    from docksec.docker_scanner import DockerSecurityScanner

    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:3.21\n")
    ds026 = {
        "VulnerabilityID": "DS026",
        "Severity": "LOW",
        "Title": "No HEALTHCHECK defined",
        "Description": "d",
        "Remediation": "Add HEALTHCHECK",
        "Target": "Dockerfile",
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Status": "affected",
        "CVSS": "N/A",
        "Line": 1,
    }
    mocker.patch.dict("os.environ", {"DOCKSEC_USE_CACHE": "false"})
    mocker.patch("docksec.docker_scanner.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
    mocker.patch("docksec.findings.run_hadolint", return_value=(True, [], None))
    mocker.patch("docksec.findings.run_trivy_config", return_value=(True, [ds026], None))
    mocker.patch.object(DockerSecurityScanner, "_check_tools", return_value=[])

    results = DockerSecurityScanner(str(df), None, scan_only=True, offline=True).run_full_scan()
    assert any(f.get("VulnerabilityID") == "DS026" for f in results["json_data"])


def test_compose_mixed_services_and_cache_isolation(tmp_path, mocker):
    """Mixed image-only and build+image services stay isolated, including cache keys (#397)."""
    import subprocess
    from docksec.docker_scanner import DockerSecurityScanner, ScanResultsCache

    (tmp_path / "Dockerfile").write_text("FROM alpine:3.21\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:15-alpine\n"
        "  web:\n"
        "    build: .\n"
        "    image: shared-app:1.0\n"
        "    healthcheck:\n"
        "      test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:3000/\"]\n"
        "  worker:\n"
        "    build: .\n"
        "    image: shared-app:1.0\n"
    )

    ds026 = {
        "VulnerabilityID": "DS026",
        "Severity": "LOW",
        "Title": "No HEALTHCHECK defined",
        "Description": "d",
        "Remediation": "Add HEALTHCHECK",
        "Target": "Dockerfile",
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Status": "affected",
        "CVSS": "N/A",
        "Line": 1,
    }
    cache = ScanResultsCache(str(tmp_path / "cache"))
    mocker.patch.dict("os.environ", {"DOCKSEC_USE_CACHE": "true"})
    mocker.patch("docksec.docker_scanner.ScanResultsCache", return_value=cache)
    mocker.patch(
        "docksec.docker_scanner.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, stdout="sha256:abc", stderr=""),
    )
    mocker.patch("docksec.findings.run_hadolint", return_value=(True, [], None))
    mocker.patch("docksec.findings.run_trivy_config", return_value=(True, [ds026], None))
    mocker.patch.object(DockerSecurityScanner, "scan_image", return_value=(True, "ok"))
    mocker.patch.object(DockerSecurityScanner, "scan_image_json", return_value=(True, []))
    mocker.patch.object(DockerSecurityScanner, "_check_tools", return_value=[])

    results = ComposeOrchestrator(str(compose), scan_only=True, offline=True).run_full_scan()
    ds026_targets = [
        f["Target"] for f in results["json_data"] if f.get("VulnerabilityID") == "DS026"
    ]
    assert ds026_targets == ["worker (Dockerfile)"]

    cached_hit = ComposeOrchestrator(str(compose), scan_only=True, offline=True).run_full_scan()
    cached_targets = [
        f["Target"] for f in cached_hit["json_data"] if f.get("VulnerabilityID") == "DS026"
    ]
    assert cached_targets == ["worker (Dockerfile)"]

    standalone = DockerSecurityScanner(
        str(tmp_path / "Dockerfile"), "shared-app:1.0", scan_only=True, offline=True
    ).run_full_scan()
    assert any(f.get("VulnerabilityID") == "DS026" for f in standalone["json_data"])

def test_expand_compose_defaults_variants():
    assert expand_compose_defaults("${VAR:-default}") == "default"
    assert expand_compose_defaults("${VAR-default}") == "default"
    assert expand_compose_defaults("${VAR:-}") == ""
    assert expand_compose_defaults("${VAR:-${OTHER:-nested}}") == "nested"
    assert expand_compose_defaults("prefix-${VAR:-x}-suffix") == "prefix-x-suffix"
    assert expand_compose_defaults("${VAR:-a:-b}") == "a:-b"
    # A variable without a default, and the :? / :+ forms, stay as written.
    assert expand_compose_defaults("${VAR}") == "${VAR}"
    assert expand_compose_defaults("${VAR:?required}") == "${VAR:?required}"
    assert expand_compose_defaults("${VAR:+alternative}") == "${VAR:+alternative}"
    assert expand_compose_defaults("${VAR:-unterminated") == "${VAR:-unterminated"
    # $$ is a literal dollar sign, so it does not start an interpolation. It is
    # kept, because a single $ would read as one.
    assert expand_compose_defaults("$${VAR:-default}") == "$${VAR:-default}"


@pytest.mark.parametrize(
    "default_value",
    ["@dmin123", "#admin123", "!secret", "&anchor", "*alias", "|pipe", ">gt", "[arr", "%pct", "`tick"],
)
def test_variable_defaults_with_yaml_indicator_chars_are_parsed_and_flagged(tmp_path, default_value):
    """Issue #685: YAML indicator chars in defaults must not break parsing or drop secrets."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: python:3.12-slim\n"
        "    privileged: true\n"
        "    environment:\n"
        f"      DB_PASSWORD: ${{DB_PASSWORD:-{default_value}}}\n",
        encoding="utf-8",
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    assert scanner.data["services"]["app"]["environment"]["DB_PASSWORD"] == default_value

    findings = scanner.scan()
    ids = {f["VulnerabilityID"] for f in findings}
    assert "compose-privileged" in ids
    assert "compose-plaintext-secret-env" in ids
    assert default_value not in str(findings)

    topology = cli._load_compose_topology(str(compose))
    assert topology["services"]["app"]["environment"]["DB_PASSWORD"] == default_value


def test_variable_defaults_preserve_plain_scalar_types_and_expand_keys(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: python:3.12-slim\n"
        "    privileged: ${PRIVILEGED:-true}\n"
        "    read_only: ${RO:-false}\n"
        "    environment:\n"
        "      DB_PORT: ${DB_PORT:-5432}\n"
        '      QUOTED_PORT: "${DB_PORT:-5432}"\n'
        "      RATIO: ${RATIO:-1.5}\n"
        "      EMPTY_OPT: ${EMPTY_OPT:-null}\n"
        "      ${ENV_KEY:-CUSTOM_FLAG}: yes\n",
        encoding="utf-8",
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    app = scanner.data["services"]["app"]
    assert app["privileged"] is True
    assert app["read_only"] is False
    env = app["environment"]
    assert env["DB_PORT"] == 5432 and isinstance(env["DB_PORT"], int)
    assert env["QUOTED_PORT"] == "5432" and isinstance(env["QUOTED_PORT"], str)
    assert env["RATIO"] == 1.5
    assert env["EMPTY_OPT"] is None
    assert env["CUSTOM_FLAG"] == "yes"


def test_variable_defaults_structured_yaml12_and_key_line_data(tmp_path):
    """Structured defaults, YAML 1.2 scalars, and CommentedMap .lc line metadata survive expansion."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: python:3.12-slim\n"
        "    cap_add: ${CAPS:-[SYS_ADMIN]}\n"
        "    ports: ${PORTS:-[8080:8080]}\n"
        "    environment:\n"
        "      HEX_VAL: ${HEX_VAL:-0x10}\n"
        "      OCT_VAL: ${OCT_VAL:-0o10}\n"
        "      INF_VAL: ${INF_VAL:-.inf}\n"
        "      NAN_VAL: ${NAN_VAL:-.nan}\n"
        "      ${ENV_KEY:-CUSTOM_FLAG}: yes\n",
        encoding="utf-8",
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    app = scanner.data["services"]["app"]
    assert app["cap_add"] == ["SYS_ADMIN"]
    assert app["ports"] == ["8080:8080"]
    env = app["environment"]
    assert env["HEX_VAL"] == 0x10
    assert env["OCT_VAL"] == 0o10
    assert env["INF_VAL"] == float("inf")
    import math
    assert math.isnan(env["NAN_VAL"])
    assert env["CUSTOM_FLAG"] == "yes"
    # Line metadata for renamed dict key is preserved.
    assert "CUSTOM_FLAG" in env.lc.data

    from docksec.compose_scanner import _resolve_plain_scalar
    assert _resolve_plain_scalar("foo #bar") == "foo #bar"
    assert _resolve_plain_scalar("a: b") == "a: b"

    findings = scanner.scan()
    ids = {f["VulnerabilityID"] for f in findings}
    assert "compose-dangerous-capabilities" in ids


def test_variable_defaults_give_the_same_findings_as_literal_values(tmp_path):
    """Issue #421: a default written in the file is the value Compose uses."""
    literal = (
        "services:\n"
        "  db:\n"
        "    image: postgres:latest\n"
        "    environment:\n"
        "      POSTGRES_PASSWORD: hunter2\n"
        "    ports:\n"
        '      - "5432:5432"\n'
        "    volumes:\n"
        "      - /etc:/host-etc\n"
    )
    defaults = (
        "services:\n"
        "  db:\n"
        "    image: postgres:${PG_VERSION:-latest}\n"
        "    environment:\n"
        "      POSTGRES_PASSWORD: ${DB_PASSWORD:-hunter2}\n"
        "    ports:\n"
        '      - "${DB_PORT:-5432}:5432"\n'
        "    volumes:\n"
        "      - ${HOST_DIR:-/etc}:/host-etc\n"
    )
    (tmp_path / "literal").mkdir()
    (tmp_path / "defaults").mkdir()
    literal_compose = tmp_path / "literal" / "docker-compose.yml"
    defaults_compose = tmp_path / "defaults" / "docker-compose.yml"
    literal_compose.write_text(literal)
    defaults_compose.write_text(defaults)

    literal_scanner = ComposeScanner(str(literal_compose))
    defaults_scanner = ComposeScanner(str(defaults_compose))
    assert literal_scanner.parse() is True
    assert defaults_scanner.parse() is True
    literal_findings = literal_scanner.scan()
    defaults_findings = defaults_scanner.scan()
    assert defaults_findings == literal_findings

    ids = {f["VulnerabilityID"] for f in defaults_findings}
    assert {
        "compose-sensitive-host-mount",
        "compose-plaintext-secret-env",
        "compose-port-bound-all-interfaces",
        "compose-latest-or-untagged-image",
    } <= ids
    assert "hunter2" not in str(defaults_findings)

    literal_chains = [
        c["chain_id"]
        for c in chains.detect(cli._load_compose_topology(str(literal_compose)))
    ]
    defaults_chains = [
        c["chain_id"]
        for c in chains.detect(cli._load_compose_topology(str(defaults_compose)))
    ]
    assert defaults_chains == literal_chains
    assert "chain-exposed-credentialed-datastore" in defaults_chains
    assert "chain-exposed-host-mount" in defaults_chains


def test_short_password_name_is_reported_and_completes_a_chain(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: example/postgres:16\n"
        "    ports:\n"
        '      - "5432:5432"\n'
        "    environment:\n"
        "      DB_PASS: hunter2\n"
        "      SMTP_PASS: ${SMTP_PASS}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    secrets = [
        f for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-plaintext-secret-env"
    ]
    assert [f["Subject"] for f in secrets] == ["DB_PASS"]
    detected = chains.detect(cli._load_compose_topology(str(compose)))
    assert [c["chain_id"] for c in detected] == ["chain-exposed-credentialed-datastore"]


def test_variable_default_bound_to_localhost_is_not_flagged(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:16\n"
        "    ports:\n"
        '      - "${BIND_IP:-127.0.0.1}:5432:5432"\n'
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-port-bound-all-interfaces" not in ids


def test_variable_defaults_in_boolean_and_host_network_settings(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: alpine:3.20\n"
        "    privileged: ${PRIVILEGED:-true}\n"
        "    network_mode: ${NETWORK:-host}\n"
        "    read_only: ${RO:-true}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = {f["VulnerabilityID"] for f in scanner.scan()}
    assert "compose-privileged" in ids
    assert "compose-host-network" in ids
    assert "compose-writable-root-fs" not in ids


@pytest.mark.parametrize("value, is_true", [
    ("true", True), ("'true'", True), ("TRUE", True), ("yes", True), ("'yes'", True),
    ("on", True), ("y", True),
    ("false", False), ("'false'", False), ("no", False), ("off", False), ("n", False),
])
def test_boolean_is_read_in_every_spelling(tmp_path, value, is_true):
    """Compose reads yes, on and quoted values as booleans too."""
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', privileged: {value}, read_only: {value}}}")
    assert ("compose-privileged" in ids) is is_true
    assert ("compose-writable-root-fs" in ids) is not is_true


def test_bare_variable_is_left_as_written(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:${PG_VERSION}\n"
        "    environment:\n"
        "      POSTGRES_PASSWORD: ${DB_PASSWORD}\n"
        "    ports:\n"
        '      - "${DB_PORT}:5432"\n'
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = [f["VulnerabilityID"] for f in scanner.scan()]
    assert "compose-plaintext-secret-env" not in ids
    assert "compose-port-bound-all-interfaces" not in ids


@pytest.mark.parametrize("env_block", [
    "POSTGRES_PASSWORD: ${DB_PASSWORD:-hunter2}",
    "- POSTGRES_PASSWORD=${DB_PASSWORD:-hunter2}",
])
def test_variable_default_secret_env_is_flagged(tmp_path, env_block):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  db:\n    image: postgres:16\n    environment:\n      {env_block}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    findings = [
        f for f in scanner.scan()
        if f["VulnerabilityID"] == "compose-plaintext-secret-env"
    ]
    assert len(findings) == 1
    assert "hunter2" not in str(findings[0])


@pytest.mark.parametrize(("env_block", "in_file"), [
    # The value comes from the shell or .env.
    ("POSTGRES_PASSWORD: $DB_PASSWORD", False),
    ("- POSTGRES_PASSWORD=$DB_PASSWORD", False),
    ("POSTGRES_PASSWORD: ${DB_PASSWORD}", False),
    ("POSTGRES_PASSWORD:", False),
    ("- POSTGRES_PASSWORD", False),
    # $$ is a literal dollar sign, so the value is in the file.
    ("POSTGRES_PASSWORD: $$hunter2", True),
    ("- POSTGRES_PASSWORD=$${hunter2}", True),
    ("POSTGRES_PASSWORD: ${DB_PASSWORD:-$$hunter2}", True),
    ("DATABASE_URL: postgres://user:$$hunter2@db/app", True),
])
def test_only_a_secret_written_in_the_file_is_reported(tmp_path, env_block, in_file):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  db:\n    image: postgres:16\n    ports:\n      - 5432:5432\n"
        f"    environment:\n      {env_block}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = {f["VulnerabilityID"] for f in scanner.scan()}
    chain_ids = {
        c["chain_id"] for c in chains.detect(cli._load_compose_topology(str(compose)))
    }
    assert ("compose-plaintext-secret-env" in ids) is in_file
    assert ("chain-exposed-credentialed-datastore" in chain_ids) is in_file


@pytest.mark.parametrize(("db_ports", "web_ports", "found"), [
    ('["5432:5432"]', "!reset []", True),
    ('["5432:5432"]', "!reset null", True),
    ('!override ["5432:5432"]', "[]", True),
    # docker compose config drops the value that follows !reset.
    ('!reset ["5432:5432"]', "[]", False),
    ('!override ["127.0.0.1:5432:5432"]', "[]", False),
])
def test_exploit_chains_with_compose_tags(tmp_path, db_ports, web_ports, found):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:16\n"
        "    environment:\n"
        "      POSTGRES_PASSWORD: example-only\n"
        f"    ports: {db_ports}\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        f"    ports: {web_ports}\n"
    )
    chain_ids = {
        c["chain_id"] for c in chains.detect(cli._load_compose_topology(str(compose)))
    }
    assert ("chain-exposed-credentialed-datastore" in chain_ids) is found


def test_override_tag_keeps_value_types(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  web:\n"
        "    x-number: !override 5\n"
        "    x-text: !override '5'\n"
        "    x-boolean: !override true\n"
        "    x-list: !override [5, '5']\n"
        "    x-map: !override {a: 5}\n"
    )
    topology = cli._load_compose_topology(str(compose))
    assert topology == {"services": {"web": {
        "x-number": 5,
        "x-text": "5",
        "x-boolean": True,
        "x-list": [5, "5"],
        "x-map": {"a": 5},
    }}}
    # 1 == True, so equality alone would accept a number here.
    assert topology["services"]["web"]["x-boolean"] is True


@pytest.mark.parametrize("entry, is_secret", [
    ('MYSQL_RANDOM_ROOT_PASSWORD: "yes"', False),
    ('MARIADB_RANDOM_ROOT_PASSWORD: "1"', False),
    ('MYSQL_ONETIME_PASSWORD: "yes"', False),
    ("- MYSQL_RANDOM_ROOT_PASSWORD=yes", False),
    ("MYSQL_ROOT_PASSWORD: hunter2", True),
    # An empty root password is still worth a finding.
    ('MYSQL_ALLOW_EMPTY_PASSWORD: "yes"', True),
])
def test_password_switches_are_not_secrets(tmp_path, entry, is_secret):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  db:\n    image: mysql:8.4\n"
        f"    ports: ['3306:3306']\n    environment:\n      {entry}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    ids = {f["VulnerabilityID"] for f in scanner.scan()}
    chain_ids = {c["chain_id"] for c in chains.detect(scanner.data, scanner.findings)}
    assert ("compose-plaintext-secret-env" in ids) is is_secret
    assert ("chain-exposed-credentialed-datastore" in chain_ids) is is_secret


@pytest.mark.parametrize("env_format", ["{key}: {value}", "- {key}={value}"], ids=["dict", "list"])
@pytest.mark.parametrize(("key", "value", "flagged"), [
    ("DB_PASSWD", "hunter2", True),
    ("SERVICE_APIKEY", "hunter2", True),
    ("AWS_ACCESS_KEY_ID", "hunter2", True),
    ("service-api-key", "hunter2", True),
    ("aws-access-key-id", "hunter2", True),
    ("DB_PASSWD_FILE", "/run/secrets/db_passwd", False),
    ("DB_PASSWD_PATH", "/run/secrets/db_passwd", False),
    ("DB_PASSWD", "${DB_PASSWD}", False),
    ("MAX_TOKENS", "4096", False),
    ("TOKENIZERS_PARALLELISM", "false", False),
    ("AUTHOR", "docksec", False),
    ("AUTHORS", "docksec", False),
    ("TOKENIZER_CACHE", "/tmp/tok", False),
    ("POSTGRES_HOST_AUTH_METHOD", "scram-sha-256", False),
    ("TOKEN_TTL", "3600", False),
    ("ACCESS_TOKEN_EXPIRE_MINUTES", "30", False),
    ("PROMPT_TOKENS", "abc", True),
    ("FOO_TOKENS_PER_BAR", "abc", True),
    ("APP_TOKENS_PER_MINUTE", "abc", True),
    ("MODEL_MAX_TOKENS", "abc", True),
    ("LLM_API_TOKEN", "abc", True),
    ("API_TOKEN", "abc", True),
    ("SLACK_TOKENS", "abc", True),
    ("TOKENIZER_KEY", "abc", True),
])
def test_plaintext_secret_env_key_hints(tmp_path, env_format, key, value, flagged):
    env_block = env_format.format(key=key, value=value)
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  db:\n    image: postgres:16\n    environment:\n      {env_block}\n"
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True
    ids = {f["VulnerabilityID"] for f in scanner.scan()}
    assert ("compose-plaintext-secret-env" in ids) is flagged


def test_variable_default_image_is_scanned(tmp_path, mocker):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:${PG_VERSION:-16}\n"
    )
    scanner_class = mocker.patch("docksec.compose_scanner.DockerSecurityScanner")
    scanner_class.return_value.run_image_only_scan.return_value = {
        "image_scan": {"success": True, "output": "out"},
        "json_data": [],
    }

    results = ComposeOrchestrator(str(compose), scan_only=True).run_full_scan()

    assert results["failed_services"] == []
    assert scanner_class.call_args.kwargs["image_name"] == "postgres:16"


@pytest.mark.parametrize(
    "healthcheck, expected_finding",
    [
        ("", True),
        ("    healthcheck:\n      disable: true\n", True),
        ('    healthcheck:\n      test: ["NONE"]\n', True),
        (
            '    healthcheck:\n      test: ["CMD", "curl", "-f", "http://localhost"]\n',
            False,
        ),
    ],
)
def test_missing_healthcheck_flags_inactive_healthchecks(
    tmp_path, healthcheck, expected_finding
):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: nginx:1.27\n"
        f"{healthcheck}"
    )

    scanner = ComposeScanner(str(compose))
    assert scanner.parse() is True

    finding_ids = {f["VulnerabilityID"] for f in scanner.scan()}
    assert ("compose-missing-healthcheck" in finding_ids) is expected_finding


@pytest.mark.parametrize("user", [
    "root", "'0'", "'0:0'", "'0:1000'", "'root:staff'", "0", "''",
    "'${APP_USER:-root}'", "'${APP_UID:-0}'",
])
def test_explicit_root_user_is_reported(tmp_path, user):
    """Only a missing user was reported, so user: root passed (#579)."""
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', user: {user}}}")
    assert "compose-no-non-root-user" in ids


@pytest.mark.parametrize("user", [
    "'1000'", "'1000:1000'", "'1000:0'", "app", "'app:staff'",
    "'${APP_USER}'", "'${APP_USER:-app}'",
])
def test_non_root_user_is_not_reported(tmp_path, user):
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', user: {user}}}")
    assert "compose-no-non-root-user" not in ids


def _dockerfile_finding(rule_id, severity):
    return {
        "VulnerabilityID": rule_id,
        "Severity": severity,
        "Title": rule_id,
        "Description": "d",
        "Remediation": "r",
        "Target": "Dockerfile",
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Status": "affected",
        "CVSS": "N/A",
        "Line": 1,
    }


def _mock_dockerfile_scan(mocker, hadolint, trivy):
    """Give both Dockerfile scanners a result, and every image a clean scan."""
    import subprocess
    from docksec.docker_scanner import DockerSecurityScanner

    mocker.patch.dict("os.environ", {"DOCKSEC_USE_CACHE": "false"})
    mocker.patch(
        "docksec.docker_scanner.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    )
    mocker.patch("docksec.findings.run_hadolint", side_effect=lambda *a, **k: deepcopy(hadolint))
    mocker.patch("docksec.findings.run_trivy_config", side_effect=lambda *a, **k: deepcopy(trivy))
    mocker.patch.object(DockerSecurityScanner, "scan_image", return_value=(True, "ok"))
    mocker.patch.object(DockerSecurityScanner, "scan_image_json", return_value=(True, []))
    mocker.patch.object(DockerSecurityScanner, "_check_tools", return_value=[])


def _run_cli_json(mocker, capsys, *args):
    """Run the CLI and return (exit code, JSON payload)."""
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    mocker.patch("sys.argv", [
        "docksec", *args, "--scan-only", "--offline", "--no-config", "--no-epss", "--json",
    ])
    exit_code = 0
    try:
        cli.main()
    except SystemExit as exc:
        exit_code = exc.code or 0
    return exit_code, json.loads(capsys.readouterr().out)


WITH_AND_WITHOUT_IMAGE = pytest.mark.parametrize("image", ["", "    image: example/web:1.0\n"])


@WITH_AND_WITHOUT_IMAGE
@pytest.mark.parametrize(
    "hadolint_rules, fail_on, expected_exit",
    [
        # Hadolint accepts the file, only Trivy reports the root user.
        ([], "high", 1),
        # A lint warning is a finding, not a failed scan.
        (["DL3013"], "high", 1),
        (["DL3013"], "critical", 0),
    ],
)
def test_compose_reports_the_same_dockerfile_findings_as_a_standalone_scan(
    tmp_path, monkeypatch, mocker, capsys, image, hadolint_rules, fail_on, expected_exit
):
    """A service with only `build:` lost its Dockerfile findings, and any finding
    marked its service as failed, also with an image (#345)."""
    # Away from the ignore file in the root of this repository.
    monkeypatch.chdir(tmp_path)
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12-slim\nRUN pip install flask\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  web:\n    build: .\n{image}")
    _mock_dockerfile_scan(
        mocker,
        hadolint=(True, [_dockerfile_finding(rule, "MEDIUM") for rule in hadolint_rules], None),
        trivy=(True, [_dockerfile_finding("DS002", "HIGH"), _dockerfile_finding("DS026", "LOW")], None),
    )
    options = ["--fail-on", fail_on, "--incomplete-policy", "fail", "--output-dir", str(tmp_path)]

    alone_exit, alone = _run_cli_json(mocker, capsys, str(dockerfile), *options)
    compose_exit, stack = _run_cli_json(mocker, capsys, "--compose", str(compose), *options)

    def rules(payload):
        return [
            (f["VulnerabilityID"], f["Severity"])
            for f in payload["vulnerabilities"] if f["PkgName"] == "dockerfile"
        ]

    assert len(rules(alone)) == 2 + len(hadolint_rules)
    assert rules(stack) == rules(alone)
    assert compose_exit == alone_exit == expected_exit
    assert "failed_services" not in stack["scan_info"]
    assert stack["scan_info"]["completeness"]["complete"]
    assert {
        f["Target"] for f in stack["vulnerabilities"] if f["PkgName"] == "dockerfile"
    } == {"web (Dockerfile)"}


@WITH_AND_WITHOUT_IMAGE
@pytest.mark.parametrize("hadolint_rules", [[], ["DL3013"]])
def test_a_dockerfile_scanner_that_cannot_run_fails_the_service(
    tmp_path, monkeypatch, mocker, capsys, image, hadolint_rules
):
    """The findings of the other scanner are kept, but the run must not pass."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  web:\n    build: .\n{image}")
    _mock_dockerfile_scan(
        mocker,
        hadolint=(True, [_dockerfile_finding(rule, "MEDIUM") for rule in hadolint_rules], None),
        trivy=(False, [], "Trivy config scan timed out"),
    )

    results = ComposeOrchestrator(str(compose), scan_only=True, offline=True).run_full_scan()
    exit_code, payload = _run_cli_json(
        mocker, capsys, "--compose", str(compose), "--output-dir", str(tmp_path)
    )

    assert results["failed_services"] == [{
        "service": "web", "reason": "Dockerfile scan failed: Trivy config scan timed out",
    }]
    assert results["dockerfile_scan"]["success"] is False
    # Without a finding there is no sign that the Dockerfile was checked, so it
    # must not be scored or reported as clean.
    assert results["dockerfile_scan"]["linted"] is bool(hadolint_rules)
    assert results["dockerfile_scan"]["skipped"] is not bool(hadolint_rules)
    assert [
        f["VulnerabilityID"] for f in results["json_data"] if f.get("PkgName") == "dockerfile"
    ] == hadolint_rules
    assert exit_code == 3
    assert [entry["service"] for entry in payload["scan_info"]["failed_services"]] == ["web"]


@pytest.mark.parametrize("rules, success", [([], True), (["DS002"], False)])
def test_dockerfile_findings_do_not_mark_the_image_scan_as_failed(tmp_path, mocker, rules, success):
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    build: .\n    image: example/web:1.0\n")
    _mock_dockerfile_scan(
        mocker, hadolint=(True, [], None),
        trivy=(True, [_dockerfile_finding(rule, "HIGH") for rule in rules], None),
    )

    results = ComposeOrchestrator(str(compose), scan_only=True, offline=True).run_full_scan()

    # The reports read this flag as "no Dockerfile issues found".
    assert results["dockerfile_scan"]["success"] is success
    assert results["image_scan"]["success"] is True


EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples" / "compose"


def _example_findings(name):
    scanner = ComposeScanner(str(EXAMPLES_DIR / name))
    assert scanner.parse() is True
    findings = scanner.scan()
    # An unparsed or empty file also yields no findings.
    assert set(scanner.get_services()) == {"web", "db"}
    return [
        (f["VulnerabilityID"], f["Severity"], f["Target"]) for f in findings
    ]


def test_secure_example_has_no_findings():
    """The docs promise "0 config findings", which covers LOW severity too."""
    assert _example_findings("docker-compose-secure.yml") == []


def test_insecure_example_has_findings():
    assert _example_findings("docker-compose-insecure.yml")


def _missing_image_stack(
    tmp_path, monkeypatch, mocker, image="example/app:1.0", docker_error=None,
    missing_tools=(), trivy_versions=(), dockerfile_rules=("DS031",), build="    build: .\n",
):
    """A service with `build:` and an `image:` that cannot be used.

    Only the processes and the two Dockerfile scanners are replaced, so the
    real scanner decides what to do about the image.
    """
    import subprocess

    versions = iter(trivy_versions)

    def fake_run(cmd, *args, **kwargs):
        if cmd[0] in missing_tools:
            raise FileNotFoundError(cmd[0])
        if cmd[:3] == ["docker", "image", "inspect"] and docker_error == "inspect timeout":
            raise subprocess.TimeoutExpired(cmd, 30)
        if cmd[:3] == ["docker", "image", "inspect"] or cmd[:2] == ["docker", "pull"]:
            stderr = docker_error or "No such image"
            raise subprocess.CalledProcessError(1, cmd, stderr=stderr)
        version = next(versions, "0.70.0") if cmd[0] == "trivy" else "0.70.0"
        return subprocess.CompletedProcess(cmd, 0, stdout=f"Version: {version}", stderr="")

    # Away from the ignore file in the root of this repository.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("REGISTRY", raising=False)
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n{build}    image: {image}\n")
    mocker.patch.dict(
        "os.environ",
        {"DOCKSEC_USE_CACHE": "false", "DOCKSEC_PULL_MISSING_IMAGES": "true"},
    )
    mocker.patch("docksec.docker_scanner.subprocess.run", side_effect=fake_run)
    mocker.patch("docksec.findings.run_hadolint", side_effect=lambda *a, **k: (True, [], None))
    mocker.patch(
        "docksec.findings.run_trivy_config",
        side_effect=lambda *a, **k: (
            True, [_dockerfile_finding(rule, "CRITICAL") for rule in dockerfile_rules], None,
        ),
    )
    return str(compose)


DOCKER_29_NOT_RUNNING = (
    "failed to connect to the docker API at unix:///var/run/docker.sock; check if "
    "the path is correct and if the daemon is running: dial unix "
    "/var/run/docker.sock: connect: no such file or directory"
)


@pytest.mark.parametrize(
    "image, offline, docker_error, missing_tools, reason",
    [
        ("example/app:1.0", True, None, (), "--offline forbids pulling it"),
        ("example/app:1.0", False, None, (), "could not be pulled"),
        ("example/app:1.0", False, "Cannot connect to the Docker daemon", (),
         "Unable to access Docker"),
        ("example/app:1.0", False, DOCKER_29_NOT_RUNNING, (), "Unable to access Docker"),
        ("example/app:1.0", True, DOCKER_29_NOT_RUNNING, (), "Unable to access Docker"),
        ("${REGISTRY}/app:1.0", True, None, (), "Image name contains invalid characters"),
        ("example/app:1.0", True, None, ("docker",), "Missing required tools: docker"),
        ("example/app:1.0", True, "inspect timeout", (), "timed out"),
    ],
    ids=["offline", "failed pull", "docker not running", "docker 29 not running",
         "docker 29 not running, offline", "unresolved variable",
         "docker not installed", "inspect timeout"],
)
def test_a_missing_image_does_not_hide_the_dockerfile_findings(
    tmp_path, monkeypatch, mocker, image, offline, docker_error, missing_tools, reason
):
    compose = _missing_image_stack(
        tmp_path, monkeypatch, mocker, image, docker_error, missing_tools
    )

    results = ComposeOrchestrator(compose, scan_only=True, offline=offline).run_full_scan()

    assert [
        (f["VulnerabilityID"], f["Target"])
        for f in results["json_data"] if f.get("PkgName") == "dockerfile"
    ] == [("DS031", "app (Dockerfile)")]
    assert [entry["service"] for entry in results["failed_services"]] == ["app"]
    assert reason in results["failed_services"][0]["reason"]
    assert results["image_scan"]["success"] is False


@pytest.mark.parametrize(
    "docker_error, missing_tools",
    [(None, ()), (None, ("docker",)), ("inspect timeout", ())],
    ids=["offline", "docker not installed", "inspect timeout"],
)
def test_cli_reports_the_dockerfile_findings_of_a_service_with_a_missing_image(
    tmp_path, monkeypatch, mocker, capsys, docker_error, missing_tools
):
    """The findings match a standalone scan of the Dockerfile (#345), and the
    run still exits 3 because the image was not scanned."""
    compose = _missing_image_stack(
        tmp_path, monkeypatch, mocker, docker_error=docker_error, missing_tools=missing_tools
    )
    options = ["--output-dir", str(tmp_path)]

    alone_exit, alone = _run_cli_json(mocker, capsys, str(tmp_path / "Dockerfile"), *options)
    compose_exit, stack = _run_cli_json(mocker, capsys, "--compose", compose, *options)

    def dockerfile_findings(payload):
        return [
            {k: v for k, v in f.items() if k not in ("Target", "Image")}
            for f in payload["vulnerabilities"] if f["PkgName"] == "dockerfile"
        ]

    assert [f["VulnerabilityID"] for f in dockerfile_findings(alone)] == ["DS031"]
    assert dockerfile_findings(stack) == dockerfile_findings(alone)
    assert (alone_exit, compose_exit) == (0, 3)
    assert [entry["service"] for entry in stack["scan_info"]["failed_services"]] == ["app"]


def test_cli_says_the_service_could_not_be_fully_scanned(tmp_path, monkeypatch, mocker, capsys):
    compose = _missing_image_stack(tmp_path, monkeypatch, mocker)
    # The CLI binds its console to capsys's stream; undo that after the test.
    mocker.patch("docksec.output._console", None)
    mocker.patch.dict("docksec.output._state")
    mocker.patch("sys.argv", [
        "docksec", "--compose", compose, "--scan-only", "--offline", "--no-config",
        "--no-epss", "--output-dir", str(tmp_path),
    ])

    with pytest.raises(SystemExit) as exit_info:
        cli.main()

    assert exit_info.value.code == 3
    captured = capsys.readouterr()
    # The console wraps long lines.
    text = " ".join((captured.out + captured.err).split())
    assert "1 of 1 service(s) could not be fully scanned: app. Findings may be missing." in text
    assert "1 of 1 services could not be fully scanned: app" in text
    assert "static rules only" not in text


def test_cli_still_exits_3_for_a_clean_dockerfile_with_a_missing_image(
    tmp_path, monkeypatch, mocker, capsys
):
    compose = _missing_image_stack(tmp_path, monkeypatch, mocker, dockerfile_rules=())

    exit_code, payload = _run_cli_json(
        mocker, capsys, "--compose", compose, "--output-dir", str(tmp_path)
    )

    assert exit_code == 3
    assert [entry["service"] for entry in payload["scan_info"]["failed_services"]] == ["app"]
    assert [f for f in payload["vulnerabilities"] if f["PkgName"] == "dockerfile"] == []


def test_a_service_that_fails_twice_is_recorded_once_with_the_first_error(
    tmp_path, monkeypatch, mocker
):
    compose = _missing_image_stack(
        tmp_path, monkeypatch, mocker, missing_tools=("docker", "hadolint")
    )

    results = ComposeOrchestrator(compose, scan_only=True, offline=True).run_full_scan()

    assert [entry["service"] for entry in results["failed_services"]] == ["app"]
    # Only the first attempt needs Docker, so only its error names it.
    assert "Missing required tools: docker, hadolint" in results["failed_services"][0]["reason"]
    assert results["dockerfile_scan"]["success"] is False
    assert results["image_scan"]["success"] is False


@pytest.mark.parametrize(
    "trivy_versions", [("0.69.5",), ("0.70.0", "0.69.5")], ids=["first attempt", "second attempt"]
)
def test_a_refused_scanner_propagates_from_either_attempt(
    tmp_path, monkeypatch, mocker, trivy_versions
):
    from docksec.errors import CompromisedScannerError

    compose = _missing_image_stack(tmp_path, monkeypatch, mocker, trivy_versions=trivy_versions)

    with pytest.raises(CompromisedScannerError):
        ComposeOrchestrator(compose, scan_only=True, offline=True).run_full_scan()


def test_an_image_only_service_with_a_missing_image_is_tried_once(tmp_path, monkeypatch, mocker):
    from docksec.docker_scanner import DockerSecurityScanner

    compose = _missing_image_stack(tmp_path, monkeypatch, mocker, build="")
    scanner = mocker.patch(
        "docksec.compose_scanner.DockerSecurityScanner", wraps=DockerSecurityScanner
    )

    results = ComposeOrchestrator(compose, scan_only=True, offline=True).run_full_scan()

    assert scanner.call_count == 1
    assert [entry["service"] for entry in results["failed_services"]] == ["app"]
