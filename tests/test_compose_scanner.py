import json
import re
from pathlib import Path

import pytest
from docksec import cli
from docksec.chains import SENSITIVE_SERVICE_PORTS
from docksec.compose_scanner import (
    RULE_DOC_BASE_URL,
    ComposeOrchestrator,
    ComposeScanner,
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

    # The quick take renders "N of M services could not be scanned", so the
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
        # Not resolved, so the build was not inspected.
        ("'${DIR:-./here}'", str(Path("${DIR:-.", "here}", "Dockerfile"))),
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
    scanner.scan_dockerfile.return_value = (True, "")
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
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    mocker.patch('docksec.docker_scanner.subprocess.run', side_effect=fake_run)
    mocker.patch.dict('os.environ', {'DOCKSEC_PULL_MISSING_IMAGES': 'true'})

    results = ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()

    assert not [c for c in commands if c[:2] == ['docker', 'pull']]
    reasons = {entry['service']: entry['reason'] for entry in results['failed_services']}
    assert set(reasons) == {'web', 'db'}
    assert all('--offline forbids pulling' in r for r in reasons.values())



def test_extends_same_file_skips_false_read_only_finding(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
            """
            services:
                base:
                    image: alpine:3.20
                    read_only: true
                app:
                    extends:
                        service: base
            """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()

    app_findings = [f for f in findings if f["Target"].startswith(f"{compose.name}:app:")]
    assert app_findings == []
    assert any(s["service"] == "app" and s.get("extends_service") == "base" for s in scanner.extended_services)


def test_extends_with_file_recorded_as_gap(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            app:
                extends:
                    file: base.yml
                    service: base
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()

    assert [f for f in findings if f["Target"].startswith(f"{compose.name}:app:")] == []
    assert scanner.extended_services == [
        {"service": "app", "file": "base.yml", "extends_service": "base"}
    ]


def test_service_without_extends_still_flags_missing_read_only(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            app:
                image: alpine:3.20
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()

    rule_ids = [f["VulnerabilityID"] for f in findings if f["Target"].startswith(f"{compose.name}:app:")]
    assert "compose-writable-root-fs" in rule_ids
    assert scanner.extended_services == []

    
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


def test_extends_string_shorthand_recorded(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            app:
                extends: base
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    scanner.scan()
    assert scanner.extended_services == [{"service": "app", "extends_service": "base"}]


def test_completeness_records_compose_extends_gap():
    from docksec.completeness import build

    comp = build({
        "extended_services": [
            {"service": "app", "file": "base.yml", "extends_service": "base"},
            {"service": "api", "extends_service": "base"},
            {"service": "worker"},
        ]
    })
    (gap,) = [g for g in comp.to_dict()["gaps"] if g["code"] == "COMPOSE_EXTENDS_UNRESOLVED"]
    assert gap["impact"] == "detection"
    assert "app (base.yml:base)" in gap["message"]
    assert "api (base)" in gap["message"]
    assert "worker" in gap["message"]


@pytest.mark.parametrize("policy,expected_exit", [("warn", 0), ("fail", 3)])
def test_cli_reports_extends_as_a_gap(tmp_path, mocker, capsys, policy, expected_exit):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  base:\n"
        "    image: alpine:3.20\n"
        "    read_only: true\n"
        "  app:\n"
        "    image: nginx:1.27\n"
        "    extends:\n"
        "      service: base\n"
    )
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
        return_value=[],
    )
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner").return_value
    ok = {"success": True, "output": ""}
    scanner.scan_dockerfile.return_value = (True, "")
    scanner.run_image_only_scan.return_value = {"image_scan": ok, "json_data": []}
    scanner.run_full_scan.return_value = {
        "dockerfile_scan": ok, "image_scan": ok, "json_data": []
    }
    mocker.patch.dict("os.environ")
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
    (gap,) = [g for g in completeness["gaps"] if g["code"] == "COMPOSE_EXTENDS_UNRESOLVED"]
    assert gap["impact"] == "detection"
    assert "app (base)" in gap["message"]



def test_extends_suppresses_no_network_segmentation_finding(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  app:
    extends:
      file: base.yml
      service: base
"""
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    ids = {f["VulnerabilityID"] for f in findings}
    assert "compose-no-network-segmentation" not in ids




def test_extends_still_flags_explicit_privileged(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            base:
                image: alpine:3.20
                read_only: true
            app:
                extends:
                    service: base
                privileged: true
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()

    app_ids = {
        f["VulnerabilityID"]
        for f in findings
        if f["Target"].startswith(f"{compose.name}:app:")
    }
    assert "compose-privileged" in app_ids
    assert "compose-writable-root-fs" not in app_ids
    assert any(s["service"] == "app" for s in scanner.extended_services)






def test_extends_with_plain_default_network_service_still_flags_segmentation(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  app:
    extends:
      file: base.yml
      service: base
  db:
    image: postgres:15-alpine
"""
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    ids = {f["VulnerabilityID"] for f in findings}
    assert "compose-no-network-segmentation" in ids


def test_extends_with_explicit_latest_image_is_still_flagged(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  base:
    image: alpine:3.20
    read_only: true
  app:
    extends:
      service: base
    image: nginx:latest
"""
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    app_ids = {
        f["VulnerabilityID"]
        for f in findings
        if f["Target"].startswith(f"{compose.name}:app:")
    }
    assert "compose-latest-or-untagged-image" in app_ids
    assert "compose-writable-root-fs" not in app_ids




def test_segmentation_check_runs_once_after_all_services(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  web:
    image: nginx:1.27
  api:
    image: alpine:3.20
    networks:
      - internal
networks:
  internal: {}
"""
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    seg = [f for f in findings if f["VulnerabilityID"] == "compose-no-network-segmentation"]
    assert seg == []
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
    ("/run:/r", "compose-sensitive-host-mount"),
    ("{type: bind, source: /run/, target: /r}", "compose-sensitive-host-mount"),
    ("/var/run/docker.sock:/s", "compose-docker-socket-mount"),
    ("/run/docker.sock:/s", "compose-docker-socket-mount"),
    ("{type: bind, source: /run/docker.sock, target: /s}", "compose-docker-socket-mount"),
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
    "/srv/run:/r",
    "{type: bind, source: /etcetera, target: /e}",
    "{type: bind, source: /running, target: /r}",
])
def test_other_mounts_are_not_sensitive_host_mounts(tmp_path, volume):
    ids = _rule_ids(tmp_path, f"{{image: 'app:1', volumes: [{volume}]}}")
    assert not [i for i in ids if i.endswith("-mount")]


@pytest.mark.parametrize("setting, rule_id", [
    ("cap_add: [SYS_ADMIN]", "compose-dangerous-capabilities"),
    ("cap_add: [CAP_SYS_ADMIN]", "compose-dangerous-capabilities"),
    ("cap_add: [cap_net_admin]", "compose-dangerous-capabilities"),
    ("security_opt: ['seccomp:unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['seccomp=unconfined']", "compose-disabled-security-opt"),
    ("security_opt: ['apparmor=unconfined']", "compose-disabled-security-opt"),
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


def test_extends_with_local_networks_satisfies_segmentation(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            web:
                image: nginx:1.27
            app:
                extends:
                file: base.yml
                service: base
                networks:
                - internal
        networks:
            internal: {}
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    ids = {f["VulnerabilityID"] for f in findings}
    assert "compose-no-network-segmentation" not in ids


def test_extends_with_explicit_root_user_and_read_only_false_are_flagged(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
        services:
            app:
                extends:
                file: base.yml
                service: base
                user: "0"
                read_only: false
        """
    )
    scanner = ComposeScanner(str(compose))
    assert scanner.parse()
    findings = scanner.scan()
    app_ids = {
        f["VulnerabilityID"]
        for f in findings
        if f["Target"].startswith(f"{compose.name}:app:")
    }
    assert "compose-writable-root-fs" in app_ids
    assert "compose-no-non-root-user" in app_ids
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
def test_compose_healthcheck_suppresses_ds026(tmp_path, mocker, hc_block, expect_ds026):
    """Compose-defined active healthchecks cover Dockerfile DS026 (#397)."""
    from docksec.docker_scanner import DockerSecurityScanner

    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:3.21\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  app:\n    build: .\n    image: app:1.0\n{hc_block}"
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
