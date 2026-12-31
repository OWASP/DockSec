"""Tests for the `docksec mcp` server (#281)."""

import json
import os
import sys

import pytest

from docksec import mcp_server
from docksec.cli import build_parser


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "compose.yml").write_text("services: {}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_resolves_relative_path_inside_the_working_directory(workdir):
    assert (
        mcp_server.resolve_inside("svc/compose.yml", workdir)
        == workdir / "svc" / "compose.yml"
    )


@pytest.mark.parametrize(
    "path",
    ["../outside/Dockerfile", "svc/../../Dockerfile", "/etc/passwd", "~/Dockerfile"],
)
def test_rejects_paths_that_leave_the_working_directory(workdir, path):
    with pytest.raises(ValueError, match="working directory"):
        mcp_server.resolve_inside(path, workdir)


def test_rejects_a_symlink_that_points_outside(workdir, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "Dockerfile"
    outside.write_text("FROM alpine\n", encoding="utf-8")
    os.symlink(outside, workdir / "link")
    with pytest.raises(ValueError, match="working directory"):
        mcp_server.resolve_inside("link", workdir)


@pytest.mark.parametrize("path", ["", "svc", "missing/Dockerfile"])
def test_rejects_empty_directories_and_missing_files(workdir, path):
    with pytest.raises(ValueError):
        mcp_server.resolve_inside(path, workdir)


FLAGS = ["--json", "--incomplete-policy", "fail"]


def test_dockerfile_scan_runs_the_cli_with_ai_off(workdir):
    args = mcp_server.scan_args("dockerfile", "Dockerfile", workdir)
    assert args == [
        sys.executable,
        "-m",
        "docksec.cli",
        str(workdir / "Dockerfile"),
        "--scan-only",
        *FLAGS,
    ]


def test_compose_scan_runs_the_cli_with_ai_off(workdir):
    args = mcp_server.scan_args("compose", "svc/compose.yml", workdir)
    assert args[3:] == [
        "--compose",
        str(workdir / "svc" / "compose.yml"),
        "--scan-only",
        *FLAGS,
    ]


@pytest.mark.parametrize(
    "kind, target", [("dockerfile", "Dockerfile"), ("image", "nginx")]
)
def test_partial_scans_exit_3(workdir, kind, target):
    args = build_parser().parse_args(mcp_server.scan_args(kind, target, workdir)[3:])
    assert args.incomplete_policy == "fail"


@pytest.mark.parametrize("image", ["nginx:1.27", "@sha256:abc", "registry:5000/app"])
def test_cli_reads_the_image_as_the_image(workdir, image):
    args = build_parser().parse_args(mcp_server.scan_args("image", image, workdir)[3:])
    assert args.image == image
    assert args.image_only and args.dockerfile is None


def test_image_scan_validates_the_image_name(workdir):
    for bad in [
        "nginx; rm -rf /",
        "../nginx",
        "--fix",
        "",
        "a b",
        "a\nb",
        "/etc/passwd",
    ]:
        with pytest.raises(ValueError):
            mcp_server.scan_args("image", bad, workdir)
    with pytest.raises(ValueError, match="Unknown scan kind"):
        mcp_server.scan_args("helm", "chart", workdir)


def test_scan_output_is_redacted(monkeypatch, workdir):
    secret = "AKIAIOSFODNN7EXAMPLE"

    def fake_run(args, **kwargs):
        assert kwargs.get("shell") is not True
        return mcp_server.subprocess.CompletedProcess(
            args, 0, stdout=f'{{"note": "key {secret}"}}', stderr=""
        )

    monkeypatch.setattr(mcp_server.subprocess, "run", fake_run)
    result = mcp_server.run_scan("dockerfile", "Dockerfile", workdir)
    assert secret not in str(result)


INCOMPLETE = json.dumps(
    {"scan_info": {"completeness": {"gaps": [{"message": "Trivy did not run"}]}}}
)
ONE_GAP_UNNAMED = json.dumps(
    {"scan_info": {"completeness": {"gaps": [{}, {"message": "Trivy did not run"}]}}}
)


@pytest.mark.parametrize(
    "code, stdout, stderr, error",
    [
        (3, "", "Missing required tools: hadolint", "exit 3.*hadolint"),
        (3, INCOMPLETE, "", "exit 3.*Trivy did not run"),
        (3, ONE_GAP_UNNAMED, "", "exit 3.*Trivy did not run"),
        (3, '["not", "a", "report"]', "Trivy crashed", "exit 3.*Trivy crashed"),
        (0, '"not a report"', "bad output", "exit 0.*bad output"),
        (2, "", "error: unrecognized arguments", "exit 2.*unrecognized"),
        (1, '{"vulnerabilities": []}', "", None),
    ],
)
def test_only_complete_scans_are_results(
    monkeypatch, workdir, code, stdout, stderr, error
):
    def fake_run(args, **kwargs):
        return mcp_server.subprocess.CompletedProcess(args, code, stdout, stderr)

    monkeypatch.setattr(mcp_server.subprocess, "run", fake_run)
    if error is None:
        assert mcp_server.run_scan("dockerfile", "Dockerfile", workdir) == json.loads(
            stdout
        )
    else:
        with pytest.raises(ValueError, match=error):
            mcp_server.run_scan("dockerfile", "Dockerfile", workdir)


def test_failed_scan_reports_a_timeout(monkeypatch, workdir):
    def fake_run(args, **kwargs):
        raise mcp_server.subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(mcp_server.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match="timed out after 900 seconds"):
        mcp_server.run_scan("dockerfile", "Dockerfile", workdir)


def test_explain_finding():
    assert mcp_server.explain_finding("DL3007")["remediation"].startswith(
        "Pin the base image"
    )
    compose_id = next(iter(mcp_server.COMPOSE_FIXES))
    assert mcp_server.explain_finding(f" {compose_id} ")["documentation"] == (
        f"{mcp_server.RULE_DOC_BASE_URL}/{compose_id}.md"
    )
    with pytest.raises(ValueError, match="NOPE"):
        mcp_server.explain_finding("NOPE")


def call_tools(workdir, *calls):
    """Call tools on the server in this process, so coverage sees the tool code."""
    pytest.importorskip("mcp")
    import anyio
    from mcp import Client

    async def main():
        async with Client(mcp_server.build_server(workdir)) as client:
            return [await client.call_tool(name, args) for name, args in calls]

    return anyio.run(main)


def test_each_tool_runs_its_scan(monkeypatch, workdir):
    seen = []

    def fake_run(args, **kwargs):
        seen.append(args[3:])
        return mcp_server.subprocess.CompletedProcess(args, 0, '{"ok": true}', "")

    monkeypatch.setattr(mcp_server.subprocess, "run", fake_run)
    results = call_tools(
        workdir,
        ("scan_dockerfile", {"path": "Dockerfile"}),
        ("scan_compose", {"path": "svc/compose.yml"}),
        ("scan_image", {"image": "nginx:1.27"}),
        ("explain_finding", {"id": "DL3007"}),
    )
    assert [r.is_error for r in results] == [False] * 4
    assert [json.loads(r.content[0].text) for r in results[:3]] == [{"ok": True}] * 3
    assert seen == [
        [str(workdir / "Dockerfile"), "--scan-only", *FLAGS],
        ["--compose", str(workdir / "svc" / "compose.yml"), "--scan-only", *FLAGS],
        ["--image-only", "--image=nginx:1.27", *FLAGS],
    ]
    assert "Pin the base image" in results[3].content[0].text


def test_client_sees_why_a_call_failed(workdir):
    rejected, unknown = call_tools(
        workdir,
        ("scan_dockerfile", {"path": "../etc/passwd"}),
        ("explain_finding", {"id": "NOPE"}),
    )
    assert rejected.is_error and "working directory" in rejected.content[0].text
    assert unknown.is_error and "No remediation" in unknown.content[0].text


def test_missing_sdk_names_the_extra(monkeypatch, workdir):
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    with pytest.raises(ImportError, match=r'pip install "docksec\[mcp\]"'):
        mcp_server.build_server(workdir)


def test_docksec_mcp_serves_stdio_from_the_working_directory(monkeypatch, workdir):
    from docksec import cli

    started = []

    class FakeServer:
        def run(self, transport):
            started.append(transport)

    monkeypatch.setattr(
        mcp_server, "build_server", lambda root: started.append(root) or FakeServer()
    )
    monkeypatch.setattr(sys, "argv", ["docksec", "mcp"])
    cli.main()
    assert started == [workdir, "stdio"]


def test_docksec_mcp_answers_over_stdio(workdir):
    """The real command: anything printed to stdout first would break the protocol."""
    pytest.importorskip("mcp")
    import anyio
    from mcp import Client, StdioServerParameters

    async def main():
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "docksec.cli", "mcp"], cwd=str(workdir)
        )
        async with Client(params) as client:
            return sorted(tool.name for tool in (await client.list_tools()).tools)

    assert anyio.run(main) == [
        "explain_finding",
        "scan_compose",
        "scan_dockerfile",
        "scan_image",
    ]
