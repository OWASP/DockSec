"""Tests for the `docksec mcp` server (#281)."""

import os
import sys

import pytest

from docksec import mcp_server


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


def test_dockerfile_scan_runs_the_cli_with_ai_off(workdir):
    args = mcp_server.scan_args("dockerfile", "Dockerfile", workdir)
    assert args == [
        sys.executable,
        "-m",
        "docksec.cli",
        str(workdir / "Dockerfile"),
        "--scan-only",
        "--json",
    ]


def test_compose_scan_runs_the_cli_with_ai_off(workdir):
    args = mcp_server.scan_args("compose", "svc/compose.yml", workdir)
    assert args[-4:] == [
        "--compose",
        str(workdir / "svc" / "compose.yml"),
        "--scan-only",
        "--json",
    ]


def test_image_scan_validates_the_image_name(workdir):
    assert mcp_server.scan_args("image", "nginx:1.27", workdir)[-4:] == [
        "--image-only",
        "-i",
        "nginx:1.27",
        "--json",
    ]
    for bad in ["nginx; rm -rf /", "../nginx", "--fix", ""]:
        with pytest.raises(ValueError):
            mcp_server.scan_args("image", bad, workdir)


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


def test_failed_scan_reports_the_cli_error(monkeypatch, workdir):
    def fake_run(args, **kwargs):
        return mcp_server.subprocess.CompletedProcess(
            args, 3, stdout="", stderr="Missing required tools: hadolint"
        )

    monkeypatch.setattr(mcp_server.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match="exit 3.*hadolint"):
        mcp_server.run_scan("dockerfile", "Dockerfile", workdir)


def test_explain_finding():
    assert mcp_server.explain_finding("DL3007")["remediation"].startswith(
        "Pin the base image"
    )
    with pytest.raises(ValueError, match="NOPE"):
        mcp_server.explain_finding("NOPE")


def run_client(workdir, use_session):
    pytest.importorskip("mcp")
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def main():
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "docksec.cli", "mcp"], cwd=str(workdir)
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await use_session(session)

    return anyio.run(main)


def test_server_lists_the_four_tools(workdir):
    async def list_tools(session):
        return sorted(tool.name for tool in (await session.list_tools()).tools)

    assert run_client(workdir, list_tools) == [
        "explain_finding",
        "scan_compose",
        "scan_dockerfile",
        "scan_image",
    ]


def test_client_sees_why_a_path_was_rejected(workdir):
    async def scan_outside(session):
        return await session.call_tool("scan_dockerfile", {"path": "../etc/passwd"})

    result = run_client(workdir, scan_outside)
    assert result.is_error
    assert "working directory" in result.content[0].text
