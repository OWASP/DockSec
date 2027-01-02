"""
`docksec mcp`: a stdio MCP server so coding assistants can run DockSec (#281).

Each scan tool runs the CLI with `--json` in a subprocess rather than calling
`cli.main()` in this process: `main()` sets process-wide state (environment
variables, the output layer), and a long-running server would carry that from
one call into the next. The subprocess also guarantees the result is exactly
what `docksec --json` prints.

Unlike the CLI, where the user types their own paths, the paths here come from
a model that may have read untrusted text. So every path must resolve inside
the server's working directory, and no other argument reaches the CLI.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from docksec.docker_scanner import DockerSecurityScanner
from docksec.redact import redact_content
from docksec.remediation import COMPOSE_FIXES, DOCKERFILE_FIXES

SCAN_TIMEOUT_SECONDS = 900
RULE_DOC_BASE_URL = "https://github.com/OWASP/DockSec/blob/main/docs/rules"
MAX_ERROR_CHARS = 2000


def resolve_inside(path: str, root: Path) -> Path:
    """Resolve *path* to an existing regular file inside *root*.

    Symlinks are resolved before the check, so a link that points outside
    *root* is rejected like `../` or an absolute path would be.
    """
    if not path:
        raise ValueError("Path cannot be empty")
    root = root.resolve()
    if path.startswith("~"):
        raise ValueError(f"Path must be inside the working directory: {path}")
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"Path must be inside the working directory: {path}")
    if not resolved.is_file():
        raise ValueError(f"Not a file: {path}")
    return resolved


def scan_args(kind: str, target: str, root: Path) -> List[str]:
    """Build the CLI argument list for one scan. AI analysis is always off."""
    cli = [sys.executable, "-m", "docksec.cli"]
    # A scanner that could not run exits 3 instead of 0, so a partial scan is
    # reported as an error rather than as a clean result.
    flags = ["--json", "--incomplete-policy", "fail"]
    if kind == "dockerfile":
        return cli + [str(resolve_inside(target, root)), "--scan-only", *flags]
    if kind == "compose":
        return cli + [
            "--compose",
            str(resolve_inside(target, root)),
            "--scan-only",
            *flags,
        ]
    if kind == "image":
        if target.startswith("-"):
            raise ValueError(f"Invalid image name: {target}")
        image = DockerSecurityScanner._validate_image_name(target)
        # The "=" form keeps argparse from reading the name as an option.
        return cli + ["--image-only", f"--image={image}", *flags]
    raise ValueError(f"Unknown scan kind: {kind}")


def _redact(value: Any) -> Any:
    """Mask secret-looking values in every string of a parsed JSON value."""
    if isinstance(value, str):
        return redact_content(value)[0]
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    return value


def _gap_messages(payload: Any) -> List[str]:
    """Return the completeness gap messages of a scan payload, if it has any."""
    for key in ("scan_info", "completeness", "gaps"):
        payload = payload.get(key) if isinstance(payload, dict) else None
    if not isinstance(payload, list):
        return []
    return [
        gap["message"]
        for gap in payload
        if isinstance(gap, dict) and isinstance(gap.get("message"), str)
    ]


def run_scan(kind: str, target: str, root: Path) -> Dict[str, Any]:
    """Run one scan and return its `--json` payload, redacted."""
    args = scan_args(kind, target, root)
    try:
        completed = subprocess.run(
            args,
            cwd=root,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(
            f"Scan timed out after {SCAN_TIMEOUT_SECONDS} seconds"
        ) from exc
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        payload = None
    if not isinstance(payload, dict):
        payload = None
    # Exit 1 means findings at or above --fail-on, which is still a result.
    # Exit 3 means the scan could not look, which is not the same as clean.
    if completed.returncode in (0, 1) and payload is not None:
        return _redact(payload)
    reason = "; ".join(_gap_messages(payload)) or completed.stderr
    reason = redact_content(reason)[0][-MAX_ERROR_CHARS:]
    raise ValueError(f"Scan failed (exit {completed.returncode}): {reason}")


def explain_finding(finding_id: str) -> Dict[str, Any]:
    """The remediation and rule documentation for one finding ID."""
    finding_id = finding_id.strip()
    if finding_id in COMPOSE_FIXES:
        return {
            "id": finding_id,
            "remediation": COMPOSE_FIXES[finding_id],
            "documentation": f"{RULE_DOC_BASE_URL}/{finding_id}.md",
        }
    if finding_id in DOCKERFILE_FIXES:
        return {"id": finding_id, "remediation": DOCKERFILE_FIXES[finding_id][0]}
    raise ValueError(f"No remediation is recorded for finding ID {finding_id}")


def build_server(root: Path):
    """Create the MCP server. Imports the SDK here, so core installs never need it."""
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError as exc:
        raise ImportError(
            'docksec mcp needs the MCP SDK. Install it with: pip install "docksec[mcp]"'
        ) from exc

    server = MCPServer("docksec")

    def checked(call, *args):
        # ToolError text reaches the client; any other exception is hidden as
        # "Error executing tool", which tells the assistant nothing.
        try:
            return call(*args)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool()
    def scan_dockerfile(path: str) -> Dict[str, Any]:
        """Scan a Dockerfile inside the working directory. Returns the same structure as `docksec --json`."""
        return checked(run_scan, "dockerfile", path, root)

    @server.tool()
    def scan_compose(path: str) -> Dict[str, Any]:
        """Scan a Docker Compose file inside the working directory. Returns the same structure as `docksec --json`."""
        return checked(run_scan, "compose", path, root)

    @server.tool()
    def scan_image(image: str) -> Dict[str, Any]:
        """Scan a container image by name, for example nginx:1.27. Returns the same structure as `docksec --json`."""
        return checked(run_scan, "image", image, root)

    @server.tool(name="explain_finding")
    def explain_finding_tool(id: str) -> Dict[str, Any]:
        """The remediation and rule documentation for one finding ID, such as DL3007 or compose-privileged."""
        return checked(explain_finding, id)

    return server


def serve() -> None:
    """Entry point for `docksec mcp`."""
    build_server(Path.cwd()).run("stdio")
