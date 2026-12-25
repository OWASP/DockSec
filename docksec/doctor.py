"""
doctor subcommand.

Checks the local setup (scanner binaries, Docker, AI provider, results
directory and repository config) and prints a fix for everything that is not OK,
so first-run problems show up together instead of one at a time mid-scan.

Importing this module must stay free of side effects: ``docksec.config`` creates
the results directory on import, which would hide the problem doctor is meant to
report. Modules that pull it in are therefore imported inside the checks.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import List, Optional

from docksec import output
from docksec.enums import LLMProvider
from docksec.project_config import (
    ConfigFileError,
    DocksecFileConfig,
    find_config_file,
    load_config_file,
)

OK = "OK"
WARN = "WARN"
FAIL = "FAIL"

# Releases published or affected by the March 2026 supply-chain attack
# (GHSA-69fq-xp46-6x23, CVE-2026-33634).
COMPROMISED_TRIVY_VERSIONS = frozenset({"0.69.4", "0.69.5", "0.69.6"})
TRIVY_DB_MAX_AGE_DAYS = 7
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"

TRIVY_INSTALL_URL = "https://trivy.dev/latest/getting-started/installation/"
HADOLINT_INSTALL_URL = "https://github.com/hadolint/hadolint#install"
DOCKER_INSTALL_URL = "https://docs.docker.com/engine/install/"
DB_DOWNLOAD_COMMAND = "trivy image --download-db-only"

_API_KEY_VARIABLES = {
    LLMProvider.OPENAI.value: "OPENAI_API_KEY",
    LLMProvider.ANTHROPIC.value: "ANTHROPIC_API_KEY",
    LLMProvider.GOOGLE.value: "GOOGLE_API_KEY",
}


@dataclass
class CheckResult:
    """Outcome of one check. ``fix`` is set whenever the status is not OK."""

    name: str
    status: str
    message: str
    fix: Optional[str] = None


def is_docker_permission_error(stderr: str) -> bool:
    """Whether Docker's stderr says this user may not talk to the daemon."""
    return "permission denied" in stderr.lower()


def _run(command: List[str]) -> Optional[subprocess.CompletedProcess]:
    """Run a tool, returning None when it cannot be started or hangs."""
    try:
        return subprocess.run(
            command, capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _parse_timestamp(value: str) -> Optional[datetime]:
    """Parse Trivy's RFC 3339 timestamp, which carries nanoseconds."""
    trimmed = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(trimmed)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def check_trivy() -> CheckResult:
    """Trivy is installed, not a compromised release, and its DB is recent."""
    name = "Trivy"
    if not shutil.which("trivy"):
        return CheckResult(
            name, FAIL, "not installed", f"Install Trivy: {TRIVY_INSTALL_URL}"
        )

    result = _run(["trivy", "version", "--format", "json"])
    try:
        data = json.loads(result.stdout) if result and result.returncode == 0 else None
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict) or not data.get("Version"):
        return CheckResult(
            name,
            FAIL,
            "installed, but 'trivy version' failed",
            f"Reinstall Trivy: {TRIVY_INSTALL_URL}",
        )

    version = str(data["Version"]).lstrip("v")
    if version in COMPROMISED_TRIVY_VERSIONS:
        return CheckResult(
            name,
            FAIL,
            f"version {version} is a known-compromised release (GHSA-69fq-xp46-6x23)",
            "Remove it, rotate any credentials it could read, and install another "
            f"version: {TRIVY_INSTALL_URL}",
        )

    updated_at = (data.get("VulnerabilityDB") or {}).get("UpdatedAt")
    updated = _parse_timestamp(str(updated_at)) if updated_at else None
    if updated is None:
        return CheckResult(
            name,
            WARN,
            f"version {version}, no vulnerability DB yet (--offline needs one)",
            DB_DOWNLOAD_COMMAND,
        )

    age = (datetime.now(timezone.utc) - updated).days
    if age > TRIVY_DB_MAX_AGE_DAYS:
        return CheckResult(
            name,
            WARN,
            f"version {version}, vulnerability DB is {age} days old",
            DB_DOWNLOAD_COMMAND,
        )
    return CheckResult(
        name, OK, f"version {version}, vulnerability DB is {max(age, 0)} days old"
    )


def check_hadolint() -> CheckResult:
    """Hadolint is installed and runs."""
    name = "Hadolint"
    fix = f"Install Hadolint: {HADOLINT_INSTALL_URL}"
    if not shutil.which("hadolint"):
        return CheckResult(name, FAIL, "not installed", fix)

    result = _run(["hadolint", "--version"])
    if result is None or result.returncode != 0:
        return CheckResult(
            name, FAIL, "installed, but 'hadolint --version' failed", fix
        )

    match = re.search(r"\d+\.\d+\.\d+", result.stdout)
    return CheckResult(name, OK, f"version {match.group(0)}" if match else "installed")


def check_docker() -> CheckResult:
    """The Docker CLI is installed and can reach the daemon."""
    name = "Docker"
    if not shutil.which("docker"):
        return CheckResult(
            name, FAIL, "CLI not installed", f"Install Docker: {DOCKER_INSTALL_URL}"
        )

    start_daemon = "Start Docker Desktop, or on Linux: sudo systemctl start docker"
    result = _run(["docker", "version", "--format", "{{.Server.Version}}"])
    if result is None:
        return CheckResult(name, FAIL, "daemon did not respond", start_daemon)
    if result.returncode != 0:
        if is_docker_permission_error(result.stderr or ""):
            return CheckResult(
                name,
                FAIL,
                "permission denied while connecting to the daemon",
                "sudo usermod -aG docker $USER, then log out and back in",
            )
        return CheckResult(name, FAIL, "daemon not reachable", start_daemon)
    return CheckResult(name, OK, f"daemon reachable, server {result.stdout.strip()}")


def _redact_url(url: str) -> str:
    """Drop any user:password from a URL before it is printed."""
    parts = urllib.parse.urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urllib.parse.urlunsplit(
        parts._replace(netloc=parts.netloc.rsplit("@", 1)[1])
    )


def _ollama_reachable(base_url: str) -> bool:
    try:
        with urllib.request.urlopen(
            f"{base_url.rstrip('/')}/api/tags", timeout=5
        ) as response:
            return response.status == 200
    except (OSError, ValueError):
        return False


def check_ai_provider(file_config: DocksecFileConfig) -> CheckResult:
    """The configured provider has an API key set, or Ollama is reachable.

    The key itself is never read into the report and no hosted API is called.
    The AI pass is optional, so a missing key only fails when a provider was
    explicitly chosen.
    """
    name = "AI provider"
    chosen = os.getenv("LLM_PROVIDER") or file_config.provider
    provider = (chosen or LLMProvider.OPENAI.value).lower()

    if provider not in LLMProvider.values():
        return CheckResult(
            name,
            FAIL,
            f"unknown LLM_PROVIDER '{provider}'",
            f"Set LLM_PROVIDER to one of: {', '.join(LLMProvider.values())}",
        )

    if file_config.offline:
        return CheckResult(name, OK, "not used: the config file sets offline")

    if provider == LLMProvider.OLLAMA.value:
        base_url = os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL)
        shown = _redact_url(base_url)
        if _ollama_reachable(base_url):
            return CheckResult(name, OK, f"ollama reachable at {shown}")
        return CheckResult(
            name,
            FAIL,
            f"ollama not reachable at {shown}",
            "Start it with 'ollama serve', or set OLLAMA_BASE_URL",
        )

    variable = _API_KEY_VARIABLES[provider]
    if os.getenv(variable):
        return CheckResult(name, OK, f"{provider}: {variable} is set")
    return CheckResult(
        name,
        FAIL if chosen else WARN,
        f"{provider}: {variable} is not set",
        f"export {variable}=<your key>, or run with --scan-only (no key needed)",
    )


def check_results_dir(
    file_config: DocksecFileConfig, output_dir: Optional[str] = None
) -> CheckResult:
    """Reports can be written where a scan would put them."""
    name = "Results directory"
    # Same order as a scan in cli.py: there the config file's output_dir fills
    # in --output-dir, so it beats DOCKSEC_RESULTS_DIR.
    path = os.path.abspath(
        output_dir
        or file_config.output_dir
        or os.getenv("DOCKSEC_RESULTS_DIR")
        or os.path.join(os.path.expanduser("~"), ".docksec", "results")
    )
    fix = "Set DOCKSEC_RESULTS_DIR or --output-dir to a directory you can write to"

    existing = path
    while not os.path.exists(existing) and os.path.dirname(existing) != existing:
        existing = os.path.dirname(existing)
    if not os.path.isdir(existing):
        return CheckResult(name, FAIL, f"{existing} is not a directory", fix)

    try:
        with tempfile.TemporaryFile(dir=existing):
            pass
    except OSError:
        return CheckResult(name, FAIL, f"{existing} is not writable", fix)

    if existing != path:
        return CheckResult(
            name,
            WARN,
            f"{path} does not exist yet; the first scan creates it",
            f'mkdir -p "{path}"',
        )
    return CheckResult(name, OK, f"{path} is writable")


def check_config_file(path: Optional[str], error: Optional[str]) -> CheckResult:
    """``.docksec.yml`` is valid. The file itself is optional."""
    name = "Config file"
    if error:
        return CheckResult(
            name, FAIL, error, f"Correct the settings listed above in {path}"
        )
    if path is None:
        return CheckResult(name, OK, "no .docksec.yml (optional)")
    return CheckResult(name, OK, f"{path} is valid")


def check_ignore_file(file_config: DocksecFileConfig) -> CheckResult:
    """The ignore file parses, and expired waivers are counted."""
    from docksec.ignore import (
        IgnoreFileError,
        find_default_ignore_file,
        load_ignore_file,
    )

    name = "Ignore file"
    path = file_config.ignore_file or find_default_ignore_file()
    if path is None:
        return CheckResult(name, OK, "no .docksec-ignore.yml (optional)")
    if not os.path.isfile(path):
        return CheckResult(
            name,
            WARN,
            f"{path} is configured but does not exist",
            "Create the file, or remove ignore_file from .docksec.yml",
        )

    try:
        active, warnings = load_ignore_file(path, strict=True)
    except IgnoreFileError as exc:
        return CheckResult(name, FAIL, str(exc), f"Fix {path}")

    expired = sum(" expired on " in w for w in warnings)
    summary = f"{path}: {len(active)} active, {expired} expired"
    if warnings:
        return CheckResult(
            name,
            WARN,
            f"{summary}. {'; '.join(warnings)}",
            f"Renew or remove those entries in {path}",
        )
    return CheckResult(name, OK, summary)


def run_checks(output_dir: Optional[str] = None) -> List[CheckResult]:
    """Run every check. The config file is loaded first as others depend on it."""
    from dotenv import load_dotenv

    load_dotenv()  # a scan reads .env, so doctor must see the same variables

    path = find_config_file()
    file_config, error = DocksecFileConfig(), None
    if path:
        try:
            file_config, _ = load_config_file(path)
        except ConfigFileError as exc:
            error = str(exc)

    # check_results_dir has to run before check_ignore_file: the latter imports
    # modules that create the directory.
    return [
        check_trivy(),
        check_hadolint(),
        check_docker(),
        check_ai_provider(file_config),
        check_results_dir(file_config, output_dir),
        check_config_file(path, error),
        check_ignore_file(file_config),
    ]


def _print_report(results: List[CheckResult]) -> None:
    output.section("DockSec doctor")
    printers = {OK: output.success, WARN: output.warn, FAIL: output.error}
    for result in results:
        printers[result.status](f"{result.name}: {result.message}")
        if result.fix:
            output.detail(f"      fix: {result.fix}")


def doctor(argv: Optional[List[str]] = None) -> int:
    """Entry point for ``docksec doctor``. Returns the process exit code."""
    parser = argparse.ArgumentParser(
        prog="docksec doctor",
        description="Check the local DockSec setup and show how to fix problems.",
        epilog="Exit code 1 if any check fails; warnings alone exit 0.",
    )
    parser.add_argument("--json", action="store_true", help="print the results as JSON")
    parser.add_argument(
        "--no-color", action="store_true", help="disable colored output"
    )
    parser.add_argument(
        "--output-dir",
        metavar="DIR",
        help="check this reports directory, as passed to a scan",
    )
    args = parser.parse_args(argv)

    output.configure(
        no_color=args.no_color or bool(os.getenv("NO_COLOR")), json_mode=args.json
    )
    results = run_checks(args.output_dir)

    if args.json:
        counts = {
            s.lower(): sum(r.status == s for r in results) for s in (OK, WARN, FAIL)
        }
        print(
            json.dumps(
                {"checks": [asdict(r) for r in results], "summary": counts}, indent=2
            )
        )
    else:
        _print_report(results)

    return 1 if any(r.status == FAIL for r in results) else 0
