"""One end-to-end case per command-line flag.

`test_flag_coverage.py` reads `docksec --help` and fails when a flag is in
neither CASES nor EXEMPT, so a new flag cannot ship without a case or an
explicit, reasoned exemption.
"""

import json
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

from support import (COMPOSE_INSECURE, INSECURE, LOCAL, QA_IMAGE,
                      Result)


class Case(NamedTuple):
    args: List[str]
    codes: Tuple[int, ...] = (0,)
    check: Optional[Callable[[Result, Path], None]] = None
    image: bool = False  # scans a real image: needs Docker and Trivy


def _files(workspace: Path, pattern: str) -> List[Path]:
    return sorted((workspace / "results").rglob(pattern)) + \
        sorted((workspace / "out").rglob(pattern))


def _stdout_is_json(res: Result, ws: Path) -> None:
    payload = json.loads(res.out)
    assert "vulnerabilities" in payload and "scan_info" in payload, res.describe()


def _has_file(pattern: str):
    def check(res: Result, ws: Path) -> None:
        assert _files(ws, pattern), f"no {pattern} written\n{res.describe()}"
    return check


def _contains(text: str):
    def check(res: Result, ws: Path) -> None:
        assert text in res.text, f"missing {text!r}\n{res.describe()}"
    return check


def _fix_dry_run(res: Result, ws: Path) -> None:
    assert (ws / "Dockerfile").read_text() == (
        ws / "examples/dockerfile/Dockerfile.python-insecure").read_text(), \
        "--fix --dry-run changed the file"
    assert "+++" in res.text or "---" in res.text or "no change" in res.text.lower(), res.describe()


def _fix_apply(res: Result, ws: Path) -> None:
    assert (ws / "Dockerfile.bak").exists(), f"no .bak kept\n{res.describe()}"


def _log_file(res: Result, ws: Path) -> None:
    log = ws / "logs/run.log"
    assert log.exists() and log.stat().st_size > 0, res.describe()


def _audit_log(res: Result, ws: Path) -> None:
    log = ws / "logs/audit.ndjson"
    assert log.exists() and log.stat().st_size > 0, res.describe()
    lines = [line for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1, res.describe()
    record = json.loads(lines[0])
    assert "audit_log_version" in record and record.get("exit_code") == 0, res.describe()


def _config_schema(res: Result, ws: Path) -> None:
    assert "properties" in json.loads(res.out), res.describe()


SCAN = [INSECURE] + LOCAL

CASES: Dict[str, Case] = {
    "--help": Case(["--help"], (0,), _contains("usage: docksec")),
    "--image": Case(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache"],
                    (0, 1), image=True),
    "--compose": Case(["--compose", COMPOSE_INSECURE] + LOCAL, (0,), _contains("chain")),
    "--scan-only": Case(SCAN, (0,)),
    "--image-only": Case(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache"],
                         (0, 1), image=True),
    "--provider": Case(SCAN + ["--provider", "ollama"], (0,)),
    "--model": Case(SCAN + ["--model", "llama3.1"], (0,)),
    "--compact-output": Case(SCAN + ["--compact-output"], (0,)),
    "--severity": Case(SCAN + ["--severity", "CRITICAL"], (0,)),
    "--fail-on": Case(SCAN + ["--fail-on", "high"], (1,)),
    "--format": Case(SCAN + ["--format", "json,markdown", "--output-dir", "out"], (0,),
                     _has_file("*.json")),
    "--output-dir": Case(SCAN + ["--format", "json", "--output-dir", "out"], (0,),
                         _has_file("*.json")),
    "--json": Case(SCAN + ["--json"], (0,), _stdout_is_json),
    "--sarif": Case(SCAN + ["--sarif", "--output-dir", "out"], (0,), _has_file("*.sarif*")),
    "--sbom": Case(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache",
                    "--sbom", "--output-dir", "out"], (0, 1), _has_file("*.cdx.json"), image=True),
    "--sbom-format": Case(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config",
                           "--no-cache", "--sbom", "--sbom-format", "spdx", "--output-dir", "out"],
                          (0, 1), _has_file("*.spdx.json"), image=True),
    "--sbom-check": Case(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache",
                          "--sbom-check", "--output-dir", "out"], (0, 1),
                         _has_file("*.cdx.json"), image=True),
    "--offline": Case(SCAN, (0,)),
    "--fix": Case(["Dockerfile", "--scan-only", "--offline", "--no-config", "--no-cache", "--fix",
                   "--force"], (0, 1), _fix_apply),
    "--dry-run": Case(["Dockerfile", "--scan-only", "--offline", "--no-config", "--no-cache",
                       "--fix", "--dry-run"], (0, 1), _fix_dry_run),
    "--force": Case(["Dockerfile", "--scan-only", "--offline", "--no-config", "--no-cache",
                     "--fix", "--dry-run", "--force"], (0, 1)),
    "--no-epss": Case([INSECURE, "--scan-only", "--no-config", "--no-cache", "--no-epss",
                       "--no-kev"], (0,)),
    "--no-kev": Case([INSECURE, "--scan-only", "--no-config", "--no-cache", "--no-kev"], (0,)),
    "--no-eol": Case([INSECURE, "--scan-only", "--no-config", "--no-cache", "--no-eol"], (0,)),
    "--incomplete-policy": Case(SCAN + ["--incomplete-policy", "fail"], (0, 3)),
    "--no-redact": Case(SCAN + ["--no-redact"], (0,)),
    "--no-cache": Case(SCAN, (0,)),
    "--no-config": Case(SCAN, (0,)),
    "--print-config-schema": Case(["--print-config-schema"], (0,), _config_schema),
    "--quiet": Case(SCAN + ["--quiet"], (0,)),
    "--verbose": Case(SCAN + ["--verbose"], (0,)),
    "--log-file": Case(SCAN + ["--verbose", "--log-file", "logs/run.log"], (0,), _log_file),
    "--audit-log": Case(SCAN + ["--audit-log", "logs/audit.ndjson"], (0,), _audit_log),
    "--no-color": Case(SCAN + ["--no-color"], (0,)),
}

# Flags that are exercised by a dedicated test elsewhere in this suite.
COVERED_ELSEWHERE: Dict[str, str] = {
    "--version": "test_install.py and test_exit_codes.py check the printed version",
    "--ignore-file": "test_workflows.py applies a waiver and checks the finding is suppressed",
    "--export-vex": "test_workflows.py exports a waiver and checks the document",
    "--baseline": "test_workflows.py runs the baseline ratchet",
    "--update-baseline": "test_workflows.py runs the baseline ratchet",
    "--config": "test_workflows.py loads a .docksec.yml",
}

# Flags this suite cannot exercise yet, each with the reason.
EXEMPT: Dict[str, str] = {
    "--ai-only": "needs a live model key; covered by the opt-in AI stage",
    "--verify-images": "needs cosign and network access to a signed registry image",
}
