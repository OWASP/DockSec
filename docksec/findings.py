"""Structured Dockerfile findings from Hadolint and Trivy's config scanner.

Hadolint output used to be a raw text blob: not in ``json_data``, not gated by
``--fail-on``, absent from SARIF and ``--json``. CI could pass on a root-user,
ADD-from-URL Dockerfile. Trivy's ``config`` scanner - which detects the same
class of issue with stable IDs and real severities - was not run at all.

Both now produce findings in the same shape as image vulnerabilities, so they
travel through scoring, reports, ``--json``, SARIF, waivers, and the
``--fail-on`` gate like everything else.

Running both is deliberate. Neither is a superset:

- Hadolint alone catches unpinned apt versions (DL3008), uncleaned apt lists
  (DL3009), consecutive RUN instructions (DL3059).
- Trivy alone catches a bare ``apt-get update`` (DS017), a missing HEALTHCHECK
  (DS026), and secrets in ENV (DS031) - the last at CRITICAL.

Where they overlap, the Trivy finding wins: its IDs are stable and externally
documented at avd.aquasec.com, and it carries a real severity. Hadolint's
info/warning/error are lint levels, and mapping them onto CRITICAL..LOW means
inventing a scale - which is how a ``--fail-on`` gate becomes untrustworthy.
"""

import contextlib
import hashlib
import json
import os
import posixpath
import re
import shlex
import subprocess
from copy import deepcopy
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from docksec import output as ui
from docksec import trivy_settings
from docksec.enums import Severity
from docksec.utils import get_custom_logger, temporary_file

logger = get_custom_logger(__name__)

# Hadolint rules that duplicate a Trivy config check. When both fire, the
# Hadolint finding is dropped and its line number is carried onto the Trivy
# finding if Trivy did not supply one.
#
# Verified against both tools' output on the same Dockerfile rather than from
# documentation; see tests/test_findings.py. Extend deliberately - a wrong entry
# silently hides a finding.
HADOLINT_TRIVY_COLLISIONS = {
    "DL3007": "DS001",  # :latest tag
    "DL3002": "DS002",  # last USER should not be root
    "DL3003": "DS013",  # RUN cd ... to change directory
    "DL3015": "DS029",  # apt-get missing --no-install-recommends
}

# Hadolint reports lint levels, not risk levels. This mapping is deliberately
# conservative: inflating lint noise into HIGH is how a gate gets switched off.
HADOLINT_SEVERITY = {
    "error": Severity.HIGH.value,
    "warning": Severity.MEDIUM.value,
    "info": Severity.LOW.value,
    "style": Severity.LOW.value,
}

HADOLINT_TIMEOUT = 300
TRIVY_CONFIG_TIMEOUT = 300

# Trivy has changed its misconfiguration ID format between releases: 0.68 emits
# "DS001" with an AVDID of "AVD-DS-0002", while 0.74 emits "DS-0001" and no
# AVDID at all. Left alone, the collision map and the fix table - both keyed on
# one spelling - silently stop matching when Trivy is upgraded, which is how the
# pinned container produced 16 findings where a local run produced 10.
_TRIVY_ID_PATTERN = re.compile(r"^(?:AVD-)?([A-Z]{2,4})-?0*(\d+)$")


def normalize_rule_id(rule_id: str) -> str:
    """Canonicalize a Trivy misconfiguration ID to the compact form.

    ``DS-0001``, ``DS001``, and ``AVD-DS-0001`` all normalize to ``DS001``.
    Anything that does not look like a Trivy rule (a CVE, a Hadolint code) is
    returned unchanged.
    """
    candidate = str(rule_id or "").strip().upper()
    if not candidate or candidate.startswith(("CVE-", "DL", "SC", "GHSA")):
        return candidate
    match = _TRIVY_ID_PATTERN.match(candidate)
    if not match:
        return candidate
    prefix, number = match.groups()
    return f"{prefix}{int(number):03d}"


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    description: str,
    target: str,
    line: Optional[int] = None,
    remediation: str = "",
    url: str = "",
    source: str = "",
) -> Dict:
    """Build a finding in the shape the rest of the pipeline consumes.

    Mirrors the keys ``DockerSecurityScanner._filter_scan_results`` emits for
    image vulnerabilities, so report writers, the score calculator, waivers, and
    the SARIF mapper need no special cases. ``Line`` and ``Source`` are
    additions; every consumer reads them with ``.get()``.
    """
    return {
        "VulnerabilityID": rule_id,
        "Target": target,
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Severity": severity,
        "Title": title,
        "Description": description,
        "Status": "affected",
        "CVSS": None,
        "PrimaryURL": url,
        "Remediation": remediation,
        "Line": line,
        "Source": source,
    }


def dockerfile_has_instructions(dockerfile_path: str) -> bool:
    """Return whether a Dockerfile has any non-comment content."""
    try:
        with open(
            dockerfile_path,
            "r",
            encoding="utf-8",
            errors="replace",
        ) as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if line and not line.startswith("#"):
                    return True
    except (OSError, UnicodeError) as exc:
        logger.warning(
            "Could not inspect Dockerfile %s: %s",
            dockerfile_path,
            exc,
        )
        return True
    return False


def empty_dockerfile_finding(dockerfile_path: str) -> Dict:
    """Build a finding for a Dockerfile with no instructions."""
    return _finding(
        rule_id="DOCKERFILE_EMPTY",
        severity=Severity.HIGH.value,
        title="Dockerfile contains no instructions",
        description=(
            "The Dockerfile is empty or contains only "
            "comments and whitespace, "
            "so there is no build configuration to scan."
        ),
        target=dockerfile_path,
        line=1,
        remediation="Add Dockerfile instructions such as FROM and USER.",
        source="docksec",
    )


def is_package_finding(finding: Dict) -> bool:
    """Whether Trivy found this in a package, rather than a rule in a file.

    The ID does not tell: Trivy also reports GHSA- and GMS- IDs for
    vulnerabilities without a CVE. Nor does the name alone: npm has a package
    called docker-compose, but only a rule finding has no installed version.
    """
    is_file_rule = (
        finding.get("PkgName") in ("dockerfile", "docker-compose")
        and finding.get("InstalledVersion", "N/A") == "N/A"
    )
    return not is_file_rule and finding.get("Source") != "cosign"


def parse_hadolint_json(raw: str, target: str) -> List[Dict]:
    """Convert ``hadolint -f json`` output into structured findings."""
    if not raw or not raw.strip():
        return []

    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning(f"Could not parse Hadolint JSON output: {exc}")
        return []

    if not isinstance(entries, list):
        return []

    findings = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        code = str(entry.get("code") or "").strip()
        if not code:
            continue
        level = str(entry.get("level") or "").strip().lower()
        line = entry.get("line")
        findings.append(
            _finding(
                rule_id=code,
                severity=HADOLINT_SEVERITY.get(level, Severity.LOW.value),
                title=str(entry.get("message") or code),
                description=str(entry.get("message") or ""),
                target=target,
                line=line if isinstance(line, int) and line > 0 else None,
                url=f"https://github.com/hadolint/hadolint/wiki/{code}",
                source="hadolint",
            )
        )
    return findings


def parse_trivy_config_json(
    raw: str, target: str, trivy_target: Optional[str] = None
) -> List[Dict]:
    """Convert ``trivy config -f json`` output into structured findings.

    ``trivy_target`` is Trivy's name for the file being scanned, and limits the
    results to it. A Dockerfile of the same name in a subfolder has another one.
    """
    if not raw or not raw.strip():
        return []

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning(f"Could not parse Trivy config JSON output: {exc}")
        return []

    findings = []
    for result in (payload or {}).get("Results") or []:
        if trivy_target and result.get("Target") != trivy_target:
            continue
        for misconfig in result.get("Misconfigurations") or []:
            rule_id = normalize_rule_id(
                misconfig.get("ID") or misconfig.get("AVDID") or ""
            )
            if not rule_id:
                continue
            cause = misconfig.get("CauseMetadata") or {}
            start_line = cause.get("StartLine")
            findings.append(
                _finding(
                    rule_id=rule_id,
                    severity=str(misconfig.get("Severity") or Severity.UNKNOWN.value).upper(),
                    title=str(misconfig.get("Title") or rule_id),
                    description=str(misconfig.get("Description") or ""),
                    target=target,
                    line=start_line if isinstance(start_line, int) and start_line > 0 else None,
                    remediation=str(misconfig.get("Resolution") or ""),
                    url=str(misconfig.get("PrimaryURL") or ""),
                    source="trivy-config",
                )
            )
    return findings


def deduplicate(
    hadolint_findings: List[Dict], trivy_findings: List[Dict]
) -> Tuple[List[Dict], int]:
    """Merge both scanners' findings, dropping Hadolint duplicates.

    Returns ``(findings, dropped_count)``. A Hadolint finding is dropped when
    its rule maps to a Trivy rule that also fired; the Hadolint line number is
    transferred first when Trivy did not report one, so position data is not
    lost along with the duplicate.
    """
    trivy_by_rule = {}
    for finding in trivy_findings:
        trivy_by_rule.setdefault(finding["VulnerabilityID"], finding)

    kept = []
    dropped = 0
    for finding in hadolint_findings:
        counterpart_id = HADOLINT_TRIVY_COLLISIONS.get(finding["VulnerabilityID"])
        counterpart = trivy_by_rule.get(counterpart_id) if counterpart_id else None
        if counterpart is None:
            kept.append(finding)
            continue
        if counterpart.get("Line") is None and finding.get("Line") is not None:
            counterpart["Line"] = finding["Line"]
        dropped += 1

    return trivy_findings + kept, dropped


def _is_complete_json(raw: str, expected: type) -> bool:
    """Whether a scanner's output is JSON of the expected type, not cut off."""
    try:
        return isinstance(json.loads(raw), expected)
    except json.JSONDecodeError:
        return False


@contextlib.contextmanager
def _default_hadolint_settings() -> Iterator[Tuple[List[str], Dict[str, str]]]:
    """Yield arguments and an environment that undo the user's Hadolint settings."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("HADOLINT_")}
    # Hadolint refuses a config file without any setting.
    with temporary_file("ignored: []\n", ".yaml") as path:
        yield ["--config", path], env


def run_hadolint(
    dockerfile_path: str, own_settings: bool = True
) -> Tuple[bool, List[Dict], Optional[str]]:
    """Run Hadolint and return ``(ok, findings, error)``.

    ``ok`` is False only when Hadolint could not be run or produced unusable
    output - findings themselves are a normal result, not a failure. With
    ``own_settings=False``, Hadolint runs without the user's ``.hadolint.yaml``
    and ``HADOLINT_*`` variables.
    """
    settings = contextlib.nullcontext(([], None)) if own_settings else _default_hadolint_settings()
    try:
        with settings as (args, env):
            result = subprocess.run(
                ["hadolint", *args, "-f", "json", dockerfile_path],
                capture_output=True, text=True, timeout=HADOLINT_TIMEOUT, shell=False, env=env,
            )
    except FileNotFoundError:
        return False, [], "Hadolint not found in PATH"
    except subprocess.TimeoutExpired:
        return False, [], f"Hadolint timed out after {HADOLINT_TIMEOUT}s"
    except (subprocess.SubprocessError, OSError) as exc:
        return False, [], f"Hadolint failed: {exc}"

    # Hadolint exits non-zero when it finds issues, which is not an error.
    # Empty stdout with a non-zero exit is.
    if not (result.stdout or "").strip():
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[:200] or f"exit {result.returncode}"
            return False, [], f"Hadolint produced no output: {detail}"
        return True, [], None

    # A killed Hadolint can leave half a list, which would be read as a clean scan.
    if not _is_complete_json(result.stdout, list):
        return False, [], "Hadolint returned incomplete or unexpected output (not valid JSON)"

    return True, parse_hadolint_json(result.stdout, dockerfile_path), None


def run_trivy_config(
    dockerfile_path: str, offline: bool = False, use_ignore_file: bool = True
) -> Tuple[bool, List[Dict], Optional[str]]:
    """Run ``trivy config`` on the Dockerfile and nothing else.

    Trivy gets the file, not its folder. It reads a folder with everything below
    it, where other services and ``node_modules`` have Dockerfiles of their own.
    The pattern makes Trivy read the file as a Dockerfile whatever its name is. It
    is a regular expression, so it must not be built from the name: a ``+`` in
    ``Dockerfile+gpu`` would keep it from matching.
    """
    # Trivy does not follow a symbolic link to a file.
    path = os.path.realpath(dockerfile_path)
    basename = os.path.basename(path)

    cmd = [
        "trivy", "config", "-f", "json", "--quiet", "--skip-version-check",
        "--file-patterns", "dockerfile:.*",
    ]
    if offline:
        cmd.append("--skip-check-update")
    cmd.append(path)

    try:
        result = trivy_settings.run_scan(
            cmd, use_ignore_file=use_ignore_file, capture_output=True, text=True,
            encoding="utf-8", timeout=TRIVY_CONFIG_TIMEOUT, shell=False,
        )
    except FileNotFoundError:
        return False, [], "Trivy not found in PATH"
    except subprocess.TimeoutExpired:
        return False, [], f"Trivy config scan timed out after {TRIVY_CONFIG_TIMEOUT}s"
    except (subprocess.SubprocessError, OSError) as exc:
        return False, [], f"Trivy config scan failed: {exc}"

    stdout = (result.stdout or "").strip()
    if not stdout:
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[:200] or f"exit {result.returncode}"
            return False, [], f"Trivy config scan produced no output: {detail}"
        return False, [], "Trivy config scan produced no output"

    # Trivy prints its usage text on stdout for an argument error while still
    # exiting 0, and a killed Trivy can leave half a report. Both would otherwise
    # be read as a clean scan.
    if not _is_complete_json(stdout, dict):
        return False, [], "Trivy config scan returned incomplete or unexpected output (not valid JSON)"

    # Trivy lists a file it has read even without findings, and leaves out one it
    # cannot parse. It names a single file by its base name. The path is accepted
    # too, because only this file was given to it.
    for result in json.loads(stdout).get("Results") or []:
        if result.get("Target") in (basename, path):
            return True, parse_trivy_config_json(stdout, dockerfile_path, result["Target"]), None
    return False, [], f"Trivy did not read {basename}, so its rules were not checked"


# Static AI model serving Dockerfile checks.
AI_PICKLE_MODEL_RULE = "dockerfile-ai-pickle-model"
AI_UNVERIFIED_DOWNLOAD_RULE = "dockerfile-ai-unverified-model-download"
AI_BAKED_CREDENTIAL_RULE = "dockerfile-ai-baked-credential"

_RULES_DOC_BASE = (
    "https://github.com/OWASP/DockSec/blob/main/docs/rules"
)

# Extensions that deserialize via Python pickle (arbitrary code execution on load).
_PICKLE_EXTENSIONS = (".pt", ".pth", ".pkl", ".pickle", ".joblib")

# Directory or filename tokens indicating a `.bin` file is a model weight artifact.
_MODEL_PATH_TOKENS = frozenset(
    {
        "model",
        "models",
        "weight",
        "weights",
        "checkpoint",
        "checkpoints",
        "huggingface",
        "llm",
        "llms",
    }
)
_MODEL_COMPOUND_NAMES = frozenset(
    {
        "pytorch_model",
        "adapter_model",
        "hf_cache",
    }
)

# Model file extensions used when checking unverified curl/wget downloads.
_MODEL_DOWNLOAD_EXTENSIONS = (
    ".safetensors",
    ".gguf",
    ".onnx",
    ".pt",
    ".pth",
    ".pkl",
    ".pickle",
    ".joblib",
    ".bin",
    ".ckpt",
    ".pb",
    ".tflite",
    ".mlmodel",
)

# AI provider and model-hub credential variables that must not be baked into
# Dockerfile ENV or ARG defaults. Checked case-insensitively as a defensive
# heuristic even though container env vars are case-sensitive.
_AI_CREDENTIAL_VARS = frozenset(
    {
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    }
)

# Trivy config rule IDs that already report hardcoded secrets in Dockerfiles.
_TRIVY_SECRET_RULES = frozenset({"DS031"})

# Match Hugging Face model-file download URLs (resolve/raw/blob or CDN LFS hosts),
# avoiding false positives on metadata API calls such as /api/models/...
_HF_DOWNLOAD_URL_RE = re.compile(
    r"""https?://(?:(?:[^/\s"']+\.)?hf\.co(?:/[^\s"']*)?|(?:[^/\s"']+\.)?huggingface\.co/[^\s"']*/(?:resolve|raw|blob)/[^\s"']*)""",
    re.IGNORECASE,
)
_HF_PINNED_REVISION_RE = re.compile(
    r"/(?:resolve|raw|blob)/[0-9a-fA-F]{40}/",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_CHECKSUM_TOOLS = frozenset(
    {"sha256sum", "sha512sum", "sha1sum", "md5sum", "b2sum", "shasum"}
)
_CHECKSUM_SHORT_FLAGS = frozenset("bcqstwzUp0")
_REDIR_OP_ONLY_RE = re.compile(r"^(?:[0-9]+)?(?:>>|>|<<|<|&>|&>>)$")
_INLINE_CHECKSUM_ECHO_RE = re.compile(
    r"""\becho\s+['"]?\s*(?:[0-9a-fA-F]{32,128}|\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*))\s+\*?([^\s'"|&;]+)['"]?\s*\|\s*(?:\S+/)?(?:sha256sum|sha512sum|sha1sum|md5sum|b2sum|shasum)\b[^;&|\n]*?(?:-[bcqstwzUp0]*c[bcqstwzUp0]*|--check)(?:\s+(?:-[a-zA-Z0-9][a-zA-Z0-9-]*|--[a-zA-Z0-9][a-zA-Z0-9-]*(?:=\S+)?|(?:(?<=-a\s)|(?<=--algorithm\s)|(?<=-l\s)|(?<=--length\s))\d+))*(?:\s+(?:['"]?(?:-|\/dev\/stdin)['"]?))?\s*$"""
)
_CURL_VALUE_OPTS = frozenset(
    {
        "-H", "--header", "-A", "--user-agent", "-e", "--referer",
        "-u", "--user", "-x", "--proxy", "-X", "--request", "-d", "--data",
        "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form",
        "-b", "--cookie", "-c", "--cookie-jar", "-w", "--write-out",
        "--connect-timeout", "--max-time", "--retry", "--retry-delay",
        "--cacert", "--cert", "--key", "-K", "--config", "--resolve",
        "--proxy-user", "-U",
    }
)
_CURL_SHORT_VALUE_CHARS = frozenset("HAeuxXdFbcwKU")
_WGET_VALUE_OPTS = frozenset(
    {
        "-e", "--execute", "--header", "-U", "--user-agent", "--referer",
        "--user", "--password", "--http-user", "--http-password",
        "--ca-certificate", "--certificate", "--private-key",
        "--timeout", "--tries", "--wait", "-a", "--append-output",
        "-o", "--output-file", "-i", "--input-file", "-B", "--base",
        "-t", "-T", "-Q", "--quota",
    }
)
_WGET_SHORT_VALUE_CHARS = frozenset("oaiBtTQUe")
_REMOTE_NAME_SENTINEL = object()
_HEREDOC_INSTRUCTIONS = frozenset({"RUN", "COPY", "ADD"})
_HEREDOC_RE = re.compile(
    r"""'[^']*'|"[^"]*"|<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2"""
)
_ESCAPE_DIRECTIVE_RE = re.compile(r"^#\s*escape\s*=\s*([\\`])\s*$", re.IGNORECASE)
_COPY_ADD_FLAG_RE = re.compile(r"^--[a-zA-Z0-9_-]+(?:=.*)?$")
_RUN_FLAG_RE = re.compile(r"^--(?:mount|network|security)=\S+\s+")
_VAR_REF_RE = re.compile(
    r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::-|-)?\}|[A-Za-z_][A-Za-z0-9_]*)$"
)


def _iter_dockerfile_instructions(
    content: str,
) -> List[Tuple[int, int, str, str]]:
    """Parse a Dockerfile into ``(start_line, end_line, instruction, args)`` tuples.

    Supports ``# escape=`` parser directives, line continuations (including
    embedded blank or comment lines), and BuildKit heredoc bodies while
    preserving 1-based line numbers.
    """
    instructions: List[Tuple[int, int, str, str]] = []
    lines = content.splitlines()
    idx = 0
    total = len(lines)
    escape_char = "\\"

    # Parse leading parser directives before the first non-directive line.
    while idx < total:
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("#"):
            directive = _ESCAPE_DIRECTIVE_RE.match(stripped)
            if directive:
                escape_char = directive.group(1)
                idx += 1
                continue
        break

    while idx < total:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1
        end_line = start_line
        parts: List[str] = []
        current = stripped

        while True:
            if (
                (len(current) - len(current.rstrip(escape_char))) % 2 == 1
                and idx + 1 < total
            ):
                piece = current[:-1].rstrip()
                if piece:
                    parts.append(piece)
                idx += 1
                end_line = idx + 1
                # Skip blank lines and comment lines inside a continuation.
                while idx < total:
                    next_stripped = lines[idx].strip()
                    if not next_stripped or next_stripped.startswith("#"):
                        idx += 1
                        continue
                    current = next_stripped
                    end_line = idx + 1
                    break
                else:
                    break
                continue
            parts.append(current)
            break

        logical = " ".join(p for p in parts if p)

        tokens = logical.split(None, 1)
        if not tokens:
            idx += 1
            continue
        keyword = tokens[0].upper()
        heredoc_keyword = keyword
        if keyword == "ONBUILD" and len(tokens) > 1:
            inner = tokens[1].split(None, 1)
            heredoc_keyword = inner[0].upper() if inner else ""

        # Consume BuildKit heredoc bodies (e.g. RUN <<EOF ... EOF) so they are
        # attached to the instruction instead of parsed as top-level lines.
        # Only RUN, COPY, and ADD (including behind ONBUILD) support heredocs;
        # other instructions like LABEL must not swallow subsequent lines.
        # Quoted strings are skipped and a closing delimiter must exist ahead
        # so inline bit-shifts like `python3 -c "x = a << b"` cannot swallow the
        # rest of the Dockerfile.
        heredoc_matches = (
            [
                (m.group(1), m.group(3))
                for m in _HEREDOC_RE.finditer(logical)
                if m.group(3)
            ]
            if heredoc_keyword in _HEREDOC_INSTRUCTIONS
            else []
        )
        if heredoc_matches:
            heredoc_body: List[str] = []
            for strip_tabs, delimiter in heredoc_matches:
                closing_idx: Optional[int] = None
                for probe in range(idx + 1, total):
                    raw_probe = lines[probe]
                    cand_probe = raw_probe.lstrip("\t") if strip_tabs else raw_probe
                    if cand_probe == delimiter:
                        closing_idx = probe
                        break
                if closing_idx is None:
                    continue
                for body_idx in range(idx + 1, closing_idx):
                    heredoc_body.append(lines[body_idx].strip())
                idx = closing_idx
                end_line = idx + 1
            if heredoc_body:
                logical = logical + "\n" + "\n".join(heredoc_body)

        tokens = logical.split(None, 1)
        args = tokens[1] if len(tokens) > 1 else ""
        instructions.append((start_line, end_line, keyword, args))
        idx += 1

    return instructions


def _parse_copy_add_paths(args: str) -> Tuple[List[str], str]:
    """Split COPY/ADD arguments into ``(sources, destination)``."""
    trimmed = args.strip()
    while True:
        match = (
            _COPY_ADD_FLAG_RE.match(trimmed.split(None, 1)[0]) if trimmed else None
        )
        if not match:
            break
        parts = trimmed.split(None, 1)
        trimmed = parts[1].strip() if len(parts) > 1 else ""

    if not trimmed:
        return [], ""

    if trimmed.startswith("["):
        try:
            parsed = json.loads(trimmed)
            if isinstance(parsed, list) and len(parsed) >= 2:
                str_items = [str(item) for item in parsed]
                return str_items[:-1], str_items[-1]
        except json.JSONDecodeError:
            # Fall through to shell-form parsing when not valid JSON.
            pass

    try:
        tokens = shlex.split(trimmed)
    except ValueError:
        tokens = trimmed.split()

    if len(tokens) < 2:
        return tokens, ""
    return tokens[:-1], tokens[-1]


def _is_model_bin_path(path: str, dest: str) -> bool:
    """Return True when a ``.bin`` path sits under or names a model artifact."""
    combined = f"{path}/{dest}".lower()
    path_parts = [p for p in re.split(r"[/\\]+", combined) if p]
    for part in path_parts:
        stem = part.rsplit(".", 1)[0] if "." in part else part
        if stem in _MODEL_COMPOUND_NAMES:
            return True
        subtokens = [t for t in re.split(r"[._-]+", stem) if t]
        if any(tok in _MODEL_PATH_TOKENS for tok in subtokens):
            return True
    return False


def _check_pickle_model_copy(
    line: int, keyword: str, args: str, target: str
) -> Optional[Dict]:
    """Flag COPY/ADD of pickle-based model files."""
    sources, dest = _parse_copy_add_paths(args)
    flagged: List[str] = []
    for src in sources:
        lower = src.lower().rstrip("/")
        if lower.endswith(_PICKLE_EXTENSIONS):
            flagged.append(src)
        elif lower.endswith(".bin") and _is_model_bin_path(src, dest):
            flagged.append(src)

    if not flagged:
        return None

    matched = ", ".join(flagged)
    return _finding(
        rule_id=AI_PICKLE_MODEL_RULE,
        severity=Severity.MEDIUM.value,
        title="Pickle-based model file copied into image",
        description=(
            f"{keyword} copies pickle-based model artifact(s) ({matched}). "
            "Loading pickle-serialized weights can execute arbitrary code. "
            "Convert weights to safetensors where supported by the framework."
        ),
        target=target,
        line=line,
        remediation=(
            "Convert model weights to safetensors format instead of shipping "
            "pickle-based files in the image"
        ),
        url=f"{_RULES_DOC_BASE}/{AI_PICKLE_MODEL_RULE}.md",
        source="docksec-ai-rules",
    )


def _has_pinned_hf_cli_revision(cmd: str) -> bool:
    """Return True when a huggingface-cli / hf download pins a full 40-char SHA."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    last_rev: Optional[str] = None
    for idx, tok in enumerate(tokens):
        if tok == "--revision" and idx + 1 < len(tokens):
            last_rev = tokens[idx + 1]
        elif tok.startswith("--revision="):
            last_rev = tok.split("=", 1)[1]
    if last_rev is None:
        return False
    return bool(_COMMIT_SHA_RE.match(last_rev.strip()))


def _is_model_download_url(url: str) -> bool:
    """Return True when a URL points to a model artifact by extension."""
    clean = url.split("?", 1)[0].split("#", 1)[0].lower()
    return clean.endswith(_MODEL_DOWNLOAD_EXTENSIONS)


def _norm_posix_path(path: str, cwd: Optional[str]) -> Optional[str]:
    """Normalize a POSIX path relative to ``cwd`` (or return None if unresolved)."""
    cleaned = path.strip()
    if not cleaned:
        return None
    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned)
    if cwd is None:
        return None
    if cwd == "":
        return posixpath.normpath(cleaned)
    return posixpath.normpath(posixpath.join(cwd, cleaned))


def _is_path_within_dir(path: str, directory: str) -> bool:
    """Return True if normalized ``path`` is inside normalized ``directory``."""
    norm_path = posixpath.normpath(path)
    norm_dir = posixpath.normpath(directory)
    if norm_dir in ("/", "", "..") or norm_dir.startswith("../"):
        return False
    if norm_dir == ".":
        return (
            not norm_path.startswith("/")
            and norm_path != ".."
            and not norm_path.startswith("../")
        )
    return norm_path == norm_dir or norm_path.startswith(norm_dir + "/")


def _strip_shell_comment(cmd: str) -> str:
    """Strip an unquoted ``#`` comment from a shell subcommand."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(cmd):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or cmd[idx - 1].isspace():
                return cmd[:idx].rstrip()
    return cmd


def _split_shell_commands(body: str) -> List[Tuple[str, str]]:
    """Split a shell body on unquoted ``&&``, ``||``, ``;``, or newlines.

    Returns ``(subcommand, trailing_operator)`` tuples so callers can detect
    when a command's non-zero exit status is swallowed by ``||``.
    """
    results: List[Tuple[str, str]] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    idx = 0
    length = len(body)

    while idx < length:
        ch = body[idx]
        if escaped:
            buf.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            idx += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            idx += 1
            continue
        if not in_single and not in_double:
            if body[idx : idx + 2] in ("&&", "||"):
                op = body[idx : idx + 2]
                results.append(("".join(buf), op))
                buf = []
                idx += 2
                continue
            if ch in (";", "\n"):
                results.append(("".join(buf), ch))
                buf = []
                idx += 1
                continue
        buf.append(ch)
        idx += 1

    if buf:
        results.append(("".join(buf), ""))
    return results


def _has_unquoted_subshell(cmd: str) -> bool:
    """Return True if ``cmd`` contains an unquoted ``(...)`` or ``{...}`` group.

    Ignores command substitution ``$(...)`` and parameter expansion ``${...}``.
    """
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(cmd):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in ("(", "{") and (idx == 0 or cmd[idx - 1] != "$"):
                return True
            if ch in (")", "}"):
                # Ignore closing delimiter of $(...) or ${...} when no group opened.
                prefix = cmd[:idx]
                if ch == ")" and "$(" not in prefix:
                    return True
                if ch == "}" and "${" not in prefix:
                    return True
    return False


def _url_basename(url: str) -> str:
    """Extract the filename component from a URL (ignoring query/fragment)."""
    clean = url.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if not clean:
        return ""
    part = clean.rsplit("/", 1)[-1]
    if "://" in part or not part:
        return ""
    return part


def _extract_hf_local_dir(cmd: str) -> Optional[str]:
    """Extract ``--local-dir`` from a ``huggingface-cli`` / ``hf download`` command."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()
    last_dir: Optional[str] = None
    for idx, tok in enumerate(tokens):
        if tok == "--local-dir" and idx + 1 < len(tokens):
            last_dir = tokens[idx + 1]
        elif tok.startswith("--local-dir="):
            last_dir = tok.split("=", 1)[1]
    return last_dir

def _extract_curl_wget_downloads(cmd: str) -> List[Tuple[str, Optional[str]]]:
    """Return ``(url, output_path)`` pairs for a ``curl`` or ``wget`` subcommand.

    Handles clustered short flags (``curl -fsSLO``, ``curl -fsSLo``,
    ``wget -qO``, ``wget -qO-``), ``wget -P``/``--directory-prefix``, and
    multiple URLs with distinct output flags in a single command.
    """
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    if not tokens:
        return []

    cmd_name = ""
    cmd_idx = 0
    for i, tok in enumerate(tokens):
        cand = tok.rsplit("/", 1)[-1].lstrip("({")
        if cand in ("curl", "wget"):
            cmd_name = cand
            cmd_idx = i
            break
    if not cmd_name:
        return []
    tokens = tokens[cmd_idx:]
    is_wget = cmd_name == "wget"
    is_curl = cmd_name == "curl"

    if is_wget and not is_curl:
        urls: List[str] = []
        explicit_out: Optional[str] = None
        has_explicit_out = False
        prefix_dir: Optional[str] = None
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("-O", "--output-document") and idx + 1 < len(tokens):
                has_explicit_out = True
                explicit_out = None if tokens[idx + 1] == "-" else tokens[idx + 1]
                idx += 2
                continue
            if tok.startswith("--output-document="):
                has_explicit_out = True
                val = tok.split("=", 1)[1]
                explicit_out = None if val == "-" else val
                idx += 1
                continue
            if tok in ("-P", "--directory-prefix") and idx + 1 < len(tokens):
                prefix_dir = tokens[idx + 1]
                idx += 2
                continue
            if tok.startswith("--directory-prefix="):
                prefix_dir = tok.split("=", 1)[1]
                idx += 1
                continue
            if tok in _WGET_VALUE_OPTS and idx + 1 < len(tokens):
                idx += 2
                continue
            if tok.startswith("--") and "=" in tok and tok.split("=", 1)[0] in _WGET_VALUE_OPTS:
                idx += 1
                continue
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                short = tok[1:]
                consumed_next = False
                for pos, ch in enumerate(short):
                    if ch == "O":
                        has_explicit_out = True
                        rest = short[pos + 1 :]
                        if rest:
                            explicit_out = None if rest == "-" else rest
                        elif idx + 1 < len(tokens):
                            val = tokens[idx + 1]
                            explicit_out = None if val == "-" else val
                            consumed_next = True
                        break
                    if ch == "P":
                        rest = short[pos + 1 :]
                        if rest:
                            prefix_dir = rest
                        elif idx + 1 < len(tokens):
                            prefix_dir = tokens[idx + 1]
                            consumed_next = True
                        break
                    if ch in _WGET_SHORT_VALUE_CHARS:
                        if pos + 1 == len(short) and idx + 1 < len(tokens):
                            consumed_next = True
                        break
                idx += 2 if consumed_next else 1
                continue
            cleaned_tok = tok.rstrip("),;\"'")
            if _URL_RE.fullmatch(cleaned_tok):
                urls.append(cleaned_tok)
            idx += 1

        pairs: List[Tuple[str, Optional[str]]] = []
        for url in urls:
            if has_explicit_out:
                out_path = explicit_out
            else:
                base = _url_basename(url)
                if not base:
                    out_path = None
                elif prefix_dir:
                    out_path = posixpath.join(prefix_dir, base)
                else:
                    out_path = base
            pairs.append((url, out_path))
        return pairs

    # curl parsing: pair URLs in order with their -o/--output or -O/--remote-name specs.
    curl_urls: List[str] = []
    output_specs: List[object] = []
    output_dir: Optional[str] = None
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-o", "--output") and idx + 1 < len(tokens):
            val = tokens[idx + 1]
            output_specs.append(None if val == "-" else val)
            idx += 2
            continue
        if tok.startswith("--output="):
            val = tok.split("=", 1)[1]
            output_specs.append(None if val == "-" else val)
            idx += 1
            continue
        if tok == "--output-dir" and idx + 1 < len(tokens):
            output_dir = tokens[idx + 1]
            idx += 2
            continue
        if tok.startswith("--output-dir="):
            output_dir = tok.split("=", 1)[1]
            idx += 1
            continue
        if tok == "--url" and idx + 1 < len(tokens):
            cleaned_tok = tokens[idx + 1].rstrip("),;\"'")
            if _URL_RE.fullmatch(cleaned_tok):
                curl_urls.append(cleaned_tok)
            idx += 2
            continue
        if tok.startswith("--url="):
            cleaned_tok = tok.split("=", 1)[1].rstrip("),;\"'")
            if _URL_RE.fullmatch(cleaned_tok):
                curl_urls.append(cleaned_tok)
            idx += 1
            continue
        if tok == "--remote-name":
            output_specs.append(_REMOTE_NAME_SENTINEL)
            idx += 1
            continue
        if tok in _CURL_VALUE_OPTS and idx + 1 < len(tokens):
            idx += 2
            continue
        if tok.startswith("--") and "=" in tok and tok.split("=", 1)[0] in _CURL_VALUE_OPTS:
            idx += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            short = tok[1:]
            consumed_next = False
            for pos, ch in enumerate(short):
                if ch == "O":
                    output_specs.append(_REMOTE_NAME_SENTINEL)
                elif ch == "o":
                    rest = short[pos + 1 :]
                    if rest:
                        output_specs.append(None if rest == "-" else rest)
                    elif idx + 1 < len(tokens):
                        val = tokens[idx + 1]
                        output_specs.append(None if val == "-" else val)
                        consumed_next = True
                    break
                elif ch in _CURL_SHORT_VALUE_CHARS:
                    if pos + 1 == len(short) and idx + 1 < len(tokens):
                        consumed_next = True
                    break
            idx += 2 if consumed_next else 1
            continue
        cleaned_tok = tok.rstrip("),;\"'")
        if _URL_RE.fullmatch(cleaned_tok):
            curl_urls.append(cleaned_tok)
        idx += 1

    curl_pairs: List[Tuple[str, Optional[str]]] = []
    for u_idx, url in enumerate(curl_urls):
        if len(curl_urls) == 1 and output_specs:
            spec = output_specs[-1]
        else:
            spec = output_specs[u_idx] if u_idx < len(output_specs) else None
        if spec is _REMOTE_NAME_SENTINEL:
            out_path: Optional[str] = _url_basename(url) or None
        elif isinstance(spec, str):
            out_path = spec
        else:
            out_path = None
        if out_path and output_dir and not out_path.startswith("/"):
            out_path = posixpath.join(output_dir, out_path)
        curl_pairs.append((url, out_path))
    return curl_pairs


def _update_cwd_for_cd(cmd: str, cwd: Optional[str]) -> Optional[str]:
    """Update tracked ``cwd`` for ``cd`` commands or subshell boundaries."""
    if _has_unquoted_subshell(cmd):
        return None
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()
    if not tokens or tokens[0] != "cd":
        return cwd
    if len(tokens) == 1:
        return None
    target = tokens[1]
    if target == "-" or target.startswith("~"):
        return None
    if target.startswith("-"):
        if len(tokens) >= 3 and not tokens[2].startswith("-"):
            target = tokens[2]
        else:
            return None
    return _norm_posix_path(target, cwd)


def _extract_manifest_paths_from_segment(segment: str, cwd: Optional[str]) -> set:
    """Extract manifest file paths passed to ``sha256sum -c`` / ``shasum -c``."""
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    if not tokens:
        return set()

    # Locate the checksum command token (skipping leading env assignments).
    tool_idx: Optional[int] = None
    tool_name = ""
    for idx, tok in enumerate(tokens):
        if "=" in tok and not tok.startswith("-"):
            continue
        cand = tok.rsplit("/", 1)[-1].lower()
        if cand in _CHECKSUM_TOOLS:
            tool_idx = idx
            tool_name = cand
        break
    if tool_idx is None:
        return set()

    tool_val_opts = (
        frozenset({"-a", "--algorithm"})
        if tool_name == "shasum"
        else frozenset({"-l", "--length"})
        if tool_name == "b2sum"
        else frozenset()
    )
    tool_short_val_flags = (
        frozenset("a")
        if tool_name == "shasum"
        else frozenset("l")
        if tool_name == "b2sum"
        else frozenset()
    )

    has_check = False
    manifests: List[str] = []
    idx = tool_idx + 1
    end_of_opts = False
    while idx < len(tokens):
        tok = tokens[idx]
        if _REDIR_OP_ONLY_RE.match(tok):
            idx += 2
            continue
        if ">" in tok or "<" in tok:
            idx += 1
            continue
        if end_of_opts:
            manifests.append(tok)
            idx += 1
            continue
        if tok == "--":
            end_of_opts = True
            idx += 1
            continue
        if tok == "--check":
            has_check = True
            idx += 1
            continue
        if tok.startswith("--check="):
            has_check = True
            val = tok.split("=", 1)[1]
            if val:
                manifests.append(val)
            idx += 1
            continue
        if tok == "-c":
            has_check = True
            idx += 1
            continue
        if tok in tool_val_opts and idx + 1 < len(tokens):
            idx += 2
            continue
        if tok.startswith("-") and tok != "-":
            if not tok.startswith("--"):
                short = tok[1:]
                flag_end = 0
                while flag_end < len(short) and short[flag_end] in _CHECKSUM_SHORT_FLAGS:
                    flag_end += 1
                flag_prefix = short[:flag_end]
                trailing = short[flag_end:]
                if "c" in flag_prefix:
                    has_check = True
                if trailing and trailing[0] in tool_short_val_flags:
                    if len(trailing) == 1 and idx + 1 < len(tokens):
                        idx += 2
                    else:
                        idx += 1
                    continue
                if "c" in flag_prefix and trailing:
                    manifests.append(trailing)
            idx += 1
            continue
        manifests.append(tok)
        idx += 1

    if not has_check:
        return set()

    resolved: set = set()
    for path in manifests:
        if path in ("-", "/dev/stdin"):
            continue
        norm = _norm_posix_path(path, cwd)
        if norm:
            resolved.add(norm)
    return resolved


def _extract_subcommand_checksums(cmd: str, cwd: Optional[str]) -> Tuple[set, set]:
    """Return ``(manifest_paths, inline_verified_paths)`` for a single subcommand."""
    inline_paths: set = set()
    for match in _INLINE_CHECKSUM_ECHO_RE.finditer(cmd):
        norm = _norm_posix_path(match.group(1), cwd)
        if norm:
            inline_paths.add(norm)

    remaining = _INLINE_CHECKSUM_ECHO_RE.sub("", cmd)
    manifest_paths: set = set()
    pipe_segments = remaining.split("|")
    if pipe_segments:
        manifest_paths.update(_extract_manifest_paths_from_segment(pipe_segments[-1], cwd))
    return manifest_paths, inline_paths


def _is_output_checksum_verified(
    out_path: Optional[str],
    download_idx: int,
    step_checksums: List[Tuple[int, set, set]],
) -> bool:
    """Return True if ``out_path`` is verified by a checksum step after ``download_idx``."""
    if not out_path:
        return False
    out_dir = posixpath.dirname(out_path)
    for step_idx, manifest_paths, inline_paths in step_checksums:
        if step_idx <= download_idx:
            continue
        if out_path in inline_paths:
            return True
        for manifest in manifest_paths:
            if manifest == out_path or posixpath.dirname(manifest) == out_dir:
                return True
    return False


def _is_hf_dir_checksum_verified(
    local_dir: Optional[str],
    download_idx: int,
    step_checksums: List[Tuple[int, set, set]],
) -> bool:
    """Return True if a post-download checksum targets a model file or manifest in ``local_dir``."""
    if not local_dir:
        return False
    for step_idx, manifest_paths, inline_paths in step_checksums:
        if step_idx <= download_idx:
            continue
        for path in inline_paths:
            if _is_path_within_dir(path, local_dir) and path.lower().endswith(
                _MODEL_DOWNLOAD_EXTENSIONS
            ):
                return True
        for manifest in manifest_paths:
            if _is_path_within_dir(manifest, local_dir):
                return True
    return False


def _decode_run_body(args: str) -> str:
    """Strip BuildKit RUN flags and decode JSON exec-form RUN instructions."""
    body = args.strip()
    while True:
        match = _RUN_FLAG_RE.match(body)
        if not match:
            break
        body = body[match.end() :].strip()

    if body.startswith("["):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, list) and parsed:
                items = [str(item) for item in parsed]
                if (
                    len(items) >= 3
                    and items[0].rsplit("/", 1)[-1] in ("sh", "bash", "ash", "dash")
                    and items[1] in ("-c", "-lc", "-ec")
                ):
                    return items[2]
                return shlex.join(items)
        except json.JSONDecodeError:
            # Fall through to shell-form parsing when not valid JSON.
            pass
    return body


def _check_unverified_model_download(
    line: int, args: str, target: str
) -> List[Dict]:
    """Flag RUN instructions that download AI models without revision pinning or checksums."""
    body = _decode_run_body(args)
    if not body:
        return []

    comment_stripped = "\n".join(_strip_shell_comment(ln) for ln in body.splitlines())
    raw_subcommands = _split_shell_commands(comment_stripped)
    steps: List[Tuple[int, str, Optional[str]]] = []
    step_checksums: List[Tuple[int, set, set]] = []
    cwd: Optional[str] = ""

    for step_idx, (raw_cmd, trailing_op) in enumerate(raw_subcommands):
        stripped = raw_cmd.strip()
        if not stripped:
            continue
        subshell = _has_unquoted_subshell(stripped)
        effective_cwd = None if subshell else cwd
        steps.append((step_idx, stripped, effective_cwd))
        if trailing_op != "||":
            manifest_paths, inline_paths = _extract_subcommand_checksums(
                stripped, effective_cwd
            )
            if manifest_paths or inline_paths:
                step_checksums.append((step_idx, manifest_paths, inline_paths))
        cwd = _update_cwd_for_cd(stripped, cwd)

    findings: List[Dict] = []
    for step_idx, stripped, step_cwd in steps:
        # 1. huggingface-cli download / hf download
        if re.search(r"\b(?:huggingface-cli|hf)\s+download\b", stripped):
            if not _has_pinned_hf_cli_revision(stripped):
                raw_local_dir = _extract_hf_local_dir(stripped)
                norm_local_dir = (
                    _norm_posix_path(raw_local_dir, step_cwd)
                    if raw_local_dir
                    else None
                )
                if not _is_hf_dir_checksum_verified(
                    norm_local_dir, step_idx, step_checksums
                ):
                    findings.append(
                        _finding(
                            rule_id=AI_UNVERIFIED_DOWNLOAD_RULE,
                            severity=Severity.MEDIUM.value,
                            title="Unverified model download at build time",
                            description=(
                                "RUN downloads a model with huggingface-cli/hf without "
                                "pinning a full 40-character commit SHA (--revision) or "
                                "verifying a checksum."
                            ),
                            target=target,
                            line=line,
                            remediation=(
                                "Pin the download to a full commit SHA via --revision "
                                "or verify a SHA-256 checksum in the same RUN layer"
                            ),
                            url=f"{_RULES_DOC_BASE}/{AI_UNVERIFIED_DOWNLOAD_RULE}.md",
                            source="docksec-ai-rules",
                        )
                    )

        # 2. curl / wget fetching from huggingface.co, *.hf.co, or a model URL
        if re.search(r"\b(?:curl|wget)\b", stripped):
            for cleaned_url, raw_out in _extract_curl_wget_downloads(stripped):
                is_hf = bool(_HF_DOWNLOAD_URL_RE.match(cleaned_url))
                is_model_url = _is_model_download_url(cleaned_url)
                if not is_hf and not is_model_url:
                    continue
                if is_hf and _HF_PINNED_REVISION_RE.search(cleaned_url):
                    continue
                norm_out = _norm_posix_path(raw_out, step_cwd) if raw_out else None
                if _is_output_checksum_verified(norm_out, step_idx, step_checksums):
                    continue
                findings.append(
                    _finding(
                        rule_id=AI_UNVERIFIED_DOWNLOAD_RULE,
                        severity=Severity.MEDIUM.value,
                        title="Unverified model download at build time",
                        description=(
                            f"RUN fetches model artifact from {cleaned_url} without "
                            "a pinned commit SHA or checksum verification."
                        ),
                        target=target,
                        line=line,
                        remediation=(
                            "Pin Hugging Face URLs to a full 40-character commit "
                            "SHA or verify a SHA-256 checksum in the same RUN layer"
                        ),
                        url=f"{_RULES_DOC_BASE}/{AI_UNVERIFIED_DOWNLOAD_RULE}.md",
                        source="docksec-ai-rules",
                    )
                )

    return findings



def _extract_env_arg_assignments(keyword: str, args: str) -> List[Tuple[str, str]]:
    """Extract ``(key, value)`` pairs from ENV or ARG instructions."""
    trimmed = args.strip()
    if not trimmed:
        return []

    if keyword == "ARG":
        try:
            arg_tokens = shlex.split(trimmed)
        except ValueError:
            arg_tokens = trimmed.split()
        arg_pairs: List[Tuple[str, str]] = []
        for tok in arg_tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                arg_pairs.append((k.strip(), v.strip()))
        return arg_pairs

    # ENV supports both `ENV KEY=VALUE KEY2=VALUE2` and legacy `ENV KEY VALUE`.
    try:
        tokens = shlex.split(trimmed)
    except ValueError:
        tokens = trimmed.split()

    if not tokens:
        return []

    if "=" in tokens[0]:
        pairs: List[Tuple[str, str]] = []
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                pairs.append((k.strip(), v.strip()))
        return pairs

    if len(tokens) >= 2:
        return [(tokens[0].strip(), " ".join(tokens[1:]).strip())]
    return []


def _is_literal_secret_value(value: str) -> bool:
    """Return True when an ENV/ARG value is a non-empty literal rather than a variable ref."""
    cleaned = value.strip()
    if (
        len(cleaned) >= 2
        and cleaned[0] == cleaned[-1]
        and cleaned[0] in ("'", '"')
    ):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return False
    if _VAR_REF_RE.match(cleaned):
        return False
    return True


def _check_baked_ai_credential(
    line: int, keyword: str, args: str, target: str
) -> List[Dict]:
    """Flag ENV or ARG instructions that bake AI API credentials into the image."""
    results: List[Dict] = []
    for key, value in _extract_env_arg_assignments(keyword, args):
        if key.upper() in _AI_CREDENTIAL_VARS and _is_literal_secret_value(value):
            results.append(
                _finding(
                    rule_id=AI_BAKED_CREDENTIAL_RULE,
                    severity=Severity.HIGH.value,
                    title=f"AI model credential baked into image ({key})",
                    description=(
                        f"{keyword} sets {key} to a literal value. Credentials "
                        "defined in ENV or ARG defaults are persisted in image "
                        "layers and history."
                    ),
                    target=target,
                    line=line,
                    remediation=(
                        f"Remove the literal {key} value from {keyword}; pass it "
                        "with RUN --mount=type=secret at build time or inject it "
                        "at runtime"
                    ),
                    url=f"{_RULES_DOC_BASE}/{AI_BAKED_CREDENTIAL_RULE}.md",
                    source="docksec-ai-rules",
                )
            )
    return results


def _collect_ai_findings_and_spans(
    content: str, target: str
) -> Tuple[List[Dict], Dict[int, Tuple[int, int]]]:
    """Run static AI Dockerfile checks and record instruction line spans."""
    findings: List[Dict] = []
    line_spans: Dict[int, Tuple[int, int]] = {}
    for start_line, end_line, keyword, args in _iter_dockerfile_instructions(content):
        if keyword in ("COPY", "ADD"):
            finding = _check_pickle_model_copy(start_line, keyword, args, target)
            if finding is not None:
                findings.append(finding)
        elif keyword == "RUN":
            findings.extend(_check_unverified_model_download(start_line, args, target))
        elif keyword in ("ENV", "ARG"):
            cred_findings = _check_baked_ai_credential(
                start_line, keyword, args, target
            )
            if cred_findings:
                line_spans[start_line] = (start_line, end_line)
                findings.extend(cred_findings)
    return findings, line_spans


def check_ai_dockerfile_content(content: str, target: str) -> List[Dict]:
    """Run static AI model serving checks against Dockerfile text.

    Checks for pickle-based model artifacts copied into the image, unverified
    model downloads at build time, and AI provider credentials baked into ENV
    or ARG defaults.
    """
    findings, _ = _collect_ai_findings_and_spans(content, target)
    return findings


def _scan_ai_dockerfile_with_spans(
    dockerfile_path: str,
) -> Tuple[List[Dict], Dict[int, Tuple[int, int]], Optional[str]]:
    """Read a Dockerfile and return AI findings, instruction spans, and any read error."""
    try:
        with open(dockerfile_path, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read()
    except OSError as exc:
        msg = f"Could not read Dockerfile for AI checks: {exc}"
        logger.warning(msg)
        return [], {}, msg
    ai_findings, spans = _collect_ai_findings_and_spans(content, dockerfile_path)
    return ai_findings, spans, None


def scan_ai_dockerfile_findings(dockerfile_path: str) -> List[Dict]:
    """Read a Dockerfile and return static AI model serving findings."""
    try:
        with open(dockerfile_path, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read()
    except OSError as exc:
        logger.warning(f"Could not read Dockerfile for AI checks: {exc}")
        return []
    return check_ai_dockerfile_content(content, dockerfile_path)


def deduplicate_ai_findings(
    ai_findings: List[Dict],
    existing_findings: List[Dict],
    line_spans: Optional[Dict[int, Tuple[int, int]]] = None,
) -> Tuple[List[Dict], int]:
    """Drop AI findings that duplicate a Trivy or Hadolint finding on the same line.

    Trivy's DS031 already catches hardcoded secrets in ENV instructions; when
    Trivy (or Hadolint) already reports a secret finding on the same line (or
    within the same multi-line ENV/ARG span), the AI credential rule is dropped
    so the user does not see duplicate alerts.
    """
    secret_lines: set = set()
    for finding in existing_findings:
        line_no = finding.get("Line")
        if line_no is None:
            continue
        norm_id = normalize_rule_id(str(finding.get("VulnerabilityID") or ""))
        source = str(finding.get("Source") or "").lower()
        title = str(finding.get("Title") or "").lower()
        is_secret_rule = norm_id in _TRIVY_SECRET_RULES or (
            source in ("trivy-config", "hadolint")
            and any(term in title for term in ("secret", "credential", "api key", "token"))
        )
        if is_secret_rule:
            secret_lines.add(line_no)

    spans = line_spans or {}
    kept: List[Dict] = []
    dropped = 0
    for finding in ai_findings:
        if finding.get("VulnerabilityID") == AI_BAKED_CREDENTIAL_RULE:
            f_line = finding.get("Line")
            if isinstance(f_line, int):
                start, end = spans.get(f_line, (f_line, f_line))
                if any(start <= s_line <= end for s_line in secret_lines):
                    dropped += 1
                    continue
        kept.append(finding)

    return existing_findings + kept, dropped


def _find_hidden(
    dockerfile_path: str,
    offline: bool,
    hadolint_findings: List[Dict],
    trivy_findings: List[Dict],
    ignored_ids: Iterable[str],
) -> Tuple[List[Dict], List[str]]:
    """Find what the scanners' own ignore settings removed or rated lower.

    Returns ``(hidden, errors)``, with the rule and the origin of the setting for
    each finding. ``trivy config`` cannot list what it ignored, and Hadolint has
    no option for it either, so both run once more without those settings and the
    results are compared.
    """
    errors: List[str] = []
    ignore_file = trivy_settings.ignore_file()
    # The form in which Trivy names it in an image report.
    ignore_file_name = os.path.normpath(ignore_file or "").replace(os.sep, "/")

    ok, all_hadolint, error = run_hadolint(dockerfile_path, own_settings=False)
    if not ok:
        errors.append(f"Could not check what Hadolint's settings hide: {error}")
        all_hadolint = deepcopy(hadolint_findings)

    all_trivy = deepcopy(trivy_findings)
    if ignore_file:
        ok, found, error = run_trivy_config(dockerfile_path, offline=offline, use_ignore_file=False)
        if ok:
            all_trivy = found
        else:
            errors.append(f"Could not check what {ignore_file_name} hides: {error}")

    def key(finding: Dict) -> Tuple:
        return finding["VulnerabilityID"], finding.get("Line")

    # Both sides go through deduplicate, so a finding that the other scanner
    # still reports does not count as hidden.
    reported, _ = deduplicate(deepcopy(hadolint_findings), deepcopy(trivy_findings))
    expected, _ = deduplicate(all_hadolint, all_trivy)
    ranks = {key(f): Severity.rank(f["Severity"]) for f in reported}
    hidden = [
        {
            "VulnerabilityID": finding["VulnerabilityID"],
            "HiddenBy": (
                ignore_file_name if finding["Source"] == "trivy-config" else "Hadolint settings"
            ),
        }
        for finding in {key(f): f for f in expected}.values()
        if finding["VulnerabilityID"] not in ignored_ids
        and ranks.get(key(finding), -1) < Severity.rank(finding["Severity"])
    ]
    return hidden, errors


def hadolint_fingerprint(dockerfile_path: str) -> str:
    """Identify what Hadolint reports now, for the cache key.

    Hadolint reads its settings from several places, so its result is compared
    and not the files. It takes a fraction of a second.
    """
    _, found, error = run_hadolint(dockerfile_path)
    return hashlib.sha256(json.dumps([found, error], sort_keys=True).encode()).hexdigest()


def scan_dockerfile_findings(
    dockerfile_path: str,
    offline: bool = False,
    ignored_ids: Optional[Iterable[str]] = None,
    hidden: Optional[List[Dict]] = None,
) -> Tuple[List[Dict], List[str]]:
    """Run both Dockerfile scanners and return ``(findings, errors)``.

    Errors are returned rather than raised: one scanner failing should degrade
    coverage, not abort the run. The caller records them as detection gaps so
    the shortfall is reported rather than silently absorbed.

    Pass a list as ``hidden`` to receive what the scanners' own ignore settings
    removed, as ``{"VulnerabilityID", "HiddenBy"}`` entries.
    """
    ignored_ids = set(ignored_ids or ())
    if not dockerfile_has_instructions(dockerfile_path):
        return [empty_dockerfile_finding(dockerfile_path)], []

    errors: List[str] = []

    hadolint_ok, hadolint_findings, hadolint_error = run_hadolint(dockerfile_path)
    if not hadolint_ok:
        errors.append(hadolint_error or "Hadolint failed")
        hadolint_findings = []

    trivy_ok, trivy_findings, trivy_error = run_trivy_config(dockerfile_path, offline=offline)
    if not trivy_ok:
        errors.append(trivy_error or "Trivy config scan failed")
        trivy_findings = []

    # A scanner that failed is already reported, and there is nothing to compare.
    if hidden is not None and hadolint_ok and trivy_ok:
        found_hidden, hidden_errors = _find_hidden(
            dockerfile_path, offline, hadolint_findings, trivy_findings, ignored_ids
        )
        hidden.extend(found_hidden)
        errors.extend(hidden_errors)

    findings, dropped = deduplicate(hadolint_findings, trivy_findings)
    if dropped:
        logger.debug(f"Dropped {dropped} Hadolint finding(s) duplicated by Trivy config")

    ai_findings, ai_spans, ai_error = _scan_ai_dockerfile_with_spans(dockerfile_path)
    if ai_error:
        errors.append(ai_error)
    findings, ai_dropped = deduplicate_ai_findings(
        ai_findings, findings, line_spans=ai_spans
    )
    if ai_dropped:
        logger.debug(
            f"Dropped {ai_dropped} AI Dockerfile finding(s) duplicated by Trivy/Hadolint"
        )
    if ignored_ids:
        findings = [f for f in findings if f.get("VulnerabilityID") not in ignored_ids]

    findings.sort(
        key=lambda f: (-Severity.rank(f.get("Severity")), f.get("Line") or 0,
                       f.get("VulnerabilityID") or "")
    )
    return findings, errors


def summarize(findings: List[Dict]) -> str:
    """One-line severity summary for the scan output."""
    if not findings:
        return "No Dockerfile issues found."
    counts: Dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("Severity", Severity.UNKNOWN.value)).upper()
        counts[severity] = counts.get(severity, 0) + 1
    ordered = [
        f"{level}: {counts[level]}"
        for level in (s.value for s in Severity.scored_levels())
        if counts.get(level)
    ]
    return f"{len(findings)} Dockerfile issue(s) - {' | '.join(ordered)}"


def report(findings: List[Dict], errors: List[str]) -> None:
    """Print a short human-readable summary of the Dockerfile scan."""
    for error in errors:
        ui.warn(error)
    if not findings:
        # After a failed scanner, no findings does not mean no issues.
        if not errors:
            ui.success("No Dockerfile issues found.")
        return
    ui.info(summarize(findings))
    for finding in findings[:3]:
        location = f" (line {finding['Line']})" if finding.get("Line") else ""
        ui.detail(
            f"  [{finding['Severity']}] {finding['VulnerabilityID']}: "
            f"{finding['Title']}{location}"
        )
    if len(findings) > 3:
        ui.detail(f"  ... and {len(findings) - 3} more")
