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

import json
import os
import posixpath
import re
import shlex
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

from docksec import output as ui
from docksec.enums import Severity
from docksec.utils import get_custom_logger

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

# Rule IDs for static AI model-serving Dockerfile checks.
RULE_PICKLE_MODEL_FILE = "dockerfile-pickle-model-file"
RULE_UNVERIFIED_MODEL_DOWNLOAD = "dockerfile-unverified-model-download"
RULE_MODEL_API_CREDENTIAL = "dockerfile-model-api-credential"

_RULES_DOCS_BASE = "https://github.com/OWASP/DockSec/blob/main/docs/rules"

_PICKLE_EXTENSIONS = (".pt", ".pth", ".pkl", ".pickle", ".joblib")
_MODEL_DIR_NAMES = {"model", "models", "weights", "checkpoint", "checkpoints", "ckpt"}

_MODEL_CREDENTIAL_NAMES = {
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
}

# Trivy config rule IDs that already detect baked-in credentials on ENV/ARG lines.
_TRIVY_SECRET_RULE_IDS = {"DS031"}

_DOWNLOAD_CMD_RE = re.compile(r"(?:^|[;&|(\s])(?:curl|wget|huggingface-cli)\b")
_HF_HOST_RE = re.compile(
    r"https?://(?:[a-zA-Z0-9-]+\.)*(?:huggingface\.co|hf\.co)(?:/|\b)",
    re.IGNORECASE,
)
_HF_PINNED_REVISION_RE = re.compile(
    r"/resolve/[0-9a-fA-F]{7,40}/",
    re.IGNORECASE,
)
_CLI_PINNED_REVISION_RE = re.compile(
    r"--revision(?:=|\s+)(['\"]?)([0-9a-fA-F]{7,40})\1(?:\s|$|;|&|\|)"
)
_CHECKSUM_VERIFY_RE = re.compile(
    r"\b(?:sha256sum|sha512sum|sha1sum|md5sum)\s+(?:-c|--check)\b"
    r"|\bopenssl\s+dgst\s+-(?:sha256|sha512)\b"
)
_MODEL_URL_RE = re.compile(
    r"https?://\S+\.(?:pt|pth|pkl|pickle|joblib|bin|safetensors|onnx|gguf)(?:\?\S*)?",
    re.IGNORECASE,
)
_VAR_REF_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\})$")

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
    raw: str, target: str, target_basename: Optional[str] = None
) -> List[Dict]:
    """Convert ``trivy config -f json`` output into structured findings.

    ``trivy config`` scans a directory, so its output can include other config
    files that happen to sit beside the Dockerfile. ``target_basename`` limits
    the results to the file actually being scanned.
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
        if target_basename:
            result_target = str(result.get("Target") or "")
            if os.path.basename(result_target) != target_basename:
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


def _parse_dockerfile_instructions(content: str) -> List[Tuple[int, str, str]]:
    """Parse a Dockerfile into ``(start_line, instruction, args)`` tuples.

    Joins backslash-continued lines while preserving the line number of the
    instruction itself and skipping comments and blank lines.
    """
    instructions: List[Tuple[int, str, str]] = []
    lines = content.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1
        parts: List[str] = []
        while idx < len(lines):
            current = lines[idx].strip()
            idx += 1
            if not current or current.startswith("#"):
                continue
            if current.endswith("\\"):
                parts.append(current[:-1].rstrip())
                continue
            parts.append(current)
            break

        joined = " ".join(part for part in parts if part).strip()
        if not joined:
            continue
        match = re.match(r"^([A-Za-z]+)\s+(.*)$", joined)
        if not match:
            continue
        instructions.append((start_line, match.group(1).upper(), match.group(2).strip()))

    return instructions


def _split_copy_add_paths(args: str) -> List[str]:
    """Extract source and destination paths from COPY/ADD arguments."""
    if args.startswith("[") and args.endswith("]"):
        try:
            parsed = json.loads(args)
            if isinstance(parsed, list):
                return [str(item) for item in parsed if isinstance(item, str)]
        except json.JSONDecodeError:
            # Not valid JSON exec form (e.g. shell glob like [a-z].pt); fall
            # through to shell-style tokenization.
            pass

    try:
        tokens = shlex.split(args)
    except ValueError:
        tokens = args.split()

    return [tok for tok in tokens if not tok.startswith("--")]


def _has_model_dir(path: str) -> bool:
    """Return True if any directory segment in ``path`` looks like a model directory."""
    normalized = path.replace("\\", "/")
    parts = [part.lower() for part in normalized.split("/") if part and part != "."]
    # Check directory segments; also allow the destination itself if it is a
    # directory name like "models" or "models/".
    if normalized.endswith("/"):
        return any(part in _MODEL_DIR_NAMES for part in parts)
    return any(part in _MODEL_DIR_NAMES for part in parts[:-1]) or (
        len(parts) == 1 and parts[0] in _MODEL_DIR_NAMES
    )


def _check_pickle_model_copy(args: str, target: str, line: int) -> Optional[Dict]:
    """Detect COPY/ADD of pickle-based model files (or .bin under a model dir)."""
    paths = _split_copy_add_paths(args)
    if len(paths) < 2:
        return None
    sources, destination = paths[:-1], paths[-1]
    dest_is_model_dir = _has_model_dir(destination) or (
        posixpath.basename(destination.rstrip("/")).lower() in _MODEL_DIR_NAMES
    )

    flagged: List[str] = []
    for src in sources:
        lower = src.lower()
        ext = posixpath.splitext(lower)[1]
        if ext in _PICKLE_EXTENSIONS:
            flagged.append(src)
        elif ext == ".bin" and (_has_model_dir(src) or dest_is_model_dir):
            flagged.append(src)

    if not flagged:
        return None

    files_list = ", ".join(flagged)
    return _finding(
        rule_id=RULE_PICKLE_MODEL_FILE,
        severity=Severity.MEDIUM.value,
        title="Pickle-based model file copied into image",
        description=(
            f"Copies pickle-based or model binary file(s) ({files_list}). "
            "Loading pickle-based formats can execute arbitrary code. "
            "Prefer safetensors where the framework supports it."
        ),
        target=target,
        line=line,
        remediation=(
            "Convert the model to safetensors where supported, or verify the "
            "file's provenance and SHA-256 checksum before copying it into the image."
        ),
        url=f"{_RULES_DOCS_BASE}/{RULE_PICKLE_MODEL_FILE}.md",
        source="docksec-ai",
    )


def _split_unquoted(text: str, operators: Tuple[str, ...]) -> List[Tuple[str, str]]:
    """Split ``text`` on unquoted shell operators, returning ``(op_before, part)`` pairs."""
    sorted_ops = sorted(operators, key=len, reverse=True)
    result: List[Tuple[str, str]] = []
    buf: List[str] = []
    op_before = ""
    in_single = False
    in_double = False
    idx = 0
    length = len(text)

    while idx < length:
        ch = text[idx]
        if ch == "\\" and not in_single and idx + 1 < length:
            buf.append(text[idx : idx + 2])
            idx += 2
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
            matched_op = None
            for op in sorted_ops:
                if text.startswith(op, idx):
                    matched_op = op
                    break
            if matched_op is not None:
                part = "".join(buf).strip()
                if part:
                    result.append((op_before, part))
                buf = []
                op_before = matched_op
                idx += len(matched_op)
                continue

        buf.append(ch)
        idx += 1

    tail = "".join(buf).strip()
    if tail:
        result.append((op_before, tail))
    return result


def _split_shell_commands(command: str) -> List[Tuple[str, str]]:
    """Split a RUN instruction body into ``(preceding_op, subcommand)`` pairs."""
    return _split_unquoted(command, ("&&", "||", ";"))


def _split_pipeline(subcommand: str) -> List[str]:
    """Split a single subcommand on unquoted ``|`` into pipeline stages."""
    return [part for _, part in _split_unquoted(subcommand, ("|",))]


def _extract_download_output_name(subcommand: str) -> Optional[str]:
    """Extract the output filename basename from a curl/wget subcommand, if any."""
    match = re.search(r"(?:-o|--output|-O|--output-document)(?:=|\s+)([^\s'\"|;&]+)", subcommand)
    if match:
        return posixpath.basename(match.group(1).strip("'\""))
    url_match = re.search(r"https?://\S+", subcommand)
    if url_match:
        url_path = url_match.group(0).split("?", 1)[0]
        name = posixpath.basename(url_path)
        if name:
            return name
    return None


def _is_checksum_sink_for_file(subcommand: str, output_name: str) -> bool:
    """Return True if ``subcommand``'s pipe sink verifies ``output_name``'s checksum."""
    stages = _split_pipeline(subcommand)
    if not stages:
        return False
    sink = stages[-1]
    if not _CHECKSUM_VERIFY_RE.search(sink):
        return False

    filename_re = re.compile(
        rf"(?<![\w.-]){re.escape(output_name)}"
        rf"(?:(?![\w.-])|(?=\.(?:sha256|sha512|sha1|md5|txt)\b))"
    )
    # Piped stdin check (e.g. `echo "<sha>  model.safetensors" | sha256sum -c -`)
    if len(stages) >= 2 and re.search(r"(?:-c|--check)\s+-(?:\s|$)", sink):
        return bool(filename_re.search(stages[-2]))
    # Direct file check (e.g. `sha256sum -c model.safetensors.sha256`)
    return bool(filename_re.search(sink))


def _is_subcommand_verified(
    subcommand: str, download_idx: int, all_commands: List[Tuple[str, str]]
) -> bool:
    """Return True if a single model-download subcommand is pinned or checksum-verified."""
    uses_hf_cli = bool(re.search(r"\bhuggingface-cli\s+download\b", subcommand))
    has_hf_url = bool(_HF_HOST_RE.search(subcommand))

    if uses_hf_cli:
        if _CLI_PINNED_REVISION_RE.search(subcommand):
            return True
    elif has_hf_url and _HF_PINNED_REVISION_RE.search(subcommand):
        return True

    # Checksum verification must come after the download, tie to the downloaded
    # filename, have the checksum verifier as the pipe sink, and be gating
    # (not inside `||`, not followed by `||` or `;`).
    output_name = _extract_download_output_name(subcommand)
    if not output_name:
        return False

    for idx in range(download_idx + 1, len(all_commands)):
        op_before, other = all_commands[idx]
        if op_before == "||":
            continue
        next_op = all_commands[idx + 1][0] if idx + 1 < len(all_commands) else ""
        if next_op in ("||", ";"):
            continue
        if _is_checksum_sink_for_file(other, output_name):
            return True

    return False


def _check_unverified_model_download(args: str, target: str, line: int) -> List[Dict]:
    """Detect RUN subcommands downloading AI models without pin or checksum.

    Evaluates each chained subcommand (separated by ``&&``, ``||``, or ``;``)
    independently so that pinning or checksumming one download does not mask
    an unverified download in the same ``RUN`` layer.
    """
    # Strip leading BuildKit flags such as --mount=... or --network=...
    command = re.sub(r"^(?:--\S+\s+)+", "", args).strip()
    all_commands = _split_shell_commands(command)

    download_subcommands: List[Tuple[int, str]] = []
    for idx, (_, sub) in enumerate(all_commands):
        if not _DOWNLOAD_CMD_RE.search(sub):
            continue
        uses_hf_cli = bool(re.search(r"\bhuggingface-cli\s+download\b", sub))
        has_hf_url = bool(_HF_HOST_RE.search(sub))
        has_model_url = bool(_MODEL_URL_RE.search(sub))
        if uses_hf_cli or has_hf_url or has_model_url:
            download_subcommands.append((idx, sub))

    if not download_subcommands:
        return []

    findings: List[Dict] = []
    for download_idx, sub in download_subcommands:
        if _is_subcommand_verified(sub, download_idx, all_commands):
            continue
        findings.append(
            _finding(
                rule_id=RULE_UNVERIFIED_MODEL_DOWNLOAD,
                severity=Severity.MEDIUM.value,
                title="Unverified AI model download at build time",
                description=(
                    "Fetches model artifacts during docker build without a pinned "
                    "commit revision or checksum verification. A mutable upstream "
                    "reference can silently change what is baked into the image."
                ),
                target=target,
                line=line,
                remediation=(
                    "Pin the download to an immutable commit hash (--revision <sha> "
                    "or /resolve/<sha>/) and verify its SHA-256 checksum in the same RUN layer."
                ),
                url=f"{_RULES_DOCS_BASE}/{RULE_UNVERIFIED_MODEL_DOWNLOAD}.md",
                source="docksec-ai",
            )
        )
    return findings


def _extract_env_arg_pairs(instruction: str, args: str) -> List[Tuple[str, str]]:
    """Extract ``(name, value)`` pairs from an ENV or ARG instruction."""
    try:
        tokens = shlex.split(args)
    except ValueError:
        tokens = args.split()
    if not tokens:
        return []

    # Legacy ENV form: ENV KEY value (no "=" in the first token)
    if instruction == "ENV" and "=" not in tokens[0]:
        if len(tokens) < 2:
            return []
        return [(tokens[0].strip(), " ".join(tokens[1:]).strip())]

    pairs: List[Tuple[str, str]] = []
    for token in tokens:
        if "=" not in token:
            continue
        name, value = token.split("=", 1)
        pairs.append((name.strip(), value.strip()))
    return pairs


def _check_model_api_credential(
    instruction: str, args: str, target: str, line: int
) -> Optional[Dict]:
    """Detect ENV/ARG setting known AI model API credentials to a literal value."""
    matched: List[str] = []
    for name, value in _extract_env_arg_pairs(instruction, args):
        if name.upper() not in _MODEL_CREDENTIAL_NAMES:
            continue
        if not value or _VAR_REF_RE.match(value):
            continue
        matched.append(name.upper())

    if not matched:
        return None

    names = ", ".join(matched)
    return _finding(
        rule_id=RULE_MODEL_API_CREDENTIAL,
        severity=Severity.HIGH.value,
        title=f"AI model API credential baked into {instruction}",
        description=(
            f"{instruction} sets {names} to a literal value. Credentials in "
            "ENV or ARG are stored in image layers or build history and can "
            "be recovered by anyone who can pull or inspect the image."
        ),
        target=target,
        line=line,
        remediation=(
            f"Remove the literal value from {instruction}. Inject {names} at "
            "runtime or use BuildKit secrets (RUN --mount=type=secret)."
        ),
        url=f"{_RULES_DOCS_BASE}/{RULE_MODEL_API_CREDENTIAL}.md",
        source="docksec-ai",
    )


def scan_ai_dockerfile_rules(content: str, target: str) -> List[Dict]:
    """Scan Dockerfile text for AI model-serving security issues."""
    if not content:
        return []

    findings: List[Dict] = []
    for line, instruction, args in _parse_dockerfile_instructions(content):
        if instruction in ("COPY", "ADD"):
            finding = _check_pickle_model_copy(args, target, line)
            if finding is not None:
                findings.append(finding)
        elif instruction == "RUN":
            findings.extend(_check_unverified_model_download(args, target, line))
        elif instruction in ("ENV", "ARG"):
            finding = _check_model_api_credential(instruction, args, target, line)
            if finding is not None:
                findings.append(finding)
    return findings


def _is_overlapping_secret_finding(
    ai_finding: Dict, external_findings: List[Dict]
) -> bool:
    """Return True if Trivy already reported DS031 for the same variable on that line."""
    if ai_finding.get("VulnerabilityID") != RULE_MODEL_API_CREDENTIAL:
        return False
    ai_line = ai_finding.get("Line")
    if ai_line is None:
        return False

    ai_text = str(ai_finding.get("Description") or "")
    ai_vars = [
        name for name in _MODEL_CREDENTIAL_NAMES
        if re.search(rf"\b{re.escape(name)}\b", ai_text)
    ]
    if not ai_vars:
        return False

    for other in external_findings:
        if other.get("Line") != ai_line:
            continue
        if other.get("Source") != "trivy-config":
            continue
        other_id = normalize_rule_id(str(other.get("VulnerabilityID") or ""))
        if other_id not in _TRIVY_SECRET_RULE_IDS:
            continue
        other_text = f"{other.get('Title') or ''} {other.get('Description') or ''}"
        if any(re.search(rf"\b{re.escape(var)}\b", other_text, re.IGNORECASE) for var in ai_vars):
            return True
    return False


def deduplicate(
    hadolint_findings: List[Dict],
    trivy_findings: List[Dict],
    custom_findings: Optional[List[Dict]] = None,
) -> Tuple[List[Dict], int]:
    """Merge scanner findings, dropping Hadolint and overlapping custom duplicates.

    Returns ``(findings, dropped_count)``. A Hadolint finding is dropped when
    its rule maps to a Trivy rule that also fired; the Hadolint line number is
    transferred first when Trivy did not report one, so position data is not
    lost along with the duplicate. Custom AI credential findings are dropped
    when Trivy already reports a secret finding on the same line.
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

    external = trivy_findings + kept
    kept_custom: List[Dict] = []
    for finding in custom_findings or []:
        if _is_overlapping_secret_finding(finding, external):
            dropped += 1
            continue
        kept_custom.append(finding)

    return external + kept_custom, dropped


def run_hadolint(dockerfile_path: str) -> Tuple[bool, List[Dict], Optional[str]]:
    """Run Hadolint and return ``(ok, findings, error)``.

    ``ok`` is False only when Hadolint could not be run or produced unusable
    output - findings themselves are a normal result, not a failure.
    """
    try:
        result = subprocess.run(
            ["hadolint", "-f", "json", dockerfile_path],
            capture_output=True, text=True, timeout=HADOLINT_TIMEOUT, shell=False,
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

    return True, parse_hadolint_json(result.stdout, dockerfile_path), None


def run_trivy_config(dockerfile_path: str, offline: bool = False) -> Tuple[bool, List[Dict], Optional[str]]:
    """Run ``trivy config`` against the Dockerfile's directory.

    ``trivy config`` only accepts a directory - given a file it prints its usage
    text and exits 0, which parses as "no findings" rather than an error. The
    directory is scanned and the results are then filtered back down to the
    target file. ``--file-patterns`` narrows the scan so an unusually named
    Dockerfile (``Dockerfile.prod``) is still analyzed as one.
    """
    directory = os.path.dirname(os.path.abspath(dockerfile_path)) or "."
    basename = os.path.basename(dockerfile_path)

    cmd = [
        "trivy", "config", "-f", "json", "--quiet", "--skip-version-check",
        "--file-patterns", f"dockerfile:{basename}",
    ]
    if offline:
        cmd.append("--skip-check-update")
    cmd.append(directory)

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            timeout=TRIVY_CONFIG_TIMEOUT, shell=False,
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
        return True, [], None

    # Trivy prints its usage text on stdout for an argument error while still
    # exiting 0, which would otherwise be read as a clean scan.
    if not stdout.startswith("{"):
        return False, [], "Trivy config scan returned unexpected output (not JSON)"

    return True, parse_trivy_config_json(stdout, dockerfile_path, basename), None


def scan_dockerfile_findings(
    dockerfile_path: str,
    offline: bool = False,
    ignored_ids: Optional[Iterable[str]] = None,
) -> Tuple[List[Dict], List[str]]:
    """Run both Dockerfile scanners and return ``(findings, errors)``.

    Errors are returned rather than raised: one scanner failing should degrade
    coverage, not abort the run. The caller records them as detection gaps so
    the shortfall is reported rather than silently absorbed.
    """
    errors: List[str] = []

    hadolint_ok, hadolint_findings, hadolint_error = run_hadolint(dockerfile_path)
    if not hadolint_ok:
        errors.append(hadolint_error or "Hadolint failed")
        hadolint_findings = []

    trivy_ok, trivy_findings, trivy_error = run_trivy_config(dockerfile_path, offline=offline)
    if not trivy_ok:
        errors.append(trivy_error or "Trivy config scan failed")
        trivy_findings = []

    ai_findings: List[Dict] = []
    try:
        with open(dockerfile_path, "r", encoding="utf-8", errors="replace") as handle:
            ai_findings = scan_ai_dockerfile_rules(handle.read(), dockerfile_path)
    except OSError as exc:
        errors.append(f"Could not read Dockerfile for AI checks: {exc}")

    findings, dropped = deduplicate(hadolint_findings, trivy_findings, ai_findings)
    if dropped:
        logger.debug(f"Dropped {dropped} duplicate Dockerfile finding(s)")

    if ignored_ids:
        excluded = set(ignored_ids)
        findings = [f for f in findings if f.get("VulnerabilityID") not in excluded]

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
