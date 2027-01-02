"""Append-only audit log: one NDJSON record per DockSec scan run.

Regulated teams need evidence of what a security scan found and what it
changed. Rebuilding that from CI logs is fragile, so ``--audit-log <file>``
appends one JSON object per line (NDJSON) to the file for every scan run
that reaches audit setup, including runs that fail. Utility exits before
audit setup (``--help``, ``--version``, argument-parse errors, and the
``doctor``/``install-skill`` subcommands, which reject extra arguments)
write no record. Records are only ever appended, never rewritten,
so the file is a chronological evidence trail that can be shipped to a log
collector or committed alongside the scan configuration.

A record deliberately contains counts and identifiers, never finding titles
or file content. Free-text fields are not trusted to pattern redaction
alone - a bare secret with no ``KEY=`` prefix would pass
:func:`docksec.redact.redact_content` unmasked - so they are sanitized
structurally before writing: userinfo is stripped from image references,
paths are reduced to their base name, identifiers must match a strict
allowlist, and the error field is reduced to a fixed vocabulary (category
and exception type, never raw exception or scanner text). Redaction still
runs over the finished record as a second layer. This is best-effort
protection, not a guarantee: an identifier that is itself a credential
and happens to match the allowlist shape cannot be distinguished from a
rule ID, so audit logs should still be handled as sensitive evidence.
"""

import contextlib
import errno
import json
import math
import os
import re
import stat
import time
import unicodedata
import warnings
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from docksec.redact import REDACTED, redact_content

# Version of the audit record schema. Bump when fields change meaning so
# consumers can distinguish a schema change from a change in scan posture.
AUDIT_LOG_VERSION = 1

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

# Identifiers recorded in the log (CVE IDs, rule IDs) have a narrow shape.
# Anything outside it - embedded credentials, paths, KEY=value text, long
# token-like strings - is replaced rather than recorded verbatim.
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Long alphanumeric runs (24+ once separators are stripped) look like
# tokens, not rule IDs; see _is_token_like. CVE and rule IDs break
# their runs up with '-' or are short (DS031, CVE-2026-0001).
_MAX_FIELD_CHARS = 512
_MAX_LIST_ITEMS = 1000
_MAX_COUNT = 1_000_000_000


def _bounded_text(value: Any, limit: int = _MAX_FIELD_CHARS) -> str:
    """String form capped *before* any regex/redaction runs over it.

    Lone surrogates are dropped so the record always encodes as
    strict UTF-8 JSON.
    """
    # Only real text is recorded. Converting arbitrary objects with
    # str() would materialize containers (a list of references to one
    # huge string becomes a huge string) and record reprs like
    # "None"/"True" as identifiers.
    if isinstance(value, bytes):
        text = value[:limit].decode("utf-8", "ignore")
    elif isinstance(value, str):
        text = value[:limit]
    else:
        return ""
    return text.encode("utf-8", "ignore").decode("utf-8")


def _is_token_like(text: str) -> bool:
    # Separator-insensitive over *every* separator, not just -_. and
    # whitespace: a token split with ':', ';', '=', '+', percent
    # encoding or combining marks is still a token. Counting only
    # alphanumeric characters (Unicode-aware, so homoglyph letters
    # count too) closes those spellings at once.
    # NFKC folds fullwidth/math-bold homoglyphs to ASCII, and the
    # compact length counts *every* alphanumeric character: an
    # ASCII-only run check would let one Cyrillic letter per eight
    # ASCII characters break a 32-character token into short runs.
    normalized = unicodedata.normalize("NFKC", text[:_MAX_FIELD_CHARS])
    compact = "".join(ch for ch in normalized if ch.isalnum())
    return len(compact) >= 24


def _bounded_list(values: Any) -> List[Any]:
    if isinstance(values, (list, tuple)):
        return list(values[:_MAX_LIST_ITEMS])
    return []


_DIGEST_SUFFIX = re.compile(r"@sha256:[0-9a-f]{64}$")


def _coerce_count(value: Any, default: int = 0) -> int:
    """A non-negative int count, or ``default`` for anything unusable."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return min(max(value, 0), _MAX_COUNT)
    if isinstance(value, float):
        if not (math.isfinite(value) and value >= 0):
            return default
        return _MAX_COUNT if value > _MAX_COUNT else int(value)
    if isinstance(value, str):
        try:
            number = float(value[:64].strip())
        except ValueError:
            return default
        if math.isfinite(number) and number >= 0:
            return _MAX_COUNT if number > _MAX_COUNT else int(number)
    return default


def _coerce_optional_count(value: Any) -> Optional[int]:
    if value is None:
        return None
    coerced = _coerce_count(value, default=-1)
    return coerced if coerced >= 0 else None


def _coerce_score(value: Any) -> Optional[float]:
    """A finite score, or None: NaN/inf are not valid JSON evidence."""
    if isinstance(value, bool) or value is None:
        return None
    if not isinstance(value, (int, float, str)):
        return None
    if isinstance(value, str):
        value = value[:64].strip()
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        # float(10**400) raises OverflowError, not ValueError.
        return None
    ok = math.isfinite(number) and abs(number) <= _MAX_COUNT
    return number if ok else None


def _coerce_exit_code(value: Any) -> int:
    """A validated exit code in 0..255; never a false 0 for garbage."""
    if isinstance(value, bool):
        return 1
    if isinstance(value, float):
        if not (math.isfinite(value) and value.is_integer()):
            return 1
        if value < 0:
            return 1
        return 255 if value > 255 else int(value)
    if isinstance(value, str):
        value = value[:16].strip()
        try:
            code = int(value)
        except ValueError:
            return 1
        if value not in (str(code), f"+{code}"):
            return 1
    elif isinstance(value, int):
        code = value
    else:
        # Decimal/Fraction/etc. are not accepted: int() on a compact
        # Decimal("1e999999") materializes a million-digit integer
        # before any clamp can run. The CLI only ever passes int.
        return 1
    if code < 0:
        return 1
    return min(code, 255)


def _coerce_timestamp(value: Any) -> str:
    """A valid ISO 8601 UTC timestamp, generated when input is unusable."""
    value = _bounded_text(value, 64) if isinstance(value, str) else value
    if isinstance(value, str) and "T" in value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is not None and parsed.tzinfo is not None:
            try:
                utc = parsed.astimezone(timezone.utc)
            except (OverflowError, ValueError, OSError):
                # Extreme years with a large offset overflow the
                # conversion (0001-01-01+23:59, 9999-12-31-23:59).
                utc = None
            if utc is not None:
                return utc.isoformat().replace("+00:00", "Z")
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _coerce_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value[:16].strip().lower()
        if lowered in ("true", "1", "yes"):
            return True
        if lowered in ("false", "0", "no", ""):
            return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    return default


_SCAN_MODES = ("full", "scan_only", "image_only", "ai_only", "compose", "utility")
_FIX_STATUSES = (
    "applied",
    "not_run",
    "dry_run",
    "failed",
    "no_changes",
    "refused_dirty_working_tree",
)

# Completeness gap messages can embed scanner error text and service
# names, so the record keeps only the gap code with a fixed message.
_GAP_MESSAGES = {
    "DOCKERFILE_SCANNER_FAILED": "Dockerfile analysis is incomplete.",
    "COMPOSE_SERVICE_SCAN_FAILED": (
        "One or more compose services could not be scanned."
    ),
    "IMAGE_SCAN_FAILED": "The image vulnerability scan failed.",
    "NO_FIXED_VERSION": "Some findings have no fixed version available.",
    "EPSS_UNAVAILABLE": "EPSS exploitation scores could not be retrieved.",
    "SCAN_DID_NOT_COMPLETE": "Scan did not complete; see the error field.",
}

# Error categories the CLI records verbatim. Anything else is reduced to
# an exception type or a generic category: raw exception and scanner text
# can embed bare secrets that pattern redaction cannot recognise.
_KNOWN_ERRORS = (
    "Usage error",
    "Scan failed",
    "AI analysis failed",
    "Automatic fixes could not be applied",
    "Scan incomplete and --incomplete-policy is 'fail'",
    "No input content found",
    "One or more services could not be scanned",
    "Scanner modules not found",
)


# Exact DockSec rule IDs and completeness gap codes (stored lowercase)
# whose alphanumeric length can reach 24+. Exempting only known IDs
# preserves the strict 24-char token check for all arbitrary input.
_KNOWN_AUDIT_IDS = frozenset(
    {
        # Compose rules
        "compose-dangerous-capabilities",
        "compose-disabled-security-opt",
        "compose-docker-socket-mount",
        "compose-env-file-secret-risk",
        "compose-host-namespace",
        "compose-host-network",
        "compose-latest-or-untagged-image",
        "compose-missing-healthcheck",
        "compose-no-network-segmentation",
        "compose-no-new-privileges",
        "compose-no-non-root-user",
        "compose-no-resource-limits",
        "compose-plaintext-secret-env",
        "compose-port-bound-all-interfaces",
        "compose-privileged",
        "compose-sensitive-host-mount",
        "compose-writable-root-fs",
        # Dockerfile AI, EOL, and provenance rules
        "dockerfile-ai-baked-credential",
        "dockerfile-ai-pickle-model",
        "dockerfile-ai-unverified-model-download",
        "docksec-eol-base",
        "image-unexpected-signer",
        "image-unsigned",
        # Completeness gap codes
        "dockerfile_scanner_failed",
        "compose_build_not_scanned",
        "compose_dockerfile_not_found",
        "compose_service_scan_failed",
        "eol_lookup_failed",
        "findings_hidden_by_scanner_settings",
        "compose_include_not_scanned",
        "image_scan_failed",
        "image_signature_not_checked",
        "no_fixed_version",
        "no_os_package_inventory",
        "no_severity_rating",
        "epss_unavailable",
        "kev_unavailable",
        "scan_did_not_complete",
    }
)


def _sanitize_id(value: Any) -> str:
    """An identifier safe to record, or the redaction marker."""
    if isinstance(value, (str, bytes)) and len(value) > 128:
        # Over-cap input is redacted whole, never truncated into a
        # plausible-looking identifier.
        return REDACTED
    text = _bounded_text(value, 128)
    if not _ID_PATTERN.match(text):
        return REDACTED
    if text.lower() not in _KNOWN_AUDIT_IDS and _is_token_like(text):
        return REDACTED
    if redact_content(text)[0] != text:
        return REDACTED
    return text


def _sanitize_ids(values: Any) -> List[str]:
    return [_sanitize_id(value) for value in _bounded_list(values)]


_SECRET_BASENAME = re.compile(
    r"(password|passwd|secret|token|credential|api[-_]?key|private[-_]?key"
    r"|\.env(\.|$)|\.(pem|key|p12|pfx)$"
    r"|^(id_rsa|id_ed25519|id_ecdsa|id_dsa)(\.|$))",
    re.IGNORECASE,
)


# Standard Docker and DockSec basename patterns whose fixed prefix and
# extension (e.g. docker-compose + .yml = 16 alnum chars) would push
# ordinary variant names over the 24-char token threshold. Only the
# variable suffix is checked with _is_token_like().
_STANDARD_BASENAME_BODY = re.compile(
    r"^(?:Dockerfile[.-](?P<df_rest>[A-Za-z0-9._-]+)"
    r"|(?:docker-)?compose[.-](?P<compose_rest>[A-Za-z0-9._-]+)\.ya?ml"
    r"|\.docksec-ignore[.-](?P<ignore_rest>[A-Za-z0-9._-]+)\.ya?ml)$"
)


def _basename_token_like(name: str) -> bool:
    """Check whether a basename is token-like, excluding fixed boilerplate."""
    match = _STANDARD_BASENAME_BODY.match(name)
    if match:
        rest = next(group for group in match.groups() if group is not None)
        return _is_token_like(rest)
    return _is_token_like(name)


def _sanitize_path(value: Optional[str]) -> Optional[str]:
    """Base name only: directories can embed userinfo or secret names."""
    if not value:
        return None
    if not isinstance(value, (str, bytes)):
        return REDACTED
    # Split on both separators: a Windows path recorded on POSIX (or
    # vice versa) must still reduce to its base name. The base name is
    # taken from the *full* path first and only then capped: capping
    # first would promote a directory segment of a long path into the
    # recorded base name.
    text = value.decode("utf-8", "ignore") if isinstance(value, bytes) else value
    name = text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if (
        not name
        or len(name) > _MAX_FIELD_CHARS
        or _basename_token_like(name)
        # Percent-encoded names are an encoding, not a base name:
        # %61%62%63... decodes to text the token check never sees.
        or len(re.findall(r"%[0-9A-Fa-f]{2}", name)) >= 3
        or _SECRET_BASENAME.search(name)
        or name.lower() in (".env", "id_rsa", "id_ed25519", "credentials")
    ):
        return REDACTED
    return redact_content(_bounded_text(name))[0]


_IMAGE_SCHEMES = ("docker", "oci", "http", "https")
# A plausible image reference: optional registry host[:port], path
# segments, optional :tag. Anything else is free text, not a reference,
# and is redacted rather than recorded.
_IMAGE_REFERENCE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"(?::[0-9]{1,5})?"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?$"
)


def _image_token_like(text: str) -> bool:
    """Token-shaped image text, including slash-split tokens.

    A single segment is checked separator-insensitively. Across
    segments, two or more long letter+digit segments totalling 24+
    alphanumeric characters look like a token split by '/' to evade
    the single-run check (abcd1234/efgh5678/ijkl9012); ordinary
    registry/repository names are letter-only or short.
    """
    segments = re.split(r"[/:._-]", text)
    if any(_is_token_like(segment) for segment in segments):
        return True
    # Chunk size must not matter: a token split into 7/4/2-character
    # mixed chunks, across a slash+tag boundary, or into digit-only
    # segments is still a token. Two or more letter+digit segments
    # totalling 24+ alphanumeric characters, or 24+ digits spread
    # over digit-only segments, redact the reference. Ordinary
    # registry/repository names are letter-only, and a single mixed
    # segment (registry123.example.com/myapp) stays recordable.
    mixed = [
        segment
        for segment in segments
        if any(ch.isalpha() for ch in segment) and any(ch.isdigit() for ch in segment)
    ]
    total = sum(ch.isalnum() for ch in text)
    if len(mixed) >= 2 and total >= 24:
        return True
    digit_segments = [segment for segment in segments if segment.isdigit()]
    digit_only = sum(len(segment) for segment in digit_segments)
    return digit_only >= 24 or (
        len(digit_segments) >= 2 and digit_only >= 16 and total >= 24
    )


def _sanitize_image(value: Optional[str]) -> Optional[str]:
    """Image reference with any userinfo stripped, or the marker.

    Only a plausible image-reference shape is recorded. Userinfo is
    dropped up to the last '@' in the reference body, so passwords
    containing '@' or '/' do not survive. A digest is kept only when
    it is exactly ``@sha256:`` plus 64 lowercase hex characters; any
    other '@' suffix (uppercase algorithm, sha512, another algorithm
    name, a bare word, percent-encoded) is a digest attempt and is
    redacted, unless the part before '@' carries userinfo (a ':'
    password separator) or the part after it is plainly a host/path.
    With a scheme present, '@' can only be the userinfo separator
    (a valid digest was already handled above), so the head is
    dropped unconditionally - token-only userinfo in front of a
    single-label host (``https://<token>@registry``) is still
    userinfo, not a name with a digest attempt.
    Query strings and fragments are not part of an image reference,
    so their presence redacts the whole value rather than letting
    ``user:password?@host/app`` collapse into a recorded name:tag.
    Schemes outside a small allowlist and Windows paths are not
    image references and are redacted. Over-long input is redacted
    whole, never truncated into a plausible reference.
    """
    if not value:
        return None
    if not isinstance(value, (str, bytes)) or len(value) > _MAX_FIELD_CHARS:
        return REDACTED
    text = _bounded_text(value).strip()
    if (
        not text
        or any(ch.isspace() for ch in text)
        or "\\" in text
        or "?" in text
        or "#" in text
    ):
        return REDACTED
    scheme = ""
    if "://" in text:
        scheme, text = text.split("://", 1)
        if scheme.lower() not in _IMAGE_SCHEMES:
            return REDACTED
        scheme = scheme.lower() + "://"
    digest = ""
    match = _DIGEST_SUFFIX.search(text)
    if match:
        digest = match.group(0)
        text = text[: match.start()]
        if "@" in text:
            text = text.rpartition("@")[2]
    elif "@" in text:
        head, _at, suffix = text.rpartition("@")
        host_like = (
            "/" in suffix
            or "." in suffix
            or suffix == "localhost"
            or re.match(r"^[A-Za-z0-9.-]+:[0-9]{1,5}(/|$)", suffix)
        )
        if scheme or ":" in head or host_like:
            # userinfo@host[/path]: drop everything up to the '@'.
            # A scheme makes '@' unambiguously the userinfo separator,
            # even for token-only userinfo and a single-label host.
            text = suffix
        else:
            # name@<digest attempt>: keep the name, redact the suffix.
            text, digest = head, "@" + REDACTED
    if not text or not _IMAGE_REFERENCE.match(text):
        return REDACTED
    if _image_token_like(text):
        return REDACTED
    return redact_content((scheme + text + digest)[:_MAX_FIELD_CHARS])[0]


def _safe_exception_type(name: str) -> Optional[str]:
    """An exception type name safe to record, or None.

    The type slot is capped and token-checked like every other
    free-text field: a 400-character or token-shaped class name is
    not a fixed vocabulary and must not be recorded verbatim.
    """
    if len(name) > 64 or _is_token_like(name):
        return None
    if not re.match(r"^[A-Z][A-Za-z0-9_]*(Error|Exit|Interrupt|Exception)$", name):
        return None
    return name


def _sanitize_error(error: Optional[str]) -> Optional[str]:
    """Reduce an error to a fixed vocabulary: category and type only."""
    if not error:
        return None
    text = _bounded_text(error)
    # Composed errors join a category and the audit-write failure with
    # '; ' - sanitize each part and keep the known ones.
    parts = []
    for part in text.split("; "):
        part = part.strip()
        if part in _KNOWN_ERRORS:
            parts.append(part)
        elif part.startswith("Audit log write failed"):
            match = re.search(r"exit code (\d+)", part)
            suffix = f"; run finished with exit code {match.group(1)}" if match else ""
            type_match = re.search(r"\(([A-Za-z_][A-Za-z0-9_]*)\)", part)
            safe = _safe_exception_type(type_match.group(1)) if type_match else None
            kind = f" ({safe})" if safe else ""
            parts.append(f"Audit log write failed{kind}{suffix}")
        elif re.match(
            r"^(Scanner failed|Scanner input error) " r"\(([A-Za-z_][A-Za-z0-9_]*)\)$",
            part,
        ):
            category = part.rsplit(" (", 1)[0]
            safe = _safe_exception_type(
                re.search(r"\(([A-Za-z_][A-Za-z0-9_]*)\)$", part).group(1)
            )
            parts.append(f"{category} ({safe})" if safe else "Scanner failed")
        elif _safe_exception_type(part.split(":")[0].strip()):
            # "ValueError: <raw text>" keeps only the exception type.
            parts.append(f"{part.split(':')[0].strip()}: run failed")
        elif "could not be scanned" in part:
            parts.append("One or more services could not be scanned")
        elif part.startswith("No ") and part.endswith("content found."):
            parts.append("No input content found")
    if parts:
        return "; ".join(dict.fromkeys(parts))
    return "Run failed (details omitted from audit record)"


def _sanitize_completeness(
    completeness: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    completeness = completeness if isinstance(completeness, dict) else {}
    gaps = []
    for gap in _bounded_list(completeness.get("gaps")):
        if not isinstance(gap, dict):
            continue
        code = _sanitize_id(gap.get("code", ""))
        impact = gap.get("impact")
        gaps.append(
            {
                "impact": (
                    impact if impact in ("detection", "remediation") else "detection"
                ),
                "code": code,
                "message": _GAP_MESSAGES.get(
                    code, "Scan completeness gap; see the gap code."
                ),
            }
        )
    detection = _coerce_bool(completeness.get("has_detection_gap"))
    remediation = _coerce_bool(completeness.get("has_remediation_gap"))
    return {
        "complete": _coerce_bool(completeness.get("complete"), not gaps),
        "has_detection_gap": detection,
        "has_remediation_gap": remediation,
        "gaps": gaps,
    }


def _sanitize_fix(fix: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(fix, dict) or not fix:
        return None
    status = fix.get("status")
    # Fixed key set whatever the caller passed, like waivers: consumers
    # must not have to probe for edits_applied/rules presence.
    return {
        "status": status if status in _FIX_STATUSES else "failed",
        "dry_run": _coerce_bool(fix.get("dry_run")),
        "files_edited": [
            _sanitize_path(path) for path in _bounded_list(fix.get("files_edited"))
        ],
        "findings_before": _coerce_optional_count(fix.get("findings_before")),
        "findings_after": _coerce_optional_count(fix.get("findings_after")),
        "edits_applied": _coerce_count(fix.get("edits_applied")),
        "rules": _sanitize_ids(fix.get("rules")),
    }


def count_by_severity(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """Count findings by severity, always reporting every level.

    Severities outside the five known levels (for example a lint level
    such as INFO or STYLE, or a null) fold into UNKNOWN so the key set
    is fixed for anyone parsing the log.
    """
    counts = {severity: 0 for severity in _SEVERITIES}
    for finding in findings or []:
        raw = (
            finding.get("Severity", "UNKNOWN")
            if isinstance(finding, dict)
            else "UNKNOWN"
        )
        severity = _bounded_text(raw, 32).upper()
        if severity not in counts:
            severity = "UNKNOWN"
        counts[severity] += 1
    return counts


def _normalize_waivers(waivers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Waivers object with a fixed key set, whatever the caller passed."""
    waivers = waivers if isinstance(waivers, dict) else {}
    ids = _sanitize_ids(waivers.get("ids"))
    return {
        # Count is findings suppressed, ids the findings waived: the
        # count can exceed the id list but never contradict it.
        "count": max(_coerce_count(waivers.get("count")), len(ids)),
        "ids": ids,
        "configured_ids": _sanitize_ids(waivers.get("configured_ids")),
        "ignore_file": _sanitize_path(waivers.get("ignore_file")),
    }


def _normalize_disabled_rules(
    disabled_rules: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Disabled-rules object with a fixed key set."""
    disabled_rules = disabled_rules if isinstance(disabled_rules, dict) else {}
    ids = _sanitize_ids(disabled_rules.get("ids"))
    return {
        "count": max(_coerce_count(disabled_rules.get("count")), len(ids)),
        "ids": ids,
        "configured": _sanitize_ids(disabled_rules.get("configured")),
    }


def _redact(value: Any) -> Any:
    """Mask secret-looking values in every string inside ``value``."""
    if isinstance(value, str):
        return redact_content(_bounded_text(value))[0]
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    return value


def build_record(
    *,
    version: str,
    scan_mode: str,
    targets: Dict[str, Optional[str]],
    exit_code: int,
    score: Optional[float] = None,
    score_version: Optional[int] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    waivers: Optional[Dict[str, Any]] = None,
    disabled_rules: Optional[Dict[str, Any]] = None,
    completeness: Optional[Dict[str, Any]] = None,
    fix: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Build one audit record. The result is JSON-serializable and redacted.

    Args:
        version: DockSec version that produced the record.
        scan_mode: How the run scanned (for example ``full``, ``image_only``
            or ``compose``).
        targets: What was scanned, with ``dockerfile``, ``image`` and
            ``compose_file`` keys; absent targets are ``None``. An image
            given by digest keeps the digest in the recorded reference.
        exit_code: The exit code the run finished (or will finish) with.
        score: Security score, or ``None`` when no score was calculated.
        score_version: Version of the scoring model behind ``score``.
        findings: Structured findings after waivers and disabled rules.
        waivers: Ignore-file suppressions applied, with ``count``, the
            finding ``ids`` that were waived, the ``configured_ids`` from
            the ignore file and its ``ignore_file`` path. Missing keys
            are filled in so the record shape is always the same.
        disabled_rules: Config-disabled rules applied, with ``count`` of
            findings removed, the rule ``ids`` that matched and the
            ``configured`` rule list. Missing keys are filled in.
        completeness: The scan completeness record (see
            :mod:`docksec.completeness`), or ``None`` when the scan never
            produced one.
        fix: ``--fix`` outcome with ``files_edited``, ``findings_before``
            and ``findings_after``, or ``None`` when ``--fix`` was not used.
        error: Failure description for a run that did not complete.
        timestamp: ISO 8601 UTC time of the run; defaults to now.

    Returns:
        The audit record as a dictionary.
    """
    # Slice, never list(): converting a huge container first would
    # materialize it before any cap applies.
    findings = list(findings[:100_000]) if isinstance(findings, (list, tuple)) else []
    targets = targets if isinstance(targets, dict) else {}
    if completeness is None:
        completeness = {
            "complete": False,
            "has_detection_gap": True,
            "has_remediation_gap": False,
            "gaps": [
                {
                    "impact": "detection",
                    "code": "SCAN_DID_NOT_COMPLETE",
                    "message": "Scan did not complete; see the error field.",
                }
            ],
        }

    record = {
        "audit_log_version": AUDIT_LOG_VERSION,
        "timestamp": _coerce_timestamp(timestamp),
        "docksec_version": _sanitize_id(version),
        "scan_mode": scan_mode if scan_mode in _SCAN_MODES else "full",
        "targets": {
            "dockerfile": _sanitize_path(targets.get("dockerfile")),
            "image": _sanitize_image(targets.get("image")),
            "compose_file": _sanitize_path(targets.get("compose_file")),
        },
        "severity_counts": count_by_severity(findings),
        "findings_total": len(findings),
        "score": _coerce_score(score),
        "score_version": _coerce_optional_count(score_version),
        "waivers": _normalize_waivers(waivers),
        "disabled_rules": _normalize_disabled_rules(disabled_rules),
        "completeness": _sanitize_completeness(completeness),
        "fix": _sanitize_fix(fix),
        "exit_code": _coerce_exit_code(exit_code),
        "error": _sanitize_error(error),
    }
    return _redact(record)


class AuditAppendError(OSError):
    """An append that failed, with how much reached the file.

    ``bytes_written`` distinguishes a write that never landed (safe to
    retry with a follow-up record) from a partial fragment (retrying
    would leave a corrupt fragment plus a second record) and from a
    complete record whose fsync failed (``complete`` - retrying would
    duplicate a record that is already in the file).
    """

    def __init__(
        self,
        message,
        *,
        bytes_written=0,
        complete=False,
        fsync_failed=False,
        close_failed=False,
    ):
        super().__init__(message)
        self.bytes_written = bytes_written
        self.complete = complete
        self.fsync_failed = fsync_failed
        self.close_failed = close_failed


def _open_audit_file(
    path: str, *, create: bool = True, nofollow: bool = False
) -> int:
    """Open ``path`` for appending, rejecting non-regular files.

    ``O_NONBLOCK`` keeps a FIFO with no reader from hanging the run
    forever at open; the ``fstat`` check then rejects FIFOs, devices
    such as /dev/null (where the record would silently vanish while
    the run exits 0) and anything else that is not a regular file.
    The check runs on the opened descriptor, so a symlink swapped
    in after an earlier check is still caught. When appending to a
    previously validated file, callers pass ``create=False`` and
    ``nofollow=True`` so a dangling symlink cannot create an arbitrary
    target file before the identity check runs. Read-write is tried
    first so the trailing-newline check can read the last byte; a
    write-only file falls back to write-only.
    """
    flags = os.O_APPEND | getattr(os, "O_NONBLOCK", 0)
    if create:
        flags |= os.O_CREAT
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, os.O_RDWR | flags, 0o600)
    except PermissionError:
        fd = os.open(path, os.O_WRONLY | flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise AuditAppendError(f"audit log path is not a regular file: {path}")
    except (Exception, KeyboardInterrupt, SystemExit):
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def _identity(fd: int):
    info = os.fstat(fd)
    return (info.st_dev, info.st_ino)


# Bounded wait for the append lock: a wedged holder must not hang the
# run forever at exit. On timeout the append fails (nothing written),
# which the CLI turns into a non-zero exit instead of a hang.
_LOCK_TIMEOUT_SECONDS = 5.0


def _acquire_lock(fd: int, timeout: float = _LOCK_TIMEOUT_SECONDS) -> None:
    """Exclusive flock with a bounded wait; warn if locking is absent.

    Unsupported locking (Windows, some NFS/FUSE mounts) falls back to
    unlocked appends, but never silently: the interleave race the
    lock exists to prevent is then possible again.
    """
    try:
        import fcntl
    except ImportError:
        warnings.warn(
            "audit log append locking is unavailable on this platform; "
            "concurrent appends may interleave",
            RuntimeWarning,
            stacklevel=3,
        )
        return
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError as exc:
            if exc.errno in (errno.EOPNOTSUPP, errno.ENOLCK, errno.EINVAL):
                warnings.warn(
                    "audit log append locking is unsupported on this "
                    "filesystem; concurrent appends may interleave",
                    RuntimeWarning,
                    stacklevel=3,
                )
                return
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            if time.monotonic() >= deadline:
                raise AuditAppendError(
                    "timed out waiting for the audit log append lock",
                    bytes_written=0,
                ) from exc
            time.sleep(0.05)


def _fsync_parent(path: str) -> None:
    """Sync the parent directory so a newly created file survives.

    Fsyncing only the file does not persist the directory entry: a
    power loss could make a just-created audit file (and its record)
    vanish despite a successful exit.
    """
    parent = os.path.dirname(os.path.abspath(path))
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
    finally:
        with contextlib.suppress(OSError):
            os.close(dir_fd)


def ensure_audit_file(path: str):
    """Create/validate the audit file up front; raise OSError if unusable.

    Used before scanning so an unusable destination (unwritable,
    a FIFO, /dev/null) is a usage error instead of a scan whose
    evidence silently goes nowhere. Probes the append lock (bounded)
    so a wedged lock holder is caught here, not at exit. Returns the
    file identity ``(st_dev, st_ino)`` so the final append can verify
    it is writing to the same file that was validated, not a symlink
    swapped in during the scan.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd = _open_audit_file(path)
    try:
        _acquire_lock(fd)
        identity = _identity(fd)
        _fsync_parent(path)
    except (Exception, KeyboardInterrupt, SystemExit):
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    try:
        os.close(fd)
    except OSError as exc:
        raise AuditAppendError(str(exc), complete=True, close_failed=True) from exc
    return identity


def append_record(
    path: str,
    record: Dict[str, Any],
    expected_identity=None,
    lock_timeout: float = _LOCK_TIMEOUT_SECONDS,
) -> None:
    """Append ``record`` to ``path`` as one NDJSON line.

    Missing parent directories are created, matching ``--log-file``. The
    file is opened in append mode and existing records are never rewritten;
    if a previous writer left the file without a trailing newline, one is
    appended first so the new record starts on its own line. When the
    existing file cannot be read back (write-only permissions), a leading
    newline is written unconditionally if the file is non-empty: a blank
    line is harmless, a record merged into the previous line is not.

    The trailing-newline check, write and fsync run under an exclusive
    ``flock`` (bounded wait) so concurrent runs cannot interleave a
    fragment into a record another run is appending. Non-regular files
    (FIFOs, devices) are rejected rather than hanging or silently
    discarding evidence. When ``expected_identity`` is given (from
    :func:`ensure_audit_file`), the opened file and the path must still
    be that same file; a symlink/identity swap during the scan fails
    the append instead of corrupting another file. The parent
    directory is fsynced so a newly created audit file survives a
    power loss.

    Raises AuditAppendError carrying how many bytes were written, so
    callers retry only when nothing landed. A close failure never
    replaces that information: after a complete write it is reported
    as ``complete`` (no retry, no duplicate), and after a partial
    write the original partial-write error is preserved. A
    KeyboardInterrupt/SystemExit anywhere in the append is annotated
    with ``audit_bytes_written``/``audit_complete``; an interrupt in
    the write syscall itself is annotated conservatively as landed,
    since whether the bytes reached the file is unknowable and a
    duplicate record is worse than a missing one.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    line = json.dumps(record, sort_keys=False, allow_nan=False) + "\n"

    fd = None
    written = 0
    complete = False
    primary: Optional[AuditAppendError] = None
    try:
        try:
            fd = _open_audit_file(
                path,
                create=expected_identity is None,
                nofollow=expected_identity is not None,
            )
        except OSError as exc:
            if expected_identity is not None and exc.errno in (
                errno.ELOOP,
                errno.ENOENT,
            ):
                raise AuditAppendError(
                    "audit log file changed identity since it was validated; "
                    "refusing to append",
                    bytes_written=0,
                ) from exc
            raise
        if expected_identity is not None and _identity(fd) != tuple(expected_identity):
            raise AuditAppendError(
                "audit log file changed identity since it was validated; "
                "refusing to append",
                bytes_written=0,
            )
        _acquire_lock(fd, timeout=lock_timeout)
        if expected_identity is not None:
            # The path must still name the validated file: an unlink
            # or symlink swap after open would send the record to an
            # unlinked inode or another file while exiting 0.
            try:
                named = os.stat(path)
            except OSError as exc:
                raise AuditAppendError(
                    "audit log path no longer names the validated file",
                    bytes_written=0,
                ) from exc
            if (named.st_dev, named.st_ino) != tuple(expected_identity):
                raise AuditAppendError(
                    "audit log path no longer names the validated file",
                    bytes_written=0,
                )
        needs_newline = False
        size = os.fstat(fd).st_size
        if size > 0:
            try:
                needs_newline = os.pread(fd, 1, size - 1) != b"\n"
            except OSError:
                # Write-only file: cannot read the last byte back.
                needs_newline = True
        data = (("\n" if needs_newline else "") + line).encode("utf-8", "ignore")
        while written < len(data):
            try:
                count = os.write(fd, data[written:])
            except OSError as exc:
                raise AuditAppendError(str(exc), bytes_written=written) from exc
            except (KeyboardInterrupt, SystemExit) as exc:
                # The syscall may have landed before the interrupt
                # was delivered; claim it did so no duplicate follows.
                exc.audit_bytes_written = len(data)  # type: ignore[attr-defined]
                exc.audit_complete = True  # type: ignore[attr-defined]
                raise
            if count <= 0:
                raise AuditAppendError(
                    "short write to audit log", bytes_written=written
                )
            written += count
        try:
            os.fsync(fd)
            _fsync_parent(path)
        except OSError as exc:
            raise AuditAppendError(
                str(exc),
                bytes_written=written,
                complete=True,
                fsync_failed=True,
            ) from exc
        complete = True
    except AuditAppendError as exc:
        primary = exc
    except OSError as exc:
        primary = AuditAppendError(str(exc), bytes_written=written, complete=complete)
    except (KeyboardInterrupt, SystemExit) as exc:
        # KeyboardInterrupt/SystemExit mid-append: tell the caller how
        # much landed so it can attempt an accurate record only when
        # nothing did, instead of guessing.
        if not hasattr(exc, "audit_bytes_written"):
            exc.audit_bytes_written = written  # type: ignore[attr-defined]
            exc.audit_complete = complete  # type: ignore[attr-defined]
        raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError as exc:
                if primary is None:
                    primary = AuditAppendError(
                        str(exc),
                        bytes_written=written,
                        complete=complete,
                        close_failed=True,
                    )
                else:
                    # Preserve the primary error (partial vs complete
                    # decides retry); just note the close also failed.
                    primary.close_failed = True
            except (KeyboardInterrupt, SystemExit) as exc:
                # Interrupt during close: the record/fragment state
                # is whatever the write phase reached (or the primary
                # error's), never "nothing landed" by default.
                if primary is not None:
                    exc.audit_bytes_written = primary.bytes_written  # type: ignore[attr-defined]
                    exc.audit_complete = primary.complete  # type: ignore[attr-defined]
                else:
                    exc.audit_bytes_written = written  # type: ignore[attr-defined]
                    exc.audit_complete = complete  # type: ignore[attr-defined]
                raise
    if primary is not None:
        raise primary
