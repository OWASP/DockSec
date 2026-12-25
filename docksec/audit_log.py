"""Append-only audit log: one NDJSON record per DockSec run.

Regulated teams need evidence of what a security scan found and what it
changed. Rebuilding that from CI logs is fragile, so ``--audit-log <file>``
appends one JSON object per line (NDJSON) to the file for every run,
including runs that fail. Records are only ever appended, never rewritten,
so the file is a chronological evidence trail that can be shipped to a log
collector or committed alongside the scan configuration.

A record deliberately contains counts and identifiers, never finding titles
or file content. Every string in the record is still passed through
:func:`docksec.redact.redact_content` before it is written, so a secret
embedded in a target name (for example credentials in a registry URL) or in
an error message is masked with the same rules used before content is sent
to an AI provider.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from docksec.redact import redact_content

# Version of the audit record schema. Bump when fields change meaning so
# consumers can distinguish a schema change from a change in scan posture.
AUDIT_LOG_VERSION = 1

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def count_by_severity(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """Count findings by severity, always reporting every level.

    Severities outside the five known levels (for example a lint level
    such as INFO or STYLE, or a null) fold into UNKNOWN so the key set
    is fixed for anyone parsing the log.
    """
    counts = {severity: 0 for severity in _SEVERITIES}
    for finding in findings or []:
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        if severity not in counts:
            severity = "UNKNOWN"
        counts[severity] += 1
    return counts


def _normalize_waivers(waivers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Waivers object with a fixed key set, whatever the caller passed."""
    waivers = waivers or {}
    return {
        "count": waivers.get("count", 0),
        "ids": waivers.get("ids") or [],
        "configured_ids": waivers.get("configured_ids") or [],
        "ignore_file": waivers.get("ignore_file"),
    }


def _normalize_disabled_rules(
    disabled_rules: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Disabled-rules object with a fixed key set."""
    disabled_rules = disabled_rules or {}
    return {
        "count": disabled_rules.get("count", 0),
        "ids": disabled_rules.get("ids") or [],
        "configured": disabled_rules.get("configured") or [],
    }


def _redact(value: Any) -> Any:
    """Mask secret-looking values in every string inside ``value``."""
    if isinstance(value, str):
        return redact_content(value)[0]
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
    findings = findings or []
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
        "timestamp": timestamp
        or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "docksec_version": version,
        "scan_mode": scan_mode,
        "targets": {
            "dockerfile": targets.get("dockerfile"),
            "image": targets.get("image"),
            "compose_file": targets.get("compose_file"),
        },
        "severity_counts": count_by_severity(findings),
        "findings_total": len(findings),
        "score": score,
        "score_version": score_version,
        "waivers": _normalize_waivers(waivers),
        "disabled_rules": _normalize_disabled_rules(disabled_rules),
        "completeness": completeness,
        "fix": fix,
        "exit_code": exit_code,
        "error": error,
    }
    return _redact(record)


def append_record(path: str, record: Dict[str, Any]) -> None:
    """Append ``record`` to ``path`` as one NDJSON line.

    Missing parent directories are created, matching ``--log-file``. The
    file is opened in append mode and existing records are never rewritten;
    if a previous writer left the file without a trailing newline, one is
    appended first so the new record starts on its own line.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)

    needs_newline = False
    if os.path.isfile(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as existing:
            existing.seek(-1, os.SEEK_END)
            needs_newline = existing.read(1) != b"\n"

    line = json.dumps(record, sort_keys=False) + "\n"
    with open(path, "a", encoding="utf-8") as handle:
        if needs_newline:
            handle.write("\n")
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
