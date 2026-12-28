"""Baseline/ratchet mode: compare a scan's findings against a stored baseline
so --fail-on only gates on newly introduced findings.

The baseline file is a JSON list of finding fingerprints. A fingerprint
identifies a finding by VulnerabilityID + Target + PkgName, without the parts of
Target that change on every build: the image tag and, for compose rules, the
line number. The path of a Dockerfile is stored relative to the baseline file, so
that a committed baseline works in every checkout.
"""

import json
import os
import re
from typing import Dict, List

from docksec import output as ui
from docksec.enums import Severity

# Version 1 files have no "version" key and hold the full Target.
_FORMAT_VERSION = 2

# What Trivy names the OS packages of an image, "myapp:42 (alpine 3.22.8)", or
# "web (myapp:42 (alpine 3.22.8))" in a compose scan. The tag and digest are
# matched outside the groups. A bare "sha256:..." ID has no name to keep, so it
# does not match.
_IMAGE_TARGET = re.compile(
    r"((?:\S+ \()?(?!sha256:)(?:[^\s()/]+/)*[^\s()/:@]+)"
    r"(?::[^\s()/@]+(?:@[^\s()]+)?|@[^\s()]+)"
    r"( \(\S+ .*\))"
)
# A compose rule ends with its line: "compose.yml:web:3".
_COMPOSE_RULE_TARGET = re.compile(r"([^:]+:.+):\d+")
# The path in a fingerprint comes after the rule and, in a compose scan, the
# service: "DL3006|web (/repo/Dockerfile)|dockerfile".
_PATH = re.compile(r"([^|]*\|(?:[^\s|/\\]+ \()?)(.*)(\|[^|]*)", re.DOTALL)


def _fingerprint(vuln_id: str, target: str, pkg: str) -> str:
    if match := _IMAGE_TARGET.fullmatch(target):
        target = match[1] + match[2]
    elif pkg == "docker-compose" and (match := _COMPOSE_RULE_TARGET.fullmatch(target)):
        target = match[1]
    return f"{vuln_id}|{target}|{pkg}"


def fingerprint(vuln: Dict) -> str:
    """Build a stable identity for a finding from its VulnerabilityID, Target,
    and PkgName, so the same underlying issue matches across scans."""
    base = _fingerprint(
        str(vuln.get("VulnerabilityID") or "UNKNOWN"),
        str(vuln.get("Target") or ""),
        str(vuln.get("PkgName") or ""),
    )
    license_name = str(vuln.get("License") or "")
    return f"{base}|{license_name}" if license_name else base


def _upgrade(saved: str) -> str:
    """Bring a version 1 fingerprint to the current form. An entry that is not a
    fingerprint is returned as it is."""
    parts = re.fullmatch(r"([^|]*)\|(.*)\|([^|]*)", saved)
    return _fingerprint(*parts.groups()) if parts else saved


def _folder(path: str) -> str:
    # Scanned files are named by their resolved path, so resolve this one too.
    return os.path.realpath(os.path.dirname(path))


def _to_relative(saved: str, folder: str) -> str:
    """Write an absolute path in a fingerprint as "./..." or "../..." from folder."""
    parts = _PATH.fullmatch(saved)
    if not parts or not os.path.isabs(parts[2]):
        return saved
    try:
        relative = os.path.relpath(parts[2], folder).replace(os.sep, "/")
    except ValueError:
        # On Windows, there is no relative path to another drive.
        return saved
    if not relative.startswith("../"):
        relative = f"./{relative}"
    return parts[1] + relative + parts[3]


def _to_absolute(saved: str, folder: str) -> str:
    """Undo _to_relative. Every other fingerprint is returned as it is."""
    parts = _PATH.fullmatch(saved)
    if not parts or not parts[2].startswith(("./", "../")):
        return saved
    return parts[1] + os.path.normpath(os.path.join(folder, parts[2])) + parts[3]


def load_baseline(path: str) -> List[str]:
    """Load a baseline file's fingerprints. Returns [] if the file doesn't exist
    and raises ValueError if it is not a baseline file.

    A version 1 file is brought to the current form, because those files are
    committed to people's repositories.
    """
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except ValueError as exc:
        raise ValueError(f"Baseline file {path} is not valid JSON: {exc}") from exc

    saved = data.get("fingerprints", []) if isinstance(data, dict) else None
    if not isinstance(saved, list) or not all(isinstance(entry, str) for entry in saved):
        raise ValueError(
            f"Baseline file {path} must be a JSON object with a \"fingerprints\" list "
            f"of strings. Save it again with --update-baseline."
        )
    version = data.get("version", 1)
    if version not in (1, _FORMAT_VERSION):
        raise ValueError(
            f"Baseline file {path} has version {version!r}, which this DockSec version "
            f"cannot read."
        )
    if version == _FORMAT_VERSION:
        folder = _folder(path)
        return [_to_absolute(entry, folder) for entry in saved]

    upgraded = [_upgrade(entry) for entry in saved]
    changed = sum(old != new for old, new in zip(saved, upgraded))
    if changed:
        ui.info(
            f"{path} was saved by an older DockSec version. {changed} of its entries "
            f"are compared without their image tag or compose line number."
        )
    return upgraded


def save_baseline(path: str, results: Dict) -> None:
    """Write the current scan's findings to the baseline file as fingerprints.

    Unrated findings are left out. --fail-on ignores them, and accepting one now
    would let it through once it gets a severity.
    """
    vulnerabilities = results.get("json_data", [])
    folder = _folder(path)
    fingerprints = sorted(
        {
            _to_relative(fingerprint(v), folder)
            for v in vulnerabilities
            if Severity.rank(v.get("Severity")) > 0
        }
    )
    with open(path, "w") as f:
        json.dump({"version": _FORMAT_VERSION, "fingerprints": fingerprints}, f, indent=2)


def new_findings(results: Dict, baseline_fingerprints: List[str]) -> List[Dict]:
    """Return the findings in results that are not present in the baseline."""
    baseline_set = set(baseline_fingerprints)
    vulnerabilities = results.get("json_data", [])
    return [v for v in vulnerabilities if fingerprint(v) not in baseline_set]
