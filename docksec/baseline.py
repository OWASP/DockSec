"""Baseline/ratchet mode: compare a scan's findings against a stored baseline
so --fail-on only gates on newly introduced findings.

The baseline file is a JSON list of finding fingerprints, each with the severity
the finding had. A fingerprint identifies a finding by VulnerabilityID + Target +
PkgName, without the parts of Target that change on every build: the image tag
and, for compose rules, the line number. A compose rule that can match several
things in one service adds what it matched, such as the capability. The path of a
Dockerfile is stored relative to the baseline file, so that a committed baseline
works in every checkout.
"""

import json
import os
import re
from collections import Counter
from typing import Dict, List

from docksec import output as ui
from docksec.enums import Severity
from docksec.findings import is_package_finding
from docksec.provenance import RULE_UNSIGNED, split_reference

# Version 1 files have no "version" key and hold the full Target. Version 2 files
# hold neither the severity nor what a compose rule matched. Version 3 files may
# hold bare image tags or digests on unsigned provenance findings.
_FORMAT_VERSION = 4

# What Trivy names the OS packages of an image, "myapp:42 (alpine 3.22.8)", or
# "web (myapp:42 (alpine 3.22.8))" in a compose scan. The tag and digest are
# matched outside the groups. A bare "sha256:..." ID has no name to keep, so it
# does not match.
_IMAGE_TARGET = re.compile(
    r"((?:\S+ \()?(?!sha256:)(?:[^\s()/]+/)*[^\s()/:@]+)"
    r"(?::[^\s()/@]+(?:@[^\s()]+)?|@[^\s()]+)"
    r"( \(\S+ .*\))"
)
# A bare image reference (no Trivy OS parenthetical), such as provenance
# findings where Target is "ghcr.io/org/api:42" and PkgName is "ghcr.io/org/api".
_BARE_IMAGE_SUFFIX = re.compile(r"(?::[^\s()/@]+(?:@[^\s()]+)?|@[^\s()]+)")
_TAG_AGNOSTIC_PROVENANCE_RULES = frozenset({RULE_UNSIGNED})
# A compose rule ends with its line: "compose.yml:web:3".
_COMPOSE_RULE_TARGET = re.compile(r"([^:]+:.+):\d+")
# The path in a fingerprint comes after the rule and, in a compose scan, the
# service: "DL3006|web (/repo/Dockerfile)|dockerfile".
_PATH = re.compile(r"([^|]*\|(?:[^\s|/\\]+ \()?)(.*)(\|[^|]*)", re.DOTALL)


def _strip_bare_image_suffix(vuln_id: str, target: str, pkg: str) -> str:
    """Strip a trailing :tag or @digest from a bare ``image-unsigned`` Target
    when Target is an image reference for repository ``pkg``.

    This matches ``_IMAGE_TARGET`` (which strips tags and digests on Trivy
    image findings) so per-build CI tags such as ``api:$GITHUB_SHA`` do not
    fail the ratchet on every rebuild when an image is known to be unsigned.
    ``image-unexpected-signer`` keeps its tag or digest intact so a newly
    introduced tag or digest signed by an unexpected identity still fails the
    CI gate.

    Relies on ``split_reference`` so single-segment repositories containing dots
    (such as ``my.app:1``) normalize consistently while prefix mismatches (such
    as ``localhost:5000/api`` with ``pkg="localhost"``) and ``sha256:`` image
    IDs are left intact.
    """
    if (
        vuln_id in _TAG_AGNOSTIC_PROVENANCE_RULES
        and pkg
        and not target.startswith("sha256:")
        and target.startswith(pkg)
        and _BARE_IMAGE_SUFFIX.fullmatch(target[len(pkg):])
        and split_reference(target)[0] == pkg
    ):
        return pkg
    return target


def _fingerprint(vuln_id: str, target: str, pkg: str) -> str:
    if match := _IMAGE_TARGET.fullmatch(target):
        target = match[1] + match[2]
    elif vuln_id in _TAG_AGNOSTIC_PROVENANCE_RULES:
        target = _strip_bare_image_suffix(vuln_id, target, pkg)
    elif pkg == "docker-compose" and (match := _COMPOSE_RULE_TARGET.fullmatch(target)):
        target = match[1]
    return f"{vuln_id}|{target}|{pkg}"


def _version_2_fingerprint(vuln: Dict) -> str:
    return _fingerprint(
        str(vuln.get("VulnerabilityID") or "UNKNOWN"),
        str(vuln.get("Target") or ""),
        str(vuln.get("PkgName") or ""),
    )


def fingerprint(vuln: Dict) -> str:
    """Build a stable identity for a finding from its VulnerabilityID, Target,
    PkgName, and Subject, so the same underlying issue matches across scans."""
    identity = _version_2_fingerprint(vuln)
    subject = vuln.get("Subject")
    if not subject:
        return identity
    place, _, pkg = identity.rpartition("|")
    return f"{place}:{subject}|{pkg}"


def _upgrade(saved: str) -> str:
    """Bring a version 1 fingerprint to the current form. An entry that is not a
    fingerprint is returned as it is."""
    parts = re.fullmatch(r"([^|]*)\|(.*)\|([^|]*)", saved)
    return _fingerprint(*parts.groups()) if parts else saved


def _normalize_provenance_entry(saved: str) -> str:
    """Strip bare image tag/digest suffixes from saved v2/v3 ``image-unsigned``
    entries in memory without altering compose subjects or file paths.

    Each previously saved entry is normalized individually, preserving entry
    multiplicity when an older baseline recorded several tags of the same
    repository.
    """
    parts = re.fullmatch(r"([^|]*)\|(.*)\|([^|]*)", saved)
    if parts:
        vuln_id, target, pkg = parts.groups()
        stripped = _strip_bare_image_suffix(vuln_id, target, pkg)
        if stripped != target:
            return f"{vuln_id}|{stripped}|{pkg}"
    return saved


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
    """Load a baseline file's entries. Returns [] if the file doesn't exist and
    raises ValueError if it is not a baseline file.

    An entry is a fingerprint and a severity. Older files are still read, because
    they are committed to people's repositories. Their entries have no severity.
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
    if version not in (1, 2, 3, _FORMAT_VERSION):
        raise ValueError(
            f"Baseline file {path} has version {version!r}, which this DockSec version "
            f"cannot read."
        )
    folder = _folder(path)
    if version in (3, _FORMAT_VERSION):
        entries = []
        stripped_tags = False
        for entry in saved:
            known, _, severity = entry.rpartition("|")
            # Without its severity, an entry would accept every match, like an
            # entry of an older file.
            if not known or severity not in Severity.scored_levels():
                raise ValueError(
                    f"Baseline file {path} has an entry that does not end with a severity: "
                    f"{entry!r}. Save it again with --update-baseline."
                )
            known = _to_absolute(known, folder)
            if version == 3:
                upgraded = _normalize_provenance_entry(known)
                stripped_tags = stripped_tags or upgraded != known
                known = upgraded
            entries.append(f"{known}|{severity}")
        # Only warn when loading actually rewrote an entry, so a version 3 file
        # without tagged unsigned image entries is not flagged on every run.
        if stripped_tags:
            ui.warn(
                f"{path} was saved by an older DockSec version. Unsigned image "
                f"entries are normalized in memory without tags or digests, so "
                f"entries for different tags of one repository accept that many "
                f"findings for any tag or digest of it. The file on disk is "
                f"unchanged; review the findings and save it again with --update-baseline."
            )
        return entries
    if version == 2:
        entries = [_to_absolute(entry, folder) for entry in saved]
        upgraded = [_normalize_provenance_entry(entry) for entry in entries]
    else:
        entries = saved
        upgraded = [_upgrade(entry) for entry in saved]
    if saved:
        stripped_tags = any(
            old != new and old.partition("|")[0] in _TAG_AGNOSTIC_PROVENANCE_RULES
            for old, new in zip(entries, upgraded)
        )
        note = (
            " Unsigned image entries are normalized in memory without tags or digests."
            if stripped_tags
            else ""
        )
        notify = ui.warn if stripped_tags else ui.info
        notify(
            f"{path} was saved by an older DockSec version. With that file, a finding "
            f"whose severity rises and a second match of the same rule in the same place do "
            f"not count as new.{note} The file on disk is unchanged; review the findings "
            f"and save it again with --update-baseline."
        )
    return upgraded


def save_baseline(path: str, results: Dict) -> None:
    """Write the current scan's findings to the baseline file.

    Unrated findings are left out. --fail-on ignores them, and accepting one now
    would let it through once it gets a severity.
    """
    folder = _folder(path)
    packages = set()
    rules = []
    for vuln in results.get("json_data", []):
        if Severity.rank(vuln.get("Severity")) == 0:
            continue
        severity = str(vuln["Severity"]).strip().upper()
        entry = f"{_to_relative(fingerprint(vuln), folder)}|{severity}"
        if is_package_finding(vuln):
            packages.add(entry)
        else:
            rules.append(entry)
    fingerprints = sorted([*packages, *rules])
    with open(path, "w") as f:
        json.dump({"version": _FORMAT_VERSION, "fingerprints": fingerprints}, f, indent=2)


def new_findings(results: Dict, baseline_entries: List[str]) -> List[Dict]:
    """Return the findings in results that the baseline does not accept.

    An entry accepts a finding of the same or a lower severity. For a Dockerfile or
    compose rule it accepts one finding, so a second match is new. For a package it
    accepts every copy. An entry without a severity, from an older file, accepts
    every finding with its fingerprint.
    """
    accepted = Counter(baseline_entries)
    vulnerabilities = results.get("json_data", [])
    ranks = [Severity.rank(vuln.get("Severity")) for vuln in vulnerabilities]
    known = set()
    # The most severe first and unrated ones last, each with the lowest entry that
    # accepts it, so that a finding never uses up an entry a more severe one needs.
    for index in sorted(range(len(vulnerabilities)), key=lambda i: -ranks[i]):
        vuln = vulnerabilities[index]
        if _version_2_fingerprint(vuln) in accepted:
            known.add(index)
            continue
        identity = fingerprint(vuln)
        for severity in reversed(Severity.values()):
            entry = f"{identity}|{severity}"
            if Severity.rank(severity) >= ranks[index] and accepted[entry] > 0:
                known.add(index)
                if not is_package_finding(vuln):
                    accepted[entry] -= 1
                break
    return [vuln for index, vuln in enumerate(vulnerabilities) if index not in known]
