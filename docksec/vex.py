"""Export ignore-file waivers as an OpenVEX document.

Waivers in ``.docksec-ignore.yml`` record a team's triage decisions: a finding
is not a risk, and the reason why. OpenVEX is the machine-readable form of the
same statement, so other tools (Trivy, Grype, Docker Scout, auditors) can read
the decisions instead of re-triaging the same findings.

Specification: https://github.com/openvex/spec
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from docksec.provenance import canonical_repository, split_reference

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

# Valid values for the OpenVEX `justification` field. A waiver must name one
# to be exported: the export cannot tell whether a waiver means "the code is
# absent" or "we accept the risk", and a wrong label would make downstream
# tools suppress the CVE as verified not affected.
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def is_cve(identifier: str) -> bool:
    """Return True when the identifier is a CVE ID."""
    return bool(_CVE_PATTERN.match(identifier.strip()))


def _timestamp(moment: Optional[datetime] = None) -> str:
    return (moment or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tooling() -> str:
    try:
        from importlib.metadata import version
        return f"docksec {version('docksec')}"
    except Exception:
        return "docksec"


def _image_purls(reference: str) -> List[str]:
    """Return the package URLs other scanners use for an image reference.

    A ``pkg:oci`` purl has no namespace: its name is the last part of the
    repository, and ``repository_url`` holds the full location. A digest
    reference needs only that purl. A tag is written two ways, because Docker
    Scout reads ``pkg:docker`` with the tag as the version, while Grype reads
    ``pkg:oci`` with a ``tag`` qualifier.
    """
    repository = canonical_repository(reference)
    version = split_reference(reference)[1]
    registry, _, path = repository.partition("/")
    name = path.rpartition("/")[2]
    # Trivy names Docker Hub "index.docker.io", and the value must match exactly.
    location = f"index.docker.io/{path}" if registry == "docker.io" else repository

    if "@" in reference:
        return [f"pkg:oci/{name}@{version}?repository_url={location}"]

    if registry == "docker.io":
        docker_purl = f"pkg:docker/{path.removeprefix('library/')}@{version}"
    else:
        docker_purl = f"pkg:docker/{path}@{version}?repository_url={registry}"
    return [docker_purl, f"pkg:oci/{name}?repository_url={location}&tag={version}"]


def product_identifiers(image: Optional[str] = None,
                        dockerfile: Optional[str] = None) -> List[str]:
    """Return the OpenVEX product identifiers for the scanned target.

    An image becomes the package URLs described in ``_image_purls``, and a
    Dockerfile becomes its file URI. Falls back to an empty list when neither
    is known.
    """
    products: List[str] = []
    if image:
        products.extend(_image_purls(image.strip()))
    if not products and dockerfile:
        products.append(Path(dockerfile).resolve().as_uri())
    return products


def build_vex_document(entries: List[Dict],
                       products: List[str],
                       author: str = "DockSec",
                       timestamp: Optional[datetime] = None
                       ) -> Tuple[Dict, List[str]]:
    """Build an OpenVEX document from active ignore-file entries.

    Returns (document, warnings). Entries whose id is not a CVE (compose or
    Dockerfile rule IDs) are skipped with a warning, because VEX describes
    vulnerabilities. A waiver without a valid OpenVEX justification is skipped
    as well: the export cannot turn a reason like "accepted risk" into a
    `not_affected` claim, so those waivers are reported instead. Expired
    entries never reach this function: the ignore file loader drops them.
    """
    warnings: List[str] = []
    statements: List[Dict] = []
    timestamp_str = _timestamp(timestamp)

    for entry in entries:
        waiver_id = str(entry.get("id", "")).strip()
        if not is_cve(waiver_id):
            warnings.append(
                f"Skipping waiver '{waiver_id}': only CVE waivers can be "
                f"exported as VEX statements"
            )
            continue

        vulnerability_id = waiver_id.upper()
        justification = entry.get("justification")
        if justification not in JUSTIFICATIONS:
            problem = (f"unknown justification '{justification}'"
                       if justification else "no justification")
            warnings.append(
                f"Skipping waiver '{waiver_id}': {problem}. Add a "
                f"justification ({', '.join(JUSTIFICATIONS)}) to the waiver "
                f"to export it as a not_affected VEX statement"
            )
            continue

        statement: Dict = {
            "vulnerability": {
                "name": vulnerability_id,
                "@id": f"https://nvd.nist.gov/vuln/detail/{vulnerability_id}",
            },
            "products": [{"@id": product} for product in products],
            "status": "not_affected",
            "justification": justification,
            "impact_statement": (entry.get("reason")
                                 or "Waived in the ignore file"),
            "timestamp": timestamp_str,
        }
        expires = entry.get("expires")
        if expires:
            statement["status_notes"] = f"Waiver expires {expires}"
        statements.append(statement)

    document = {
        "@context": OPENVEX_CONTEXT,
        "@id": f"https://www.docksec.dev/vex/{uuid.uuid4()}",
        "author": author,
        "timestamp": timestamp_str,
        "version": 1,
        "tooling": _tooling(),
        "statements": statements,
    }
    return document, warnings
