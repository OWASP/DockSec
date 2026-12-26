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

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

# Valid values for the OpenVEX `justification` field. A waiver may name one
# explicitly; otherwise the export uses the generic label below, with the
# waiver's reason carried as the impact statement either way.
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
DEFAULT_JUSTIFICATION = "vulnerable_code_not_present"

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


def product_identifiers(image: Optional[str] = None,
                        dockerfile: Optional[str] = None) -> List[str]:
    """Return the OpenVEX product identifiers for the scanned target.

    An image reference with a digest becomes an ``pkg:oci`` purl, since the
    digest pins the exact artifact the waiver applies to. A plain image
    reference is kept as a ``pkg:docker`` purl, and a Dockerfile becomes its
    file URI. Falls back to an empty list when neither is known.
    """
    products: List[str] = []
    if image:
        ref = image.strip()
        if "@" in ref:
            name, digest = ref.split("@", 1)
            products.append(f"pkg:oci/{name}@{digest}")
        else:
            products.append(f"pkg:docker/{ref}")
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
    vulnerabilities. Expired entries never reach this function: the ignore
    file loader drops them.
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
        if justification is not None and justification not in JUSTIFICATIONS:
            warnings.append(
                f"Waiver '{waiver_id}' has an unknown justification "
                f"'{justification}'; using '{DEFAULT_JUSTIFICATION}'"
            )
            justification = None
        justification = justification or DEFAULT_JUSTIFICATION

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
