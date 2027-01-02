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
from urllib.parse import quote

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


def _split_image_reference(ref: str) -> Tuple[str, str, str, Optional[str], Optional[str]]:
    """Split a container image reference into ``(registry, path, name, tag, digest)``."""
    if "@" in ref:
        name_and_tag, digest = ref.split("@", 1)
    else:
        name_and_tag, digest = ref, None

    last_slash = name_and_tag.rfind("/")
    last_colon = name_and_tag.rfind(":")
    if last_colon > last_slash:
        repo_path = name_and_tag[:last_colon]
        tag: Optional[str] = name_and_tag[last_colon + 1:] or None
    else:
        repo_path, tag = name_and_tag, None

    if "/" in repo_path:
        first, rest = repo_path.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            if first in ("docker.io", "index.docker.io", "registry-1.docker.io"):
                registry = "index.docker.io"
            else:
                registry = first
            path = rest
        else:
            registry = "index.docker.io"
            path = repo_path
    else:
        registry = "index.docker.io"
        path = repo_path

    if registry == "index.docker.io" and "/" not in path:
        path = f"library/{path}"

    name = path.rsplit("/", 1)[-1]
    return registry, path, name, tag, digest


def product_identifiers(image: Optional[str] = None,
                        dockerfile: Optional[str] = None) -> List[str]:
    """Return the OpenVEX product identifiers for the scanned target.

    An image reference with a digest becomes a single ``pkg:oci`` purl with
    ``repository_url``, since the digest pins the exact artifact. An image
    reference without a digest emits both a ``pkg:oci`` purl (with
    ``repository_url`` and optional ``tag``) for Grype and a valid
    ``pkg:docker`` purl (using ``@`` for tags) for Docker Scout. A Dockerfile
    becomes its file URI. Falls back to an empty list when neither is known.
    """
    products: List[str] = []
    if image:
        ref = image.strip()
        registry, path, name, tag, digest = _split_image_reference(ref)
        repository_url = f"{registry}/{path}"
        encoded_name = quote(name, safe="")
        encoded_repo_url = quote(repository_url, safe="")
        encoded_path = "/".join(quote(segment, safe="") for segment in path.split("/"))
        if digest:
            # Prefer the immutable digest over any accompanying tag (e.g. nginx:1.27@sha256:...).
            encoded_digest = quote(digest, safe="")
            products.append(
                f"pkg:oci/{encoded_name}@{encoded_digest}?repository_url={encoded_repo_url}"
            )
        else:
            oci_purl = f"pkg:oci/{encoded_name}?repository_url={encoded_repo_url}"
            if tag:
                encoded_tag = quote(tag, safe="")
                oci_purl += f"&tag={encoded_tag}"
            products.append(oci_purl)

            # Per purl-spec docker examples, official Docker Hub images omit library/.
            docker_path = (
                encoded_name
                if registry == "index.docker.io" and path.startswith("library/")
                else encoded_path
            )
            if tag:
                encoded_tag = quote(tag, safe="")
                docker_purl = f"pkg:docker/{docker_path}@{encoded_tag}"
            else:
                docker_purl = f"pkg:docker/{docker_path}"
            if registry != "index.docker.io":
                docker_purl += f"?repository_url={quote(registry, safe='')}"
            products.append(docker_purl)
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
