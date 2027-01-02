"""What the scan could not determine.

A scanner that hides its own blind spots cannot be trusted as a merge gate.
DockSec used to print a confident score on runs where every compose service had
failed to scan, with the failure visible only as a stray line on stderr.

Two kinds of gap are tracked, because they mean different things to a reader:

- **detection**: a scanner did not run or failed, so findings may be missing.
  The absence of findings is not evidence of their absence.
- **remediation**: findings were detected, but the data needed to act on them
  (fix versions, severity ratings, EPSS scores) was unavailable. The list is
  complete; the advice attached to it is not.

Coverage notes are separate: they state what DockSec does not examine at all,
regardless of whether anything failed, so an evaluator is not left inferring
scope from silence.
"""

import re
import subprocess
from typing import Dict, List, Optional

from docksec import trivy_settings
from docksec.findings import is_package_finding

DETECTION = "detection"
REMEDIATION = "remediation"

# Cached for the process: these shell out, and the versions cannot change
# mid-run.
_TOOL_VERSIONS: Optional[Dict[str, str]] = None


def _tool_version(tool: str) -> Optional[str]:
    """Return a scanner's version string, or None if it cannot be determined."""
    # Trivy reads trivy.yaml even to print its version.
    run = trivy_settings.run if tool == "trivy" else subprocess.run
    try:
        proc = run(
            [tool, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    match = re.search(r"(\d+\.\d+(?:\.\d+)?)", proc.stdout or "")
    return match.group(1) if match else None


def tool_versions() -> Dict[str, str]:
    """The scanner versions this run used, for the coverage block."""
    global _TOOL_VERSIONS
    if _TOOL_VERSIONS is None:
        found = {}
        for tool in ("trivy", "hadolint"):
            version = _tool_version(tool)
            if version:
                found[tool] = version
        _TOOL_VERSIONS = found
    return _TOOL_VERSIONS


class ScanCompleteness:
    """Accumulates gaps encountered during a scan."""

    def __init__(self):
        self.gaps: List[Dict[str, str]] = []

    def add(self, impact: str, code: str, message: str) -> None:
        """Record a gap. ``impact`` is DETECTION or REMEDIATION."""
        self.gaps.append({"impact": impact, "code": code, "message": message})

    def detection_gap(self, code: str, message: str) -> None:
        self.add(DETECTION, code, message)

    def remediation_gap(self, code: str, message: str) -> None:
        self.add(REMEDIATION, code, message)

    @property
    def has_detection_gap(self) -> bool:
        return any(gap["impact"] == DETECTION for gap in self.gaps)

    @property
    def has_remediation_gap(self) -> bool:
        return any(gap["impact"] == REMEDIATION for gap in self.gaps)

    @property
    def is_complete(self) -> bool:
        return not self.gaps

    def to_dict(self) -> Dict:
        """Serializable form for the JSON payload and reports."""
        return {
            "complete": self.is_complete,
            "has_detection_gap": self.has_detection_gap,
            "has_remediation_gap": self.has_remediation_gap,
            "gaps": list(self.gaps),
        }

    def messages(self) -> List[str]:
        return [gap["message"] for gap in self.gaps]


def _unchecked_signatures(results: Dict, *reason_kinds: str) -> List[str]:
    """Images without a signature verdict, with the reason, as "image (reason)"."""
    return [
        f"{check.get('image')} ({check.get('reason')})"
        for check in results.get("image_signatures") or []
        if check.get("status") == "not_checked"
        and check.get("reason_kind") in reason_kinds
    ]


def has_os_package_inventory(trivy_report: Dict) -> bool:
    """Whether Trivy could inventory the image's OS packages.

    Minimal images (distroless, ``scratch``-based, static binaries) often
    have no package database for a scanner to read, so a scan reports zero
    OS-package vulnerabilities because nothing was found, not because
    nothing is there. Trivy signals a readable inventory two ways: an
    ``os-pkgs`` result, or a detected OS family in the report metadata
    (the metadata matters because a clean image may produce no results
    at all). Neither present means OS-level vulnerabilities could not
    be assessed.
    """
    for result in trivy_report.get("Results") or []:
        if isinstance(result, dict) and result.get("Class") == "os-pkgs":
            return True
    metadata = trivy_report.get("Metadata") or {}
    os_info = metadata.get("OS") or {}
    family = str(os_info.get("Family") or "").strip().lower()
    return bool(family) and family != "none"


def coverage_notes(results: Dict, ai_ran: bool = False) -> List[str]:
    """State what this scan did not examine.

    Deliberately unconditional: these are the limits of the tool, not failures,
    and an evaluator should not have to infer them from an empty findings list.
    """
    notes = [
        "Findings are matched against advisory data; exploitability and runtime "
        "reachability are not proven.",
    ]

    scan_mode = results.get("scan_mode", "full")
    image_skipped = results.get("image_scan", {}).get("skipped", False)

    if image_skipped and scan_mode != "compose":
        notes.append(
            "No image was scanned, so operating-system and language package "
            "vulnerabilities were not checked. Pass -i <image> to include them."
        )
    if scan_mode == "image_only":
        notes.append(
            "Image-only scan: the Dockerfile was not analyzed for "
            "misconfigurations."
        )
    if any(
        f.get("VulnerabilityID") == "DOCKERFILE_EMPTY"
        for key in ("dockerfile_findings", "json_data")
        for f in (results.get(key) or [])
    ):
        notes.append(
            "Dockerfile linters (Hadolint and Trivy config) did not run "
            "because the Dockerfile contains no instructions."
        )
    if scan_mode == "compose":
        notes.append(
            "Compose scan: exploit chains are rule-based and cover compose topology "
            "only. They do not span a Dockerfile and a compose file, and do not "
            "account for firewalls or service-mesh policy."
        )
    skipped = _unchecked_signatures(results, "skipped")
    if skipped:
        notes.append(f"Image signatures not checked: {'; '.join(skipped)}.")
    if not ai_ran:
        notes.append(
            "AI analysis did not run, so there is no plain-English explanation "
            "or contextual remediation in this report."
        )

    # Skipped base images are a limit of the mapping, not a failure, so they
    # are stated here rather than recorded as a gap that would fail
    # --incomplete-policy fail on every scan of a private base image.
    eol_check = results.get("eol_check")
    if eol_check is not None:
        if not eol_check.get("enabled"):
            notes.append(
                "The end-of-life check of base images did not run (--offline or "
                "--no-eol)."
            )
        elif eol_check.get("skipped"):
            from docksec.eol import describe_skipped
            skipped = eol_check["skipped"]
            notes.append(
                f"{sum(skipped.values())} base image reference(s) could not be "
                f"checked for end of life: {describe_skipped(skipped)}."
            )

    notes.append("Secrets committed elsewhere in the build context are not scanned.")

    # Results depend on the scanner versions, and the published image pins
    # versions a local install does not. Stating them turns "CI found one more
    # finding than my laptop" from a suspected bug into a visible difference.
    # An explicit (even empty) mapping in results wins; detection is only the
    # fallback for callers that do not record versions themselves.
    versions = results.get("tool_versions")
    if versions is None:
        versions = tool_versions()
    reported = [f"{name} {version}" for name, version in sorted(versions.items()) if version]
    if reported:
        notes.append(
            f"Findings depend on scanner versions: {', '.join(reported)}. "
            f"A different version may report a different set."
        )
    return notes


def build(
    results: Dict,
    dockerfile_errors: Optional[List[str]] = None,
    epss_enabled: bool = True,
    epss_annotated: int = 0,
    epss_candidates: int = 0,
    kev_enabled: bool = True,
    kev_available: bool = True,
    kev_candidates: int = 0,
    eol_summary: Optional[Dict] = None,
) -> ScanCompleteness:
    """Derive the completeness record from a finished scan."""
    completeness = ScanCompleteness()

    for error in dockerfile_errors or []:
        completeness.detection_gap(
            "DOCKERFILE_SCANNER_FAILED",
            f"Dockerfile analysis is incomplete: {error}",
        )

    missing_dockerfiles = results.get("missing_dockerfiles") or []
    if missing_dockerfiles:
        # Not "does not exist": the path can hold a variable DockSec does not resolve.
        paths = ", ".join(f"{m['service']}: {m['path']}" for m in missing_dockerfiles)
        completeness.detection_gap(
            "COMPOSE_DOCKERFILE_NOT_FOUND",
            f"The Dockerfile of {len(missing_dockerfiles)} compose service(s) "
            f"could not be found ({paths}); their builds were not inspected.",
        )

    unscanned_builds = results.get("unscanned_builds") or []
    if unscanned_builds:
        builds = ", ".join(f"{b['service']}: {b['reason']}" for b in unscanned_builds)
        completeness.detection_gap(
            "COMPOSE_BUILD_NOT_SCANNED",
            f"The Dockerfile of {len(unscanned_builds)} compose service(s) was not "
            f"scanned because it is not a local file ({builds}).",
        )

    failed_services = results.get("failed_services") or []
    if failed_services:
        names = []
        for entry in failed_services:
            name = entry.get("service") if isinstance(entry, dict) else entry
            if name and name not in names:
                names.append(str(name))
        total = results.get("total_services")
        scope = f"{len(names)} of {total}" if isinstance(total, int) and total else str(len(names))
        completeness.detection_gap(
            "COMPOSE_SERVICE_SCAN_FAILED",
            f"{scope} compose service(s) could not be scanned "
            f"({', '.join(names)}); their images were not inspected.",
        )

    if eol_summary and eol_summary.get("enabled"):
        failed = eol_summary.get("failed_products") or []
        if failed:
            completeness.detection_gap(
                "EOL_LOOKUP_FAILED",
                f"End-of-life dates could not be retrieved for {', '.join(failed)}, "
                f"so those base images were not checked.",
            )

    included_files = results.get("included_files") or []
    if included_files:
        completeness.detection_gap(
            "COMPOSE_INCLUDE_NOT_SCANNED",
            f"{len(included_files)} included compose file(s) were not scanned "
            f"({', '.join(included_files)}); findings in their services may be "
            f"missing.",
        )

    image_scan = results.get("image_scan", {})
    if not image_scan.get("skipped") and not image_scan.get("success"):
        completeness.detection_gap(
            "IMAGE_SCAN_FAILED",
            "The image vulnerability scan failed; package vulnerabilities may "
            "be missing from these results.",
        )

    hidden: Dict[str, int] = {}
    for entry in results.get("hidden_findings") or []:
        hidden[entry["HiddenBy"]] = hidden.get(entry["HiddenBy"], 0) + 1
    if hidden:
        sources = ", ".join(f"{source}: {count}" for source, count in sorted(hidden.items()))
        completeness.detection_gap(
            "FINDINGS_HIDDEN_BY_SCANNER_SETTINGS",
            f"{sum(hidden.values())} finding(s) were removed or rated lower by the "
            f"scanners' own settings ({sources}), so the score and --fail-on do not "
            f"fully count them. Waive them in .docksec-ignore.yml to accept them.",
        )

    # Signature checks that were requested but could not run. A check that was
    # skipped on purpose (--offline, an image that was never pushed) is a
    # coverage note instead.
    unverified = _unchecked_signatures(results, "failed", "unavailable")
    if unverified:
        completeness.detection_gap(
            "IMAGE_SIGNATURE_NOT_CHECKED",
            f"{len(unverified)} image signature(s) could not be checked: "
            f"{'; '.join(unverified)}.",
        )

    if (
        not image_scan.get("skipped")
        and image_scan.get("success")
        and image_scan.get("os_package_inventory") is False
    ):
        completeness.detection_gap(
            "NO_OS_PACKAGE_INVENTORY",
            "No OS package inventory was found in this image (distroless or "
            "scratch base?). OS-level vulnerabilities could not be assessed.",
        )
    # A Compose scan has one image per service, so it names the ones affected.
    no_os_inventory = results.get("no_os_inventory") or []
    if no_os_inventory:
        images = ", ".join(f"{e['service']}: {e['image']}" for e in no_os_inventory)
        completeness.detection_gap(
            "NO_OS_PACKAGE_INVENTORY",
            f"No OS package inventory was found in the image of "
            f"{len(no_os_inventory)} compose service(s) ({images}; distroless or "
            f"scratch base?). OS-level vulnerabilities could not be assessed.",
        )
    # An unknown inventory state (None, e.g. Trivy returned empty
    # stdout, or a missing key on older/cached results) is not a gap:
    # only a confirmed absence of an inventory is reported, so an
    # otherwise clean scan is not marked incomplete on a guess.

    # Remediation gaps: findings are known but acting on them is harder.
    vulnerabilities = results.get("json_data") or []
    unfixable = sum(
        1 for v in vulnerabilities
        if is_package_finding(v) and not v.get("FixedVersion")
    )
    if unfixable:
        completeness.remediation_gap(
            "NO_FIXED_VERSION",
            f"{unfixable} finding(s) have no fixed version available upstream; "
            f"no upgrade will resolve them yet.",
        )

    unrated = results.get("unrated_count") or 0
    if unrated:
        message = (
            f"{unrated} finding(s) have no severity rating yet, so the score "
            f"and --fail-on do not count them."
        )
        listed = results.get("unrated_listed") or 0
        if listed < unrated:
            message += (
                f" DockSec lists {listed} of them, and "
                f"{results.get('unrated_unscored') or 0} have no EPSS score. "
                f"Add UNKNOWN to --severity to list them all."
            )
        completeness.remediation_gap("NO_SEVERITY_RATING", message)

    if epss_enabled and epss_candidates and not epss_annotated:
        completeness.remediation_gap(
            "EPSS_UNAVAILABLE",
            "EPSS exploitation scores could not be retrieved, so findings are "
            "ranked by severity alone.",
        )

    if kev_enabled and kev_candidates and not kev_available:
        completeness.remediation_gap(
            "KEV_UNAVAILABLE",
            "The CISA KEV catalog could not be retrieved and no cached copy "
            "was available, so known-exploited CVEs are not marked Fix Now.",
        )

    return completeness
