"""Baseline/ratchet mode: compare a scan's findings against a stored baseline
so --fail-on only gates on newly introduced findings.

The baseline file is a flat JSON list of finding fingerprints. A fingerprint
identifies a finding by VulnerabilityID + Target + PkgName, without the parts of
Target that change between builds: the image tag, the OS version and, for
compose rules, the line number. The image name stays, so an OS package finding
in one image does not hide the same finding in another. A Target of any other
form is compared as it is.
"""

import json
import re
from typing import Dict, List

# An image reference: the name is captured, the tag and digest are not. A bare
# "sha256:..." ID has no name, so it is left alone.
_IMAGE = r"((?!sha256:)(?:[^\s()/]+/)*[^\s()/:@]+)(?::[^\s()/@]+)?(?:@[^\s()]+)?"
# The OS families Trivy can report. They are listed because a file path with a
# space, "web (my app/tool)", has the same form as an image and its OS.
_OS_FAMILIES = (
    "activestate|alma|alpine|amazon|azurelinux|bottlerocket|cbl-mariner|centos|"
    "centos-stream|chainguard|coreos|debian|echo|fedora|minimos|opensuse|"
    "opensuse-leap|opensuse-tumbleweed|oracle|photon|redhat|rocky|slem|sles|"
    "ubuntu|wolfi"
)
_OS = rf"\(({_OS_FAMILIES}) (?!\().*\)"
# Trivy names the OS packages of an image "myapp:42 (alpine 3.22.8)".
_IMAGE_TARGET = re.compile(f"{_IMAGE} {_OS}")
# A compose scan puts the service in front: "web (myapp:42 (alpine 3.22.8))".
_SERVICE_IMAGE_TARGET = re.compile(rf"(\S+) \({_IMAGE} {_OS}\)")
# A compose rule ends with its line: "compose.yml:web:3".
_COMPOSE_RULE_TARGET = re.compile(r"([^:]+:.+):\d+")


def _fingerprint(vuln_id: str, target: str, pkg: str) -> str:
    if match := _SERVICE_IMAGE_TARGET.fullmatch(target):
        target = f"{match[1]} ({match[2]} ({match[3]}))"
    elif match := _IMAGE_TARGET.fullmatch(target):
        target = f"{match[1]} ({match[2]})"
    elif pkg == "docker-compose" and (match := _COMPOSE_RULE_TARGET.fullmatch(target)):
        target = match[1]
    return f"{vuln_id}|{target}|{pkg}"


def fingerprint(vuln: Dict) -> str:
    """Build a stable identity for a finding from its VulnerabilityID, Target,
    and PkgName, so the same underlying issue matches across scans."""
    return _fingerprint(
        str(vuln.get("VulnerabilityID") or "UNKNOWN"),
        str(vuln.get("Target") or ""),
        str(vuln.get("PkgName") or ""),
    )


def _upgrade(saved: str) -> str:
    """Bring a saved fingerprint to the current form. Older versions stored the
    full Target, and those baselines are committed to people's repositories."""
    vuln_id, _, rest = str(saved).partition("|")
    target, _, pkg = rest.rpartition("|")
    return _fingerprint(vuln_id, target, pkg)


def load_baseline(path: str) -> List[str]:
    """Load a baseline file's fingerprints. Returns [] if the file doesn't exist."""
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    return list(data.get("fingerprints", []))


def save_baseline(path: str, results: Dict) -> None:
    """Write the current scan's findings to the baseline file as fingerprints."""
    vulnerabilities = results.get("json_data", [])
    fingerprints = sorted({fingerprint(v) for v in vulnerabilities})
    with open(path, "w") as f:
        json.dump({"fingerprints": fingerprints}, f, indent=2)


def new_findings(results: Dict, baseline_fingerprints: List[str]) -> List[Dict]:
    """Return the findings in results that are not present in the baseline."""
    baseline_set = set(baseline_fingerprints)
    baseline_set.update(_upgrade(saved) for saved in baseline_fingerprints)
    vulnerabilities = results.get("json_data", [])
    return [v for v in vulnerabilities if fingerprint(v) not in baseline_set]
