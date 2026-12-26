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
from typing import Dict, List, Optional

# What Trivy names the OS packages of an image: "myapp:42 (alpine 3.22.8)". A bare
# "sha256:..." ID has no name to keep, so it does not match.
_IMAGE_TARGET = re.compile(
    r"(?P<name>(?!sha256:)(?:[^\s()/]+/)*[^\s()/:@]+)"
    r"(?P<tag>(?::[^\s()/@]+)?(?:@[^\s()]+)?)"
    r" \((?P<os>[^\s()]+) (?!\().*\)"
)
# A compose scan puts the service in front: "web (myapp:42 (alpine 3.22.8))".
_SERVICE_TARGET = re.compile(r"(\S+) \((.+)\)")
# A compose rule ends with its line: "compose.yml:web:3".
_COMPOSE_RULE_TARGET = re.compile(r"([^:]+:.+):\d+")
# The OS families Trivy reports. Only needed for an image without a tag, because
# "web (my tool)", a file in the service "web", has the same form.
_OS_FAMILIES = frozenset((
    "activestate", "alma", "alpine", "amazon", "azurelinux", "bottlerocket",
    "cbl-mariner", "centos", "centos-stream", "chainguard", "coreos", "debian",
    "echo", "fedora", "minimos", "opensuse", "opensuse-leap",
    "opensuse-tumbleweed", "oracle", "photon", "redhat", "rocky", "slem", "sles",
    "ubuntu", "wolfi",
))


def _stable_image(target: str) -> Optional[str]:
    """Return "myapp (alpine)" for "myapp:42 (alpine 3.22.8)", or None if target
    is not an image and its OS."""
    match = _IMAGE_TARGET.fullmatch(target)
    if match and (match["tag"] or match["os"] in _OS_FAMILIES):
        return f"{match['name']} ({match['os']})"
    return None


def _fingerprint(vuln_id: str, target: str, pkg: str) -> str:
    if image := _stable_image(target):
        target = image
    elif (match := _SERVICE_TARGET.fullmatch(target)) and (image := _stable_image(match[2])):
        target = f"{match[1]} ({image})"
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
    full Target, and those baselines are committed to people's repositories.
    An entry that is not a fingerprint is returned as it is."""
    parts = re.fullmatch(r"([^|]*)\|(.*)\|([^|]*)", str(saved))
    return _fingerprint(*parts.groups()) if parts else saved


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
