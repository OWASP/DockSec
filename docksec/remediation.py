"""Copy-and-run fix commands, and an honest completion claim.

DockSec's output used to end at a severity table and a score. The user still had
to work out what to actually do. This module turns findings into instructions
that can be pasted or applied directly, and then states plainly how many
findings those instructions resolve - so the user knows when they are done, and
what is left over.

A fix is only emitted when it is concrete and derived from scan data. Where a
finding has no mechanical fix (no upstream version, a judgement call about
architecture), it is counted as unresolved rather than papered over with generic
advice.
"""

import re
from typing import Dict, List, Optional, Tuple

from docksec.enums import Severity
from docksec.epss import priority_rank
from docksec.provenance import DockerfileError, find_base_images

# Dockerfile rules with a deterministic edit. Maps a rule ID to a short
# instruction and, where the change is mechanical enough to apply
# automatically, an edit kind that `--fix` can act on later.
#
# Keyed by both Trivy (DS***) and Hadolint (DL****) IDs because either scanner
# may be the one that reports a given issue.
DOCKERFILE_FIXES = {
    "DS002": ("Add a non-root USER before CMD/ENTRYPOINT", "add_user"),
    "DL3002": ("Add a non-root USER before CMD/ENTRYPOINT", "add_user"),
    "DS026": ("Add a HEALTHCHECK that tests whether the application is ready", "add_healthcheck"),
    "DS001": ("Pin the base image to an explicit version instead of :latest", "pin_base_image"),
    "DL3007": ("Pin the base image to an explicit version instead of :latest", "pin_base_image"),
    "DS017": ("Combine 'apt-get update' with 'apt-get install' in one RUN layer", None),
    "DS029": ("Add --no-install-recommends to apt-get install", "apt_no_recommends"),
    "DL3015": ("Add --no-install-recommends to apt-get install", "apt_no_recommends"),
    "DL3008": ("Pin apt package versions (pkg=version)", None),
    "DL3009": ("Delete /var/lib/apt/lists after installing packages", None),
    "DL3013": ("Pin pip package versions (pkg==version)", None),
    "DL3016": ("Pin npm package versions (pkg@version)", None),
    "DL3003": ("Use WORKDIR instead of 'RUN cd'", None),
    "DL3020": ("Use COPY instead of ADD for local files", "add_to_copy"),
    "DS031": ("Move the secret out of ENV; inject it at runtime or use a build secret", None),
    "DL4006": ("Set SHELL with pipefail before using a pipe in RUN", None),
    "DL3059": ("Combine consecutive RUN instructions into one layer", None),
    "dockerfile-ai-pickle-model": (
        "Convert pickle-based model weights to safetensors where supported",
        None,
    ),
    "dockerfile-ai-unverified-model-download": (
        "Pin the model download to a commit SHA or verify its SHA-256 checksum",
        None,
    ),
    "dockerfile-ai-baked-credential": (
        "Remove the literal AI credential from ENV/ARG; use BuildKit secrets or runtime env",
        None,
    ),
}

# Compose rules and the edit that resolves them.
COMPOSE_FIXES = {
    "compose-docker-socket-mount": "Remove the /var/run/docker.sock mount, or front it with a scoped socket proxy",
    "compose-privileged": "Remove 'privileged: true' and grant only the specific cap_add capabilities needed",
    "compose-host-network": "Remove 'network_mode: host' and publish only the ports required",
    "compose-host-namespace": "Remove 'pid: host' / 'ipc: host'",
    "compose-sensitive-host-mount": "Scope the bind mount to a specific subpath, read-only where possible",
    "compose-dangerous-capabilities": "Drop the added capability and grant least privilege",
    "compose-plaintext-secret-env": "Move the value to a Docker secret and reference it with a _FILE variable, or use a build secret for build args",
    "compose-disabled-security-opt": "Remove the 'unconfined' security_opt entry",
    "compose-port-bound-all-interfaces": "Bind the port to 127.0.0.1, or use 'expose' for internal-only traffic",
    "compose-no-non-root-user": "Set a non-root 'user:' on the service",
    "compose-latest-or-untagged-image": "Pin the image to an explicit version or digest",
    "compose-writable-root-fs": "Set 'read_only: true' and add tmpfs mounts where writes are needed",
    "compose-no-new-privileges": "Add 'no-new-privileges:true' to security_opt",
    "compose-no-resource-limits": "Set deploy.resources.limits for cpu and memory",
    "compose-missing-healthcheck": "Add a healthcheck to the service",
    "compose-env-file-secret-risk": "Keep the env_file out of version control and use a secret manager",
    "compose-no-network-segmentation": "Define separate networks and connect only services that must talk",
}


class FixPlan:
    """The set of actions that resolve a scan's findings."""

    def __init__(self):
        self.package_upgrades: List[Dict] = []
        self.dockerfile_edits: List[Dict] = []
        self.compose_edits: List[Dict] = []
        self.unresolved: List[Dict] = []

    @property
    def resolved_count(self) -> int:
        return sum(
            item["finding_count"]
            for item in self.package_upgrades + self.dockerfile_edits + self.compose_edits
        )

    @property
    def total_count(self) -> int:
        return self.resolved_count + len(self.unresolved)

    @property
    def is_empty(self) -> bool:
        return not (self.package_upgrades or self.dockerfile_edits or self.compose_edits)

    def completion_claim(self) -> str:
        """State what applying the plan achieves, including what it does not.

        The unresolved count is the honest half: a plan that claims to fix
        everything while leaving findings behind is worse than no claim.
        """
        if self.total_count == 0:
            return ""
        resolved = self.resolved_count
        if resolved == 0:
            return (
                f"No mechanical fix is available for the {self.total_count} "
                f"finding(s) above; each needs a judgement call."
            )
        if not self.unresolved:
            return (
                f"Applying all of the above resolves all {resolved} "
                f"finding(s)."
            )
        remaining = len(self.unresolved)
        verb = "has" if remaining == 1 else "have"
        return (
            f"Applying all of the above resolves {resolved} of "
            f"{self.total_count} finding(s); {remaining} {verb} no "
            f"mechanical fix yet."
        )


# Trivy ends an OS package target with the family and release it detected:
# "myapp:42 (alpine 3.22.8)". A compose scan puts the whole target in brackets
# after the service: "web (myapp:42 (alpine 3.22.8))", "web (Node.js)".
_LAST_BRACKETS = re.compile(r"\(([^\s()]+)( [^()]*)?\)+$")
_OS_PACKAGE_MANAGERS = {
    "debian": "apt", "ubuntu": "apt",
    "alpine": "apk",
    "redhat": "yum", "centos": "yum", "rocky": "yum", "alma": "yum", "amazon": "yum",
}

# How Trivy names the other targets: the ecosystem for the installed packages of
# Node.js and Python, or the lock file. Compared as a whole, because a compiled
# program is named by its own path: "bin/node_exporter" holds Go packages.
_PACKAGE_MANAGERS_BY_NAME = {
    "node.js": "npm", "package-lock.json": "npm", "yarn.lock": "npm",
    "python": "pip", "pipfile.lock": "pip", "requirements.txt": "pip",
    "go.mod": "go",
}


def _package_manager_hint(finding: Dict) -> Optional[str]:
    """Work out the package manager from a Trivy target string.

    For OS packages only the detected family counts, not the image name: an
    image called "payment-adapter" is not a reason to suggest apt. Any other
    target is a file or an ecosystem name, so its last path part decides.
    """
    target = str(finding.get("Target") or "").strip().lower()
    if match := _LAST_BRACKETS.search(target):
        inner, release = match.groups()
        if release or inner in _OS_PACKAGE_MANAGERS:
            return _OS_PACKAGE_MANAGERS.get(inner)
        target = inner
    return _PACKAGE_MANAGERS_BY_NAME.get(target.rsplit("/", 1)[-1])


# "a", "b" and "m" only count in front of a number: 2.0.0b1 and 11.0.0-M17 are
# pre-releases, OpenSSL 1.1.1b is not.
_PRE_RELEASE = re.compile(
    r"(alpha|beta|canary|cr|dev|milestone|pre|preview|rc|snapshot|[abm](?=[0-9]))"
    r"(?![A-Za-z])",
    re.IGNORECASE,
)


def _parse_version_key(version: str):
    """Sort key for version strings: every run of digits compared numerically.

    Digits are split from letters, so deb12u10 ranks above deb12u9 and r10 above
    r9. A number ranks above letters in the same position, as in RPM. A
    pre-release ranks below the end of the version: 5.0.0-beta.3 below 5.0.0.

    Good enough to pick the highest of a set of candidate fix versions, without
    taking on a full PEP 440 / semver dependency for a display concern.
    """
    key = []
    for token in re.finditer(r"[0-9]+|[A-Za-z]+", version):
        part = token.group()
        if part.isdigit():
            key.append((1, int(part), ""))
        else:
            key.append((-1 if _PRE_RELEASE.match(version, token.start()) else 0, 0, part))
    return key + [(0, -1, "")]


def _is_stable(version: str) -> bool:
    return all(rank >= 0 for rank, _, _ in _parse_version_key(version))


def _best_fixed_version(raw: str) -> str:
    """Pick a single version from Trivy's FixedVersion field.

    Trivy reports every fixed version across an advisory's affected ranges, so
    for npm packages this arrives as "10.2.1, 9.0.6, 8.0.5, ...". Pasting the
    whole list produces a command that cannot run; the highest stable version is
    the one a user upgrading today wants.
    """
    candidates = [part.strip() for part in str(raw).split(",") if part.strip()]
    if len(candidates) <= 1:
        return candidates[0] if candidates else str(raw).strip()
    return max(candidates, key=lambda v: (_is_stable(v), _parse_version_key(v)))


def _upgrade_command(package: str, version: str, manager: Optional[str]) -> str:
    """Render a concrete upgrade command for the detected ecosystem."""
    if manager == "apt":
        return f"apt-get install --only-upgrade -y {package}={version}"
    if manager == "apk":
        return f"apk add --no-cache {package}={version}"
    if manager == "yum":
        return f"yum update -y {package}-{version}"
    if manager == "npm":
        return f"npm install {package}@{version}"
    if manager == "pip":
        return f"pip install --upgrade {package}=={version}"
    if manager == "go":
        return f"go get {package}@v{version.lstrip('v')}"
    # Unknown ecosystem: still say exactly what needs to change.
    return f"upgrade {package} to {version}"


def build_plan(findings: List[Dict], dockerfile_path: Optional[str] = None) -> FixPlan:
    """Turn findings into an ordered, deduplicated fix plan."""
    plan = FixPlan()

    # Package upgrades, grouped by package rather than by package+version.
    # Different CVEs against the same package report different fix versions, so
    # grouping by version produced eight separate `npm install tar@...` lines
    # for one package. One command per package, at the highest version any
    # finding requires, resolves them together.
    #
    # In a compose run each finding also names its image. Two images can carry
    # the same package on different releases, and a version one release fixes
    # may not exist on the other, so each image keeps its own command (#388).
    # A single-image scan names no image.
    #
    # The package manager is part of the key too: Debian and npm both have a
    # package called tar, and neither can install the other's version.
    by_package: Dict[tuple, Dict] = {}
    for finding in findings:
        fixed_raw = finding.get("FixedVersion")
        package = finding.get("PkgName")
        if not fixed_raw or not package or package == "dockerfile":
            continue
        fixed = _best_fixed_version(fixed_raw)
        image = finding.get("Image") or None
        manager = _package_manager_hint(finding)
        entry = by_package.setdefault((package, image, manager), {
            "package": package,
            "image": image,
            "installed": finding.get("InstalledVersion") or "current",
            "fixed": fixed,
            "manager": manager,
            "severity": finding.get("Severity"),
            "priority": finding.get("Priority"),
            "finding_count": 0,
            "ids": [],
            "kev": False,
            "kev_due_date": None,
        })
        entry["finding_count"] += 1
        if finding.get("KEV"):
            entry["kev"] = True
            due_date = finding.get("KEVDueDate")
            # The earliest CISA due date is the binding one for the package.
            if due_date and (
                not entry["kev_due_date"] or due_date < entry["kev_due_date"]
            ):
                entry["kev_due_date"] = due_date
        vuln_id = finding.get("VulnerabilityID")
        finding_priority = finding.get("Priority")
        more_urgent = priority_rank(finding_priority) > priority_rank(entry["priority"])
        if vuln_id and vuln_id not in entry["ids"]:
            if len(entry["ids"]) < 3:
                entry["ids"].append(vuln_id)
            elif more_urgent:
                # The displayed IDs are capped, so make sure the one driving
                # this entry's priority is not the one left out.
                entry["ids"][-1] = vuln_id
        # One upgrade covers every finding against the package, so the entry
        # carries the most urgent tier any of them reached.
        if more_urgent:
            entry["priority"] = finding_priority
        if Severity.rank(finding.get("Severity")) > Severity.rank(entry["severity"]):
            entry["severity"] = finding.get("Severity")
        # Upgrading once must satisfy every finding against this package.
        entry["fixed"] = max(entry["fixed"], fixed, key=_parse_version_key)

    for entry in by_package.values():
        entry["command"] = _upgrade_command(
            entry["package"], entry["fixed"], entry["manager"]
        )
        plan.package_upgrades.append(entry)
    # EPSS priority leads the ordering: the whole point of computing a tier is
    # that a HIGH with real exploitation beats a CRITICAL nobody is exploiting.
    # Severity breaks ties within a tier, and the package name keeps the output
    # stable between runs.
    plan.package_upgrades.sort(
        key=lambda e: (
            -priority_rank(e.get("priority")),
            -Severity.rank(e["severity"]),
            e["package"],
            e["image"] or "",
            e["manager"] or "",
        )
    )

    # Dockerfile and compose edits. A Compose run keys Dockerfile edits by
    # rule, file and service so two Dockerfiles that hit the same rule on the
    # same line stay distinct (#763). A single Dockerfile is still one edit
    # per rule, naming every line (#391). Compose-file rules stay one edit
    # per rule, naming every service (#391).
    by_rule: Dict[tuple, Dict] = {}
    for finding in findings:
        rule_id = str(finding.get("VulnerabilityID") or "")
        if rule_id in DOCKERFILE_FIXES:
            place, places = finding.get("Line"), "lines"
            file, service = _dockerfile_edit_location(finding, dockerfile_path)
            key: Tuple[str, ...] = (rule_id, file or "", service or "")
        elif rule_id in COMPOSE_FIXES:
            place, places = _service_from_target(finding.get("Target")), "services"
            key = (rule_id,)
        else:
            continue

        edit = by_rule.get(key)
        if edit is None:
            edit = by_rule[key] = {
                "rule": rule_id,
                "severity": finding.get("Severity"),
                "finding_count": 0,
                places: [],
            }
            if places == "lines":
                edit["instruction"], edit["edit_kind"] = DOCKERFILE_FIXES[rule_id]
                edit["file"] = file
                if service:
                    edit["service"] = service
                plan.dockerfile_edits.append(edit)
            else:
                edit["instruction"] = COMPOSE_FIXES[rule_id]
                plan.compose_edits.append(edit)
        edit["finding_count"] += 1
        if place and place not in edit[places]:
            edit[places].append(place)

    for edit in plan.dockerfile_edits:
        edit["lines"].sort()
    plan.dockerfile_edits.sort(
        key=lambda e: (
            -Severity.rank(e["severity"]),
            e["lines"][0] if e["lines"] else 0,
            e.get("service") or "",
            e.get("file") or "",
        )
    )
    plan.compose_edits.sort(key=lambda e: -Severity.rank(e["severity"]))

    # Anything with no mechanical fix. Package findings without a fixed version
    # and rules with no known edit both land here.
    for finding in findings:
        rule_id = str(finding.get("VulnerabilityID") or "")
        package = finding.get("PkgName")
        if rule_id in DOCKERFILE_FIXES or rule_id in COMPOSE_FIXES:
            continue
        if finding.get("FixedVersion") and package and package != "dockerfile":
            continue
        plan.unresolved.append({
            "id": rule_id,
            "severity": finding.get("Severity"),
            "title": finding.get("Title"),
        })

    return plan


def _service_from_target(target) -> Optional[str]:
    """Extract the service name from a compose finding's target.

    Compose findings encode location as ``file:service:line``. Splitting from
    the right preserves colons in Windows drive letters or directory names.
    """
    if not target:
        return None
    parts = str(target).rsplit(":", 2)
    return parts[1] if len(parts) == 3 else None


def _compose_dockerfile_origin(target) -> Tuple[Optional[str], Optional[str]]:
    """Split a compose-tagged Dockerfile target ``service (path)``.

    Compose wraps each service's Dockerfile findings as
    ``{service} ({original Target})``. A service name has no whitespace
    and is not a path. Returns ``(service, path)`` or ``(None, None)``.
    """
    if not target:
        return None, None
    service, sep, rest = str(target).partition(" (")
    if not service or not sep or not rest.endswith(")"):
        return None, None
    if any(ch.isspace() for ch in service) or "/" in service or "\\" in service:
        return None, None
    inner = rest[:-1].strip()
    if not inner:
        return None, None
    return service, inner


def _looks_like_compose_file(path) -> bool:
    """True when *path* is a Compose file, not a service Dockerfile."""
    name = str(path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.endswith((".yml", ".yaml")) and "compose" in name


def _dockerfile_edit_location(
    finding: Dict, dockerfile_path: Optional[str]
) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(file, service)`` for a Dockerfile finding in the fix plan.

    A Compose scan stores the Compose file on ``results['dockerfile_path']``,
    so that path must not become the edit's file. The finding's Target names
    the service Dockerfile after ``{service} ({path})``.
    """
    service, inner = _compose_dockerfile_origin(finding.get("Target"))
    if inner:
        return inner, service
    if dockerfile_path and not _looks_like_compose_file(dockerfile_path):
        return dockerfile_path, None
    target = finding.get("Target")
    if target and not _looks_like_compose_file(target):
        return str(target), None
    return dockerfile_path or target, None


def suggest_base_image_pin(dockerfile_path: str) -> Optional[str]:
    """Read the Dockerfile and suggest a concrete FROM replacement.

    Checks the first external base image (matching the previous single-FROM
    behavior; ``find_base_images`` already excludes ``scratch`` and references
    to earlier stages). Digest-pinned images and images with explicit
    non-``latest`` tags are skipped.
    """
    try:
        with open(dockerfile_path, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read()
        images = find_base_images(content)
    except (OSError, DockerfileError):
        return None

    if not images:
        return None
    _, _, image = images[0]
    if not image or "@" in image:
        return None
    prefix, sep, name = image.rpartition("/")
    repo, _, tag = name.partition(":")
    if tag and tag.lower() != "latest":
        return None
    base = f"{prefix}{sep}{repo}"
    return (
        f"FROM {base}:<explicit-version>   "
        f"# replace '{image}' with a pinned tag or digest"
    )
