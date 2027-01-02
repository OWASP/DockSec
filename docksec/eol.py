"""End-of-life base images, from endoflife.date support dates.

A base image past its end of life stops receiving security fixes, so its CVE
count only grows. Image scanners report those CVEs one by one without naming
the cause, and upgrading package by package cannot fix it: the fix is a newer
base. This check names the cause.

Each ``FROM`` is mapped to an endoflife.date product and release cycle
(``python:3.9-slim`` is python 3.9, ``node:18-alpine3.20`` is node 18 and Alpine
3.20, ``debian:buster`` is Debian 10). A cycle past its end of life is HIGH, and
one within ``WARNING_DAYS`` of it is MEDIUM. A build stage that is not the final
one does not ship, so its findings are one level lower.

Only Docker Official Images are mapped, from Docker Hub or Amazon ECR Public. An image from another registry or
a Docker Hub namespace, a digest-only reference, an unresolved ``ARG`` or a tag
with no version cannot be mapped reliably, so it is skipped and counted rather
than guessed at.

Privacy note. Only endoflife.date product names (such as ``python``) are sent:
no image names, tags, file contents or paths. Responses are cached,
``--offline`` and ``--no-eol`` disable the lookup, and a failed lookup produces
no finding and a completeness gap instead of failing the scan.
"""

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

from docksec.enums import Severity
from docksec.findings import _finding
from docksec.provenance import DockerfileError, _instructions
from docksec.utils import get_custom_logger

logger = get_custom_logger(__name__)

RULE_ID = "DOCKSEC-EOL-BASE"

EOL_API_URL = "https://endoflife.date/api/v1/products/{product}/"
EOL_TIMEOUT_SECONDS = 15

# Support dates change rarely, so a day-old response is still current.
CACHE_TTL_SECONDS = 24 * 60 * 60

# A cycle this close to its end of life is reported, so there is time to plan
# the upgrade before fixes stop.
WARNING_DAYS = 90

# Official Docker Hub images and the endoflife.date product each one ships.
IMAGE_PRODUCTS = {
    "almalinux": "almalinux",
    "alpine": "alpine-linux",
    "amazonlinux": "amazon-linux",
    "centos": "centos",
    "debian": "debian",
    "eclipse-temurin": "eclipse-temurin",
    "fedora": "fedora",
    "golang": "go",
    "mariadb": "mariadb",
    "mongo": "mongodb",
    "mysql": "mysql",
    "nginx": "nginx",
    "node": "nodejs",
    "php": "php",
    "postgres": "postgresql",
    "python": "python",
    "rabbitmq": "rabbitmq",
    "redis": "redis",
    "rockylinux": "rocky-linux",
    "ruby": "ruby",
    "ubuntu": "ubuntu",
}

# Distribution codenames that appear in tags, such as ``python:3.12-bookworm``
# or ``eclipse-temurin:21-jammy``. The release cycle comes from the codename in
# the endoflife.date response.
CODENAME_PRODUCTS = {
    **{
        name: "debian"
        for name in (
            "squeeze",
            "wheezy",
            "jessie",
            "stretch",
            "buster",
            "bullseye",
            "bookworm",
            "trixie",
            "forky",
        )
    },
    **{
        name: "ubuntu"
        for name in (
            "lucid",
            "precise",
            "quantal",
            "raring",
            "saucy",
            "trusty",
            "utopic",
            "vivid",
            "wily",
            "xenial",
            "yakkety",
            "zesty",
            "artful",
            "bionic",
            "cosmic",
            "disco",
            "eoan",
            "focal",
            "groovy",
            "hirsute",
            "impish",
            "jammy",
            "kinetic",
            "lunar",
            "mantic",
            "noble",
            "oracular",
            "plucky",
            "questing",
            "resolute",
            "stonking",
        )
    },
}

SKIP_DIGEST_ONLY = "digest_only"
SKIP_REGISTRY = "registry"
SKIP_UNKNOWN_IMAGE = "unknown_image"
SKIP_UNRESOLVED_ARG = "unresolved_arg"
SKIP_NO_VERSION = "no_version"
SKIP_UNKNOWN_CYCLE = "unknown_cycle"

SKIP_DESCRIPTIONS = {
    SKIP_DIGEST_ONLY: "pinned by digest only",
    SKIP_REGISTRY: "not an official Docker Hub image",
    SKIP_UNKNOWN_IMAGE: "an image with no endoflife.date product",
    SKIP_UNRESOLVED_ARG: "an unresolved ARG",
    SKIP_NO_VERSION: "a tag with no version",
    SKIP_UNKNOWN_CYCLE: "a version endoflife.date does not list",
}

_VARIABLE = re.compile(r"\$(?:\{(\w+)(?::?([-+])([^}]*))?\}|(\w+))")
_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)")
_ALPINE_SUFFIX = re.compile(r"^alpine(\d+\.\d+)")


class BaseImage(NamedTuple):
    """One ``FROM`` instruction."""

    reference: str
    line: int
    final: bool


class Release(NamedTuple):
    """The product and release cycle an image runs."""

    product: str
    version: Optional[str] = None
    codename: Optional[str] = None


def _substitute(value: str, args: Dict[str, str]) -> Optional[str]:
    """Expand ``$VAR``, ``${VAR}`` and ``${VAR:-default}``, or None if one is unset."""
    unresolved = False

    def replace(match: re.Match) -> str:
        nonlocal unresolved
        name, operator, word = (
            match.group(1) or match.group(4),
            match.group(2),
            match.group(3),
        )
        value = args.get(name)
        if operator == "+":
            return word if value else ""
        if value:
            return value
        if operator == "-":
            return word
        unresolved = True
        return ""

    expanded = _VARIABLE.sub(replace, value)
    return None if unresolved else expanded


def parse_base_images(
    text: str, build_target: Optional[str] = None
) -> Tuple[List[BaseImage], int]:
    """Return the base images a Dockerfile pulls, and how many have unresolved ARGs.

    ``ARG`` defaults declared before the first ``FROM`` are substituted, also in
    the defaults of later ones. Lines in a heredoc body are not instructions. A
    ``FROM`` that names an earlier stage, or ``scratch``, pulls no image and is
    left out. The image the last stage is built on, directly or through earlier
    stages, is the final one. When that stage's image is an unresolved ARG, the
    shipped image is unknown, so every image is treated as final rather than
    downgrading one that may ship. ``build_target`` is the stage to build, as in
    ``docker build --target``, when it is not the last one. Raises DockerfileError when the file cannot be
    split into instructions.
    """
    args: Dict[str, str] = {}
    stage_names: Dict[str, int] = {}
    # One entry per FROM: the image it pulls (None when it pulls none, or when
    # an ARG is unresolved), the stage it builds on, and its line.
    stages: List[Tuple[Optional[str], Optional[int], int]] = []
    unresolved_stages = set()
    unresolved = 0

    for line, instruction in _instructions(text):
        words = instruction.split()
        if not words:  # a line with only the escape character
            continue
        keyword = words[0].upper()
        if keyword == "ARG" and not stages:
            for declaration in words[1:]:
                name, separator, default = declaration.partition("=")
                if separator:
                    args[name] = _substitute(default.strip("\"'"), args) or ""
            continue
        if keyword != "FROM":
            continue

        tokens = [token for token in words[1:] if not token.startswith("--")]
        if not tokens:
            continue
        reference = _substitute(tokens[0], args)
        if reference is None:
            unresolved += 1
            unresolved_stages.add(len(stages))
            stages.append((None, None, line))
        elif reference.lower() in stage_names:
            stages.append((None, stage_names[reference.lower()], line))
        elif reference.lower() == "scratch":
            stages.append((None, None, line))
        else:
            stages.append((reference, None, line))
        if len(tokens) >= 3 and tokens[1].lower() == "as":
            stage_names[tokens[2].lower()] = len(stages) - 1

    final = len(stages) - 1
    if build_target:
        if build_target.isdecimal() and int(build_target) < len(stages):
            final = int(build_target)
        else:
            final = stage_names.get(build_target.lower(), final)
    while final >= 0:
        builds_on = stages[final][1]
        if builds_on is None:
            break
        final = builds_on
    unknown_final = final in unresolved_stages

    images = [
        BaseImage(reference, line, final=unknown_final or index == final)
        for index, (reference, _, line) in enumerate(stages)
        if reference
    ]
    return images, unresolved


def _split_reference(
    reference: str,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return ``(official_image, tag, skip_reason)`` for an image reference."""
    name, _, digest = reference.partition("@")
    path, tag = name, None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        path, tag = name.rsplit(":", 1)

    # Docker publishes the same official images on Amazon ECR Public.
    path = path.removeprefix("public.ecr.aws/docker/library/")
    segments = path.split("/")
    if len(segments) > 1 and (
        "." in segments[0] or ":" in segments[0] or segments[0] == "localhost"
    ):
        if segments[0] not in ("docker.io", "index.docker.io", "registry-1.docker.io"):
            return None, None, SKIP_REGISTRY
        segments = segments[1:]
    if len(segments) == 2 and segments[0] == "library":
        segments = segments[1:]
    if len(segments) != 1:
        return None, None, SKIP_REGISTRY

    if tag is None and digest:
        return None, None, SKIP_DIGEST_ONLY
    return segments[0].lower(), tag, None


def releases_for(reference: str) -> Tuple[List[Release], Optional[str]]:
    """Map an image reference to the releases it runs, or a reason it cannot be mapped.

    A tag can name two releases: ``python:3.11-slim-bookworm`` runs Python 3.11
    on Debian 12, and either can be past its end of life.
    """
    image, tag, skip = _split_reference(reference)
    if skip:
        return [], skip
    product = IMAGE_PRODUCTS.get(image or "")
    if product is None:
        return [], SKIP_UNKNOWN_IMAGE

    releases: List[Release] = []
    words = (tag or "").lower().split("-")
    if product == "centos":
        # CentOS also publishes "centos7" and "centos7.9.2009".
        words[0] = words[0].removeprefix("centos")
    version = _VERSION.match(words[0])
    if version:
        releases.append(Release(product, version=version.group(1)))
    elif product in ("debian", "ubuntu") and CODENAME_PRODUCTS.get(words[0]) == product:
        releases.append(Release(product, codename=words[0]))

    # The first word counts too: "python:buster" and "redis:alpine3.18" name only
    # the distribution.
    for word, following in zip(words, words[1:] + [""]):
        if word == "alpine":
            # eclipse-temurin writes "alpine-3.20", the other images "alpine3.20".
            word += following
        alpine = _ALPINE_SUFFIX.match(word)
        if alpine and product != "alpine-linux":
            releases.append(Release("alpine-linux", version=alpine.group(1)))
        elif word in CODENAME_PRODUCTS and CODENAME_PRODUCTS[word] != product:
            releases.append(Release(CODENAME_PRODUCTS[word], codename=word))

    if not releases:
        return [], SKIP_NO_VERSION
    return releases, None


def _cache_path(cache_dir: str) -> str:
    return os.path.join(cache_dir, ".docksec_eol_cache.json")


def _load_cache(cache_dir: str) -> Dict[str, Dict]:
    try:
        with open(_cache_path(cache_dir), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):  # ValueError: not JSON, or not UTF-8
        return {}
    if not isinstance(data, dict):
        return {}
    now = time.time()
    return {
        product: entry
        for product, entry in data.items()
        if isinstance(entry, dict)
        and isinstance(entry.get("releases"), list)
        and entry["releases"]
        and isinstance(entry.get("fetched_at"), (int, float))
        and now - entry["fetched_at"] < CACHE_TTL_SECONDS
    }


def _save_cache(cache_dir: str, cache: Dict[str, Dict]) -> None:
    try:
        os.makedirs(cache_dir, exist_ok=True)
        with open(_cache_path(cache_dir), "w", encoding="utf-8") as handle:
            json.dump(cache, handle)
    except OSError as exc:
        # A cache write failure must never fail a scan.
        logger.debug(f"Could not write end-of-life cache: {exc}")


def _fetch_releases(product: str) -> Optional[List[Dict]]:
    """Fetch the release cycles of one product, or None on any failure.

    Only the product name is transmitted.
    """
    url = EOL_API_URL.format(product=urllib.parse.quote(product))
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "DockSec (https://owasp.github.io/DockSec/)"}
        )
        with urllib.request.urlopen(request, timeout=EOL_TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        logger.debug(f"End-of-life lookup for {product} failed: {exc}")
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug(f"End-of-life response for {product} was not valid JSON: {exc}")
        return None

    result = payload.get("result") if isinstance(payload, dict) else None
    releases = result.get("releases") if isinstance(result, dict) else None
    if not isinstance(releases, list):
        return None
    releases = [release for release in releases if isinstance(release, dict)]
    if not releases:
        # An empty list is a broken response, not a product with no releases.
        # Treating it as data would skip every image as unlisted and cache that
        # for a day, so it counts as a failed lookup instead.
        logger.debug(f"End-of-life response for {product} listed no releases")
        return None
    return releases


def fetch_products(
    products: List[str], cache_dir: Optional[str] = None
) -> Dict[str, List[Dict]]:
    """Look up the release cycles of each product. A failed lookup is absent from the result."""
    cache = _load_cache(cache_dir) if cache_dir else {}
    result = {
        product: cache[product]["releases"] for product in products if product in cache
    }

    fetched = {}
    for product in sorted(set(products) - set(result)):
        releases = _fetch_releases(product)
        if releases is not None:
            fetched[product] = releases

    if fetched and cache_dir:
        now = time.time()
        for product, releases in fetched.items():
            cache[product] = {"releases": releases, "fetched_at": now}
        _save_cache(cache_dir, cache)

    result.update(fetched)
    return result


def _version_key(name: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", name))


def _parse_date(value) -> Optional[date]:
    try:
        return date.fromisoformat(str(value)) if value else None
    except ValueError:
        return None


def _match_cycle(release: Release, cycles: List[Dict]) -> Optional[Dict]:
    """Find the cycle a version or codename belongs to: ``3.9.18`` is in ``3.9``, ``3`` is the newest ``3.x``."""
    if release.codename:
        for cycle in cycles:
            codename = str(cycle.get("codename") or "").lower().split(" ")[0]
            if codename == release.codename:
                return cycle
        return None

    by_name = {str(cycle.get("name")): cycle for cycle in cycles}
    parts = (release.version or "").split(".")
    for length in range(len(parts), 0, -1):
        match = by_name.get(".".join(parts[:length]))
        if match:
            return match

    # A tag less specific than the cycles, such as ``python:3`` when cycles are
    # ``3.x``, floats to the newest cycle under it, so that is the one it runs.
    prefix = f"{release.version}."
    under = [cycle for cycle in cycles if str(cycle.get("name")).startswith(prefix)]
    if under:
        return max(under, key=lambda cycle: _version_key(str(cycle.get("name"))))
    return None


def _supported(cycle: Dict, today: date) -> bool:
    """Whether a cycle is outside the warning window. An unset end of life counts as supported."""
    eol = _parse_date(cycle.get("eolFrom"))
    if eol is None:
        return not cycle.get("isEol")
    return eol > today + timedelta(days=WARNING_DAYS)


def _nearest_supported(cycle: Dict, cycles: List[Dict], today: date) -> Optional[str]:
    """The oldest supported cycle newer than ``cycle``: the smallest upgrade that helps."""
    current = _version_key(str(cycle.get("name")))
    newer = [
        candidate
        for candidate in cycles
        if _version_key(str(candidate.get("name"))) > current
        and _supported(candidate, today)
    ]
    if not newer:
        return None
    return str(min(newer, key=lambda c: _version_key(str(c.get("name")))).get("name"))


def _lower(severity: str) -> str:
    return (
        Severity.MEDIUM.value if severity == Severity.HIGH.value else Severity.LOW.value
    )


def _label(release: Release, cycle: Dict) -> str:
    name = str(cycle.get("label") or cycle.get("name"))
    codename = cycle.get("codename")
    return f"{release.product} {name}" + (f" ({codename})" if codename else "")


def evaluate(
    image: BaseImage,
    release: Release,
    cycles: List[Dict],
    target: str,
    today: date,
) -> Tuple[Optional[Dict], bool]:
    """Return ``(finding or None, matched)`` for one release of a base image."""
    cycle = _match_cycle(release, cycles)
    if cycle is None:
        return None, False

    eol = _parse_date(cycle.get("eolFrom"))
    if eol is None:
        if not cycle.get("isEol"):
            return None, True
    elif eol > today + timedelta(days=WARNING_DAYS):
        return None, True

    label = _label(release, cycle)
    if eol is None:
        severity = Severity.HIGH.value
        when = "is end of life"
        title = f"Base image {image.reference} is end of life ({label})"
    elif eol <= today:
        severity = Severity.HIGH.value
        when = f"reached end of life on {eol.isoformat()}"
        title = f"Base image {image.reference} is end of life ({label})"
    else:
        severity = Severity.MEDIUM.value
        days = (eol - today).days
        when = f"reaches end of life on {eol.isoformat()}, in {days} day(s)"
        title = f"Base image {image.reference} is close to end of life ({label})"

    description = (
        f"{label} {when}. After that date it gets no security fixes, so the "
        f"vulnerabilities found in it keep growing and package upgrades cannot "
        f"resolve them."
    )
    if not image.final:
        severity = _lower(severity)
        description += " This is a build stage, so it does not ship in the final image."

    upgrade = _nearest_supported(cycle, cycles, today)
    if upgrade:
        remediation = (
            f"Move {image.reference} to a supported {release.product} release, "
            f"{upgrade} or newer."
        )
    else:
        remediation = (
            f"Move {image.reference} to a supported {release.product} release."
        )
    if eol:
        remediation += f" End of life: {eol.isoformat()}."

    finding = _finding(
        RULE_ID,
        severity,
        title,
        description,
        target,
        line=image.line,
        remediation=remediation,
        url=f"https://endoflife.date/{release.product}",
        source="endoflife.date",
    )
    return finding, True


def scan(
    dockerfile_path: str,
    cache_dir: Optional[str] = None,
    enabled: bool = True,
    today: Optional[date] = None,
    target: Optional[str] = None,
    build_target: Optional[str] = None,
    fetch: Optional[Callable[..., Dict[str, List[Dict]]]] = None,
) -> Tuple[List[Dict], Dict]:
    """Check a Dockerfile's base images against endoflife.date.

    Returns ``(findings, summary)``. The summary counts the images that were
    checked, the ones skipped and why, and the products whose lookup failed,
    for the completeness record. ``target`` names the file in the findings, its
    base name by default, and ``fetch`` replaces ``fetch_products``.
    """
    summary: Dict = {
        "enabled": enabled,
        "checked": 0,
        "skipped": {},
        "failed_products": [],
    }
    if not enabled:
        return [], summary

    try:
        with open(dockerfile_path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        logger.debug(
            f"Could not read {dockerfile_path} for the end-of-life check: {exc}"
        )
        return [], summary

    images, unresolved = parse_base_images(text, build_target)
    skipped: Dict[str, int] = {}
    if unresolved:
        skipped[SKIP_UNRESOLVED_ARG] = unresolved

    pending: List[Tuple[BaseImage, Release]] = []
    for image in images:
        releases, reason = releases_for(image.reference)
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
        pending.extend((image, release) for release in releases)

    products = sorted({release.product for _, release in pending})
    data = (fetch or fetch_products)(products, cache_dir=cache_dir) if products else {}
    summary["failed_products"] = [
        product for product in products if product not in data
    ]

    target = target or os.path.basename(dockerfile_path)
    today = today or date.today()
    findings: List[Dict] = []
    failed = summary["failed_products"]
    for image, release in pending:
        if release.product not in data:
            continue
        try:
            finding, matched = evaluate(
                image, release, data[release.product], target, today
            )
        except Exception as exc:
            # The cycle data comes from the network or a cache file. A payload
            # this code does not expect must not abort the scan: the product
            # is reported as a failed lookup, a detection gap, instead.
            logger.debug(
                f"End-of-life data for {release.product} could not be evaluated: {exc}"
            )
            if release.product not in failed:
                failed.append(release.product)
            continue
        if not matched:
            skipped[SKIP_UNKNOWN_CYCLE] = skipped.get(SKIP_UNKNOWN_CYCLE, 0) + 1
            continue
        summary["checked"] += 1
        if finding:
            findings.append(finding)

    summary["skipped"] = skipped
    return findings, summary


def scan_services(
    services: List[Dict],
    cache_dir: Optional[str] = None,
    enabled: bool = True,
    today: Optional[date] = None,
) -> Tuple[List[Dict], Dict]:
    """Check the Dockerfile of each Compose service, like ``scan`` for one file.

    Each entry has the ``service``, the ``path`` of its Dockerfile and the
    ``target`` stage of its build, if any. A product is looked up once, also when
    the lookup fails, so a stack does not wait for the same timeout per service.
    """
    known: Dict[str, Optional[List[Dict]]] = {}

    def fetch(products: List[str], cache_dir: Optional[str]) -> Dict[str, List[Dict]]:
        missing = [product for product in products if product not in known]
        if missing:
            found = fetch_products(missing, cache_dir=cache_dir)
            known.update({product: found.get(product) for product in missing})
        return {p: known[p] for p in products if known[p] is not None}

    findings: List[Dict] = []
    summary: Dict = {
        "enabled": enabled,
        "checked": 0,
        "skipped": {},
        "failed_products": [],
    }
    for entry in services:
        service, path = entry["service"], entry["path"]
        try:
            found, result = scan(
                path,
                cache_dir=cache_dir,
                enabled=enabled,
                today=today,
                target=f"{service} ({path})",
                build_target=entry.get("target"),
                fetch=fetch,
            )
        except DockerfileError as exc:
            # One unreadable Dockerfile must not hide the other services.
            logger.debug(f"Could not read the base images of {path}: {exc}")
            summary["failed_products"].append(f"the base images of {service}")
            continue
        findings.extend(found)
        summary["checked"] += result["checked"]
        for reason, count in result["skipped"].items():
            summary["skipped"][reason] = summary["skipped"].get(reason, 0) + count
        for product in result["failed_products"]:
            if product not in summary["failed_products"]:
                summary["failed_products"].append(product)
    return findings, summary


def describe_skipped(skipped: Dict[str, int]) -> str:
    """Render skip counts for a completeness note, such as "2 not an official Docker Hub image"."""
    return ", ".join(
        f"{count} {SKIP_DESCRIPTIONS.get(reason, reason)}"
        for reason, count in sorted(skipped.items())
        if count
    )
