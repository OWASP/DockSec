"""Signature and build provenance checks for base images, using cosign.

A base image is the largest dependency most images have, and a moved tag or a
compromised registry account replaces it silently. This module checks who signed
each ``FROM`` image (and the ``-i`` image) against the identities a trust policy
expects.

The check is opt-in. Most public images, including the Docker Official Images,
carry no cosign signature, so running it by default would report nearly every
Dockerfile.

Two rules keep the result honest:

- "Unsigned" and "wrong signer" are only reported when cosign says so. A
  registry error, a timeout, or output this module does not recognise is "not
  checked", never a finding and never a pass.
- cosign's exit code is not enough to tell those apart. For an unexpected
  signer it exits 12 or 1 depending on the signature format and the cosign
  version, and 1 is also what a registry error returns. A mismatch is therefore
  confirmed by a second run that accepts any signer: it only succeeds when the
  image really carries a valid signature.
"""

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Optional, Sequence, Set, Tuple

from docksec.enums import Severity
from docksec.project_config import TrustPolicyEntry
from docksec.utils import get_custom_logger

logger = get_custom_logger(__name__)

RULE_UNSIGNED = "image-unsigned"
RULE_WRONG_SIGNER = "image-unexpected-signer"
RULE_DOCS_URL = "https://github.com/OWASP/DockSec/blob/main/docs/rules/{}.md"

COSIGN_INSTALL_URL = "https://docs.sigstore.dev/cosign/system_config/installation/"
COSIGN_TIMEOUT = 60

# Status of one image, as shown to the user and written to the JSON output.
VERIFIED = "verified"  # signed by an identity the policy expects
UNEXPECTED = "unexpected_signer"  # signed, by an identity outside the policy
SIGNED = "signed"  # signed, but no policy entry covers this image
UNSIGNED = "unsigned"  # neither a signature nor provenance
NOT_CHECKED = "not_checked"

# Why an image was not checked:
# - SKIPPED: nothing to check, or the user asked for no network. A coverage note.
# - UNAVAILABLE: DockSec cannot do this check here, because cosign is missing or
#   the scan is of a compose file. A detection gap.
# - FAILED: the check ran into an error. A detection gap that also makes the scan
#   exit 3, because a requested check without an answer is an incomplete scan.
SKIPPED = "skipped"
UNAVAILABLE = "unavailable"
FAILED = "failed"

KEY_PAIR = "a key pair instead of an identity"
KEY_PAIR_REASON = "it is signed with a key pair, which DockSec does not verify"

# Identities the publishers document themselves:
#   https://github.com/GoogleContainerTools/distroless#how-do-i-verify-distroless-images
#   https://edu.chainguard.dev/chainguard/chainguard-images/verifying-chainguard-images-and-metadata-signatures-with-cosign/
# Only the public Chainguard registry is listed. Images under an organization's
# own path are signed by identities specific to that organization.
DEFAULT_TRUST_POLICY = (
    TrustPolicyEntry(
        image="gcr.io/distroless/*",
        issuer="https://accounts.google.com",
        subject="keyless@distroless.iam.gserviceaccount.com",
    ),
    TrustPolicyEntry(
        image="cgr.dev/chainguard/*",
        issuer="https://token.actions.githubusercontent.com",
        subject=(
            "https://github.com/chainguard-images/images/"
            ".github/workflows/release.yaml@refs/heads/main"
        ),
    ),
)

# cosign's wording, checked against 2.6.2 and 3.1.7.
_NO_SIGNATURE = re.compile(
    r"no signatures found|no matching signatures exist", re.IGNORECASE
)
_NO_ATTESTATION = re.compile(
    r"no matching attestations:\s*$|none of the attestations matched the predicate type"
    r"|no valid bundles exist in registry",
    re.IGNORECASE | re.MULTILINE,
)
_WRONG_IDENTITY = re.compile(
    r"none of the expected identities matched|no matching CertificateIdentity found",
    re.IGNORECASE,
)
_FOUND_IDENTITY = re.compile(r'got subjects \[([^\]]+)\]|got "([^"]+)"')
_NOT_KEYLESS = re.compile(
    r"unsupported public key type|nil certificate provided", re.IGNORECASE
)

# The reference ends up on cosign's command line and may come from an untrusted
# Dockerfile, so it must not be able to pass for a flag.
_VALID_REFERENCE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9/:._\-@]{0,511}")


@dataclass
class ImageCheck:
    """The outcome for one image."""

    image: str
    line: Optional[int] = None
    # What cosign was asked about, when that is more exact than ``image``.
    reference: Optional[str] = None
    status: str = NOT_CHECKED
    signature: str = NOT_CHECKED
    provenance: str = NOT_CHECKED
    signer: Optional[str] = None
    expected: List[str] = field(default_factory=list)
    reason: str = ""
    reason_kind: str = ""

    def to_dict(self) -> Dict:
        return {
            "image": self.image,
            "line": self.line,
            "reference": self.reference or self.image,
            "status": self.status,
            "signature": self.signature,
            "provenance": self.provenance,
            "signer": self.signer,
            "expected_signers": list(self.expected),
            "reason": self.reason,
            "reason_kind": self.reason_kind,
        }


# ---------------------------------------------------------------------------
# Finding the base images
# ---------------------------------------------------------------------------

_HEREDOC = re.compile(r"\d*<<(-?)([\"']?)([^\s<\"']+)\2")
_HEREDOC_INSTRUCTIONS = ("RUN", "COPY", "ADD")
_VARIABLE = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::([-+])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))"
)
_ESCAPE_DIRECTIVE = re.compile(r"^#\s*escape\s*=\s*([\\`])\s*$", re.IGNORECASE)
_PARSER_DIRECTIVE = re.compile(r"^#\s*[a-zA-Z]+\s*=")


class DockerfileError(ValueError):
    """The Dockerfile cannot be split into instructions reliably."""


def _words(text: str) -> List[str]:
    """Split on whitespace outside quotes, keeping the quotes."""
    words = []
    current, quote = "", ""
    escaped = False
    for char in text:
        if not quote and not escaped and char.isspace():
            if current:
                words.append(current)
            current = ""
            continue
        current += char
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
    return words + [current] if current else words


def _heredocs(instruction: str) -> List[Tuple[bool, str]]:
    """The heredocs an instruction opens, as ``(strip_tabs, terminator)``.

    Follows BuildKit: only RUN, COPY and ADD take heredocs (also behind ONBUILD),
    and the marker is a word of its own. ``"<<EOF"`` in quotes or ``1 << 2`` is
    not a heredoc, and treating it as one would hide the rest of the file.
    """
    words = _words(instruction)
    if words and words[0].upper() == "ONBUILD":
        words = words[1:]
    if not words or words[0].upper() not in _HEREDOC_INSTRUCTIONS:
        return []
    matches = (_HEREDOC.fullmatch(word) for word in words[1:])
    return [(bool(match.group(1)), match.group(3)) for match in matches if match]


def _instructions(content: str) -> List[Tuple[int, str]]:
    """Split a Dockerfile into ``(line, instruction)`` pairs.

    Joins continuation lines and skips comments and heredoc bodies. The last
    one matters here: a SQL heredoc has lines that start with ``FROM``. Raises
    DockerfileError rather than guess where an unclosed heredoc ends.
    """
    lines = content.lstrip("\ufeff").splitlines()

    escape = "\\"
    for line in lines:
        directive = _ESCAPE_DIRECTIVE.match(line.strip())
        if directive:
            escape = directive.group(1)
        if not _PARSER_DIRECTIVE.match(line.strip()):
            break

    result = []
    index = 0
    while index < len(lines):
        start = index
        parts: List[str] = []
        while index < len(lines):
            text = lines[index].strip()
            index += 1
            # Comments and blank lines do not end a continued instruction.
            if not text or text.startswith("#"):
                if parts:
                    continue
                break
            if text.endswith(escape):
                parts.append(text[:-1].strip())
                continue
            parts.append(text)
            break
        if not parts:
            continue
        instruction = " ".join(part for part in parts if part)
        result.append((start + 1, instruction))

        for strip_tabs, terminator in _heredocs(instruction):
            while index < len(lines):
                text = lines[index].lstrip("\t") if strip_tabs else lines[index]
                index += 1
                if text == terminator:
                    break
            else:
                raise DockerfileError(
                    f"the heredoc <<{terminator} on line {start + 1} is never closed"
                )
    return result


def _expand(value: str, variables: Dict[str, str]) -> Optional[str]:
    """Substitute build arguments, or return None when one has no value."""
    missing = False

    def replace(match: "re.Match[str]") -> str:
        nonlocal missing
        name = match.group(1) or match.group(4)
        operator, word = match.group(2), match.group(3)
        current = variables.get(name, "")
        if operator == "-":
            return current or word
        if operator == "+":
            return word if current else ""
        if not current:
            missing = True
        return current

    expanded = _VARIABLE.sub(replace, value)
    return None if missing else expanded


def find_base_images(content: str) -> List[Tuple[int, str, Optional[str]]]:
    """Return ``(line, as_written, resolved)`` for every external base image.

    Leaves out ``scratch`` and references to earlier build stages. ``resolved``
    is None when the reference uses a build argument that has no default.
    Raises DockerfileError when the base images cannot be determined.
    """
    variables: Dict[str, str] = {}
    stages: Set[str] = set()
    images: List[Tuple[int, str, Optional[str]]] = []

    for line, instruction in _instructions(content):
        words = instruction.split()
        if not words:  # a line with only the escape character
            continue
        keyword = words[0].upper()

        # Only arguments declared before the first FROM are visible to FROM.
        if keyword == "ARG" and not images and not stages:
            for word in words[1:]:
                name, separator, default = word.partition("=")
                if separator:
                    variables[name] = _expand(default.strip("\"'"), variables) or ""
            continue
        if keyword != "FROM":
            continue

        arguments = [word for word in words[1:] if not word.startswith("--")]
        if not arguments:
            continue
        written = arguments[0].strip("\"'")
        resolved = _expand(written, variables)

        if resolved is None or (
            resolved.lower() != "scratch" and resolved.lower() not in stages
        ):
            images.append((line, written, resolved))
        if len(arguments) >= 3 and arguments[1].upper() == "AS":
            stages.add(arguments[2].lower())
        else:
            # Marks that the global ARG section is over, also for a leading
            # "FROM scratch". No image reference can be an empty string.
            stages.add("")
    if not images and not stages:
        raise DockerfileError("it has no FROM instruction")
    return images


# ---------------------------------------------------------------------------
# Trust policy
# ---------------------------------------------------------------------------


def split_reference(reference: str) -> Tuple[str, str]:
    """Split an image reference into its repository and its tag or digest."""
    name, _, digest = reference.partition("@")
    head, slash, last = name.rpartition("/")
    repository, _, tag = last.partition(":")
    return f"{head}{slash}{repository}", digest or tag or "latest"


def canonical_repository(reference: str) -> str:
    """The full repository name: ``python:3.12`` is ``docker.io/library/python``."""
    repository = split_reference(reference)[0].lower()
    first, slash, rest = repository.partition("/")
    if not slash:
        return f"docker.io/library/{repository}"
    if first in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        return f"docker.io/{rest}" if "/" in rest else f"docker.io/library/{rest}"
    if "." in first or ":" in first or first == "localhost":
        return repository
    return f"docker.io/{repository}"


def matching_entries(
    reference: str, policy: Sequence[TrustPolicyEntry]
) -> List[TrustPolicyEntry]:
    """The policy entries that apply to an image.

    Entries from ``.docksec.yml`` replace the built-in ones for the images they
    match, so a team can be stricter than the defaults but is never held to both.
    """
    full = canonical_repository(reference)
    names = {
        full,
        full.removeprefix("docker.io/library/"),
        full.removeprefix("docker.io/"),
    }
    for entries in (policy, DEFAULT_TRUST_POLICY):
        matched = [
            entry
            for entry in entries
            if any(fnmatchcase(name, entry.image.lower()) for name in names)
        ]
        if matched:
            return matched
    return []


def _identity_flags(entry: Optional[TrustPolicyEntry]) -> List[str]:
    """cosign flags for one policy entry, or for "any signer"."""
    if entry is None:
        return [
            "--certificate-oidc-issuer-regexp=.*",
            "--certificate-identity-regexp=.*",
        ]
    flags = [f"--certificate-oidc-issuer={entry.issuer}"]
    if entry.subject:
        flags.append(f"--certificate-identity={entry.subject}")
    else:
        # cosign searches for the pattern anywhere in the identity, so
        # "https://github.com/acme/.*" would also accept
        # "https://evil.example/https://github.com/acme/". Match all of it.
        flags.append(f"--certificate-identity-regexp=^(?:{entry.subject_regexp})$")
    return flags


# ---------------------------------------------------------------------------
# Running cosign
# ---------------------------------------------------------------------------


def _cosign_env() -> Dict[str, str]:
    """The environment for cosign, without anything that changes the verdict.

    cosign reads every flag from a ``COSIGN_*`` variable too, so an exported
    ``COSIGN_CERTIFICATE_IDENTITY_REGEXP`` or ``COSIGN_INSECURE_IGNORE_TLOG``
    would alter the check. ``COSIGN_REPOSITORY`` only says where signatures are
    stored and is kept.
    """
    return {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("COSIGN_") or name == "COSIGN_REPOSITORY"
    }


def _run_cosign(arguments: List[str]) -> Tuple[bool, str]:
    """Run cosign and return ``(ok, stderr)``. Never raises."""
    try:
        process = subprocess.run(
            ["cosign", *arguments],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COSIGN_TIMEOUT,
            shell=False,
            env=_cosign_env(),
        )
    except subprocess.TimeoutExpired:
        return False, f"cosign timed out after {COSIGN_TIMEOUT}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"cosign could not run: {exc}"
    return process.returncode == 0, process.stderr or ""


def cosign_major_version() -> Optional[int]:
    """The major version of the installed cosign, or None if it cannot run."""
    if not shutil.which("cosign"):
        return None
    try:
        process = subprocess.run(
            ["cosign", "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            shell=False,
            env=_cosign_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if process.returncode != 0:
        return None
    match = re.search(
        r"GitVersion:\s*v?(\d+)\.", (process.stdout or "") + (process.stderr or "")
    )
    # A build without a version string still works; treat it as current.
    return int(match.group(1)) if match else 3


def _error_line(stderr: str, tool: str = "cosign") -> str:
    """The one line of a tool's output that says what went wrong."""
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    for line in lines:
        if line.startswith("Error:"):
            return line.removeprefix("Error:").strip()[:300]
    return lines[-1][:300] if lines else f"{tool} gave no reason"


def _check(
    command: List[str], absent: "re.Pattern[str]", entries: Sequence[TrustPolicyEntry]
) -> Tuple[str, Optional[str], str]:
    """Run one kind of check and return ``(status, signer, reason)``.

    ``command`` is the cosign call without its identity flags, and ``absent``
    matches cosign's message for "there is nothing to verify".
    """
    signer = failure = None
    absences = 0
    for entry in entries:
        ok, stderr = _run_cosign(command + _identity_flags(entry))
        if ok:
            return VERIFIED, entry.subject or entry.subject_regexp, ""
        # Keep going whatever went wrong: a later entry may still verify.
        if absent.search(stderr):
            absences += 1
        elif _WRONG_IDENTITY.search(stderr):
            found = _FOUND_IDENTITY.search(stderr)
            if found:
                signer = found.group(1) or found.group(2)
        elif _NOT_KEYLESS.search(stderr):
            signer = KEY_PAIR
        else:
            failure = _error_line(stderr)

    if failure:
        return NOT_CHECKED, None, failure
    if entries and absences == len(entries):
        return UNSIGNED, None, ""
    if signer == KEY_PAIR:
        # The policy names an identity and this is not it. Anyone can sign with
        # a key of their own, so this must not count as "could not check".
        return UNEXPECTED, KEY_PAIR, ""

    ok, stderr = _run_cosign(command + _identity_flags(None))
    if ok:
        return (UNEXPECTED if entries else SIGNED), signer, ""
    if absent.search(stderr):
        return UNSIGNED, None, ""
    if _NOT_KEYLESS.search(stderr):
        return NOT_CHECKED, None, KEY_PAIR_REASON
    return NOT_CHECKED, None, _error_line(stderr)


def _check_provenance(
    reference: str, entries: Sequence[TrustPolicyEntry], major: int
) -> Tuple[str, Optional[str], str]:
    """Check SLSA provenance, in every place cosign may have to look for it."""
    result: Tuple[str, Optional[str], str] = (UNSIGNED, None, "")
    # cosign 3 finds both storage formats by itself. cosign 2 needs a flag for
    # the one GitHub's artifact attestations use, and without it reports that
    # there are none.
    for extra in [[]] if major >= 3 else [[], ["--new-bundle-format"]]:
        for predicate in ("slsaprovenance1", "slsaprovenance"):
            result = _check(
                ["verify-attestation", reference, f"--type={predicate}", *extra],
                _NO_ATTESTATION,
                entries,
            )
            if result[0] != UNSIGNED:
                return result
    return result


def _combine(signature: str, provenance: str) -> str:
    """One status for the image out of its signature and its provenance.

    Either one proves who built the image, so an image that only publishes
    provenance is not reported as unsigned.
    """
    statuses = (signature, provenance)
    for status in (VERIFIED, UNEXPECTED, SIGNED):
        if status in statuses:
            return status
    # Only "unsigned" when both were looked for and are known to be absent.
    return UNSIGNED if statuses == (UNSIGNED, UNSIGNED) else NOT_CHECKED


def check_image(
    reference: str,
    policy: Sequence[TrustPolicyEntry],
    major: int = 3,
    line: Optional[int] = None,
) -> ImageCheck:
    """Verify one image against the trust policy."""
    entries = matching_entries(reference, policy)
    result = ImageCheck(
        image=reference,
        line=line,
        expected=[entry.subject or entry.subject_regexp or "" for entry in entries],
    )
    result.signature, signer, reason = _check(
        ["verify", reference], _NO_SIGNATURE, entries
    )
    result.provenance, provenance_signer, provenance_reason = _check_provenance(
        reference, entries, major
    )
    result.status = _combine(result.signature, result.provenance)
    result.signer = signer if result.signature == result.status else provenance_signer
    if result.status == NOT_CHECKED:
        result.reason = reason or provenance_reason
        result.reason_kind = SKIPPED if result.reason == KEY_PAIR_REASON else FAILED
    return result


def _registry_digest(image: str) -> Tuple[Optional[str], str, str]:
    """The registry digest of a local image, as ``(reference, reason, kind)``.

    Verifying the digest rather than the tag checks the image that was scanned,
    not whatever the tag points to now. An image that was built locally and
    never pushed has no digest and cannot be signed, which is a reason to skip
    it. Not being able to ask Docker is a failure.
    """
    try:
        process = subprocess.run(
            ["docker", "image", "inspect", "-f", "{{json .RepoDigests}}", image],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"docker could not inspect it: {exc}", FAILED
    if process.returncode != 0:
        detail = _error_line(process.stderr or "", "docker")
        return None, f"docker could not inspect it: {detail}", FAILED
    try:
        digests = json.loads(process.stdout) or []
    except ValueError:
        return None, "docker returned no usable list of digests for it", FAILED

    wanted = canonical_repository(image)
    for digest in digests:
        if canonical_repository(str(digest)) == wanted:
            return str(digest), "", ""
    return (
        None,
        "it has no registry digest under this name, so it was built locally or "
        "never pushed",
        SKIPPED,
    )


# ---------------------------------------------------------------------------
# Entry point for the CLI
# ---------------------------------------------------------------------------


def _skip(image: str, line: Optional[int], reason: str, kind: str) -> ImageCheck:
    return ImageCheck(image=image, line=line, reason=reason, reason_kind=kind)


def check_images(
    dockerfile_path: Optional[str],
    image_name: Optional[str],
    policy: Sequence[TrustPolicyEntry] = (),
    offline: bool = False,
) -> List[ImageCheck]:
    """Check every base image of a Dockerfile, and the scanned image."""
    targets: List[Tuple[Optional[int], str, Optional[str]]] = []
    results = []
    if dockerfile_path:
        try:
            with open(
                dockerfile_path, "r", encoding="utf-8", errors="replace"
            ) as handle:
                targets.extend(find_base_images(handle.read()))
        except (OSError, DockerfileError) as exc:
            results.append(
                _skip(
                    dockerfile_path,
                    None,
                    f"its base images could not be read: {exc}",
                    SKIPPED if offline else FAILED,
                )
            )
    if image_name:
        targets.append((None, image_name, image_name))

    major = None if offline else cosign_major_version()
    seen = set()
    for line, written, reference in targets:
        key = (reference or written, line is None)
        if key in seen:
            continue
        seen.add(key)

        if offline:
            results.append(_skip(written, line, "--offline forbids it", SKIPPED))
        elif reference is None:
            results.append(
                _skip(
                    written, line, "it uses a build argument without a default", FAILED
                )
            )
        elif not _VALID_REFERENCE.fullmatch(reference):
            results.append(
                _skip(written, line, "it is not a valid image reference", FAILED)
            )
        elif major is None:
            results.append(
                _skip(
                    reference,
                    line,
                    f"cosign is not installed or does not run ({COSIGN_INSTALL_URL})",
                    UNAVAILABLE,
                )
            )
        elif line is None:
            pinned, reason, kind = _registry_digest(reference)
            if pinned is None:
                results.append(_skip(reference, line, reason, kind))
            else:
                check = check_image(pinned, policy, major)
                # Report it under the name the user passed. A digest changes with
                # every rebuild, which would make a known finding look new.
                check.image, check.reference = reference, pinned
                results.append(check)
        else:
            results.append(check_image(reference, policy, major, line))
    return results


def compose_not_covered(compose_path: str) -> ImageCheck:
    """The result for a compose scan, whose images are not verified.

    Recorded rather than only printed, so that a trust policy which does not
    apply to this scan shows up in the reports and as a detection gap.
    """
    return _skip(
        compose_path,
        None,
        "the images of a compose file are not verified, only those of a Dockerfile "
        "and the -i image",
        UNAVAILABLE,
    )


def to_findings(
    checks: Sequence[ImageCheck], dockerfile_path: Optional[str] = None
) -> List[Dict]:
    """Findings for the images that are unsigned or signed by someone else."""
    findings = []
    for check in checks:
        if check.status == UNSIGNED:
            rule, severity = RULE_UNSIGNED, Severity.MEDIUM.value
            title = "Image is not signed"
            description = (
                f"{check.image} has no cosign signature and no SLSA provenance in "
                f"the registry, so there is no way to tell who published it."
            )
            remediation = (
                "Use an image whose publisher signs it, or pin this one by digest "
                "so that it cannot be replaced silently."
            )
        elif check.status == UNEXPECTED:
            rule, severity = RULE_WRONG_SIGNER, Severity.HIGH.value
            title = "Image is signed by an unexpected identity"
            description = (
                f"{check.image} is signed by {check.signer or 'another identity'}, "
                f"but the trust policy expects {' or '.join(check.expected)}."
            )
            remediation = (
                "Do not build on this image until you know why the signer differs. "
                "If the publisher changed it, update trust_policy in .docksec.yml."
            )
        else:
            continue

        repository, version = split_reference(check.image)
        findings.append(
            {
                "VulnerabilityID": rule,
                "Target": dockerfile_path if check.line else check.image,
                # The repository rather than "dockerfile": baselines identify a
                # finding by rule, target and package, and two unsigned images
                # in one Dockerfile are two findings.
                "PkgName": repository,
                "InstalledVersion": version,
                "FixedVersion": None,
                "Severity": severity,
                "Title": title,
                "Description": description,
                "Status": "affected",
                "CVSS": None,
                "PrimaryURL": RULE_DOCS_URL.format(rule),
                "Remediation": remediation,
                "Line": check.line,
                "Source": "cosign",
            }
        )
    return findings


def describe(check: ImageCheck) -> str:
    """One line per image for the terminal."""
    if check.status == VERIFIED:
        kind = "signature" if check.signature == VERIFIED else "build provenance"
        return f"{check.image}: verified {kind} from {check.signer}"
    if check.status == UNEXPECTED:
        return f"{check.image}: signed by an unexpected identity ({check.signer})"
    if check.status == SIGNED:
        return (
            f"{check.image}: signed, but no trust policy entry says who should sign it"
        )
    if check.status == UNSIGNED:
        return f"{check.image}: no signature and no build provenance"
    return f"{check.image}: not checked, {check.reason}"


def _stages(lines: List[str]) -> List[List[Tuple[int, List[str]]]]:
    """The build stages, each a list of ``(line index, words)`` per instruction.

    Works on whole instructions: the ``CMD`` on the second line of a HEALTHCHECK
    is not a CMD instruction. Raises DockerfileError when the file cannot be split.
    """
    stages: List[List[Tuple[int, List[str]]]] = [[]]
    for number, instruction in _instructions("".join(lines)):
        words = instruction.split()
        if not words:  # a line with only the escape character
            continue
        if words[0].upper() == "FROM":
            stages.append([])
        stages[-1].append((number - 1, words))
    return stages


def _final_stages(lines: List[str]) -> List[List[Tuple[int, List[str]]]]:
    """The last stage, then the stage it builds on, and so on."""
    found = []
    wanted = None  # the name of the stage to look at next; None for the last stage
    for stage in reversed(_stages(lines)):
        # FROM [--platform=...] image [AS name]
        origin = [word.lower() for word in stage[0][1] if not word.startswith("--")] if stage else []
        name = origin[3] if len(origin) > 3 else ""
        if wanted is not None and name != wanted:
            continue
        found.append(stage)
        wanted = origin[1] if len(origin) > 1 else ""
    return found


def final_user(lines: List[str]) -> Optional[Tuple[int, str]]:
    """The USER the final image runs as, with its line index, or None.

    A stage without a USER line keeps the user of the stage it builds on.
    """
    for stage in _final_stages(lines):
        users = [(index, words[1]) for index, words in stage
                 if words[0].upper() == "USER" and len(words) > 1]
        if users:
            return users[-1]
    return None
