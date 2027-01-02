"""Apply the safe subset of a fix plan to a Dockerfile.

The fix plan tells a user what to change. This applies the changes that are
mechanical enough to make without judgement, re-scans, and reports the delta.

The conservatism is the point. Three rules govern what is applied:

- **Only unambiguous edits.** Adding a missing ``USER`` line is mechanical.
  Choosing which base image version to pin to is not, and picking one wrongly
  breaks a build. Anything requiring a decision is listed for review instead.
- **Never silently destructive.** The original is kept as ``.bak``, ``--dry-run``
  prints a diff without touching anything, and a dirty working tree is refused
  unless forced - git is the real undo, so the tool makes sure git is in a
  position to help.
- **Verified, not assumed.** The file is re-scanned after editing and the
  before/after finding counts are reported. An edit that does not reduce
  findings is worth knowing about.
"""

import difflib
import json
import os
import re
import shutil
import subprocess
from typing import Dict, List, Optional, Tuple

from docksec.dockerfile import build_stages, final_stages, final_user
from docksec.provenance import DockerfileError, _instruction_records, find_base_images
from docksec.utils import get_custom_logger

logger = get_custom_logger(__name__)

# Edit kinds this module knows how to apply. A fix plan entry whose edit_kind is
# absent from here is reported as needing review rather than attempted.
APPLICABLE_EDITS = {"add_user", "apt_no_recommends", "add_to_copy"}

# Deliberately excluded, with reasons:
#
#   pin_base_image - requires choosing a version. Picking one is a judgement
#       call about what the project supports, and getting it wrong breaks the
#       build rather than just leaving a finding in place.
#   DS031 (secret in ENV) - the fix is to move the value somewhere else, which
#       means knowing where the project keeps secrets.
#   DS017 / DL3059 (combine RUN layers) - rewriting shell across lines risks
#       changing behaviour.
#   An explicit `USER root`, or an image without a shell (DS002, DL3002) - see
#       _user_needs_review. Only a missing USER is added, together with the user
#       it switches to, and not when the file already sets that user up.
#   add_healthcheck (DS026) - only the project knows what "ready" means for its
#       service. A generic check such as "PID 1 exists" makes the rule pass and
#       the finding count as resolved while nothing useful is checked.
UNSAFE_EDITS = {
    "pin_base_image": "choosing a version is a judgement call; an inapplicable tag breaks the build",
    "add_healthcheck": "only you know what ready means for this service; add a HEALTHCHECK that tests it",
}

DEFAULT_USER = "appuser"

_ACCOUNT_COMMANDS = {"useradd", "adduser", "groupadd", "addgroup"}
# Where a shell ends a command or starts a comment. Quoted and escaped text is
# matched too, so that a separator or "#" inside it ends nothing.
_SHELL_TOKEN = re.compile(
    r"""(?P<quoted>\\.|"(?:\\.|[^"\\])*"|'[^']*')|(?<![^\s;&|()])#.*|[;&|()]"""
)
# What can stand next to a name: the exec form, quotes, redirections and the like.
_NAME_BOUNDARY = re.compile(r"""[\s\[\],"'`<>;&|()]+""")

# What ADD can do and COPY cannot: fetch a URL or a Git repository, and unpack.
_ADD_ONLY_OPTIONS = {"--checksum", "--keep-git-dir", "--unpack"}
_REMOTE_SOURCE = re.compile(r"[a-z][a-z0-9+.-]*://|[\w.-]+@[^/:]+:|github\.com/", re.IGNORECASE)
_ARCHIVE_SOURCE = re.compile(
    r"\.tar\b|\.(?:t[bgx]z|tbz?2|tlz|tpz|tzst|gz|bz2|xz|lz|lzma|zst|z|zip)$", re.IGNORECASE
)


class FixResult:
    """What an autofix run changed, and what it left alone."""

    def __init__(self):
        self.applied: List[Dict] = []
        self.skipped: List[Dict] = []
        self.original_content: str = ""
        self.new_content: str = ""
        self.backup_path: Optional[str] = None
        self.findings_before: Optional[int] = None
        self.findings_after: Optional[int] = None

    @property
    def changed(self) -> bool:
        return bool(self.applied) and self.new_content != self.original_content

    @property
    def delta(self) -> Optional[int]:
        """How many findings the edits removed, when a rescan ran."""
        if self.findings_before is None or self.findings_after is None:
            return None
        return self.findings_before - self.findings_after

    def diff(self, path: str = "Dockerfile") -> str:
        return "".join(
            difflib.unified_diff(
                self.original_content.splitlines(keepends=True),
                self.new_content.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )


def working_tree_is_dirty(path: str) -> Optional[bool]:
    """Whether the file has uncommitted changes.

    Returns None when the question does not apply - not a git repository, or git
    is unavailable - so the caller can distinguish "clean" from "unknown".
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    try:
        inside = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=directory, capture_output=True, text=True, timeout=10,
        )
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None

        status = subprocess.run(
            ["git", "status", "--porcelain", "--", os.path.abspath(path)],
            cwd=directory, capture_output=True, text=True, timeout=10,
        )
        if status.returncode != 0:
            return None
        return bool(status.stdout.strip())
    except (subprocess.SubprocessError, OSError, FileNotFoundError):
        return None


def _image_without_shell(lines: List[str]) -> Optional[str]:
    """The image the final stage starts from when a RUN line cannot work in it."""
    first_stage = final_stages(lines)[-1]
    if not first_stage or first_stage[0][1][0].upper() != "FROM":
        return None
    index, words = first_stage[0]
    written = next((word for word in words[1:] if not word.startswith("--")), "")
    # Fills in build arguments. Leaves out scratch, so that one is as written.
    images = {line: resolved for line, _, resolved in find_base_images("".join(lines))}
    image = images.get(index + 1) or written
    if image.lower() == "scratch" or "distroless" in image.lower():
        return image
    return None


def _sets_up_default_user(words: List[str]) -> bool:
    """Whether a RUN instruction creates a user or group named DEFAULT_USER."""
    shell = " ".join(words[1:])
    commands, start = [], 0
    for token in _SHELL_TOKEN.finditer(shell):
        if not token["quoted"]:
            commands.append(shell[start:token.start()])
            start = token.end()
    commands.append(shell[start:])
    for command in commands:
        names = _NAME_BOUNDARY.split(command)
        for position, name in enumerate(names):
            if os.path.basename(name) in _ACCOUNT_COMMANDS and DEFAULT_USER in names[position + 1:]:
                return True
    return False


def _user_needs_review(lines: List[str]) -> Optional[str]:
    """Why --fix cannot set the user of the final image, or None when it can.

    Changing `USER root` would need a user that exists in the image and can read
    and write what the service needs, which the Dockerfile alone does not tell.
    Without a shell, the RUN line that creates the user breaks the build.
    An appuser the file already sets up may not be able to read and write what
    the service needs either, so it is not switched to.
    """
    found = final_user(lines)
    if found:
        if found[1].split(":")[0].lower() not in ("root", "0"):
            return None
        return (f"line {found[0] + 1} sets 'USER {found[1]}'; "
                "create the user and check file permissions before switching")
    image = _image_without_shell(lines)
    if image:
        return (f"'{image}' has no shell to create a user with; set a numeric one such as "
                "'USER 65532:65532' and check file permissions")
    for stage in reversed(final_stages(lines)):
        for index, words in stage:
            if words[0].upper() == "RUN" and _sets_up_default_user(words):
                return (f"line {index + 1} already sets up '{DEFAULT_USER}' but nothing switches to it; "
                        f"check the account, then add 'USER {DEFAULT_USER}' if the service does not "
                        "need root to start")
    return None


def _add_user(lines: List[str]) -> Tuple[List[str], Optional[str]]:
    """Insert a non-root USER before the final CMD/ENTRYPOINT of the last stage.

    When that stage has no CMD or ENTRYPOINT the line is appended, which is
    still correct.
    """
    if final_user(lines):
        return lines, None

    commands = [index for index, words in build_stages(lines)[-1]
                if words[0].upper() in ("CMD", "ENTRYPOINT")]
    insert_at = commands[-1] if commands else -1
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    block = [
        f"# Added by docksec --fix: run as a non-root user{newline}",
        # The base image or a heredoc may hold the user already, out of sight of the file.
        f"RUN id -u {DEFAULT_USER} >/dev/null 2>&1 || "
        f"useradd --create-home --shell /bin/false {DEFAULT_USER} || "
        f"adduser -D -s /bin/false {DEFAULT_USER}{newline}",
        f"USER {DEFAULT_USER}{newline}",
    ]
    new_lines = list(lines)
    if insert_at == -1:
        if new_lines and not new_lines[-1].endswith("\n"):
            new_lines[-1] += newline
        new_lines.extend(block)
        return new_lines, f"appended 'USER {DEFAULT_USER}'"

    new_lines[insert_at:insert_at] = block
    return new_lines, f"inserted 'USER {DEFAULT_USER}' before line {insert_at + 1}"


def _apt_no_recommends(lines: List[str]) -> Tuple[List[str], Optional[str]]:
    """Add --no-install-recommends to apt-get install invocations in RUN instructions.

    Works on whole instructions so comments, ENV/LABEL strings, and heredoc bodies
    are left alone. Each apt-get install is checked on its own, so a flag on one
    install does not stop the others in the same RUN, and a flag placed on a
    continuation line is not duplicated.
    """
    install = re.compile(r"apt-get\s+(?:-[\w-]+\s+)*install")
    # The flag belongs to an install only if it comes before the end of that
    # shell command: &&, ||, ;, |, or a newline that is not a line continuation.
    flag_in_same_command = re.compile(
        r"(?:(?!&&|\|\||;|\||(?<!\\)(?<!\\\r)\n)[\s\S])*?--no-install-recommends"
    )
    new_lines, touched = list(lines), []
    for _, instruction, indices in _instruction_records("".join(lines)):
        words = instruction.split()
        if not words or words[0].upper() != "RUN":
            continue
        if "apt-get" not in instruction or "install" not in instruction:
            continue
        text = "".join(lines[index] for index in indices)
        # Positions in text just after "install" for each install without the flag.
        # apt-get accepts options before "install" too, so the flag may sit in the match.
        positions = [
            match.end()
            for match in install.finditer(text)
            if "--no-install-recommends" not in match.group(0)
            and not flag_in_same_command.match(text, match.end())
        ]
        if not positions:
            continue
        start = 0
        for line_index in indices:
            line = lines[line_index]
            end = start + len(line)
            columns = [pos - start for pos in positions if start < pos <= end]
            start = end
            if not columns:
                continue
            edited = line
            for column in sorted(columns, reverse=True):
                edited = edited[:column] + " --no-install-recommends" + edited[column:]
            new_lines[line_index] = edited
            if line_index + 1 not in touched:
                touched.append(line_index + 1)

    if not touched:
        return lines, None
    return new_lines, f"added --no-install-recommends on line(s) {', '.join(map(str, touched))}"


def _copy_can_replace(arguments: List[str]) -> bool:
    """Whether COPY does the same as ADD with these arguments."""
    options = [word for word in arguments if word.startswith("--")]
    if any(option.split("=")[0] in _ADD_ONLY_OPTIONS for option in options):
        return False
    paths = [word for word in arguments if not word.startswith("--")]
    try:
        # The JSON form: ADD ["source", "destination"]
        paths = [str(path) for path in json.loads(" ".join(paths))]
    except (TypeError, ValueError):
        paths = [path.strip("\"'") for path in paths]
    # The last path is the destination.
    return not any(
        "$" in source or _REMOTE_SOURCE.match(source) or _ARCHIVE_SOURCE.search(source)
        for source in paths[:-1]
    )


def _add_to_copy(lines: List[str]) -> Tuple[List[str], Optional[str]]:
    """Convert ADD to COPY for local sources only.

    ADD from a URL or of a tarball has behaviour COPY does not replicate
    (fetching, auto-extraction), so those are left alone - converting them would
    break the build or silently change what it produces. A variable in a source
    can hold either one, so it is left alone too.
    """
    new_lines, touched = list(lines), []
    for index, words in (item for stage in build_stages(lines) for item in stage):
        if words[0].upper() != "ADD":
            continue
        if not _copy_can_replace(words[1:]):
            continue
        new_lines[index] = re.sub(r"^(\s*)ADD\b", r"\1COPY", lines[index], flags=re.IGNORECASE)
        if new_lines[index] != lines[index]:
            touched.append(index + 1)

    if not touched:
        return lines, None
    return new_lines, f"converted ADD to COPY on line(s) {', '.join(map(str, touched))}"


EDIT_HANDLERS = {
    "add_user": _add_user,
    "apt_no_recommends": _apt_no_recommends,
    "add_to_copy": _add_to_copy,
}


def plan_edits(fix_plan) -> Tuple[List[Dict], List[Dict]]:
    """Split a fix plan into edits that can be applied and edits that cannot.

    Returns ``(applicable, needs_review)``. Deduplicated by edit kind: two rules
    recommending a non-root USER are one change.
    """
    applicable, needs_review, seen = [], [], set()

    for edit in getattr(fix_plan, "dockerfile_edits", []):
        kind = edit.get("edit_kind")
        if kind in APPLICABLE_EDITS:
            if kind in seen:
                continue
            seen.add(kind)
            applicable.append(edit)
        else:
            reason = UNSAFE_EDITS.get(kind) if kind else "no mechanical edit is defined"
            needs_review.append({**edit, "reason": reason or "needs a judgement call"})

    # Compose changes and package upgrades are never applied: editing a compose
    # file changes runtime topology, and installing packages means running a
    # build.
    for edit in getattr(fix_plan, "compose_edits", []):
        needs_review.append({
            **edit,
            "reason": "compose changes alter runtime topology; apply them yourself",
        })

    return applicable, needs_review


def apply_to_dockerfile(
    dockerfile_path: str, fix_plan, dry_run: bool = False, backup: bool = True
) -> FixResult:
    """Apply the safe subset of a fix plan to a Dockerfile.

    With ``dry_run`` the file is not touched and the result carries the diff.
    """
    result = FixResult()

    # newline="" here and below keeps the line endings of the file as they are.
    with open(dockerfile_path, "r", encoding="utf-8", newline="") as handle:
        result.original_content = handle.read()

    lines = result.original_content.splitlines(keepends=True)
    applicable, needs_review = plan_edits(fix_plan)
    result.skipped = needs_review

    for edit in applicable:
        handler = EDIT_HANDLERS.get(edit["edit_kind"])
        if not handler:
            continue
        try:
            reason = _user_needs_review(lines) if handler is _add_user else None
            new_lines, description = (lines, None) if reason else handler(lines)
        except DockerfileError as exc:
            result.skipped.insert(0, {**edit, "reason": f"{exc}; fix that first"})
            continue
        if reason:
            # First, because the output only shows the first few manual items.
            result.skipped.insert(0, {**edit, "reason": reason})
            continue
        if description is None:
            # The condition was already satisfied - nothing to do, and saying
            # otherwise would overstate what the run changed.
            continue
        lines = new_lines
        result.applied.append({
            "rule": edit.get("rule"),
            "edit_kind": edit["edit_kind"],
            "description": description,
            "severity": edit.get("severity"),
        })

    result.new_content = "".join(lines)

    if dry_run or not result.changed:
        return result

    if backup:
        backup_path = _free_backup_path(dockerfile_path)
        shutil.copy2(dockerfile_path, backup_path)
        result.backup_path = backup_path

    with open(dockerfile_path, "w", encoding="utf-8", newline="") as handle:
        handle.write(result.new_content)

    return result


def _free_backup_path(path: str) -> str:
    """Return ``path.bak``, or ``path.bak.1`` and so on when that name is taken."""
    candidate = f"{path}.bak"
    number = 0
    # lexists: copying onto a dangling link would write to the link's target.
    while os.path.lexists(candidate):
        number += 1
        candidate = f"{path}.bak.{number}"
    return candidate


def rescan(dockerfile_path: str, offline: bool = False) -> Optional[int]:
    """Count findings in the file as it now stands.

    Returns None when the scan could not run. A failed scan reports zero
    findings, which would otherwise render as "7 -> 0 (7 resolved)" and claim a
    success that did not happen.
    """
    if not os.path.isfile(dockerfile_path):
        logger.debug(f"Re-scan skipped: {dockerfile_path} does not exist")
        return None

    try:
        from docksec import findings as findings_mod

        found, errors = findings_mod.scan_dockerfile_findings(
            dockerfile_path, offline=offline
        )
        if errors:
            # A scanner that failed means findings may be missing, so the count
            # is not comparable with the one taken before the edit.
            logger.debug(f"Re-scan reported errors: {errors}")
            return None
        return len(found)
    except Exception as exc:  # noqa: BLE001 - a failed rescan is not a failed fix
        logger.debug(f"Re-scan failed: {exc}")
        return None
