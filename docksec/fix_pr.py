"""
Fix-PR mode for the GitHub Action: apply the safe autofix subset and open a
review pull request.

It writes to the repository (branch, commit, PR), so it runs only on trusted
events -- ``push``, ``schedule``, ``workflow_dispatch``; pull-request events
are refused (that code is untrusted and could run with the write token). The
event name comes from the runner's ``GITHUB_EVENT_NAME``, never an input.

The REST flow uses stdlib urllib only -- no gh CLI, no token in argv or URLs.
"""

import os
import sys
import json
import base64
import tempfile
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
from urllib.parse import quote

from docksec.autofix import FixResult

class FixPRContextError(Exception):
    """Raised when fix-PR mode is running in an untrusted or incomplete context"""


ALLOWED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
API_BASE = "https://api.github.com"
FIXES_BRANCH = "docksec/fixes"
FIXES_BRANCH_ENCODED = "docksec%2Ffixes"
DOCKERFILE_PATH = "Dockerfile"

class FixPR:
    """
    Scan, fix, and open a pull request via the GitHub REST API

    Context comes from the environment and is validated before any write:
    ``GITHUB_*`` variables from the runner, ``GITHUB_TOKEN`` from the workflow.
    """

    def __init__(self):
        self.event_name = os.environ.get("GITHUB_EVENT_NAME")
        self.repository = os.environ.get("GITHUB_REPOSITORY")
        self.token = os.environ.get("GITHUB_TOKEN")
        self.github_sha = os.environ.get("GITHUB_SHA")


    def check_context(self):
        """
        Validate that this run is a trusted context for opening fix PRs.

        Raises:
            FixPRContextError: if the event name is missing, is ``pull_request``, is
            outside the allowlist, or the repository/token/SHA environment is absent.
        """
        if self.event_name is None:
            raise FixPRContextError(
                "GITHUB_EVENT_NAME is not set: fix-PR mode must run inside a GitHub Actions workflow"
                )

        if self.event_name == "pull_request":
            raise FixPRContextError(
                "open_fix_pr refuses pull_request events: PR code is untrusted "
                "and could run with the repo's write token"
            )

        if self.event_name not in ALLOWED_EVENTS:
            raise FixPRContextError(
                "open_fix_pr can only be triggered via the events push, schedule or workflow_dispatch"
            )

        if not self.repository:
            raise FixPRContextError(
                "GITHUB_REPOSITORY is not set: fix-PR mode must run inside a GitHub Actions workflow"
            )

        if not self.token:
            raise FixPRContextError(
                "GITHUB_TOKEN is not set or empty: the workflow must pass github_token: ${{ github.token }}"
            )

        if not self.github_sha:
            raise FixPRContextError(
                "GITHUB_SHA is not set: fix-PR mode must run inside a GitHub Actions workflow"
            )

    def repo_dockerfile_path(self, dockerfile_input, workspace):
        """
        Normalise the dockerfile input to a repo-relative path inside the workspace.

        The input is resolved against ``workspace`` and must stay inside it, so a
        crafted ``INPUT_DOCKERFILE`` (absolute, or containing ``..``) cannot make the
        action read or write outside the checkout. Returns the repo-relative path
        committed on the fixes branch.

        Args:
            dockerfile_input: the raw ``INPUT_DOCKERFILE`` value (str).
            workspace: the absolute workspace directory the paths are relative to.

        Raises:
            FixPRContextError: if the resolved path escapes the workspace.
        """
        candidate = os.path.normpath(os.path.join(workspace, dockerfile_input))
        inside = candidate == workspace or candidate.startswith(workspace + os.sep)
        if not inside:
            raise FixPRContextError(
                f"Dockerfile path must stay inside the workspace: {dockerfile_input!r}"
            )
        return os.path.relpath(candidate, workspace)

    def _api(self, method, path, payload=None):
        """
        Low-level GitHub API call. Returns (status, parsed_json).

        Raises:
            HTTPError: propagated from urlopen for 4xx,5xx responses.
            RuntimeError: when the response body is not valid JSON.
        """

        url = API_BASE + path
        req = Request(
            url,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
            },
            method=method
        )
        resp = urlopen(req, timeout=30)
        status = resp.status
        raw = resp.read()
        # An empty body would make json.loads raise on b""; treat it as {}.
        try:
            body = json.loads(raw) if raw.strip() else {}
        except ValueError as e:
            raise RuntimeError(
                f"GitHub API returned a non-JSON response from {path}"
            ) from e

        return (status, body)

    def ensure_branch(self, base_sha):
        """
        Ensure the docksec/fixes branch exists and points at base_sha.

        Creates the branch from base_sha when missing; otherwise force-resets it
        to base_sha, so fixes always apply on top of the current default branch
        and a stale branch cannot revert newer changes. The branch is owned by
        the action: the reset discards hand-pushed commits, so review belongs on
        the PR, not on this branch.

        Args:
            base_sha: SHA of the commit the branch should point at.
        """

        try:
            _, body = self._api("GET", f"/repos/{self.repository}/git/ref/heads/{FIXES_BRANCH_ENCODED}")

        except HTTPError as e:
            if e.code != 404:
                raise
            self._api("POST", f"/repos/{self.repository}/git/refs",
                      {"ref": f"refs/heads/{FIXES_BRANCH}", "sha": base_sha})
            return

        if body["object"]["sha"] != base_sha:
            self._api("PATCH", f"/repos/{self.repository}/git/refs/heads/{FIXES_BRANCH_ENCODED}",
                      {"sha": base_sha, "force": True})

    def commit_dockerfile(self, content, message, repo_path=DOCKERFILE_PATH):
        """
        Commits the Dockerfile to the ``docksec/fixes`` branch. Only ever commits
        the given content to the given repo-relative path -- never ``.bak``, never
        any other path.

        Args:
            content: the fixed Dockerfile text (str),
            message: commit message (str),
            repo_path: repo-relative path of the file to commit (str)

        Returns:
            bool: True if a commit was made, False if the branch content
            already equals the fixed text.
        """
        # quote() percent-encodes special characters, keeping "/" intact.
        path = f"/repos/{self.repository}/contents/{quote(repo_path)}"
        encoded = base64.b64encode(content.encode("utf-8")).decode()
        try:
            status, body = self._api("GET", f"{path}?ref={FIXES_BRANCH_ENCODED}")

        except HTTPError as e:
            if e.code != 404:
                raise

            self._api("PUT", path,
            {"message": message, "content": encoded, "branch": FIXES_BRANCH})

            return True

        raw = body.get("content")
        if raw:
            existing = base64.b64decode(raw).decode("utf-8")
            if existing == content:
                return False
        # No inline content (files over 1 MB): the text is unreadable and so
        # not comparable; commit the fixed version rather than skip on "".

        self._api("PUT", path,
        {"message": message, "content": encoded, "branch": FIXES_BRANCH, "sha": body["sha"]})

        return True

    def create_or_update_pr(self, title, body, base_branch):
        """
        Creates or updates the PR in the ``docksec/fixes`` branch.

        Returns:
            int: The PR number
        """
        owner = self.repository.split("/")[0]

        # safe=":" keeps the owner:branch separator; the branch slash is
        # percent-encoded so the filter survives query normalisation.
        path = f"/repos/{self.repository}/pulls?state=open&head={quote(owner + ':' + FIXES_BRANCH, safe=':')}"

        _, resp = self._api("GET", path)

        # {} (an empty body _api turns into an object) is not a PR list:
        # treat it as no open PR instead of raising KeyError on resp[0].
        if not isinstance(resp, list) or not resp:
            _, resp = self._api("POST", f"/repos/{self.repository}/pulls",
                    {"title": title, "head": FIXES_BRANCH, "base": base_branch, "body": body})
            return resp["number"]

        pr_number = resp[0]["number"]
        # Refresh the title as well as the body: the title carries the fix
        # count, so a re-run with a different number of applied fixes would
        # otherwise leave a stale title over a current body.
        self._api("PATCH", f"/repos/{self.repository}/pulls/{pr_number}",
                  {"title": title, "body": body})
        return pr_number

    def run_fix_pr(self):
        from docksec import autofix, remediation

        self.check_context()

        _, info = self._api("GET", f"/repos/{self.repository}")
        default_branch = info["default_branch"]

        # Fixes are computed from this checkout but committed onto the default
        # branch; a run on another ref could silently revert changes. Refuse
        # unless the run is on the default branch.
        ref = os.environ.get("GITHUB_REF") or ""
        current_branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ""
        if not current_branch:
            raise FixPRContextError(
                f"open_fix_pr only runs on the default branch: GITHUB_REF is {ref or 'unset'}"
            )
        if current_branch != default_branch:
            raise FixPRContextError(
                f"open_fix_pr only runs on the default branch ({default_branch}), not {current_branch}"
            )

        # GITHUB_SHA can be superseded by a newer commit before the fixes are
        # committed, and the branch is reset to it; refuse unless the checkout
        # is still the default tip, or the PR would carry an older tree.
        _, tip_info = self._api("GET", f"/repos/{self.repository}/git/ref/heads/{quote(default_branch)}")
        default_tip = tip_info["object"]["sha"]
        if default_tip != self.github_sha:
            raise FixPRContextError(
                f"default branch has moved since this run started: checked out {self.github_sha}, "
                f"tip is {default_tip}; re-run to apply fixes from the current tip"
            )

        dockerfile_input = os.environ.get("INPUT_DOCKERFILE") or "Dockerfile"
        severity = os.environ.get("INPUT_SEVERITY") or "CRITICAL,HIGH"

        workspace = os.path.abspath(os.environ.get("GITHUB_WORKSPACE") or os.getcwd())
        repo_path = self.repo_dockerfile_path(dockerfile_input, workspace)
        dockerfile = os.path.join(workspace, repo_path)

        if not os.path.isfile(dockerfile):
            raise FixPRContextError(
                f"Dockerfile not found: {dockerfile_input}"
            )

        results = _scan_dockerfile(dockerfile, severity)

        # A failed or partial scan must never look clean: an empty findings
        # list would print "no automatically applicable changes" and exit 0.
        scan_errors = results.get("dockerfile_scan_errors") or []
        if scan_errors:
            raise RuntimeError(
                "Dockerfile scan incomplete: " + "; ".join(str(e) for e in scan_errors)
            )
        if "dockerfile_findings" not in results:
            raise RuntimeError("Dockerfile scan incomplete: the scan reported no findings")

        raw_findings = results.get("json_data") or []
        # before and after share one basis: both are unfiltered counts from
        # findings.scan_dockerfile_findings -- this scan passes no ignored ids,
        # and autofix.rescan calls the same function -- so the delta compares
        # like with like. Severity filtering decides which fixes are planned,
        # not what is counted.
        before = len(results["dockerfile_findings"])

        # The scanner does not severity-filter Dockerfile findings, so filter
        # here: nothing below INPUT_SEVERITY may reach the autofix engine.
        allowed_severities = {s.strip().upper() for s in severity.split(",") if s.strip()}
        findings = [f for f in raw_findings
                    if str(f.get("Severity") or "").upper() in allowed_severities]

        plan = remediation.build_plan(findings, dockerfile)
        applicable, needs_review = autofix.plan_edits(plan)
        if not applicable:
            print("no automatically applicable changes")
            return 0

        result = autofix.apply_to_dockerfile(
            dockerfile, plan, dry_run=True, backup=False)

        if not result.applied:
            print("applicable fixes already in place")
            return 0

        # The PR advertises the safe allowlist; refuse to commit anything
        # outside it.
        outside = [edit for edit in result.applied
                   if edit.get("edit_kind") not in autofix.APPLICABLE_EDITS]
        if outside:
            raise RuntimeError(
                "refusing to commit: edits outside the safe allowlist: "
                + ", ".join(str(edit.get("edit_kind")) for edit in outside)
            )

        result.findings_before = before
        # rescan reads a file from disk, so scan the fixed text through a temp
        # file: the workspace checkout is never rewritten and a failure below
        # leaves no modified file behind.
        with tempfile.NamedTemporaryFile(
                "w", suffix=".dockerfile", delete=False, encoding="utf-8") as tmp:
            tmp.write(result.new_content)
            tmp_path = tmp.name
        try:
            result.findings_after = autofix.rescan(tmp_path)
        finally:
            os.unlink(tmp_path)

        self.ensure_branch(self.github_sha)

        committed = self.commit_dockerfile(
            result.new_content, "fix: apply safe Dockerfile fixes (docksec)",
            repo_path=repo_path
        )

        if not committed:
            print("Dockerfile identical to branch head")

        # ensure_branch reset the branch to the base SHA, so a skipped commit
        # means the fixed text equals the base text (a no-op fix), not that the
        # branch holds an earlier run's fix. Continue either way:
        # create_or_update_pr opens a PR when none is open.
        body = render_pr_body(result, repo_path)

        title = f"docksec: apply {len(result.applied)} safe Dockerfile fixes"
        pr_number = self.create_or_update_pr(title, body, default_branch)
        print(f"opened/updated PR #{pr_number}")
        return 0



def render_pr_body(result: FixResult, path: str = "Dockerfile") -> str:
    """
    Renders the Markdown body of a fix PR from an autofix result.

        Builds five sections: applied safe fixes, edits skipped for human review (omitted
        when none), the findings-count delta (says so when the rescan did not run), the
        unified diff, and a footer stating a human must review and merge.

    Args:
        result: the FixResult returned by autofix.apply_to_dockerfile
        path: repo-relative Dockerfile path used as the diff's file labels

    Returns:
        str: the Markdown body text, ready to pass to create_or_update_pr
    """
    lines = []

    lines.append("## What changed")
    lines.append("")
    for fix in result.applied:
        lines.append(f"- {fix['rule']} ({fix['severity']}): {fix['description']}")
    lines.append("")

    if result.skipped:
        lines.append("## Skipped (needs human review)")
        for edit in result.skipped:
            lines.append(f"- {edit['instruction']} ({edit['reason']})")
        lines.append("")

    lines.append("## Findings")
    if result.delta is not None:
        lines.append(f"{result.findings_before} -> {result.findings_after} ({result.delta} resolved)")
    else:
        lines.append("Rescan unavailable - counts not compared.")
    lines.append("")

    lines.append("## Diff")
    lines.append("```diff")
    lines.append(result.diff(path))
    lines.append("```")


    lines.append("---")
    lines.append("")
    lines.append("Generated by DockSec fix-PR mode. Only the safe autofix subset is included. "
    "A human must review and merge; DockSec never merges automatically.")

    return "\n".join(lines)

def _scan_dockerfile(dockerfile: str, severity: str) -> dict:
    """Scan a Dockerfile and return the raw results dict (json_data, dockerfile_findings)."""
    from docksec.docker_scanner import DockerSecurityScanner
    scanner = DockerSecurityScanner(dockerfile, None, scan_only=True, offline=True)
    return scanner.run_full_scan(severity)

if __name__ == "__main__":
    # Exit codes follow the CLI contract: 0 clean, 2 usage/context error,
    # 3 tool/runtime error. An incomplete run must exit 3 with a clear message
    # -- never a traceback, and never 0, which would look like success.
    try:
        FixPR().run_fix_pr()
    except FixPRContextError as e:
        print(f"error: {e}")
        sys.exit(2)
    except HTTPError as e:
        print(f"error: GitHub API request failed (HTTP {e.code}): {e.reason}")
        sys.exit(3)
    except URLError as e:
        print(f"error: could not reach the GitHub API: {e.reason}")
        sys.exit(3)
    except Exception as e:
        print(f"error: fix-PR run did not complete: {type(e).__name__}: {e}")
        sys.exit(3)