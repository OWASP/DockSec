"""
Context guards for the open_fix_pr mode of the GitHub Action.

Fix-PR mode writes to the repository: it creates a branch, commits the fixed
Dockerfile and opens or updates a pull request. That capability must only run
where the workflow is trusted -- ``push``, ``schedule`` and
``workflow_dispatch``. Pull-request events are refused: the PR's code is
untrusted and could run with the repository's write token.

The REST flow (ensure_branch, ...) drives the fix PR through the GitHub API
with stdlib urllib only -- no gh CLI, no token in argv or URLs.
"""

import os
import json
import base64
from urllib.request import urlopen, Request
from urllib.error import HTTPError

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

    Reads its context (event name, repository, token) from the environment the
    calling workflow maps in ``runs.env``, and validates it before any write.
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
            outside the allowlist, or the repository/token environment is absent.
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
                "GITHUB_TOKEN is not set or empty: the workflow must map it with GITHUB_TOKEN: ${{ github.token }}"
            )

        if not self.github_sha:
            raise FixPRContextError(
                "GITHUB_SHA is not set: fix-PR mode must run inside a GitHub Actions workflow"
            )

    def _api(self, method, path, payload=None):
        """
        Low-level GitHub API call. Returns (status, parsed_json).

        Raises:
            HTTPError: propagated from urlopen for 4xx,5xx responses.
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
        body = json.loads(resp.read())

        return (status, body)

    def ensure_branch(self, base_sha):
        """
        Create the docksec/fixes branch from base_sha if it does not exist.

        Args:
            base_sha: SHA of the commit the new branch should point at.
        """

        try:
            self._api("GET", f"/repos/{self.repository}/git/ref/heads/{FIXES_BRANCH_ENCODED}")

        except HTTPError as e:
            if e.code == 404:
                self._api("POST", f"/repos/{self.repository}/git/refs",
                {"ref": f"refs/heads/{FIXES_BRANCH}", "sha": base_sha})
            else:
                raise

    def commit_dockerfile(self, content, message):
        """
        Commits the Dockerfile to the ``docksec/fixes`` branch. Only ever commits
        the given content to the Dockerfile path -- never ``.bak``, never other paths.

        Args:
            content: the fixed Dockerfile text (str),
            message: commit message (str)

        Returns:
            bool: True if a commit was made, False if skipped (identical).
        """
        path = f"/repos/{self.repository}/contents/{DOCKERFILE_PATH}"
        encoded = base64.b64encode(content.encode()).decode()
        try:
            status, body = self._api("GET", f"{path}?ref={FIXES_BRANCH_ENCODED}")

        except HTTPError as e:
            if e.code != 404:
                raise

            self._api("PUT", path,
            {"message": message, "content": encoded, "branch": FIXES_BRANCH})

            return True

        existing = base64.b64decode(body["content"]).decode()

        if existing == content:
            return False
        else:

            self._api("PUT", path,
            {"message": message, "content": encoded, "branch": FIXES_BRANCH, "sha": body["sha"]})

            return True

    def create_or_update_pr(self, title, body, base_branch):
        """
        Creates or updates PR in the ``docksec/fixes`` branch.

        Args:
            title: the title of the PR
            body: the body of the PR
            base_branch: the base branch of the PR

        Returns:
            int: The PR number
        """
        owner = self.repository.split("/")[0]

        path = f"/repos/{self.repository}/pulls?state=open&head={owner}:{FIXES_BRANCH}"

        status, resp = self._api("GET", path)

        if resp == []:
            status, resp = self._api("POST", f"/repos/{self.repository}/pulls",
                    {"title": title, "head": FIXES_BRANCH, "base": base_branch, "body": body})


            return resp["number"]
        else:
            pr_number = resp[0]["number"]
            status, resp = self._api("PATCH", f"/repos/{self.repository}/pulls/{pr_number}",
                            {"body": body})

            return pr_number

def render_pr_body(result: FixResult) -> str:
    """
    Renders the Markdown body of a fix PR from an autofix result.

    Builds five sections: the applied safe fixes, the edits skipped for human review
    (omitted when there are none), the findings-count delta, the unified diff, and a footer stating
    that a human must review and merge. When the rescan did not run -- ``delta`` is None --
    the counts section says so explicitly rather than implying a reduction that was never measured.

    Args:
        result: the FixResult returned by autofix.apply_to_dockerfile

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
    lines.append(result.diff())
    lines.append("```")


    lines.append("---")
    lines.append("")
    lines.append("Generated by DockSec fix-PR mode. Only the safe autofix subset is included. "
    "A human must review and merge; DockSec never merges automatically.")

    return "\n".join(lines)