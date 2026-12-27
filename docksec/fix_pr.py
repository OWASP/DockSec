"""
Context guards for the open_fix_pr mode of the GitHub Action.

Fix-PR mode writes to the repository: it creates a branch, commits the fixed
Dockerfile and opens or updates a pull request. That capability must only run
where the workflow is trusted -- ``push``, ``schedule`` and
``workflow_dispatch``. Pull-request events are refused: the PR's code is
untrusted and could run with the repository's write token.
"""

import os


class FixPRContextError(Exception):
    """Raised when fix-PR mode is running in an untrusted or incomplete context"""


ALLOWED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})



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