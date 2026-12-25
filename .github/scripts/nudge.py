"""Nudge contributors when a pull request or issue is waiting on them.

No model is involved. Each rule posts at most one comment per head commit
(pull requests) or per issue, tracked by a hidden marker, so a scheduled run
never repeats itself:

  conflicts      the pull request no longer merges cleanly
  checks-failed  checks failed on the latest commit
  no-ci          CI has not run on a commit older than NO_CI_DAYS, and no run
                 is queued or waiting for a maintainer to approve it
  changes        the bot requested changes and nothing was pushed for
                 REMIND_DAYS
  needs-info     an issue labelled needs-info has had no reply for
                 REMIND_DAYS; once the author replies, the label is removed
  welcome        a first-time contributor opened a pull request in the last
                 WELCOME_DAYS (once per pull request; issues are greeted by
                 welcome.yml)

Long inactivity is left to stale.yml. Reads use GH_TOKEN; writes use
BOT_TOKEN.

Usage: nudge.py [--dry-run]
Needs GH_TOKEN, BOT_TOKEN, REQUIRED_CHECKS and GITHUB_REPOSITORY.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from shepherd_prs import BOT_LOGIN, gh

NO_CI_DAYS = 2
REMIND_DAYS = 14
WELCOME_DAYS = 7
MARKER = "<!-- docksec-nudge {kind} {key} -->"
BAD_CHECK = {"FAILURE", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE"}
WAITING_RUN = {"queued", "in_progress", "waiting", "pending", "requested", "action_required"}

MESSAGES = {
    "conflicts": "This pull request has merge conflicts with main. Please rebase "
                 "on main, or merge main into the branch, and push.",
    "checks-failed": "These checks fail on the latest commit: {checks}. Please take "
                     "a look. If a failure looks unrelated to this change, rebasing "
                     "on main usually clears it.",
    "no-ci": "CI has not run on the latest commit, so this cannot be merged yet. "
             "Please rebase on main and push to start a fresh run.",
    "changes": "Friendly reminder: the review above asks for changes. Push an "
               "update when you can, or reply here if anything is unclear.",
    "welcome": "Thanks for your first pull request to DockSec! Please make sure "
               "the test suite passes and take a look at CONTRIBUTING.md if you "
               "haven't already. A maintainer will review this shortly.",
    "needs-info": "Friendly reminder: this issue is waiting on the details asked "
                  "for above. Without them it may be closed as stale.",
}


def ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def comments(repo: str, number: int) -> list[dict]:
    return json.loads(gh("api", f"repos/{repo}/issues/{number}/comments", "--paginate",
                         "--jq", "[.[] | {body, login: .user.login, created_at}]"))


def pr_nudges(repo: str, pr: dict, required: set[str], now: datetime) -> list[tuple[str, str]]:
    """(kind, message) pairs this pull request is due, newest commit only."""
    sha = pr["headRefOid"]
    if pr["mergeable"] == "CONFLICTING":
        return [("conflicts", MESSAGES["conflicts"])]

    rollup = pr["statusCheckRollup"] or []
    pending = [c for c in rollup if c.get("status") not in (None, "COMPLETED")
               or c.get("state") == "PENDING"]
    failed = sorted({c.get("name") or c.get("context") for c in rollup
                     if c.get("conclusion") in BAD_CHECK
                     or c.get("state") in ("FAILURE", "ERROR")})
    if failed and not pending:
        return [("checks-failed", MESSAGES["checks-failed"].format(
            checks=", ".join(f"`{n}`" for n in failed)))]

    names = {c.get("name") or c.get("context") for c in rollup}
    if not required <= names and not pending:
        runs = json.loads(gh("api", f"repos/{repo}/actions/runs?head_sha={sha}",
                             "--jq", "[.workflow_runs[].status]"))
        committed = ts(gh("api", f"repos/{repo}/commits/{sha}",
                          "--jq", ".commit.committer.date").strip())
        if not WAITING_RUN & set(runs) and now - committed > timedelta(days=NO_CI_DAYS):
            return [("no-ci", MESSAGES["no-ci"])]

    reviews = json.loads(gh("api", f"repos/{repo}/pulls/{pr['number']}/reviews",
                            "--paginate", "--jq",
                            "[.[] | {state, commit_id, submitted_at, login: .user.login}]"))
    mine = [r for r in reviews if r["login"] == BOT_LOGIN and r["commit_id"] == sha]
    if (mine and mine[-1]["state"] == "CHANGES_REQUESTED"
            and now - ts(mine[-1]["submitted_at"]) > timedelta(days=REMIND_DAYS)):
        return [("changes", MESSAGES["changes"])]
    return []


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    required = {c.strip() for c in os.environ["REQUIRED_CHECKS"].split(",") if c.strip()}
    now = datetime.now(timezone.utc)
    actions = []  # (number, kind, key, message or None, remove_label)

    prs = json.loads(gh("pr", "list", "-R", repo, "--state", "open", "-L", "200", "--json",
                        "number,isDraft,author,headRefOid,mergeable,statusCheckRollup,createdAt"))
    for pr in prs:
        if pr["isDraft"] or pr["author"].get("is_bot"):
            continue
        association = gh("api", f"repos/{repo}/pulls/{pr['number']}",
                         "--jq", ".author_association").strip()
        recent = now - ts(pr["createdAt"]) < timedelta(days=WELCOME_DAYS)
        if recent and association in ("FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER"):
            actions.append((pr["number"], "welcome", "", MESSAGES["welcome"], None))
        for kind, message in pr_nudges(repo, pr, required, now):
            actions.append((pr["number"], kind, pr["headRefOid"], message, None))

    issues = json.loads(gh("issue", "list", "-R", repo, "--state", "open", "-L", "200",
                           "--label", "needs-info", "--json", "number,author,updatedAt"))
    for issue in issues:
        thread = comments(repo, issue["number"])
        asked = [c for c in thread if c["login"] == BOT_LOGIN]
        since = ts(asked[-1]["created_at"]) if asked else None
        replied = since and any(c["login"] == issue["author"]["login"]
                                and ts(c["created_at"]) > since for c in thread)
        if replied:
            actions.append((issue["number"], "replied", "", None, "needs-info"))
        elif since and now - since > timedelta(days=REMIND_DAYS):
            actions.append((issue["number"], "needs-info", "", MESSAGES["needs-info"], None))

    done = []
    for number, kind, key, message, remove in actions:
        marker = MARKER.format(kind=kind, key=key).replace("  ", " ")
        if message and any(marker in c["body"] for c in comments(repo, number)):
            continue
        done.append({"number": number, "kind": kind, "remove_label": remove})
        if args.dry_run:
            continue
        if remove:
            gh("issue", "edit", str(number), "-R", repo, "--remove-label", remove, write=True)
        if message:
            gh("issue", "comment", str(number), "-R", repo, "--body",
               f"{message}\n\n{marker}", write=True)

    print(json.dumps(done, indent=2))
    if args.dry_run:
        print("dry run: no changes made")
    return 0


if __name__ == "__main__":
    sys.exit(main())
