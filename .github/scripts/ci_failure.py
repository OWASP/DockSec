"""Open, update or close one issue per workflow that fails on main.

No model is involved. Runs after each watched workflow completes on the
default branch:

  failed, no open issue    open "[CI] <workflow> is failing on main"
  failed, issue open       comment with the new run (once per run)
  passed, issue open       comment and close the issue

The issue for a workflow is found by a hidden marker, not by its title, so a
renamed issue is still matched. Reads use GH_TOKEN; writes use BOT_TOKEN.

Usage: ci_failure.py [--dry-run]
Needs GH_TOKEN, BOT_TOKEN, GITHUB_REPOSITORY, WORKFLOW_NAME, RUN_ID, RUN_URL,
CONCLUSION, HEAD_SHA and RUN_ATTEMPT.
"""

import argparse
import json
import os
import sys

from shepherd_prs import BOT_LOGIN, gh

LABEL = "ci-failure"
LABELS = [LABEL, "ci", "bug", "triaged"]
FAILED = {"failure", "timed_out", "startup_failure"}
PASSED = {"success"}
ISSUE_MARKER = "<!-- docksec-ci-failure workflow={workflow} -->"
RUN_MARKER = "<!-- docksec-ci-failure run={run} -->"


def plan(conclusion: str, issue: int | None, run_reported: bool) -> str | None:
    """'open', 'update', 'close' or None."""
    if conclusion in FAILED:
        if issue is None:
            return "open"
        return None if run_reported else "update"
    if conclusion in PASSED and issue is not None:
        return "close"
    return None


def failed_jobs(jobs: list[dict]) -> list[str]:
    """One line per failed job, naming its first failed step."""
    lines = []
    for job in jobs:
        if job.get("conclusion") not in FAILED:
            continue
        steps = [s["name"] for s in job.get("steps") or [] if s.get("conclusion") in FAILED]
        where = f" (step: {steps[0]})" if steps else ""
        lines.append(f"- {job['name']}{where}")
    return lines


def find_issue(repo: str, workflow: str) -> int | None:
    marker = ISSUE_MARKER.format(workflow=workflow)
    rows = json.loads(gh("issue", "list", "-R", repo, "--state", "open", "--label", LABEL,
                         "-L", "100", "--json", "number,body"))
    matches = [r["number"] for r in rows if marker in (r["body"] or "")]
    return min(matches) if matches else None


def run_reported(repo: str, issue: int, run: str) -> bool:
    marker = RUN_MARKER.format(run=run)
    rows = json.loads(gh("api", f"repos/{repo}/issues/{issue}/comments", "--paginate",
                         "--jq", "[.[] | {body, login: .user.login}]"))
    body = gh("issue", "view", str(issue), "-R", repo, "--json", "body", "--jq", ".body")
    return marker in body or any(marker in (c["body"] or "") for c in rows
                                 if c["login"] == BOT_LOGIN)


def details(repo: str, run_id: str, run_url: str, sha: str) -> str:
    jobs = json.loads(gh("run", "view", run_id, "-R", repo, "--json", "jobs",
                         "--jq", ".jobs"))
    subject = gh("api", f"repos/{repo}/commits/{sha}", "--jq",
                 ".commit.message | split(\"\\n\")[0]").strip()
    lines = [f"Run: {run_url}", f"Commit: {sha[:7]} {subject}"]
    jobs_failed = failed_jobs(jobs)
    if jobs_failed:
        lines += ["", "Failed jobs:", *jobs_failed]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    workflow = os.environ["WORKFLOW_NAME"]
    run_id = os.environ["RUN_ID"]
    run_key = f"{run_id}-{os.environ.get('RUN_ATTEMPT', '1')}"
    run_url = os.environ["RUN_URL"]
    conclusion = os.environ["CONCLUSION"]
    sha = os.environ["HEAD_SHA"]

    issue = find_issue(repo, workflow)
    reported = issue is not None and conclusion in FAILED and run_reported(repo, issue, run_key)
    action = plan(conclusion, issue, reported)
    print(f"{workflow} {conclusion} on {sha[:7]}: issue={issue} action={action}")
    if action is None or args.dry_run:
        if args.dry_run:
            print("dry run: no changes made")
        return 0

    run_marker = RUN_MARKER.format(run=run_key)
    if action == "open":
        body = (f"The {workflow} workflow failed on main.\n\n"
                f"{details(repo, run_id, run_url, sha)}\n\n"
                "This issue updates when the workflow fails again and closes when "
                "it passes.\n\n"
                f"{ISSUE_MARKER.format(workflow=workflow)}\n{run_marker}")
        gh("issue", "create", "-R", repo, "--title", f"[CI] {workflow} is failing on main",
           "--label", ",".join(LABELS), "--body", body, write=True)
    elif action == "update":
        gh("issue", "comment", str(issue), "-R", repo, "--body",
           f"Failed again.\n\n{details(repo, run_id, run_url, sha)}\n\n{run_marker}",
           write=True)
    elif action == "close":
        gh("issue", "close", str(issue), "-R", repo, "--comment",
           f"Passing again: {run_url} (commit {sha[:7]}).", write=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
