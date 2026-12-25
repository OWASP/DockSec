"""Label open pull requests that are ready for the maintainer to merge.

No model is involved. For every open, non-draft pull request opened by a
person, this checks the bot's review of the head commit, the checks on that
commit and whether it merges cleanly, then sets one of three labels:

  ready-to-merge           approved, every check passed, no conflicts
  needs-maintainer-review  the bot found nothing serious but could not
                           approve (a sensitive path, or tests it could not
                           judge), every check passed, no conflicts
  overlapping-pr           would be ready, but changes the same files as an
                           older ready pull request; merge that one first

A pull request that stops qualifying loses its label. Adding a label also
requests a review from the maintainer, so GitHub notifies them.

Reads use GH_TOKEN (the workflow's read-only token). Writes use BOT_TOKEN.

Usage: shepherd_prs.py [--dry-run]
Needs GH_TOKEN, BOT_TOKEN, MAINTAINER, REQUIRED_CHECKS (comma-separated check
names, matching branch protection) and GITHUB_REPOSITORY in the environment.
"""

import argparse
import json
import os
import re
import subprocess
import sys

BOT_LOGIN = "docksec-maintainer[bot]"
READY = "ready-to-merge"
NEEDS_REVIEW = "needs-maintainer-review"
OVERLAP = "overlapping-pr"
MANAGED = (READY, NEEDS_REVIEW, OVERLAP)
OVERLAP_MARKER = "<!-- docksec-overlap {a}-{b} -->"
SERIOUS = re.compile(r"\*\*(blocker|major)\*\*")
GOOD_CHECK = {"SUCCESS", "SKIPPED", "NEUTRAL"}


def gh(*args: str, write: bool = False, stdin: str | None = None) -> str:
    env = dict(os.environ)
    if write:
        env["GH_TOKEN"] = os.environ["BOT_TOKEN"]
    return subprocess.run(["gh", *args], check=True, capture_output=True,
                          text=True, env=env, input=stdin).stdout


def open_prs(repo: str) -> list[dict]:
    rows = json.loads(gh(
        "pr", "list", "-R", repo, "--state", "open", "-L", "200", "--json",
        "number,isDraft,author,headRefOid,mergeable,files,labels,"
        "statusCheckRollup,reviewDecision"))
    return [p for p in rows if not p["isDraft"] and not p["author"].get("is_bot")]


def bot_review(repo: str, pr: dict) -> str | None:
    """'approved', 'clean' or 'issues' for the bot's review of the head commit."""
    marker = f"<!-- docksec-review sha={pr['headRefOid']} -->"
    reviews = json.loads(gh("api", f"repos/{repo}/pulls/{pr['number']}/reviews",
                            "--paginate", "--jq",
                            "[.[] | {id, state, body, login: .user.login}]"))
    mine = [r for r in reviews if r["login"] == BOT_LOGIN and marker in (r["body"] or "")]
    if not mine:
        return None
    review = mine[-1]
    if review["state"] == "APPROVED":
        return "approved"
    if review["state"] != "COMMENTED":
        return "issues"
    inline = json.loads(gh("api", f"repos/{repo}/pulls/{pr['number']}/reviews/"
                           f"{review['id']}/comments", "--jq", "[.[].body]"))
    text = "\n".join([review["body"] or "", *inline])
    return "issues" if SERIOUS.search(text) else "clean"


def checks_passed(pr: dict, required: set[str]) -> bool:
    rollup = pr["statusCheckRollup"] or []
    # A run that fails to start, or a fork awaiting workflow approval, leaves
    # no check behind, so passing means the required checks are present too.
    names = {item.get("name") or item.get("context") for item in rollup}
    if not required <= names:
        return False
    for item in rollup:
        if "state" in item:  # commit status
            if item["state"] != "SUCCESS":
                return False
        elif item.get("status") != "COMPLETED" or item.get("conclusion") not in GOOD_CHECK:
            return False
    return True


def target_label(repo: str, pr: dict, required: set[str]) -> str | None:
    if pr["mergeable"] != "MERGEABLE" or not checks_passed(pr, required):
        return None
    review = bot_review(repo, pr)
    if review == "approved" or (review == "clean" and pr["reviewDecision"] == "APPROVED"):
        return READY
    if review == "clean":
        return NEEDS_REVIEW
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    maintainer = os.environ["MAINTAINER"]

    prs = sorted(open_prs(repo), key=lambda p: p["number"])
    required = {c.strip() for c in os.environ["REQUIRED_CHECKS"].split(",") if c.strip()}
    targets = {p["number"]: target_label(repo, p, required) for p in prs}

    # Among ready pull requests, the older one keeps the label; a newer one that
    # touches the same files waits, so they are not merged blind into a conflict.
    files = {p["number"]: {f["path"] for f in p["files"]} for p in prs}
    overlaps: dict[int, int] = {}
    ready = [n for n in sorted(targets) if targets[n] == READY]
    for i, newer in enumerate(ready):
        for older in ready[:i]:
            if targets[older] == READY and files[newer] & files[older]:
                targets[newer] = OVERLAP
                overlaps[newer] = older
                break

    plan = []
    for p in prs:
        n = p["number"]
        have = {lbl["name"] for lbl in p["labels"]} & set(MANAGED)
        want = {targets[n]} - {None}
        plan.append({"pr": n, "label": targets[n], "add": sorted(want - have),
                     "remove": sorted(have - want), "overlaps": overlaps.get(n)})
    print(json.dumps(plan, indent=2))
    if args.dry_run:
        print("dry run: no changes made")
        return 0

    author = {p["number"]: p["author"]["login"] for p in prs}
    for item in plan:
        n = str(item["pr"])
        if item["remove"]:
            gh("pr", "edit", n, "-R", repo, "--remove-label", ",".join(item["remove"]), write=True)
        if not item["add"]:
            continue
        gh("pr", "edit", n, "-R", repo, "--add-label", ",".join(item["add"]), write=True)
        if item["overlaps"]:
            marker = OVERLAP_MARKER.format(a=item["overlaps"], b=n)
            bodies = gh("api", f"repos/{repo}/issues/{n}/comments", "--paginate",
                        "--jq", "[.[].body]")
            if marker not in bodies:
                gh("pr", "comment", n, "-R", repo, "--body",
                   f"This changes the same files as #{item['overlaps']}, which is also "
                   f"ready to merge. Holding this one until that is merged or closed, "
                   f"then it may need a rebase.\n\n{marker}", write=True)
        elif author[item["pr"]] != maintainer:
            gh("api", "-X", "POST", f"repos/{repo}/pulls/{n}/requested_reviewers",
               "-f", f"reviewers[]={maintainer}", write=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
