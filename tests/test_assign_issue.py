"""Tests for the issue assignment agent's rules and the CI failure planner.

The model call and the GitHub API are not exercised: these cover the fixed
rules that decide what the bots do with what they read.
"""

import importlib.util
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPTS = Path(__file__).parent.parent / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assign = _load("assign_issue")
ci_failure = _load("ci_failure")

OPEN = {"help wanted"}
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class ClaimTests(unittest.TestCase):
    def decide(self, intent="claim", commenter="alice", labels=OPEN, assignees=(),
               active=(), merged=False):
        return assign.decide_claim(intent, commenter, set(labels), list(assignees),
                                   list(active), merged)

    def test_open_unassigned_issue_is_assigned(self):
        self.assertEqual(self.decide(), ("assign", "assigned"))

    def test_good_first_issue_is_open_to_claim(self):
        self.assertEqual(self.decide(labels={"good first issue"}), ("assign", "assigned"))

    def test_assigned_issue_stays_with_its_assignee(self):
        self.assertEqual(self.decide(assignees=["bob"]), (None, "taken"))

    def test_repeat_claim_by_the_assignee_is_ignored(self):
        self.assertEqual(self.decide(assignees=["alice"]), (None, None))

    def test_gsoc_ideas_are_never_assigned(self):
        self.assertEqual(self.decide(labels={"gsoc-2027", "help wanted"}), (None, "gsoc"))

    def test_issue_not_open_for_contribution_is_not_assigned(self):
        self.assertEqual(self.decide(labels={"bug"}), (None, "not-open"))

    def test_newcomer_holds_one_assignment(self):
        self.assertEqual(self.decide(active=[12]), (None, "limit"))

    def test_returning_contributor_holds_up_to_three(self):
        self.assertEqual(self.decide(active=[12, 13], merged=True), ("assign", "assigned"))
        self.assertEqual(self.decide(active=[12, 13, 14], merged=True), (None, "limit"))

    def test_release_unassigns_only_the_assignee(self):
        self.assertEqual(self.decide("release", assignees=["alice"]),
                         ("unassign", "released-self"))
        self.assertEqual(self.decide("release", assignees=["bob"]), (None, None))

    def test_other_comments_change_nothing(self):
        self.assertEqual(self.decide("other"), (None, None))


class StaleTests(unittest.TestCase):
    def test_reminds_then_releases(self):
        self.assertIsNone(assign.stale_action(T0, T0, False, T0 + timedelta(days=9)))
        self.assertEqual(assign.stale_action(T0, T0, False, T0 + timedelta(days=10)), "remind")
        self.assertEqual(assign.stale_action(T0, T0, False, T0 + timedelta(days=14)), "release")

    def test_a_linked_pull_request_keeps_the_claim(self):
        self.assertIsNone(assign.stale_action(T0, T0, True, T0 + timedelta(days=60)))

    def test_a_comment_from_the_assignee_resets_the_clock(self):
        recent = T0 + timedelta(days=12)
        self.assertIsNone(assign.stale_action(T0, recent, False, T0 + timedelta(days=15)))


class StaleWorkflowTests(unittest.TestCase):
    """Active contributor and planning issues are exempt from stale closure."""

    def test_claimable_and_gsoc_labels_are_exempt_from_stale(self):
        workflow = (SCRIPTS.parent / "workflows" / "stale.yml").read_text(encoding="utf-8")
        match = re.search(r"^\s*exempt-issue-labels:(.*)$", workflow, re.MULTILINE)
        self.assertIsNotNone(match, "stale.yml has no exempt-issue-labels line")
        exempt = {label.strip() for label in match.group(1).split(",")}
        self.assertEqual((assign.OPEN_LABELS | {assign.GSOC_LABEL}) - exempt, set())


class PullRequestLinkTests(unittest.TestCase):
    def issue(self, labels=("help wanted",), assignees=()):
        return {"labels": [{"name": n} for n in labels],
                "assignees": [{"login": a} for a in assignees]}

    def test_closing_keywords_and_references_are_both_read(self):
        pr = {"title": "fix(x): thing", "body": "Fixes #12 and resolves #13. See #14.",
              "closingIssuesReferences": [{"number": 15}]}
        self.assertEqual(assign.linked_issues(pr), {12, 13, 15})

    def test_unassigned_open_issue_goes_to_the_pr_author(self):
        self.assertEqual(assign.pr_link_action("alice", self.issue(), "maint"), "assign")

    def test_issue_assigned_to_someone_else_is_flagged(self):
        self.assertEqual(assign.pr_link_action("alice", self.issue(assignees=["bob"]), "maint"),
                         "conflict")

    def test_own_issue_maintainer_issue_and_gsoc_are_left_alone(self):
        self.assertIsNone(assign.pr_link_action("alice", self.issue(assignees=["alice"]), "maint"))
        self.assertIsNone(assign.pr_link_action("alice", self.issue(assignees=["maint"]), "maint"))
        self.assertIsNone(assign.pr_link_action("alice", self.issue(labels=["gsoc-2027"]), "maint"))

    def test_issue_not_open_for_contribution_is_not_auto_assigned(self):
        self.assertIsNone(assign.pr_link_action("alice", self.issue(labels=["bug"]), "maint"))


class MissedCommentTests(unittest.TestCase):
    AT = T0 + timedelta(days=1)

    def row(self, number, minutes_ago, login="alice", type_="User", cid=1):
        return {"id": cid, "issue_url": f"https://api.github.com/repos/o/r/issues/{number}",
                "created_at": (self.AT - timedelta(minutes=minutes_ago)).isoformat(),
                "login": login, "type": type_}

    def test_recent_human_comment_on_an_open_issue_is_rehandled(self):
        rows = [self.row(7, 60, cid=99)]
        self.assertEqual(assign.missed_comments(rows, {7}, self.AT, "maint"), [(7, 99)])

    def test_comment_still_inside_its_own_run_window_is_left_alone(self):
        self.assertEqual(assign.missed_comments([self.row(7, 5)], {7}, self.AT, "maint"), [])

    def test_old_comments_are_not_reclassified_every_sweep(self):
        self.assertEqual(assign.missed_comments([self.row(7, 300)], {7}, self.AT, "maint"), [])

    def test_bots_maintainer_and_closed_or_unlabelled_issues_are_skipped(self):
        rows = [self.row(7, 60, login="dependabot[bot]", type_="Bot"),
                self.row(7, 60, login="maint"),
                self.row(8, 60)]
        self.assertEqual(assign.missed_comments(rows, {7}, self.AT, "maint"), [])


class MissedCommentCapTests(unittest.TestCase):
    def test_a_backlog_is_capped_oldest_first(self):
        at = T0 + timedelta(days=1)
        rows = [{"id": i, "issue_url": "https://api.github.com/repos/o/r/issues/7",
                 "created_at": (at - timedelta(minutes=20 + i)).isoformat(),
                 "login": "alice", "type": "User"} for i in range(assign.MAX_MISSED + 5)]
        picked = assign.missed_comments(rows, {7}, at, "maint")
        self.assertEqual(len(picked), assign.MAX_MISSED)
        self.assertEqual(picked[0], (7, assign.MAX_MISSED + 4))


class HandledCommentTests(unittest.TestCase):
    """A processed comment is never classified again, whatever it was judged."""

    def run_handle(self, already_seen):
        from unittest import mock
        issue = {"state": "OPEN", "title": "t", "labels": [{"name": "help wanted"}],
                 "assignees": []}
        comment = '{"body": "I will take this", "login": "alice", "type": "User"}'
        with mock.patch.object(assign, "load_issue", return_value=issue), \
                mock.patch.object(assign, "gh", return_value=comment), \
                mock.patch.object(assign, "comments", return_value=[]), \
                mock.patch.object(assign, "seen", return_value=already_seen), \
                mock.patch.object(assign, "mark_seen") as mark, \
                mock.patch.object(assign, "classify", return_value="other") as classify:
            assign.handle_comment("o/r", 7, 99, "maint", dry=False)
        return classify, mark

    def test_an_already_handled_other_comment_is_not_reclassified(self):
        classify, mark = self.run_handle(already_seen=True)
        classify.assert_not_called()
        mark.assert_not_called()

    def test_an_other_comment_is_marked_so_the_sweep_skips_it(self):
        classify, mark = self.run_handle(already_seen=False)
        classify.assert_called_once()
        mark.assert_called_once_with("o/r", 99, False)


class PaginationTests(unittest.TestCase):
    def test_api_rows_reads_every_page(self):
        from unittest import mock
        two_pages = '{"id": 1}\n{"id": 2}\n{"id": 3}\n'
        with mock.patch.object(assign, "gh", return_value=two_pages) as gh:
            self.assertEqual([r["id"] for r in assign.api_rows("repos/o/r/x", "{id}")], [1, 2, 3])
        self.assertEqual(gh.call_args.args[-1], ".[] | {id}")


class MessageTests(unittest.TestCase):
    def test_every_message_formats_and_never_pings(self):
        fields = {"issue": 7, "who": assign.who("bob"), "count": 1, "issues": "#3",
                  "days": 10, "left": 4, "pr": 9}
        for kind in assign.MESSAGES:
            text = assign.message(kind, **fields)
            self.assertNotRegex(text, r"@[A-Za-z0-9]", kind)


class CiFailurePlanTests(unittest.TestCase):
    def test_first_failure_opens_an_issue(self):
        self.assertEqual(ci_failure.plan("failure", None, False), "open")

    def test_repeat_failure_comments_once_per_run(self):
        self.assertEqual(ci_failure.plan("failure", 5, False), "update")
        self.assertIsNone(ci_failure.plan("failure", 5, True))

    def test_success_closes_an_open_issue(self):
        self.assertEqual(ci_failure.plan("success", 5, False), "close")
        self.assertIsNone(ci_failure.plan("success", None, False))

    def test_cancelled_and_skipped_runs_are_ignored(self):
        for conclusion in ("cancelled", "skipped", "action_required"):
            self.assertIsNone(ci_failure.plan(conclusion, 5, False))
            self.assertIsNone(ci_failure.plan(conclusion, None, False))

    def test_failed_jobs_names_the_first_failed_step(self):
        jobs = [
            {"name": "build", "conclusion": "success", "steps": []},
            {"name": "test", "conclusion": "failure", "steps": [
                {"name": "Install", "conclusion": "success"},
                {"name": "Run pytest", "conclusion": "failure"}]},
        ]
        self.assertEqual(ci_failure.failed_jobs(jobs), ["- test (step: Run pytest)"])


if __name__ == "__main__":
    unittest.main()


class SweepSmokeTests(unittest.TestCase):
    """sweep() once crashed because a local variable shadowed a helper."""

    def test_sweep_runs_end_to_end_with_no_work(self):
        from unittest import mock

        def fake_gh(*args, **kwargs):
            return "" if "--jq" in args else "[]"

        with mock.patch.object(assign, "gh", side_effect=fake_gh):
            assign.sweep("o/r", "maint", dry=True)
