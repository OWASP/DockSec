"""Tests for the rules that turn end-to-end failures into issues.

The model and the GitHub API are not exercised: gh is replaced with a recorder.
"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).parent.parent / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("qa_issues", SCRIPTS / "qa_issues.py")
qa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qa)

ID = "qa/test_flags.py::test_flag[--sarif]"


def failure(test_id=ID, output="usage error"):
    return {"id": test_id, "message": "exit 2", "output": output, "first_message": "exit 2"}


REPORT = {"environment": {"docksec": "DockSec 2026.12.28.1", "python": "3.13.1"}}


class TestPlan(unittest.TestCase):
    def test_new_failure_opens(self):
        self.assertEqual(qa.plan(True, False, True, None, False), "open")

    def test_repeat_failure_comments_once_per_run(self):
        self.assertEqual(qa.plan(True, False, True, 7, False), "update")
        self.assertIsNone(qa.plan(True, False, True, 7, True))

    def test_pass_closes_only_after_a_full_run(self):
        self.assertEqual(qa.plan(False, True, True, 7, False), "close")
        self.assertIsNone(qa.plan(False, True, False, 7, False))

    def test_pass_without_an_issue_does_nothing(self):
        self.assertIsNone(qa.plan(False, True, True, None, False))


class TestHelpers(unittest.TestCase):
    def test_key_is_stable_and_distinct(self):
        self.assertEqual(qa.test_key(ID), qa.test_key(ID))
        self.assertNotEqual(qa.test_key(ID), qa.test_key("qa/test_flags.py::test_flag[--json]"))
        self.assertEqual(len(qa.test_key(ID)), 12)

    def test_area_by_test_file(self):
        self.assertEqual(qa.area_label(ID), "cli")
        self.assertEqual(qa.area_label("qa/test_docs_commands.py::x"), "documentation")
        self.assertIsNone(qa.area_label("qa/test_unknown.py::x"))

    def test_clean_breaks_mentions_and_fences(self):
        out = qa.clean("ping @someone ```code```", 100)
        self.assertNotIn("@someone", out)
        self.assertNotIn("```", out)

    def test_body_has_marker_evidence_and_no_live_mention(self):
        body = qa.build_body(failure(output="oops @maintainer"), None, REPORT,
                             "https://example/run/1", "QA nightly", "1-1")
        self.assertIn(qa.MARKER.format(key=qa.test_key(ID)), body)
        self.assertIn(qa.RUN_MARKER.format(run="1-1"), body)
        self.assertIn("DockSec 2026.12.28.1", body)
        self.assertIn(f'pytest "{ID}"', body)
        self.assertNotIn("@maintainer", body)

    def test_body_includes_the_explanation_when_there_is_one(self):
        body = qa.build_body(failure(), {"summary": "It breaks.", "suspected_cause": "Unclear."},
                             REPORT, "u", "QA nightly", "1-1")
        self.assertIn("It breaks.", body)
        self.assertIn("Suspected cause: Unclear.", body)

    def test_title_uses_the_test_name(self):
        self.assertEqual(qa.title_for(failure()), "[QA] test_flags.py::test_flag[--sarif]")

    def test_explain_is_skipped_without_a_key(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(qa.explain(failure()))


class TestMain(unittest.TestCase):
    def run_main(self, report, existing=(), dry_run=False, max_new=5):
        calls = []

        def fake_gh(*args, write=False, stdin=None):
            calls.append((args, write))
            if args[:2] == ("issue", "list"):
                return json.dumps(list(existing))
            if args[0] == "api":
                return json.dumps([])
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "results.json").write_text(json.dumps(report))
            argv = ["qa_issues.py", "--results", tmp, "--max-new", str(max_new)]
            if dry_run:
                argv.append("--dry-run")
            env = {"GITHUB_REPOSITORY": "o/r", "RUN_ID": "9", "RUN_URL": "u"}
            with mock.patch.object(qa, "gh", fake_gh), mock.patch.object(sys, "argv", argv), \
                    mock.patch.dict(os.environ, env, clear=True):
                qa.main()
        return [(a, w) for a, w in calls if w]

    def report(self, confirmed=(), passed=(), pytest_args=()):
        return {**REPORT, "confirmed": list(confirmed), "passed": list(passed),
                "pytest_args": list(pytest_args)}

    def existing_issue(self, test_id=ID, number=5):
        return {"number": number, "body": qa.MARKER.format(key=qa.test_key(test_id))}

    def test_opens_an_issue_with_labels(self):
        writes = self.run_main(self.report(confirmed=[failure()]))
        self.assertEqual(len(writes), 1)
        args = writes[0][0]
        self.assertEqual(args[:2], ("issue", "create"))
        labels = args[args.index("--label") + 1]
        self.assertIn("bug", labels)
        self.assertIn("needs-maintainer-review", labels)
        self.assertNotIn("triaged", labels)
        self.assertIn("cli", labels)

    def test_dry_run_writes_nothing(self):
        self.assertEqual(self.run_main(self.report(confirmed=[failure()]), dry_run=True), [])

    def test_the_cap_limits_new_issues(self):
        fails = [failure(f"qa/test_flags.py::test_flag[{i}]") for i in range(4)]
        writes = self.run_main(self.report(confirmed=fails), max_new=2)
        self.assertEqual(len(writes), 2)

    def test_an_open_issue_gets_a_comment_not_a_duplicate(self):
        writes = self.run_main(self.report(confirmed=[failure()]), existing=[self.existing_issue()])
        self.assertEqual([w[0][:2] for w in writes], [("issue", "comment")])

    def test_a_passing_test_closes_its_issue_on_a_full_run(self):
        writes = self.run_main(self.report(passed=[ID]), existing=[self.existing_issue()])
        self.assertEqual([w[0][:2] for w in writes], [("issue", "close")])

    def test_a_partial_run_never_closes(self):
        writes = self.run_main(self.report(passed=[ID], pytest_args=["-k", "x"]),
                               existing=[self.existing_issue()])
        self.assertEqual(writes, [])

    def test_a_close_is_not_blocked_by_the_cap(self):
        other = "qa/test_flags.py::test_flag[--json]"
        writes = self.run_main(self.report(confirmed=[failure()], passed=[other]),
                               existing=[self.existing_issue(other, 8)], max_new=0)
        self.assertEqual([w[0][:2] for w in writes], [("issue", "close")])


if __name__ == "__main__":
    unittest.main()
