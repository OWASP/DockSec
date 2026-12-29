"""The end-to-end runner decides what counts as a failure, so its rules are tested."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("run_qa", REPO / "qa" / "run_qa.py")
run_qa = importlib.util.module_from_spec(_spec)
sys.modules["run_qa"] = run_qa
_spec.loader.exec_module(run_qa)

JUNIT = """<?xml version="1.0"?>
<testsuites><testsuite name="pytest" tests="4">
  <testcase classname="qa.test_flags" name="test_flag[--json]"/>
  <testcase classname="qa.test_flags" name="test_flag[--sarif]">
    <failure message="exit 2">usage error</failure></testcase>
  <testcase classname="qa.test_x.TestThing" name="test_a"><error message="boom">trace</error></testcase>
  <testcase classname="qa.test_y" name="test_skipped"><skipped message="no docker"/></testcase>
</testsuite></testsuites>
"""


class TestRunQa(unittest.TestCase):
    def parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.xml"
            path.write_text(text)
            return run_qa.parse_junit(path)

    def test_node_ids_round_trip_to_pytest_ids(self):
        self.assertEqual(run_qa.node_id("qa.test_flags", "test_flag[--json]"),
                         "qa/test_flags.py::test_flag[--json]")
        self.assertEqual(run_qa.node_id("qa.test_x.TestThing", "test_a"),
                         "qa/test_x.py::TestThing::test_a")

    def test_junit_statuses(self):
        results = self.parse(JUNIT)
        self.assertEqual(results["qa/test_flags.py::test_flag[--json]"]["status"], "passed")
        self.assertEqual(results["qa/test_flags.py::test_flag[--sarif]"]["status"], "failed")
        self.assertEqual(results["qa/test_x.py::TestThing::test_a"]["status"], "failed")
        self.assertEqual(results["qa/test_y.py::test_skipped"]["status"], "skipped")

    def test_a_failure_that_repeats_is_confirmed(self):
        first = self.parse(JUNIT)
        verdict = run_qa.classify(first, first)
        self.assertEqual({f["id"] for f in verdict["confirmed"]},
                         {"qa/test_flags.py::test_flag[--sarif]", "qa/test_x.py::TestThing::test_a"})
        self.assertEqual(verdict["flaky"], [])

    def test_a_failure_that_passes_on_rerun_is_flaky(self):
        first = self.parse(JUNIT)
        rerun = {"qa/test_flags.py::test_flag[--sarif]": {"status": "passed", "message": "", "output": ""},
                 "qa/test_x.py::TestThing::test_a": {"status": "failed", "message": "boom", "output": "t"}}
        verdict = run_qa.classify(first, rerun)
        self.assertEqual([f["id"] for f in verdict["flaky"]], ["qa/test_flags.py::test_flag[--sarif]"])
        self.assertEqual([f["id"] for f in verdict["confirmed"]], ["qa/test_x.py::TestThing::test_a"])

    def test_a_missing_rerun_result_is_not_confirmed(self):
        verdict = run_qa.classify(self.parse(JUNIT), {})
        self.assertEqual(verdict["confirmed"], [])
        self.assertEqual(len(verdict["flaky"]), 2)

    def test_counts(self):
        self.assertEqual(run_qa.counts(self.parse(JUNIT)), {"passed": 1, "failed": 2, "skipped": 1})


if __name__ == "__main__":
    unittest.main()
