"""The comparison rules behind qa/test_regression.py."""

import importlib.util
import sys
import unittest
from pathlib import Path

QA = Path(__file__).parent.parent / "qa"
_spec = importlib.util.spec_from_file_location("qa_regression", QA / "regression.py")
reg = importlib.util.module_from_spec(_spec)
sys.modules["qa_regression"] = reg
_spec.loader.exec_module(reg)


def payload(*items, chains=()):
    return {"vulnerabilities": [{"VulnerabilityID": i, "Severity": s} for i, s in items],
            "exploit_chains": [{"id": c} for c in chains]}


class TestNormalise(unittest.TestCase):
    def test_cve_rows_are_left_out(self):
        n = reg.normalise(payload(("CVE-2026-1", "HIGH"), ("DS002", "HIGH"), ("GHSA-x", "LOW")), 1)
        self.assertEqual(n["findings"], {"DS002": "HIGH"})

    def test_the_strongest_severity_wins_for_a_repeated_rule(self):
        n = reg.normalise(payload(("DL3008", "LOW"), ("DL3008", "MEDIUM"), ("DL3008", "LOW")), 0)
        self.assertEqual(n["findings"], {"DL3008": "MEDIUM"})

    def test_chains_are_collected(self):
        n = reg.normalise(payload(chains=["b", "a"]), 0)
        self.assertEqual(n["chains"], ["a", "b"])


class TestDiff(unittest.TestCase):
    base = {"exit": 1, "findings": {"DS001": "HIGH", "DS002": "HIGH"}, "chains": ["socket"]}

    def test_identical_builds_have_no_difference(self):
        self.assertEqual(reg.diff(self.base, self.base), ([], []))

    def test_a_lost_finding_is_a_regression(self):
        new = {**self.base, "findings": {"DS001": "HIGH"}}
        self.assertEqual(reg.diff(self.base, new)[0], ["-DS002"])

    def test_a_severity_change_is_a_regression(self):
        new = {**self.base, "findings": {"DS001": "MEDIUM", "DS002": "HIGH"}}
        self.assertEqual(reg.diff(self.base, new)[0], ["~DS001:HIGH->MEDIUM"])

    def test_an_exit_code_change_is_a_regression(self):
        new = {**self.base, "exit": 0}
        self.assertEqual(reg.diff(self.base, new)[0], ["exit:1->0"])

    def test_a_lost_chain_is_a_regression(self):
        new = {**self.base, "chains": []}
        self.assertEqual(reg.diff(self.base, new)[0], ["-chain:socket"])

    def test_new_findings_and_chains_are_only_additions(self):
        new = {**self.base, "findings": {**self.base["findings"], "DS099": "LOW"},
               "chains": ["socket", "escape"]}
        regressions, additions = reg.diff(self.base, new)
        self.assertEqual(regressions, [])
        self.assertEqual(additions, ["+DS099", "+chain:escape"])


if __name__ == "__main__":
    unittest.main()
