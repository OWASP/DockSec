import json
import os
import tempfile
import unittest
from unittest.mock import patch

from docksec import baseline

# PkgName, and two Targets of the same finding in two builds.
SAME_FINDING = [
    ("openssl", "api:latest (alpine 3.22.8)", "api:42 (alpine 3.22.8)"),
    ("openssl", "api (alpine 3.22.8)", "api:42 (alpine 3.22.8)"),
    ("openssl", "ghcr.io/org/api:1 (debian 12.8)", "ghcr.io/org/api:2@sha256:ab12 (debian 12.8)"),
    ("openssl", "localhost:5000/api:1 (debian 12.8)", "localhost:5000/api@sha256:ab12 (debian 12.8)"),
    ("openssl", "api:1 (debian trixie/sid)", "api:2 (debian trixie/sid)"),
    ("glibc", "api:1 (amazon 2 (Karoo))", "api:2 (amazon 2 (Karoo))"),
    ("openssl", "web (nginx:1.27 (debian 12.8))", "web (nginx:1.28 (debian 12.8))"),
    ("openssl", "web (debian (debian 12.8))", "web (debian:12 (debian 12.8))"),
    ("glibc", "web (api:1 (amazon 2 (Karoo)))", "web (api:2 (amazon 2 (Karoo)))"),
    ("docker-compose", "compose.yml:web:3", "compose.yml:web:14"),
    ("docker-compose", "compose.yml:8080:3", "compose.yml:8080:4"),
    ("docker-compose", "a:b.yml:8080:3", "a:b.yml:8080:4"),
    ("docker-compose", "api:1 (debian 12.8)", "api:2 (debian 12.8)"),
]


def _fingerprint(target, pkg):
    return baseline.fingerprint({"VulnerabilityID": "CVE-1", "Target": target, "PkgName": pkg})


class TestFingerprint(unittest.TestCase):
    def test_fingerprint_stable_for_same_finding(self):
        v = {"VulnerabilityID": "CVE-2024-1", "Target": "app", "PkgName": "openssl"}
        self.assertEqual(baseline.fingerprint(v), baseline.fingerprint(dict(v)))

    def test_fingerprint_differs_on_any_field(self):
        base = {"VulnerabilityID": "CVE-2024-1", "Target": "app", "PkgName": "openssl"}
        other = {"VulnerabilityID": "CVE-2024-2", "Target": "app", "PkgName": "openssl"}
        self.assertNotEqual(baseline.fingerprint(base), baseline.fingerprint(other))

    def test_fingerprint_handles_missing_fields(self):
        self.assertEqual(baseline.fingerprint({}), "UNKNOWN||")

    def test_fingerprint_ignores_what_changes_between_builds(self):
        for pkg, before, after in SAME_FINDING:
            with self.subTest(before=before, after=after):
                self.assertEqual(_fingerprint(before, pkg), _fingerprint(after, pkg))

    def test_fingerprint_keeps_different_places_apart(self):
        for pkg, one, other in [
            ("openssl", "api:1 (alpine 3.22.8)", "web:1 (alpine 3.22.8)"),
            ("openssl", "org-a/api:1 (alpine 3.22.8)", "org-b/api:1 (alpine 3.22.8)"),
            ("openssl", "localhost:5000/api:1 (alpine 3.22.8)", "localhost:5000/web:1 (alpine 3.22.8)"),
            ("openssl", "sha256:ab12 (alpine 3.22.8)", "sha256:cd34 (alpine 3.22.8)"),
            ("openssl", "api:1 (alpine 3.22.8)", "api:1 (debian 12.8)"),
            ("openssl", "api:1 (debian 11.11)", "api:1 (debian 12.8)"),
            ("openssl", "api:1 (debian 12.8)", "api:2 (debian 12.9)"),
            ("openssl", "web (nginx:1.27 (debian 11.11))", "web (nginx:1.27 (debian 12.8))"),
            ("openssl", "web (nginx:1.27 (debian 12.8))", "db (nginx:1.27 (debian 12.8))"),
            ("openssl", "web (nginx:1.27 (debian 12.8))", "web (httpd:2.4 (debian 12.8))"),
            ("openssl", "web (nginx:1.27 (debian 12.8))", "web:1.27 (debian 12.8)"),
            ("lodash", "api/package-lock.json", "web/package-lock.json"),
            ("lodash", "web (app/package-lock.json)", "db (app/package-lock.json)"),
            ("stdlib", "api:1 (alpine 3.22.8)", "usr/bin/api"),
            ("stdlib", "web (my app/tool)", "web (my site/tool)"),
            ("stdlib", "web (my tool)", "web (my other tool)"),
            ("dockerfile", "web (Dockerfile)", "db (Dockerfile)"),
            ("docker-compose", "compose.yml:web:3", "compose.yml:db:3"),
            ("docker-compose", "compose.yml:web:3", "compose.prod.yml:web:3"),
        ]:
            with self.subTest(one=one, other=other):
                self.assertNotEqual(_fingerprint(one, pkg), _fingerprint(other, pkg))


class TestLoadSaveBaseline(unittest.TestCase):
    def test_load_missing_file_returns_empty(self):
        self.assertEqual(baseline.load_baseline("/nonexistent/path/baseline.json"), [])

    def test_save_then_load_round_trips(self):
        results = {
            "json_data": [
                {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1", "Severity": "HIGH"},
                {"VulnerabilityID": "CVE-2", "Target": "a", "PkgName": "pkg2", "Severity": "LOW"},
            ]
        }
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            baseline.save_baseline(path, results)
            loaded = baseline.load_baseline(path)
            self.assertEqual(len(loaded), 2)
            self.assertIn(baseline.fingerprint(results["json_data"][0]), loaded)

    def test_save_dedupes_identical_findings(self):
        vuln = {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1", "Severity": "HIGH"}
        results = {"json_data": [vuln, dict(vuln)]}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            baseline.save_baseline(path, results)
            with open(path) as f:
                data = json.load(f)
            self.assertEqual(len(data["fingerprints"]), 1)

    def test_save_writes_valid_json_structure(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            baseline.save_baseline(path, {"json_data": []})
            with open(path) as f:
                data = json.load(f)
            self.assertEqual(data, {"version": 2, "fingerprints": []})

    def _load(self, data):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            with open(path, "w") as f:
                json.dump(data, f)
            with patch("docksec.baseline.ui.info") as info:
                return baseline.load_baseline(path), info

    def test_load_accepts_a_file_from_an_older_version(self):
        for pkg, before, after in SAME_FINDING:
            with self.subTest(before=before, after=after):
                loaded, _ = self._load({"fingerprints": [f"CVE-1|{before}|{pkg}"]})
                self.assertEqual(loaded, [_fingerprint(after, pkg)])

    def test_load_says_when_older_entries_are_compared_differently(self):
        old = ["CVE-1|api:1 (debian 12.8)|openssl", "DL3008|Dockerfile|dockerfile"]
        _, info = self._load({"fingerprints": old})
        info.assert_called_once()
        self.assertIn("1 of its entries", info.call_args[0][0])
        for data in ({"fingerprints": old[1:]}, {"version": 2, "fingerprints": old}):
            with self.subTest(data=data):
                _, info = self._load(data)
                info.assert_not_called()

    def test_load_does_not_change_a_file_from_this_version(self):
        entry = _fingerprint("a:b.yml:8080:3", "docker-compose")
        loaded, _ = self._load({"version": 2, "fingerprints": [entry]})
        self.assertEqual(loaded, [entry])

    def test_load_leaves_entries_it_cannot_read(self):
        broken = ["", "|", "CVE-1", "CVE-1|", "CVE-1|pkg1"]
        loaded, _ = self._load({"fingerprints": broken})
        self.assertEqual(loaded, broken)

    def test_older_entry_accepts_another_tag_but_not_another_finding(self):
        saved, _ = self._load({"fingerprints": ["CVE-1|api:1 (debian 12.8)|openssl"]})
        known = {"VulnerabilityID": "CVE-1", "Target": "api:2 (debian 12.8)", "PkgName": "openssl"}
        new = [
            {**known, "VulnerabilityID": "CVE-2"},
            {**known, "PkgName": "libssl3"},
            {**known, "Target": "api:2 (debian 12.9)"},
            {**known, "Target": "web:2 (debian 12.8)"},
        ]
        self.assertEqual(baseline.new_findings({"json_data": [known] + new}, saved), new)

    def test_load_rejects_a_file_that_is_not_a_baseline(self):
        for data in (
            [], None, "a|b|c", {"fingerprints": 5}, {"fingerprints": "a|b|c"},
            {"fingerprints": {"a|b|c": 1}}, {"fingerprints": [["a"]]},
            {"fingerprints": [7]}, {"fingerprints": None},
            {"version": 3, "fingerprints": []}, {"version": None, "fingerprints": []},
        ):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "Baseline file"):
                self._load(data)

    def test_load_rejects_invalid_json(self):
        for content in (b"", b'{"fingerprints": ["CVE-1|a', b"\xff\xfe\x00"):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "baseline.json")
                with open(path, "wb") as f:
                    f.write(content)
                with self.assertRaisesRegex(ValueError, "not valid JSON"):
                    baseline.load_baseline(path)


class TestNewFindings(unittest.TestCase):
    def test_new_findings_excludes_baselined(self):
        v1 = {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1"}
        v2 = {"VulnerabilityID": "CVE-2", "Target": "a", "PkgName": "pkg2"}
        results = {"json_data": [v1, v2]}
        baseline_fps = [baseline.fingerprint(v1)]
        result = baseline.new_findings(results, baseline_fps)
        self.assertEqual(result, [v2])

    def test_new_findings_all_new_when_baseline_empty(self):
        v1 = {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1"}
        results = {"json_data": [v1]}
        self.assertEqual(baseline.new_findings(results, []), [v1])

    def test_new_findings_empty_when_all_baselined(self):
        v1 = {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1"}
        results = {"json_data": [v1]}
        self.assertEqual(baseline.new_findings(results, [baseline.fingerprint(v1)]), [])

    def test_new_findings_handles_no_findings(self):
        self.assertEqual(baseline.new_findings({"json_data": []}, []), [])


if __name__ == '__main__':
    unittest.main()
