import json
import os
import tempfile
import unittest

from docksec import baseline

# PkgName, and two Targets of the same finding in two builds.
SAME_FINDING = [
    ("openssl", "api:latest (alpine 3.22.8)", "api:42 (alpine 3.22.9)"),
    ("openssl", "api (alpine 3.22.8)", "api:42 (alpine 3.22.8)"),
    ("openssl", "ghcr.io/org/api:1 (debian 12.8)", "ghcr.io/org/api:2@sha256:ab12 (debian 12.9)"),
    ("openssl", "localhost:5000/api:1 (debian 12.8)", "localhost:5000/api@sha256:ab12 (debian 12.8)"),
    ("openssl", "api:1 (debian trixie/sid)", "api:2 (debian 13.1)"),
    ("glibc", "api:1 (amazon 2023.6 (Amazon Linux))", "api:2 (amazon 2023.7 (Amazon Linux))"),
    ("openssl", "api:1 (debian 11.11)", "api:1 (debian 12.8)"),
    ("openssl", "api:1 (newos 1.0)", "api:2 (newos 1.1)"),
    ("openssl", "web (api:1 (newos 1.0))", "web (api@sha256:ab12 (newos 1.1))"),
    ("openssl", "web (nginx:1.27 (debian 12.8))", "web (nginx:1.28 (debian 12.9))"),
    ("openssl", "web (nginx (debian 12.8))", "web (nginx:1.28 (debian 12.8))"),
    ("openssl", "web (debian:12 (debian 12.8))", "web (debian (debian 12.9))"),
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
            self.assertEqual(data, {"fingerprints": []})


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

    def test_new_findings_accepts_older_and_current_baselines(self):
        for pkg, before, after in SAME_FINDING:
            results = {"json_data": [{"VulnerabilityID": "CVE-1", "Target": after, "PkgName": pkg}]}
            for saved in (f"CVE-1|{before}|{pkg}", _fingerprint(before, pkg)):
                with self.subTest(saved=saved, after=after):
                    self.assertEqual(baseline.new_findings(results, [saved]), [])

    def test_fingerprint_leaves_a_numeric_service_name_alone(self):
        self.assertEqual(
            _fingerprint("compose.yml:8080", "docker-compose"),
            "CVE-1|compose.yml:8080|docker-compose",
        )

    def test_new_findings_ignores_entries_it_cannot_read(self):
        findings = [
            {"VulnerabilityID": "CVE-1", "Target": "a", "PkgName": "pkg1"},
            {"VulnerabilityID": "CVE-1", "PkgName": "pkg1"},
            {"VulnerabilityID": "CVE-1"},
        ]
        broken = ["", "|", "CVE-1", "CVE-1|", "CVE-1|pkg1", "CVE-1|a", 7, None]
        self.assertEqual(baseline.new_findings({"json_data": findings}, broken), findings)

    def test_base_image_upgrade_reports_only_findings_not_in_the_baseline(self):
        saved = ["CVE-1|api:1 (debian 11.11)|openssl"]
        known = {"VulnerabilityID": "CVE-1", "Target": "api:2 (debian 12.8)", "PkgName": "openssl"}
        other_cve = {**known, "VulnerabilityID": "CVE-2"}
        other_package = {**known, "PkgName": "libssl3"}
        other_os = {**known, "Target": "api:2 (ubuntu 24.04)"}
        findings = [known, other_cve, other_package, other_os]
        self.assertEqual(
            baseline.new_findings({"json_data": findings}, saved),
            [other_cve, other_package, other_os],
        )

    def test_new_findings_handles_no_findings(self):
        self.assertEqual(baseline.new_findings({"json_data": []}, []), [])


if __name__ == '__main__':
    unittest.main()
