import json
import os
import tempfile
import unittest
from unittest.mock import patch

from docksec import baseline
from docksec.compose_scanner import ComposeScanner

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
            self.assertIn(f"{baseline.fingerprint(results['json_data'][0])}|HIGH", loaded)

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
            self.assertEqual(data, {"version": 4, "fingerprints": []})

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

    def test_load_asks_to_save_a_file_from_an_older_version_again(self):
        old = ["CVE-1|api (debian 12.8)|openssl"]
        for data in (
            {"fingerprints": old},
            {"version": 2, "fingerprints": old},
            {"version": 3, "fingerprints": [
                f"{old[0]}|HIGH", "image-unsigned|ghcr.io/acme/api:42|ghcr.io/acme/api|MEDIUM",
            ]},
        ):
            with self.subTest(data=data):
                _, info = self._load(data)
                info.assert_called_once()
                self.assertIn("--update-baseline", info.call_args[0][0])
        for data in (
            {"fingerprints": []},
            {"version": 2, "fingerprints": []},
            {"version": 3, "fingerprints": []},
            # Nothing to rewrite, so no reason to ask for a new save.
            {"version": 3, "fingerprints": [
                f"{old[0]}|HIGH", "image-unsigned|ghcr.io/acme/api|ghcr.io/acme/api|MEDIUM",
            ]},
            {"version": 4, "fingerprints": [f"{old[0]}|HIGH"]},
        ):
            with self.subTest(data=data):
                _, info = self._load(data)
                info.assert_not_called()

    def test_load_does_not_change_a_file_from_this_version(self):
        entry = _fingerprint("a:b.yml:8080:3", "docker-compose")
        for version, saved in ((2, entry), (3, f"{entry}|HIGH"), (4, f"{entry}|HIGH")):
            with self.subTest(version=version):
                loaded, _ = self._load({"version": version, "fingerprints": [saved]})
                self.assertEqual(loaded, [saved])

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

    def _save_and_load(self, target, saved_in, loaded_in, pkg="dockerfile"):
        """Save a finding in one checkout and load the baseline in another."""
        finding = {"VulnerabilityID": "DL3006", "PkgName": pkg, "Severity": "HIGH"}
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            for checkout in (saved_in, loaded_in):
                os.makedirs(os.path.join(root, checkout, "ci"), exist_ok=True)
            path = os.path.join(root, saved_in, "ci", "baseline.json")
            before = {**finding, "Target": target.format(repo=os.path.join(root, saved_in))}
            after = {**finding, "Target": target.format(repo=os.path.join(root, loaded_in))}
            baseline.save_baseline(path, {"json_data": [before]})
            with open(path) as f:
                content = f.read()
            copy = os.path.join(root, loaded_in, "ci", "baseline.json")
            with open(copy, "w") as f:
                f.write(content)
            new = baseline.new_findings({"json_data": [after]}, baseline.load_baseline(copy))
            return new, content, root

    def test_dockerfile_finding_is_known_in_another_checkout(self):
        for target, pkg in [
            ("{repo}/Dockerfile", "dockerfile"),
            ("{repo}/ci/Dockerfile", "dockerfile"),
            ("{repo}/my app (old)/Dockerfile", "dockerfile"),
            ("{repo}/a|b/Dockerfile", "dockerfile"),
            ("{repo}/ci/..data/Dockerfile", "dockerfile"),
            ("web ({repo}/web/Dockerfile)", "dockerfile"),
            ("{repo}/Dockerfile", "ghcr.io/org/base"),
        ]:
            for saved_in, loaded_in in [("alice", "alice"), ("alice", "builds/42/repo")]:
                with self.subTest(target=target, pkg=pkg, loaded_in=loaded_in):
                    new, content, root = self._save_and_load(target, saved_in, loaded_in, pkg)
                    self.assertEqual(new, [])
                    self.assertNotIn(root, content)

    def test_dockerfile_in_another_folder_is_new(self):
        saved = {"VulnerabilityID": "DL3006", "PkgName": "dockerfile", "Severity": "HIGH"}
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            path = os.path.join(root, "baseline.json")
            baseline.save_baseline(path, {"json_data": [{**saved, "Target": f"{root}/api/Dockerfile"}]})
            others = [
                {**saved, "Target": target}
                for target in (
                    f"{root}/web/Dockerfile", f"{root}/Dockerfile", f"{root}/api/Dockerfile.dev",
                    f"{root}/x/api/Dockerfile", f"web ({root}/api/Dockerfile)",
                )
            ]
            self.assertEqual(
                baseline.new_findings({"json_data": others}, baseline.load_baseline(path)), others
            )

    def test_baseline_path_without_a_folder_or_through_a_symlink(self):
        finding = {"VulnerabilityID": "DL3006", "PkgName": "dockerfile", "Severity": "HIGH"}
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            os.mkdir(os.path.join(root, "repo"))
            os.symlink(os.path.join(root, "repo"), os.path.join(root, "link"))
            finding["Target"] = f"{root}/repo/Dockerfile"
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(os.path.join(root, "link"))
            for path in ("b.json", "./b.json", f"{root}/link/b.json", f"{root}/repo/b.json"):
                with self.subTest(path=path):
                    baseline.save_baseline(path, {"json_data": [finding]})
                    with open(path) as f:
                        self.assertEqual(
                            json.load(f)["fingerprints"], ["DL3006|./Dockerfile|dockerfile|HIGH"]
                        )
                    self.assertEqual(
                        baseline.new_findings({"json_data": [finding]}, baseline.load_baseline(path)), []
                    )

    def test_load_accepts_absolute_paths_from_an_older_version(self):
        for target in ("/repo/Dockerfile", "web (/repo/web/Dockerfile)"):
            for data in ({}, {"version": 2}):
                with self.subTest(target=target, data=data):
                    loaded, _ = self._load({**data, "fingerprints": [f"CVE-1|{target}|dockerfile"]})
                    self.assertEqual(loaded, [_fingerprint(target, "dockerfile")])

    def test_save_does_not_change_what_is_not_a_file_path(self):
        for target, pkg in [
            ("api:1 (alpine 3.22.8)", "openssl"), ("web (nginx:1.27 (debian 12.8))", "openssl"),
            ("app/package-lock.json", "lodash"), ("usr/bin/api", "stdlib"),
            ("compose.yml:web:3", "docker-compose"), ("", ""),
        ]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "baseline.json")
                finding = {"VulnerabilityID": "CVE-1", "Target": target, "PkgName": pkg, "Severity": "HIGH"}
                baseline.save_baseline(path, {"json_data": [finding]})
                with open(path) as f:
                    self.assertEqual(json.load(f)["fingerprints"], [f"{_fingerprint(target, pkg)}|HIGH"])
                self.assertEqual(baseline.load_baseline(path), [f"{_fingerprint(target, pkg)}|HIGH"])

    def test_load_rejects_a_file_that_is_not_a_baseline(self):
        for data in (
            [], None, "a|b|c", {"fingerprints": 5}, {"fingerprints": "a|b|c"},
            {"fingerprints": {"a|b|c": 1}}, {"fingerprints": [["a"]]},
            {"fingerprints": [7]}, {"fingerprints": None},
            {"version": 5, "fingerprints": []}, {"version": None, "fingerprints": []},
        ):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "Baseline file"):
                self._load(data)

    def test_load_rejects_an_entry_without_a_valid_severity(self):
        known = "DS031|./Dockerfile|dockerfile"
        for version in (3, 4):
            for entry in (
                known, f"{known}|", f"{known}|CRITCAL", f"{known}|high", f"{known}|UNKNOWN",
                f"{known}|HIGH ", "HIGH", "|HIGH", "",
            ):
                with self.subTest(version=version, entry=entry), self.assertRaisesRegex(
                    ValueError, "end with a severity"
                ):
                    self._load({"version": version, "fingerprints": [f"{known}|HIGH", entry]})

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


class TestAcceptedOnlyOnce(unittest.TestCase):
    """What was accepted must not let something else through."""

    RULE = {"VulnerabilityID": "DS031", "Target": "/repo/Dockerfile", "PkgName": "dockerfile"}
    PACKAGE = {
        "VulnerabilityID": "CVE-1", "Target": "Node.js", "PkgName": "lodash", "InstalledVersion": "4.17.0"
    }

    def _new(self, before, after):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            baseline.save_baseline(path, {"json_data": before})
            return baseline.new_findings({"json_data": after}, baseline.load_baseline(path))

    def test_accepts_the_same_or_a_lower_severity_only(self):
        for finding in (self.RULE, self.PACKAGE):
            for before, after, is_new in [
                ("HIGH", "HIGH", False), ("HIGH", "MEDIUM", False), ("HIGH", "UNKNOWN", False),
                ("HIGH", None, False), ("high", "HIGH", False),
                ("HIGH", "CRITICAL", True), ("LOW", "MEDIUM", True),
            ]:
                with self.subTest(pkg=finding["PkgName"], before=before, after=after):
                    current = {**finding, "Severity": after}
                    new = self._new([{**finding, "Severity": before}], [current])
                    self.assertEqual(new, [current] if is_new else [])

    def test_one_entry_accepts_one_match_of_a_file_rule(self):
        for before, after, new in [
            (["HIGH"], ["HIGH", "HIGH"], ["HIGH"]),
            (["HIGH", "HIGH"], ["HIGH", "HIGH"], []),
            (["HIGH", "HIGH"], ["HIGH"], []),
            (["HIGH", "HIGH"], ["HIGH", "HIGH", "LOW"], ["LOW"]),
            (["HIGH", "LOW"], ["LOW", "HIGH"], []),
            (["HIGH", "LOW"], ["HIGH", "HIGH"], ["HIGH"]),
            (["LOW", "HIGH"], ["MEDIUM", "CRITICAL"], ["CRITICAL"]),
            (["HIGH"], ["UNKNOWN", "HIGH"], ["UNKNOWN"]),
            (["HIGH", "LOW"], ["UNKNOWN", "LOW", "HIGH"], ["UNKNOWN"]),
            (["HIGH", "LOW"], [None, "HIGH"], []),
            (["LOW"], ["UNKNOWN", "HIGH"], ["HIGH"]),
        ]:
            with self.subTest(before=before, after=after):
                found = self._new(
                    [{**self.RULE, "Severity": level} for level in before],
                    [{**self.RULE, "Severity": level} for level in after],
                )
                self.assertEqual([v["Severity"] for v in found], new)

    def test_another_copy_of_an_accepted_package_is_known(self):
        copy = {**self.PACKAGE, "Severity": "HIGH"}
        self.assertEqual(self._new([copy], [copy, {**copy, "InstalledVersion": "4.17.1"}]), [])
        worse = {**copy, "Severity": "CRITICAL"}
        self.assertEqual(self._new([copy, copy], [copy, worse]), [worse])

    def test_older_entry_accepts_every_match_as_before(self):
        path_finding = {**self.RULE, "Severity": "CRITICAL"}
        port = {
            "VulnerabilityID": "compose-port", "Target": "compose.yml:db:4",
            "PkgName": "docker-compose", "Severity": "HIGH", "Subject": "5432",
        }
        old = ["DS031|/repo/Dockerfile|dockerfile", "compose-port|compose.yml:db|docker-compose"]
        findings = [path_finding, path_finding, port, {**port, "Subject": "6379"}]
        self.assertEqual(baseline.new_findings({"json_data": findings}, old), [])


class TestComposeRules(unittest.TestCase):
    """A compose rule can match several things in one service."""

    SERVICE = """\
services:
  web:
    image: alpine:3.22
    cap_add: [{cap_add}]
    volumes: [{volumes}]
    ports: [{ports}]
    environment: {environment}
    security_opt: [{security_opt}]
"""
    ACCEPTED = {
        "cap_add": "NET_ADMIN", "volumes": "/sys:/host/sys:ro", "ports": "'5432:5432'",
        "environment": "{API_TOKEN: abc123}", "security_opt": "'seccomp:unconfined'",
    }

    def _findings(self, folder, prefix="", **changes):
        path = os.path.join(folder, "compose.yml")
        with open(path, "w") as f:
            f.write(prefix + self.SERVICE.format(**{**self.ACCEPTED, **changes}))
        scanner = ComposeScanner(path)
        self.assertTrue(scanner.parse())
        return scanner.scan()

    def _new(self, **changes):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            baseline.save_baseline(path, {"json_data": self._findings(d)})
            with open(path) as f:
                self.assertNotIn("abc123", f.read())
            new = baseline.new_findings(
                {"json_data": self._findings(d, **changes)}, baseline.load_baseline(path)
            )
            return [(v["VulnerabilityID"], v["Subject"]) for v in new]

    def test_added_or_replaced_match_is_new(self):
        cap, mount, port, secret, option = (
            "compose-dangerous-capabilities", "compose-sensitive-host-mount",
            "compose-port-bound-all-interfaces", "compose-plaintext-secret-env",
            "compose-disabled-security-opt",
        )
        for changes, new in [
            ({"cap_add": "NET_ADMIN, SYS_ADMIN"}, (cap, "SYS_ADMIN")),
            ({"cap_add": "ALL"}, (cap, "ALL")),
            ({"volumes": "'/sys:/host/sys:ro', '/:/host'"}, (mount, "/")),
            ({"volumes": "'/:/host'"}, (mount, "/")),
            ({"ports": "'5432:5432', '6379:6379'"}, (port, "6379")),
            ({"environment": "{API_TOKEN: abc123, DB_PASSWORD: hunter2}"}, (secret, "DB_PASSWORD")),
            ({"environment": "['API_TOKEN=abc123', 'DB_PASSWORD=hunter2']"}, (secret, "DB_PASSWORD")),
            ({"security_opt": "'seccomp:unconfined', 'apparmor=unconfined'"}, (option, "apparmor")),
        ]:
            with self.subTest(changes=changes):
                self.assertEqual(self._new(**changes), [new])

    def test_another_spelling_order_or_line_is_known(self):
        for changes in [
            {}, {"prefix": "# a comment\n\n"},
            {"cap_add": "cap_net_admin"}, {"cap_add": "CHOWN, NET_ADMIN"},
            {"volumes": "/sys/:/host/sys"},
            {"volumes": "{type: bind, source: /sys, target: /x}"},
            {"ports": "'127.0.0.1:6379:6379', '0.0.0.0:5432:5432'"},
            {"environment": "['API_TOKEN=another']"}, {"security_opt": "'seccomp=unconfined'"},
            {"cap_add": "", "ports": ""},
        ]:
            with self.subTest(changes=changes):
                self.assertEqual(self._new(**changes), [])


class TestProvenanceBaseline(unittest.TestCase):
    def test_bare_image_reference_tag_and_digest_change_is_known(self):
        cases = [
            ("ghcr.io/acme/api", "ghcr.io/acme/api:42", "ghcr.io/acme/api:43"),
            ("ghcr.io/acme/api", "ghcr.io/acme/api:42", "ghcr.io/acme/api@sha256:ab12"),
            ("ghcr.io/acme/api", "ghcr.io/acme/api:42@sha256:ab12", "ghcr.io/acme/api:43@sha256:cd34"),
            ("localhost:5000/api", "localhost:5000/api:1", "localhost:5000/api:2"),
            ("localhost:5000/api", "localhost:5000/api", "localhost:5000/api:2"),
            ("python", "python:3.12", "python:3.13"),
            ("my.app", "my.app:1", "my.app:2"),
        ]
        for repo, before, after in cases:
            with self.subTest(before=before, after=after):
                with tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "baseline.json")
                    first = {
                        "VulnerabilityID": "image-unsigned",
                        "Target": before,
                        "PkgName": repo,
                        "Severity": "MEDIUM",
                    }
                    second = {**first, "Target": after}
                    baseline.save_baseline(path, {"json_data": [first]})
                    loaded = baseline.load_baseline(path)
                    self.assertEqual(baseline.new_findings({"json_data": [second]}, loaded), [])

    def test_bare_image_reference_keeps_different_repos_and_sha256_ids_apart(self):
        self.assertNotEqual(
            baseline.fingerprint({
                "VulnerabilityID": "image-unsigned",
                "Target": "localhost:5000/api:1",
                "PkgName": "localhost:5000/api",
            }),
            baseline.fingerprint({
                "VulnerabilityID": "image-unsigned",
                "Target": "localhost:5000/web:1",
                "PkgName": "localhost:5000/web",
            }),
        )
        self.assertNotEqual(
            baseline.fingerprint({
                "VulnerabilityID": "image-unsigned",
                "Target": "sha256:ab12",
                "PkgName": "sha256:ab12",
            }),
            baseline.fingerprint({
                "VulnerabilityID": "image-unsigned",
                "Target": "sha256:cd34",
                "PkgName": "sha256:cd34",
            }),
        )
        # Prefix mismatches must not be stripped.
        for target, pkg in (
            ("localhost:5000/api", "localhost"),
            ("api:1", "a"),
        ):
            with self.subTest(target=target, pkg=pkg):
                self.assertEqual(
                    baseline.fingerprint({
                        "VulnerabilityID": "image-unsigned",
                        "Target": target,
                        "PkgName": pkg,
                    }),
                    f"image-unsigned|{target}|{pkg}",
                )
        # Single-segment repositories containing dots follow split_reference.
        self.assertEqual(
            baseline.fingerprint({
                "VulnerabilityID": "image-unsigned",
                "Target": "my.app:1",
                "PkgName": "my.app",
            }),
            "image-unsigned|my.app|my.app",
        )

    def test_verify_images_resolves_relative_dockerfile_path_for_baseline(self):
        from types import SimpleNamespace
        from docksec import cli, provenance

        check = provenance.ImageCheck(
            image="python:3.12",
            status=provenance.UNSIGNED,
            line=1,
        )
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            dockerfile = os.path.join(root, "Dockerfile")
            with open(dockerfile, "w") as f:
                f.write("FROM python:3.12\n")
            baseline_path = os.path.join(root, ".docksec-baseline.json")
            args = SimpleNamespace(
                compose=None,
                image_only=False,
                dockerfile="./Dockerfile",
                image=None,
                offline=True,
            )
            fake_out = SimpleNamespace(
                section=lambda *a, **k: None,
                success=lambda *a, **k: None,
                info=lambda *a, **k: None,
                warn=lambda *a, **k: None,
            )
            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                first_results = {"json_data": [], "dockerfile_path": dockerfile}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, args, [], first_results)
                baseline.save_baseline(baseline_path, first_results)

                second_results = {"json_data": [], "dockerfile_path": dockerfile}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, args, [], second_results)
                loaded = baseline.load_baseline(baseline_path)
                self.assertEqual(baseline.new_findings(second_results, loaded), [])
            finally:
                os.chdir(prev_cwd)

    def test_non_provenance_finding_with_matching_prefix_is_not_stripped(self):
        first = {"VulnerabilityID": "CVE-2026-0001", "Target": "app:1", "PkgName": "app"}
        second = {"VulnerabilityID": "CVE-2026-0001", "Target": "app:2", "PkgName": "app"}
        self.assertEqual(baseline.fingerprint(first), "CVE-2026-0001|app:1|app")
        self.assertNotEqual(baseline.fingerprint(first), baseline.fingerprint(second))

    def test_wrong_signer_bare_image_keeps_tag_and_digest_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            first = {
                "VulnerabilityID": "image-unexpected-signer",
                "Target": "ghcr.io/acme/api:42",
                "PkgName": "ghcr.io/acme/api",
                "Severity": "HIGH",
            }
            baseline.save_baseline(path, {"json_data": [first]})
            loaded = baseline.load_baseline(path)
            self.assertEqual(baseline.new_findings({"json_data": [first]}, loaded), [])
            other_tag = {**first, "Target": "ghcr.io/acme/api:43"}
            other_digest = {**first, "Target": "ghcr.io/acme/api@sha256:ab12"}
            self.assertEqual(
                baseline.new_findings({"json_data": [other_tag, other_digest]}, loaded),
                [other_tag, other_digest],
            )

    def test_old_v3_provenance_entry_with_tag_matches_after_upgrade(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            with open(path, "w") as f:
                json.dump(
                    {
                        "version": 3,
                        "fingerprints": [
                            "image-unsigned|ghcr.io/acme/api:42|ghcr.io/acme/api|MEDIUM",
                            "image-unexpected-signer|ghcr.io/acme/web@sha256:ab12|ghcr.io/acme/web|HIGH",
                            "compose-port-bound-all-interfaces|compose.yml:db:5432|docker-compose|HIGH",
                        ],
                    },
                    f,
                )
            with patch("docksec.baseline.ui.info") as info:
                loaded = baseline.load_baseline(path)
            info.assert_called_once()
            message = info.call_args[0][0]
            self.assertIn("--update-baseline", message)
            self.assertIn("in memory", message)
            self.assertIn("file on disk is unchanged", message)
            findings = [
                {
                    "VulnerabilityID": "image-unsigned",
                    "Target": "ghcr.io/acme/api:42",
                    "PkgName": "ghcr.io/acme/api",
                    "Severity": "MEDIUM",
                },
                {
                    "VulnerabilityID": "image-unexpected-signer",
                    "Target": "ghcr.io/acme/web@sha256:ab12",
                    "PkgName": "ghcr.io/acme/web",
                    "Severity": "HIGH",
                },
                {
                    "VulnerabilityID": "compose-port-bound-all-interfaces",
                    "Target": "compose.yml:db:4",
                    "PkgName": "docker-compose",
                    "Severity": "HIGH",
                    "Subject": "5432",
                },
            ]
            self.assertEqual(baseline.new_findings({"json_data": findings}, loaded), [])
            # Ensure tag updates match migrated image-unsigned entries.
            findings[0] = {**findings[0], "Target": "ghcr.io/acme/api:43"}
            self.assertEqual(baseline.new_findings({"json_data": findings}, loaded), [])
            # Ensure image-unexpected-signer keeps its tag/digest so a different tag is new.
            new_signer_tag = {**findings[1], "Target": "ghcr.io/acme/web:99"}
            self.assertEqual(
                baseline.new_findings({"json_data": [new_signer_tag]}, loaded),
                [new_signer_tag],
            )
            # Ensure compose numeric subject was not stripped during load.
            other_port = {**findings[2], "Subject": "6379"}
            self.assertEqual(
                baseline.new_findings({"json_data": [findings[2], other_port]}, loaded),
                [other_port],
            )

    def test_dockerfile_targeted_provenance_entries_are_left_untouched_on_load(self):
        """A provenance finding tied to a Dockerfile line has the Dockerfile path
        as Target. Loading an older file must not treat a colon in that path as a tag."""
        for target, pkg in (
            ("./Dockerfile", "python"),
            ("./ci/Dockerfile", "ghcr.io/acme/api"),
            ("./app:1/Dockerfile", "app"),
            ("/repo/app:1/Dockerfile", "app"),
            ("/repo/dir:1/Dockerfile", "ghcr.io/acme/api"),
        ):
            for version in (2, 3):
                with self.subTest(target=target, pkg=pkg, version=version), \
                        tempfile.TemporaryDirectory() as d:
                    root = os.path.realpath(d)
                    path = os.path.join(root, "baseline.json")
                    known = f"image-unsigned|{target}|{pkg}"
                    saved = known if version == 2 else f"{known}|MEDIUM"
                    with open(path, "w") as f:
                        json.dump({"version": version, "fingerprints": [saved]}, f)
                    with patch("docksec.baseline.ui.info") as info:
                        loaded = baseline.load_baseline(path)
                    absolute = baseline._to_absolute(known, root)
                    self.assertEqual(
                        loaded, [absolute if version == 2 else f"{absolute}|MEDIUM"]
                    )
                    if version == 3:
                        info.assert_not_called()
                    finding = {
                        "VulnerabilityID": "image-unsigned",
                        "Target": absolute.split("|")[1],
                        "PkgName": pkg,
                        "Severity": "MEDIUM",
                        "Line": 1,
                    }
                    self.assertEqual(baseline.new_findings({"json_data": [finding]}, loaded), [])

    def test_v3_legacy_unprefixed_relative_dockerfile_targets_match_on_load(self):
        """Older v3 baselines saved unprefixed relative Dockerfile paths (such as
        Dockerfile or app:1/Dockerfile) before paths were resolved. Loading them
        resolves the path against the baseline folder without stripping colons."""
        from types import SimpleNamespace
        from docksec import cli, provenance

        fake_out = SimpleNamespace(
            section=lambda *a, **k: None,
            success=lambda *a, **k: None,
            info=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        cases = (
            ("Dockerfile", "python:3.12", "python", provenance.UNSIGNED, "image-unsigned", "MEDIUM"),
            ("ci/Dockerfile", "ghcr.io/acme/api:1", "ghcr.io/acme/api", provenance.UNEXPECTED, "image-unexpected-signer", "HIGH"),
            ("app:1/Dockerfile", "app:2", "app", provenance.UNSIGNED, "image-unsigned", "MEDIUM"),
        )
        for rel_path, image, pkg, status, rule, severity in cases:
            with self.subTest(rel_path=rel_path, rule=rule), tempfile.TemporaryDirectory() as d:
                root = os.path.realpath(d)
                dockerfile = os.path.join(root, rel_path)
                os.makedirs(os.path.dirname(dockerfile), exist_ok=True)
                with open(dockerfile, "w") as f:
                    f.write(f"FROM {image}\n")
                baseline_path = os.path.join(root, ".docksec-baseline.json")
                original = {
                    "version": 3,
                    "fingerprints": [f"{rule}|{rel_path}|{pkg}|{severity}"],
                }
                with open(baseline_path, "w") as f:
                    json.dump(original, f)

                prev_cwd = os.getcwd()
                try:
                    os.chdir(root)
                    with patch("docksec.baseline.ui.info") as info:
                        loaded = baseline.load_baseline(baseline_path)
                    info.assert_called_once()
                    self.assertIn("--update-baseline", info.call_args[0][0])
                    self.assertEqual(loaded, [f"{rule}|{dockerfile}|{pkg}|{severity}"])
                    # Loading never rewrites the baseline file on disk.
                    with open(baseline_path) as f:
                        self.assertEqual(json.load(f), original)

                    check = provenance.ImageCheck(image=image, status=status, line=1)
                    args = SimpleNamespace(
                        compose=None,
                        image_only=False,
                        dockerfile=rel_path,
                        image=None,
                        offline=True,
                    )
                    results = {"json_data": []}
                    with patch("docksec.provenance.check_images", return_value=[check]):
                        cli._verify_images(fake_out, args, [], results)
                finally:
                    os.chdir(prev_cwd)
                self.assertEqual(baseline.new_findings(results, loaded), [])

    def test_v3_legacy_dockerfile_target_with_baseline_in_subdirectory_and_symlink(self):
        """Legacy unprefixed Dockerfile targets were relative to the scan CWD,
        not the baseline directory, and symlinked Dockerfiles must canonicalize
        to the same realpath produced by _verify_images."""
        from types import SimpleNamespace
        from docksec import cli, provenance

        fake_out = SimpleNamespace(
            section=lambda *a, **k: None,
            success=lambda *a, **k: None,
            info=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        check = provenance.ImageCheck(
            image="python:3.12", status=provenance.UNSIGNED, line=1
        )
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            docker_dir = os.path.join(root, "docker")
            ci_dir = os.path.join(root, "ci")
            os.makedirs(docker_dir)
            os.makedirs(ci_dir)
            real_df = os.path.join(docker_dir, "Dockerfile")
            with open(real_df, "w") as f:
                f.write("FROM python:3.12\n")
            link_df = os.path.join(root, "Dockerfile")
            os.symlink(real_df, link_df)

            # Case 1: unprefixed "Dockerfile" stored in ci/baseline.json.
            sub_baseline = os.path.join(ci_dir, "baseline.json")
            with open(sub_baseline, "w") as f:
                json.dump(
                    {
                        "version": 3,
                        "fingerprints": ["image-unsigned|Dockerfile|python|MEDIUM"],
                    },
                    f,
                )
            # Case 2: "./Dockerfile" symlink target stored in root baseline.
            root_baseline = os.path.join(root, ".docksec-baseline.json")
            with open(root_baseline, "w") as f:
                json.dump(
                    {
                        "version": 3,
                        "fingerprints": ["image-unsigned|./Dockerfile|python|MEDIUM"],
                    },
                    f,
                )

            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                args = SimpleNamespace(
                    compose=None,
                    image_only=False,
                    dockerfile="Dockerfile",
                    image=None,
                    offline=True,
                )
                results = {"json_data": []}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, args, [], results)

                for bpath in (sub_baseline, root_baseline):
                    with self.subTest(baseline=bpath):
                        with patch("docksec.baseline.ui.info") as info:
                            loaded = baseline.load_baseline(bpath)
                        info.assert_called_once()
                        self.assertEqual(
                            loaded, [f"image-unsigned|{real_df}|python|MEDIUM"]
                        )
                        self.assertEqual(baseline.new_findings(results, loaded), [])
            finally:
                os.chdir(prev_cwd)

    def test_v4_baseline_entries_are_not_rewritten_on_load(self):
        entry = "image-unsigned|ghcr.io/acme/api:42|ghcr.io/acme/api|MEDIUM"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            with open(path, "w") as f:
                json.dump({"version": 4, "fingerprints": [entry]}, f)
            with patch("docksec.baseline.ui.info") as info:
                loaded = baseline.load_baseline(path)
        info.assert_not_called()
        self.assertEqual(loaded, [entry])

    def test_v2_tagged_provenance_entry_normalizes_and_reports_migration(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "baseline.json")
            with open(path, "w") as f:
                json.dump(
                    {
                        "version": 2,
                        "fingerprints": [
                            "image-unsigned|ghcr.io/acme/api:42|ghcr.io/acme/api",
                        ],
                    },
                    f,
                )
            with patch("docksec.baseline.ui.info") as info:
                loaded = baseline.load_baseline(path)
        info.assert_called_once()
        message = info.call_args[0][0]
        self.assertIn("--update-baseline", message)
        self.assertIn("normalized in memory without tags or digests", message)
        self.assertNotIn("accept that many findings", message)
        self.assertEqual(loaded, ["image-unsigned|ghcr.io/acme/api|ghcr.io/acme/api"])

        # Same repository with a new build tag passes the ratchet (parity with _IMAGE_TARGET).
        same_repo_new_tag = {
            "VulnerabilityID": "image-unsigned",
            "Target": "ghcr.io/acme/api:99",
            "PkgName": "ghcr.io/acme/api",
            "Severity": "MEDIUM",
            "Source": "cosign",
        }
        other_repo = {
            **same_repo_new_tag,
            "Target": "ghcr.io/acme/other:99",
            "PkgName": "ghcr.io/acme/other",
        }
        other_rule = {
            **same_repo_new_tag,
            "VulnerabilityID": "image-unexpected-signer",
            "Severity": "HIGH",
        }
        self.assertEqual(
            baseline.new_findings(
                {"json_data": [same_repo_new_tag, other_repo, other_rule]},
                loaded,
            ),
            [other_repo, other_rule],
        )

    def test_verify_images_image_only_and_compose_paths(self):
        from types import SimpleNamespace
        from docksec import cli, provenance

        fake_out = SimpleNamespace(
            section=lambda *a, **k: None,
            success=lambda *a, **k: None,
            info=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )

        # --image-only: Target is the image reference even if args.dockerfile is set.
        with tempfile.TemporaryDirectory() as d:
            baseline_path = os.path.join(d, ".docksec-baseline.json")
            first_check = provenance.ImageCheck(
                image="ghcr.io/acme/api:42",
                status=provenance.UNSIGNED,
                line=None,
            )
            second_check = provenance.ImageCheck(
                image="ghcr.io/acme/api:43",
                status=provenance.UNSIGNED,
                line=None,
            )
            args = SimpleNamespace(
                compose=None,
                image_only=True,
                dockerfile="Dockerfile",
                image="ghcr.io/acme/api:42",
                offline=True,
            )
            first_results = {"json_data": []}
            with patch("docksec.provenance.check_images", return_value=[first_check]):
                cli._verify_images(fake_out, args, [], first_results)
            self.assertEqual(len(first_results["json_data"]), 1)
            finding = first_results["json_data"][0]
            self.assertEqual(finding["VulnerabilityID"], provenance.RULE_UNSIGNED)
            self.assertEqual(finding["Target"], "ghcr.io/acme/api:42")
            self.assertEqual(finding["PkgName"], "ghcr.io/acme/api")
            self.assertIsNone(finding["Line"])

            baseline.save_baseline(baseline_path, first_results)
            second_results = {"json_data": []}
            with patch("docksec.provenance.check_images", return_value=[second_check]):
                cli._verify_images(fake_out, args, [], second_results)
            loaded = baseline.load_baseline(baseline_path)
            self.assertEqual(baseline.new_findings(second_results, loaded), [])

        # --compose: records compose_not_covered in image_signatures and emits no findings.
        compose_args = SimpleNamespace(
            compose="compose.yml",
            image_only=False,
            dockerfile="Dockerfile",
            image=None,
            offline=True,
        )
        compose_results = {"json_data": []}
        failed = cli._verify_images(fake_out, compose_args, [], compose_results)
        self.assertEqual(failed, [])
        self.assertEqual(len(compose_results["image_signatures"]), 1)
        self.assertEqual(
            compose_results["image_signatures"][0]["status"], provenance.NOT_CHECKED
        )
        self.assertEqual(compose_results["json_data"], [])

    def test_two_provenance_findings_same_repo_different_tags_preserve_count(self):
        first = {
            "VulnerabilityID": "image-unsigned",
            "Target": "ghcr.io/acme/api:42",
            "PkgName": "ghcr.io/acme/api",
            "Severity": "MEDIUM",
            "Source": "cosign",
        }
        second = {**first, "Target": "ghcr.io/acme/api:43"}
        third = {**first, "Target": "ghcr.io/acme/api:44"}

        with tempfile.TemporaryDirectory() as d:
            one_path = os.path.join(d, "one.json")
            baseline.save_baseline(one_path, {"json_data": [first]})
            loaded_one = baseline.load_baseline(one_path)
            # One baselined entry accepts one match; the second is reported as new.
            self.assertEqual(
                len(baseline.new_findings({"json_data": [first, second]}, loaded_one)),
                1,
            )

            # An old v3 baseline with two entries for different tags of the same repo
            # normalizes both to the same fingerprint with multiplicity 2.
            two_path = os.path.join(d, "two.json")
            with open(two_path, "w") as f:
                json.dump(
                    {
                        "version": 3,
                        "fingerprints": [
                            "image-unsigned|ghcr.io/acme/api:42|ghcr.io/acme/api|MEDIUM",
                            "image-unsigned|ghcr.io/acme/api:43|ghcr.io/acme/api|MEDIUM",
                        ],
                    },
                    f,
                )
            loaded_two = baseline.load_baseline(two_path)
            # Count decreased (2 baselined -> 1 found): accepted.
            self.assertEqual(
                baseline.new_findings({"json_data": [first]}, loaded_two),
                [],
            )
            # Same count (2 baselined -> 2 found): accepted.
            self.assertEqual(
                baseline.new_findings({"json_data": [first, second]}, loaded_two),
                [],
            )
            # Count increased (2 baselined -> 3 found): third is new.
            self.assertEqual(
                len(baseline.new_findings({"json_data": [first, second, third]}, loaded_two)),
                1,
            )
            # Severity increased on one finding: reported as new.
            raised = {**second, "Severity": "HIGH"}
            self.assertEqual(
                baseline.new_findings({"json_data": [first, raised]}, loaded_two),
                [raised],
            )

    def test_verify_images_ignores_cached_dockerfile_path_from_another_file(self):
        """Cached full-scan results can carry another Dockerfile's path when two
        Dockerfiles share identical contents; provenance findings must still use
        the current args.dockerfile path."""
        from types import SimpleNamespace
        from docksec import cli, provenance

        check = provenance.ImageCheck(
            image="python:3.12",
            status=provenance.UNSIGNED,
            line=1,
        )
        fake_out = SimpleNamespace(
            section=lambda *a, **k: None,
            success=lambda *a, **k: None,
            info=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            api_dir = os.path.join(root, "api")
            web_dir = os.path.join(root, "web")
            os.makedirs(api_dir)
            os.makedirs(web_dir)
            api_df = os.path.join(api_dir, "Dockerfile")
            web_df = os.path.join(web_dir, "Dockerfile")
            for df in (api_df, web_df):
                with open(df, "w") as f:
                    f.write("FROM python:3.12\n")
            baseline_path = os.path.join(root, ".docksec-baseline.json")

            # Baseline api/Dockerfile.
            api_args = SimpleNamespace(
                compose=None,
                image_only=False,
                dockerfile="api/Dockerfile",
                image=None,
                offline=True,
            )
            web_args = SimpleNamespace(
                compose=None,
                image_only=False,
                dockerfile="web/Dockerfile",
                image=None,
                offline=True,
            )
            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                api_results = {"json_data": [], "dockerfile_path": api_df}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, api_args, [], api_results)
                baseline.save_baseline(baseline_path, api_results)

                # Simulate cached results still pointing at api_df while scanning web/Dockerfile.
                web_results = {"json_data": [], "dockerfile_path": api_df}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, web_args, [], web_results)
                self.assertEqual(web_results["json_data"][0]["Target"], web_df)
                loaded = baseline.load_baseline(baseline_path)
                self.assertEqual(
                    baseline.new_findings(web_results, loaded),
                    web_results["json_data"],
                )
            finally:
                os.chdir(prev_cwd)

    def test_verify_images_falls_back_to_realpath_when_dockerfile_path_missing(self):
        from types import SimpleNamespace
        from docksec import cli, provenance

        check = provenance.ImageCheck(
            image="python:3.12",
            status=provenance.UNSIGNED,
            line=1,
        )
        fake_out = SimpleNamespace(
            section=lambda *a, **k: None,
            success=lambda *a, **k: None,
            info=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            dockerfile = os.path.join(root, "Dockerfile")
            with open(dockerfile, "w") as f:
                f.write("FROM python:3.12\n")
            baseline_path = os.path.join(root, ".docksec-baseline.json")
            args = SimpleNamespace(
                compose=None,
                image_only=False,
                dockerfile="./Dockerfile",
                image=None,
                offline=True,
            )
            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                first_results = {"json_data": []}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, args, [], first_results)
                self.assertEqual(len(first_results["json_data"]), 1)
                self.assertEqual(first_results["json_data"][0]["Target"], dockerfile)
                self.assertEqual(first_results["json_data"][0]["Line"], 1)

                baseline.save_baseline(baseline_path, first_results)
                second_results = {"json_data": []}
                with patch("docksec.provenance.check_images", return_value=[check]):
                    cli._verify_images(fake_out, args, [], second_results)
                loaded = baseline.load_baseline(baseline_path)
                self.assertEqual(baseline.new_findings(second_results, loaded), [])
            finally:
                os.chdir(prev_cwd)


if __name__ == '__main__':
    unittest.main()
