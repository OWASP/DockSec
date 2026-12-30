"""Golden-file guards for the machine-readable output contracts.

Teams build automation on `--json` and on SARIF. A field that quietly changes
name or disappears breaks that automation without breaking any test, so the
shape is pinned here. These assert structure, not values: a new finding or a
changed score must not fail the suite, but a renamed key must.

When a change here is intentional, update the expected keys in the same commit
as the code - that edit is the record that the contract changed on purpose.
"""

import contextlib
import copy
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from jsonschema import Draft7Validator

from docksec.report_generator import SCHEMA_VERSION, ReportGenerator

ROOT = Path(__file__).parent.parent
SCHEMA_FILE = f"docs/output-schema/v{SCHEMA_VERSION}.json"
OUTPUT_SCHEMA = json.loads((ROOT / SCHEMA_FILE).read_text())

# Keys every finding carries, whatever produced it. Report writers, the score
# calculator, waivers, baseline fingerprinting, and the SARIF mapper all read
# from this set.
REQUIRED_FINDING_KEYS = {
    "VulnerabilityID", "Target", "PkgName", "InstalledVersion",
    "FixedVersion", "Severity", "Title", "Description", "Status",
    "CVSS", "PrimaryURL",
}

REQUIRED_SCAN_INFO_KEYS = {
    "image", "dockerfile", "scan_time", "analysis_score",
    "score_version", "scan_mode",
}


def _results():
    return {
        "dockerfile_scan": {"success": False, "output": "1 issue", "skipped": False},
        "image_scan": {"success": True, "output": "", "skipped": False},
        "json_data": [
            {
                "VulnerabilityID": "CVE-2021-44228", "Target": "java",
                "PkgName": "log4j", "InstalledVersion": "2.14.1",
                "FixedVersion": "2.17.1", "Severity": "CRITICAL",
                "Title": "Log4Shell", "Description": "d", "Status": "fixed",
                "CVSS": 10.0, "PrimaryURL": "https://example.test",
                "EPSS": 0.97, "EPSSPercentile": 0.99, "Priority": "fix_now",
                "KEV": True, "KEVDateAdded": "2021-12-10",
                "KEVDueDate": "2021-12-24", "KEVRansomware": True,
            },
            {
                "VulnerabilityID": "DS002", "Target": "Dockerfile",
                "PkgName": "dockerfile", "InstalledVersion": "N/A",
                "FixedVersion": None, "Severity": "HIGH",
                "Title": "Image user should not be 'root'", "Description": "d",
                "Status": "affected", "CVSS": None, "PrimaryURL": "",
                "Remediation": "Add USER", "Line": 7, "Source": "trivy-config",
            },
        ],
        "timestamp": "2026-01-01 00:00:00",
        "image_name": "test:latest",
        "dockerfile_path": "Dockerfile",
        "scan_mode": "full",
    }


class TestJsonReportContract(unittest.TestCase):
    def setUp(self):
        self.results = _results()

    def _report(self):
        with tempfile.TemporaryDirectory() as tmp:
            generator = ReportGenerator("test:latest", tmp)
            generator.set_analysis_score(42.0)
            path = generator.generate_json_report(self.results)
            with open(path) as handle:
                return json.load(handle)

    def test_top_level_keys(self):
        payload = self._report()
        for key in ("schema_version", "scan_info", "vulnerabilities", "severity_counts"):
            self.assertIn(key, payload)

    def test_scan_info_keys(self):
        scan_info = self._report()["scan_info"]
        missing = REQUIRED_SCAN_INFO_KEYS - set(scan_info)
        self.assertFalse(missing, f"scan_info lost keys: {missing}")

    def test_every_finding_carries_the_shared_keys(self):
        """Dockerfile findings and image vulnerabilities must be
        indistinguishable in shape, or downstream consumers need special
        cases."""
        for finding in self._report()["vulnerabilities"]:
            missing = REQUIRED_FINDING_KEYS - set(finding)
            self.assertFalse(
                missing,
                f"{finding.get('VulnerabilityID')} is missing {missing}",
            )

    def test_empty_dockerfile_finding_carries_the_shared_keys(self):
        from docksec.findings import empty_dockerfile_finding

        finding = empty_dockerfile_finding("Dockerfile")
        missing = REQUIRED_FINDING_KEYS - set(finding)
        self.assertFalse(missing, f"DOCKERFILE_EMPTY is missing {missing}")

    def test_severity_counts_cover_every_level(self):
        counts = self._report()["severity_counts"]
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self.assertIn(level, counts)


def _strict(node):
    """Copy a schema with unlisted keys rejected wherever keys are listed.

    The published schema lets consumers receive keys they do not know. Here a
    key missing from it means the docs were not updated, so it must fail.
    """
    if isinstance(node, list):
        return [_strict(item) for item in node]
    if not isinstance(node, dict):
        return node
    strict = {key: _strict(value) for key, value in node.items()}
    if node.get("type") == "object" and "properties" in node:
        strict["additionalProperties"] = False
    return strict


class TestOutputSchema(unittest.TestCase):
    """The published JSON Schema must describe what is really emitted."""

    def _assert_valid(self, payload):
        errors = [
            f"{'/'.join(map(str, error.absolute_path)) or '(top level)'}: {error.message}"
            for error in Draft7Validator(_strict(OUTPUT_SCHEMA)).iter_errors(payload)
        ]
        self.assertEqual(errors, [], f"output does not match {SCHEMA_FILE}")

    def _json_stdout(self, results, report_paths=None):
        from docksec.cli import _print_json_results

        scanner = SimpleNamespace(image_name="test:latest", analysis_score=42.0)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            _print_json_results(results, scanner, report_paths or {})
        return json.loads(stdout.getvalue())

    def _json_report(self, results):
        with tempfile.TemporaryDirectory() as tmp:
            generator = ReportGenerator("test:latest", tmp)
            generator.set_analysis_score(42.0)
            return json.loads(Path(generator.generate_json_report(results)).read_text())

    def test_schema_is_valid_and_matches_the_code_version(self):
        Draft7Validator.check_schema(OUTPUT_SCHEMA)
        self.assertEqual(
            OUTPUT_SCHEMA["properties"]["schema_version"]["const"], SCHEMA_VERSION
        )
        self.assertTrue(OUTPUT_SCHEMA["$id"].endswith(f"/{SCHEMA_FILE}"))

    def test_both_outputs_carry_the_version_and_validate(self):
        for payload in (self._json_stdout(_results()), self._json_report(_results())):
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self._assert_valid(payload)

    def test_golden_payload_validates(self):
        golden = ROOT / "tests" / "golden" / "scan.json"
        self._assert_valid(json.loads(golden.read_text()))

    def test_every_optional_block_validates(self):
        """The compose scan, its failures, chains and coverage gaps come from
        the real code; only the per-service scanner, which needs a binary, is
        replaced."""
        from docksec import chains, completeness, provenance
        from docksec.ai_analysis import to_legacy_shape
        from docksec.compose_scanner import ComposeOrchestrator

        orchestrator = ComposeOrchestrator(
            str(ROOT / "examples" / "compose" / "docker-compose-insecure.yml")
        )
        # web reports a failed image scan and db raises: the two ways the
        # orchestrator records a failed service.
        with patch("docksec.compose_scanner.DockerSecurityScanner") as scanner:
            scanner.return_value.run_image_only_scan.side_effect = [
                {"image_scan": {"success": False, "output": None}, "json_data": []},
                RuntimeError("Docker is not running"),
            ]
            compose_results = orchestrator.run_full_scan()
        self.assertEqual(
            [entry["service"] for entry in compose_results["failed_services"]],
            ["web", "db"],
        )

        # Real scans verify either a Dockerfile's images or a compose file, never
        # both. One result of each kind covers every shape.
        signature_checks = [
            provenance.ImageCheck(
                "python:3.12", line=1, status=provenance.UNSIGNED,
                signature=provenance.UNSIGNED, provenance=provenance.UNSIGNED,
            ),
            provenance.ImageCheck(
                "registry.test/app:1", status=provenance.UNEXPECTED,
                signature=provenance.UNEXPECTED, signer="someone@example.test",
                expected=["release@example.test"],
            ),
            provenance.compose_not_covered("docker-compose.yml"),
        ]

        results = _results()
        results.update(
            json_data=(
                results["json_data"]
                + compose_results["json_data"]
                + provenance.to_findings(signature_checks, "Dockerfile")
            ),
            image_signatures=[check.to_dict() for check in signature_checks],
            unrated_count=1,
            scan_mode=compose_results["scan_mode"],
            failed_services=compose_results["failed_services"],
            total_services=compose_results["total_services"],
            suppressed_count=1,
            ignore_file=".docksec-ignore.yml",
            ai_findings=to_legacy_shape({"summary": "s"}),
        )
        results["completeness"] = completeness.build(results).to_dict()
        results["exploit_chains"] = chains.to_ai_shape(
            chains.detect(orchestrator.scanner.data, results["json_data"])
        )
        payload = self._json_stdout(results, {"json": "out.json"})

        described = OUTPUT_SCHEMA["properties"]
        self.assertEqual(set(payload), set(described), "a block was not exercised")
        self.assertTrue(payload["exploit_chains"])
        self.assertTrue(payload["scan_info"]["completeness"]["gaps"])
        self._assert_valid(payload)
        self._assert_valid(self._json_report(results))

    def test_breaking_changes_are_rejected(self):
        """Guards the guard: a schema that accepted anything would also pass."""
        payload = self._json_stdout(_results())

        renamed = copy.deepcopy(payload)
        renamed["vulnerabilities"][0]["Package"] = renamed["vulnerabilities"][0].pop("PkgName")
        retyped = copy.deepcopy(payload)
        retyped["severity_counts"]["HIGH"] = "1"
        unversioned = copy.deepcopy(payload)
        del unversioned["schema_version"]

        published = Draft7Validator(OUTPUT_SCHEMA)
        for name, broken in (
            ("renamed key", renamed), ("changed type", retyped), ("no version", unversioned),
        ):
            with self.subTest(name):
                self.assertFalse(published.is_valid(broken))

    def test_new_keys_do_not_break_consumers(self):
        payload = self._json_stdout(_results())
        payload["added_later"] = payload["scan_info"]["added_later"] = True
        self.assertTrue(Draft7Validator(OUTPUT_SCHEMA).is_valid(payload))

    @unittest.skipUnless(
        shutil.which("trivy") and shutil.which("hadolint"),
        "requires trivy and hadolint on PATH",
    )
    def test_real_scan_validates(self):
        """The installed CLI over a real Dockerfile, stdout and file alike."""
        dockerfile = ROOT / "examples" / "dockerfile" / "Dockerfile.python-insecure"
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable, "-m", "docksec.cli", str(dockerfile),
                    "--scan-only", "--no-config", "--json",
                    "--format", "json", "--output-dir", tmp,
                ],
                capture_output=True, text=True, timeout=300, cwd=tmp,
            )
            if proc.returncode == 3:
                # A scanner is installed but could not run, for example
                # because Trivy cannot download its data.
                self.skipTest(f"scan could not complete: {proc.stderr[-500:]}")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            stdout = json.loads(proc.stdout)
            report = json.loads(Path(stdout["report_files"]["json"]).read_text())

        self.assertTrue(stdout["vulnerabilities"])
        self.assertEqual(stdout["vulnerabilities"], report["vulnerabilities"])
        self._assert_valid(stdout)
        self._assert_valid(report)


class TestSarifContract(unittest.TestCase):
    def setUp(self):
        self.results = _results()

    def _sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            generator = ReportGenerator("test:latest", tmp)
            generator.set_analysis_score(42.0)
            path = generator.generate_sarif_report(self.results, tool_version="test")
            with open(path) as handle:
                return json.load(handle)

    def test_sarif_envelope(self):
        sarif = self._sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        self.assertEqual(len(sarif["runs"]), 1)

    def test_every_finding_becomes_a_result(self):
        sarif = self._sarif()
        self.assertEqual(len(sarif["runs"][0]["results"]), len(self.results["json_data"]))

    def test_dockerfile_finding_is_anchored_to_its_line(self):
        """Without a region, GitHub cannot annotate the pull request line that
        caused the finding."""
        results = self._sarif()["runs"][0]["results"]
        ds002 = next(r for r in results if r["ruleId"] == "DS002")
        region = ds002["locations"][0]["physicalLocation"].get("region")
        self.assertIsNotNone(region, "Dockerfile findings must carry a line region")
        self.assertEqual(region["startLine"], 7)

    def test_image_vulnerability_has_no_spurious_region(self):
        """A package CVE has no line in any file; inventing one would point
        reviewers at unrelated code."""
        results = self._sarif()["runs"][0]["results"]
        cve = next(r for r in results if r["ruleId"] == "CVE-2021-44228")
        self.assertIsNone(cve["locations"][0]["physicalLocation"].get("region"))

    def test_kev_reaches_sarif_as_property_and_tag(self):
        run = self._sarif()["runs"][0]
        cve = next(
            r for r in run["results"] if r["ruleId"] == "CVE-2021-44228"
        )
        self.assertTrue(cve["properties"]["kev"])
        self.assertEqual(cve["properties"]["kevDueDate"], "2021-12-24")
        self.assertIn("kev", cve["properties"]["tags"])
        rule = next(
            r for r in run["tool"]["driver"]["rules"]
            if r["id"] == "CVE-2021-44228"
        )
        self.assertIn("kev", rule["properties"]["tags"])

    def test_rules_are_declared_for_every_result(self):
        run = self._sarif()["runs"][0]
        declared = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        used = {result["ruleId"] for result in run["results"]}
        self.assertTrue(used <= declared, f"undeclared rules: {used - declared}")


class TestFindingShapeParity(unittest.TestCase):
    """The scanners must agree on the finding shape.

    A Dockerfile finding that omitted a key the image path provides would fail
    only in whichever writer happened to read it.
    """

    def test_dockerfile_findings_match_the_image_finding_shape(self):
        from docksec.findings import parse_trivy_config_json

        raw = json.dumps({"Results": [{
            "Target": "Dockerfile",
            "Misconfigurations": [{
                "ID": "DS002", "Title": "t", "Description": "d",
                "Severity": "HIGH", "Resolution": "r",
                "PrimaryURL": "u", "CauseMetadata": {"StartLine": 7},
            }],
        }]})
        finding = parse_trivy_config_json(raw, "Dockerfile")[0]
        missing = REQUIRED_FINDING_KEYS - set(finding)
        self.assertFalse(missing, f"Dockerfile finding is missing {missing}")

    def test_compose_findings_match_the_image_finding_shape(self):
        from docksec.compose_scanner import ComposeScanner

        scanner = ComposeScanner("examples/compose/docker-compose-insecure.yml")
        self.assertTrue(scanner.parse())
        findings = scanner.scan()
        self.assertTrue(findings)
        for finding in findings:
            missing = REQUIRED_FINDING_KEYS - set(finding)
            self.assertFalse(missing, f"compose finding is missing {missing}")

    def test_subject_is_an_optional_compose_key(self):
        """Only compose rules set Subject, as only Dockerfile rules set Line and
        Source. The shared keys stay the same, and a finding without it works."""
        from docksec.baseline import fingerprint
        from docksec.compose_scanner import ComposeScanner

        scanner = ComposeScanner("examples/compose/docker-compose-insecure.yml")
        self.assertTrue(scanner.parse())
        for finding in scanner.scan():
            self.assertEqual(set(finding) - REQUIRED_FINDING_KEYS, {"Remediation", "Subject"})
            del finding["Subject"]
            self.assertTrue(fingerprint(finding))
        for finding in _results()["json_data"]:
            self.assertNotIn("Subject", finding)

    def test_baseline_fingerprint_works_across_finding_types(self):
        """Ratchet mode keys on a fingerprint built from three fields; a finding
        type missing any of them would silently never match its baseline."""
        from docksec.baseline import fingerprint

        for finding in _results()["json_data"]:
            self.assertTrue(fingerprint(finding))

    def test_ai_dockerfile_findings_match_the_image_finding_shape(self):
        from docksec.baseline import fingerprint
        from docksec.findings import scan_ai_dockerfile_findings

        findings = scan_ai_dockerfile_findings(
            "examples/dockerfile/Dockerfile.ai-serving-insecure"
        )
        self.assertEqual(len(findings), 4)
        for finding in findings:
            missing = REQUIRED_FINDING_KEYS - set(finding)
            self.assertFalse(missing, f"AI Dockerfile finding is missing {missing}")
            self.assertTrue(fingerprint(finding))


class TestAIDockerfileOutputContract(unittest.TestCase):
    """Verify AI Dockerfile findings travel cleanly through reports, waivers,
    rules.disabled, and the --fail-on severity gate."""

    @classmethod
    def setUpClass(cls):
        from docksec.findings import scan_ai_dockerfile_findings

        cls.target = "examples/dockerfile/Dockerfile.ai-serving-insecure"
        cls.findings = scan_ai_dockerfile_findings(cls.target)
        cls.scan_results = {
            "dockerfile_scan": {
                "success": False,
                "output": f"{len(cls.findings)} issues",
                "skipped": False,
            },
            "image_scan": {"success": True, "output": "", "skipped": True},
            "json_data": cls.findings,
            "timestamp": "2026-04-12 00:00:00",
            "image_name": "",
            "dockerfile_path": cls.target,
            "scan_mode": "dockerfile",
        }

    def test_ai_findings_pass_json_and_sarif_contracts(self):
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            gen = ReportGenerator("dockerfile-only", tmp)
            gen.set_analysis_score(40.0)

            json_path = gen.generate_json_report(self.scan_results)
            json_out = json.loads(Path(json_path).read_text(encoding="utf-8"))
            self.assertEqual(len(json_out["vulnerabilities"]), 4)
            self.assertEqual(json_out["severity_counts"]["HIGH"], 2)
            self.assertEqual(json_out["severity_counts"]["MEDIUM"], 2)

            sarif_path = gen.generate_sarif_report(self.scan_results, tool_version="test")
            sarif = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
            run = sarif["runs"][0]
            self.assertEqual(len(run["results"]), 4)
            declared = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
            for result in run["results"]:
                rule_id = result["ruleId"]
                self.assertIn(rule_id, declared)
                self.assertTrue(declared[rule_id].get("helpUri"))
                loc = result["locations"][0]["physicalLocation"]
                self.assertGreater(loc["region"]["startLine"], 0)

            csv_out = Path(gen.generate_csv_report(self.scan_results)).read_text(encoding="utf-8")
            md_out = Path(gen.generate_markdown_report(self.scan_results)).read_text(encoding="utf-8")
            html_out = Path(gen.generate_html_report(self.scan_results)).read_text(encoding="utf-8")
            for rule_id in (
                "dockerfile-ai-baked-credential",
                "dockerfile-ai-pickle-model",
                "dockerfile-ai-unverified-model-download",
            ):
                self.assertIn(rule_id, csv_out)
                self.assertIn(rule_id, md_out)
                self.assertIn(rule_id, html_out)

    def test_ai_findings_waiver_disabled_rules_and_fail_on_gate(self):
        from pathlib import Path
        from unittest.mock import MagicMock
        from docksec.cli import _apply_disabled_rules, _findings_at_or_above
        from docksec.ignore import apply_ignores, load_ignore_file
        from docksec.project_config import DocksecFileConfig

        self.assertEqual(
            len(_findings_at_or_above({"json_data": self.findings}, "HIGH")), 2
        )
        self.assertEqual(
            len(_findings_at_or_above({"json_data": self.findings}, "MEDIUM")), 4
        )

        with tempfile.TemporaryDirectory() as tmp:
            ignore_path = Path(tmp) / ".docksec-ignore.yml"
            ignore_path.write_text(
                "ignores:\n"
                "  - id: dockerfile-ai-baked-credential\n"
                "    reason: accepted test fixture\n",
                encoding="utf-8",
            )
            entries, _ = load_ignore_file(str(ignore_path))
            kept, waived, _ = apply_ignores(self.findings, entries)
            self.assertEqual(waived, 2)
            self.assertEqual(len(kept), 2)
            self.assertEqual(
                len(_findings_at_or_above({"json_data": kept}, "HIGH")), 0
            )

        cfg = DocksecFileConfig(
            rules={
                "disabled": [
                    "dockerfile-ai-pickle-model",
                    "dockerfile-ai-unverified-model-download",
                ]
            }
        )
        results = {"json_data": list(kept)}
        removed = _apply_disabled_rules(results, cfg.rules.disabled, MagicMock())
        self.assertEqual(removed, 2)
        self.assertEqual(results["json_data"], [])


if __name__ == "__main__":
    unittest.main()
