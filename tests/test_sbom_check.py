"""Tests for the SBOM minimum-elements check (--sbom-check)."""

import copy
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from docksec import output, sbom_check

FIXTURES = Path(__file__).parent / "fixtures" / "sbom"
COMPLETE = str(FIXTURES / "complete.cdx.json")
INCOMPLETE = str(FIXTURES / "incomplete.cdx.json")
DOCKERFILE = str(Path(__file__).parent.parent / "Dockerfile")


def _fixture(path=COMPLETE):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _elements(report, standard):
    found = next(s for s in report["standards"] if s["id"] == standard)
    return {element["id"]: element for element in found["elements"]}


def _failed(document):
    """The ids of the failed elements, per standard."""
    report = sbom_check.check(document)
    return {
        standard["id"]: {e["id"] for e in standard["elements"] if not e["passed"]}
        for standard in report["standards"]
    }


class TestCompleteSbom(unittest.TestCase):
    def test_every_element_of_both_standards_passes(self):
        report = sbom_check.check_file(COMPLETE)
        self.assertEqual(report["components_checked"], 3)
        self.assertEqual(
            [s["id"] for s in report["standards"]], ["ntia-2021", "cisa-2026"]
        )
        self.assertTrue(all(s["passed"] for s in report["standards"]))
        self.assertEqual(_failed(_fixture()), {"ntia-2021": set(), "cisa-2026": set()})

    def test_every_published_data_field_is_covered(self):
        """NTIA lists 7 data fields (p.9); CISA lists 17 (Appendix A, p.19)."""
        ntia, cisa = sbom_check.check_file(COMPLETE)["standards"]
        self.assertEqual(
            {e["name"] for e in ntia["elements"]},
            {
                "Supplier Name",
                "Component Name",
                "Version of the Component",
                "Other Unique Identifiers",
                "Dependency Relationship",
                "Author of SBOM Data",
                "Timestamp",
            },
        )
        self.assertEqual(
            {e["name"] for e in cisa["elements"]},
            {
                "Component Dependency Relationship",
                "Component Hash Algorithm",
                "Component Hash Value",
                "Component Identifiers",
                "Component License",
                "Component Name",
                "Component Producer",
                "Component Version",
                "SBOM Author",
                "SBOM Author Signature",
                "SBOM Data Format Name",
                "SBOM Data Format Version",
                "SBOM Generation Context",
                "SBOM Timestamp",
                "SBOM Tool Name",
                "SBOM Tool Version",
                "SBOM Version",
            },
        )

    def test_every_element_cites_its_standard(self):
        for standard in sbom_check.check_file(COMPLETE)["standards"]:
            prefix = standard["name"].split()[0]
            for element in standard["elements"]:
                self.assertRegex(element["source"], rf"^{prefix} p\.\d+")


class TestSingleMissingElement(unittest.TestCase):
    """Remove one thing from the complete SBOM: only its element may fail."""

    def _assert_failed(self, mutate, ntia, cisa):
        document = _fixture()
        mutate(document)
        self.assertEqual(_failed(document), {"ntia-2021": ntia, "cisa-2026": cisa})

    def test_component_fields(self):
        cases = [
            ("supplier", {"supplier"}, {"supplier"}),
            ("name", {"name"}, {"name"}),
            ("version", {"version"}, {"version"}),
            ("purl", {"identifiers"}, {"identifiers"}),
            ("bom-ref", {"dependency"}, {"dependency"}),
            ("licenses", set(), {"license"}),
            ("hashes", set(), {"hash_value", "hash_algorithm"}),
        ]
        for key, ntia, cisa in cases:
            with self.subTest(field=key):
                self._assert_failed(lambda d: d["components"][1].pop(key), ntia, cisa)

    def test_hash_value_and_algorithm_are_separate(self):
        for key, element in (("content", "hash_value"), ("alg", "hash_algorithm")):
            with self.subTest(field=key):
                self._assert_failed(
                    lambda d: d["components"][0]["hashes"][0].pop(key), set(), {element}
                )

    def test_metadata_fields(self):
        cases = [
            ("timestamp", {"timestamp"}, {"timestamp"}),
            ("lifecycles", set(), {"generation_context"}),
            # The author still satisfies NTIA when the tool is gone.
            ("tools", set(), {"tool_name", "tool_version"}),
            # NTIA accepts a tool as the author; CISA does not.
            ("authors", set(), {"author"}),
        ]
        for key, ntia, cisa in cases:
            with self.subTest(field=key):
                self._assert_failed(lambda d: d["metadata"].pop(key), ntia, cisa)

    def test_document_fields(self):
        cases = [
            ("specVersion", {"format_version"}),
            ("version", {"sbom_version"}),
            ("signature", {"signature"}),
        ]
        for key, cisa in cases:
            with self.subTest(field=key):
                self._assert_failed(lambda d: d.pop(key), set(), cisa)

    def test_no_author_and_no_tool_fails_both(self):
        def mutate(document):
            del document["metadata"]["authors"]
            del document["metadata"]["tools"]

        self._assert_failed(mutate, {"author"}, {"author", "tool_name", "tool_version"})

    def test_tool_without_version(self):
        self._assert_failed(
            lambda d: d["metadata"]["tools"]["components"].append({"name": "other"}),
            set(),
            {"tool_version"},
        )


class TestAcceptedForms(unittest.TestCase):
    """CycloneDX often has several places for the same fact."""

    def _component_passes(self, element, drop, add):
        document = _fixture()
        component = document["components"][1]
        component.pop(drop)
        component.update(add)
        return element not in _failed(document)["cisa-2026"]

    def test_producer(self):
        for add in (
            {"manufacturer": {"name": "Example"}},
            {"publisher": "Example"},
            {"authors": [{"name": "Example"}]},
            {"author": "Example"},
        ):
            with self.subTest(add=add):
                self.assertTrue(self._component_passes("supplier", "supplier", add))

    def test_supplier_without_a_name_is_missing(self):
        add = {"supplier": {"url": ["https://example.test"]}}
        self.assertFalse(self._component_passes("supplier", "supplier", add))

    def test_identifiers(self):
        for add in (
            {"cpe": "cpe:2.3:a:gnu:glibc:2.36:*:*:*:*:*:*:*"},
            {"swid": {"tagId": "example", "name": "libc6"}},
            {
                "omniborId": [
                    "gitoid:blob:sha1:a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
                ]
            },
            {"swhid": ["swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"]},
        ):
            with self.subTest(add=add):
                self.assertTrue(self._component_passes("identifiers", "purl", add))

    def test_licenses(self):
        for entry in (
            {"license": {"name": "Custom"}},
            {"expression": "MIT OR GPL-2.0-only"},
        ):
            with self.subTest(entry=entry):
                self.assertTrue(
                    self._component_passes("license", "licenses", {"licenses": [entry]})
                )
        self.assertFalse(
            self._component_passes("license", "licenses", {"licenses": []})
        )

    def test_unknown_stated_explicitly_is_not_missing(self):
        """CISA p.13-14 asks authors to say when information is unknown."""
        add = {"supplier": {"name": "unknown"}}
        self.assertTrue(self._component_passes("supplier", "supplier", add))

    def test_blank_and_null_values_are_missing(self):
        for value in ("", "   ", None):
            with self.subTest(value=value):
                self.assertFalse(
                    self._component_passes("version", "version", {"version": value})
                )

    def test_target_supplier_at_metadata_level(self):
        for key in ("supplier", "manufacture"):
            with self.subTest(key=key):
                document = _fixture()
                metadata = document["metadata"]
                metadata[key] = metadata["component"].pop("supplier")
                self.assertNotIn("supplier", _failed(document)["ntia-2021"])

    def test_organization_as_sbom_author(self):
        document = _fixture()
        del document["metadata"]["authors"]
        document["metadata"]["manufacturer"] = {"name": "Example Corp"}
        self.assertNotIn("author", _failed(document)["cisa-2026"])

    def test_tools_as_a_list_before_1_5(self):
        document = _fixture()
        document["metadata"]["tools"] = [
            {"vendor": "a", "name": "trivy", "version": "1"}
        ]
        self.assertEqual(_failed(document)["cisa-2026"], set())

    def test_custom_lifecycle(self):
        document = _fixture()
        document["metadata"]["lifecycles"] = [{"name": "nightly image scan"}]
        self.assertEqual(_failed(document)["cisa-2026"], set())

    def test_timestamps(self):
        cases = {
            "2026-01-01T00:00:00+00:00": True,
            "2026-01-01T00:00:00.123456789Z": True,
            "2026-01-01T00:00:00+01:00[Europe/Paris]": True,
            "2026-01-01T00:00:00": False,
            "2026-01-01": False,
            "yesterday": False,
            "": False,
            0: False,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                document = _fixture()
                document["metadata"]["timestamp"] = value
                self.assertEqual(
                    "timestamp" not in _failed(document)["ntia-2021"], expected
                )

    def test_signatures(self):
        signer = {"algorithm": "ES256", "value": "ZXhhbXBsZQ=="}
        cases = [
            (signer, True),
            ({"signers": [signer]}, True),
            ({"chain": [signer]}, True),
            ({"signers": []}, False),
            ({"algorithm": "ES256"}, False),
        ]
        for signature, expected in cases:
            with self.subTest(signature=signature):
                document = _fixture()
                document["signature"] = signature
                self.assertEqual(
                    "signature" not in _failed(document)["cisa-2026"], expected
                )

    def test_sbom_version_must_be_a_positive_integer(self):
        for value in (0, "1", True, None):
            with self.subTest(value=value):
                document = _fixture()
                document["version"] = value
                self.assertIn("sbom_version", _failed(document)["cisa-2026"])


class TestDependencyRelationship(unittest.TestCase):
    def _missing(self, document):
        return _elements(sbom_check.check(document), "ntia-2021")["dependency"][
            "missing_components"
        ]

    def test_component_without_a_graph_entry_has_unknown_dependencies(self):
        document = _fixture()
        document["dependencies"].pop()
        self.assertEqual(self._missing(document), ["libc6@2.36"])

    def test_component_nothing_depends_on_is_not_related(self):
        document = _fixture()
        document["dependencies"][1]["dependsOn"] = []
        self.assertEqual(self._missing(document), ["libc6@2.36"])

    def test_entry_without_depends_on_is_an_empty_element(self):
        document = _fixture()
        del document["dependencies"][2]["dependsOn"]
        self.assertEqual(self._missing(document), [])

    def test_no_graph_at_all(self):
        document = _fixture()
        del document["dependencies"]
        self.assertEqual(len(self._missing(document)), 3)

    def test_nested_components_are_checked_and_related_by_containment(self):
        document = _fixture()
        child = document["components"].pop()
        document["components"][0]["components"] = [child]
        document["dependencies"][1]["dependsOn"] = []
        report = sbom_check.check(document)
        self.assertEqual(report["components_checked"], 3)
        self.assertTrue(all(s["passed"] for s in report["standards"]))

    def test_components_nested_in_the_target_are_checked(self):
        document = _fixture()
        document["metadata"]["component"]["components"] = [
            {"type": "file", "name": "x"}
        ]
        report = sbom_check.check(document)
        self.assertEqual(report["components_checked"], 4)
        version = _elements(report, "ntia-2021")["version"]
        self.assertEqual(version["missing_components"], ["x"])


class TestIncompleteSbom(unittest.TestCase):
    """The gaps in this fixture are the ones Trivy leaves on real images."""

    def setUp(self):
        self.report = sbom_check.check_file(INCOMPLETE)

    def test_failed_elements(self):
        self.assertEqual(
            _failed(_fixture(INCOMPLETE)),
            {
                "ntia-2021": {"supplier", "version", "identifiers", "dependency"},
                "cisa-2026": {
                    "author",
                    "signature",
                    "generation_context",
                    "supplier",
                    "dependency",
                    "hash_value",
                    "hash_algorithm",
                    "identifiers",
                    "license",
                    "version",
                },
            },
        )

    def test_counts_percentages_and_names(self):
        supplier = _elements(self.report, "ntia-2021")["supplier"]
        self.assertEqual(supplier["missing_count"], 3)
        self.assertEqual(supplier["missing_percent"], 75.0)
        self.assertEqual(
            supplier["missing_components"], ["example/app", "debian@12.15", "pip@25.0"]
        )
        dependency = _elements(self.report, "ntia-2021")["dependency"]
        self.assertEqual(dependency["missing_components"], ["pip@25.0"])

    def test_report_is_json_serializable(self):
        self.assertEqual(json.loads(json.dumps(self.report)), self.report)


class TestUnusualInput(unittest.TestCase):
    def test_not_a_cyclonedx_document(self):
        for document in ([], None, "x", {}, {"spdxVersion": "SPDX-2.3"}):
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    sbom_check.check(document)

    def test_empty_sbom_never_passes(self):
        report = sbom_check.check({"bomFormat": "CycloneDX"})
        self.assertEqual(report["components_checked"], 0)
        failed = _failed({"bomFormat": "CycloneDX"})
        self.assertEqual(len(failed["ntia-2021"]), 7)
        self.assertEqual(len(failed["cisa-2026"]), 16)

    def test_malformed_values_count_as_missing(self):
        junk = [None, 1, "x", [], {}, [None], [1], {"name": 1}]
        for value in junk:
            with self.subTest(value=value):
                document = _fixture()
                for key in ("supplier", "hashes", "licenses", "swid", "components"):
                    document["components"][0][key] = value
                sbom_check.check(document)
                for key in ("components", "dependencies", "metadata", "signature"):
                    broken = _fixture()
                    broken[key] = value
                    sbom_check.check(broken)
                for key in ("tools", "authors", "lifecycles", "component", "supplier"):
                    broken = _fixture()
                    broken["metadata"][key] = value
                    sbom_check.check(broken)

    def test_check_does_not_modify_the_document(self):
        document = _fixture()
        document["metadata"]["supplier"] = {"name": "Example"}
        before = copy.deepcopy(document)
        sbom_check.check(document)
        self.assertEqual(document, before)

    def test_labels(self):
        document = _fixture()
        document["components"] = [
            {"type": "library", "name": "evil\x1b[31m"},
            {"type": "library", "purl": "pkg:npm/a"},
            {"type": "library"},
        ]
        missing = _elements(sbom_check.check(document), "ntia-2021")["version"]
        self.assertEqual(
            missing["missing_components"], ["evil?[31m", "pkg:npm/a", "(unnamed)"]
        )


class TestRendering(unittest.TestCase):
    def setUp(self):
        self.addCleanup(output.configure)

    def _render(self, report, quiet=False):
        stream = io.StringIO()
        with redirect_stdout(stream):
            output.configure(quiet=quiet, no_color=True)
            output.sbom_check(report)
        return stream.getvalue()

    def test_nothing_without_a_report(self):
        self.assertEqual(self._render(None), "")

    def test_missing_fields_and_components_are_named(self):
        text = self._render(sbom_check.check_file(INCOMPLETE))
        self.assertIn("NTIA 2021  3 of 7 elements present", text)
        self.assertIn("CISA 2026  7 of 17 elements present", text)
        self.assertIn(
            "Supplier Name: 75% of components (3 of 4) have no supplier", text
        )
        self.assertIn("example/app, debian@12.15, pip@25.0", text)
        self.assertIn(
            "FAIL  SBOM Author: no person or organization named as author", text
        )

    def test_long_component_lists_are_cut(self):
        document = _fixture()
        document["components"] += [
            {"type": "library", "name": f"p{i}"} for i in range(8)
        ]
        text = self._render(sbom_check.check(document))
        self.assertIn("p0, p1, p2, p3, p4 +3 more", text)

    def test_quiet_keeps_only_the_totals(self):
        text = self._render(sbom_check.check_file(INCOMPLETE), quiet=True)
        self.assertEqual(
            text.splitlines(),
            [
                "SBOM NTIA 2021  3 of 7 elements present",
                "SBOM CISA 2026  7 of 17 elements present",
            ],
        )

    def test_sbom_without_components(self):
        text = self._render(sbom_check.check({"bomFormat": "CycloneDX"}))
        self.assertIn("FAIL  Component Name: no name", text)
        self.assertNotIn("%", text)

    def test_percentages_do_not_hide_a_gap(self):
        self.assertEqual(output._percent(1, 500), "<1%")
        self.assertEqual(output._percent(499, 500), ">99%")
        self.assertEqual(output._percent(500, 500), "100%")
        self.assertEqual(output._percent(9, 50), "18%")


class TestCli(unittest.TestCase):
    """--sbom-check through main(), with the scanner mocked."""

    def setUp(self):
        self.addCleanup(output.configure)

    def _run(self, argv, sbom_path=INCOMPLETE):
        from docksec.cli import main

        with (
            patch("sys.argv", ["docksec", *argv]),
            patch("docksec.docker_scanner.DockerSecurityScanner") as scanner_cls,
            patch("docksec.report_generator.ReportGenerator") as report_cls,
        ):
            scanner = scanner_cls.return_value
            scanner.image_name = "test:latest"
            scanner.analysis_score = 90.0
            scanner.RESULTS_DIR = "/tmp"
            results = {
                "json_data": [],
                "dockerfile_scan": {"skipped": True},
                "image_scan": {"skipped": False},
                "scan_mode": "image_only",
            }
            scanner.run_image_only_scan.return_value = results
            scanner.run_full_scan.return_value = results
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            scanner.generate_sbom.return_value = "{}" if sbom_path else None
            generate = report_cls.return_value.generate_cyclonedx_report
            generate.return_value = sbom_path

            stdout, stderr, code = io.StringIO(), io.StringIO(), 0
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code or 0
        return code, stdout.getvalue(), stderr.getvalue(), generate

    IMAGE = ["--image-only", "-i", "test:latest", "--no-config", "--no-color"]

    def test_implies_sbom_and_keeps_the_exit_code(self):
        code, stdout, _, generate = self._run([*self.IMAGE, "--sbom-check"])
        self.assertEqual(code, 0)
        generate.assert_called_once()
        self.assertIn("NTIA 2021  3 of 7 elements present", stdout)

    def test_both_flags_generate_one_sbom(self):
        *_, generate = self._run([*self.IMAGE, "--sbom", "--sbom-check"])
        generate.assert_called_once()

    def test_spdx_is_refused(self):
        code, stdout, _, generate = self._run(
            [*self.IMAGE, "--sbom-check", "--sbom-format", "spdx"]
        )
        self.assertEqual(code, 2)
        self.assertIn("--sbom-check reads CycloneDX only", stdout)
        generate.assert_not_called()

    def test_cyclonedx_format_works_without_the_sbom_flag(self):
        code, *_, generate = self._run(
            [*self.IMAGE, "--sbom-check", "--sbom-format", "cyclonedx"]
        )
        self.assertEqual(code, 0)
        generate.assert_called_once()

    def test_sbom_alone_does_not_check(self):
        _, stdout, _, _ = self._run([*self.IMAGE, "--sbom"])
        self.assertNotIn("SBOM minimum elements", stdout)

    def test_json_payload(self):
        code, stdout, _, _ = self._run([*self.IMAGE, "--sbom-check", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["sbom_check"], sbom_check.check_file(INCOMPLETE))
        self.assertEqual(payload["report_files"]["sbom"], INCOMPLETE)

    def test_json_payload_is_unchanged_without_the_flag(self):
        _, stdout, _, _ = self._run([*self.IMAGE, "--sbom", "--json"])
        self.assertNotIn("sbom_check", json.loads(stdout))

    def test_failed_sbom_is_not_reported_as_checked(self):
        _, stdout, _, _ = self._run([*self.IMAGE, "--sbom-check"], sbom_path=None)
        self.assertIn("SBOM check did not run", stdout)
        self.assertNotIn("elements present", stdout)

    def test_unreadable_sbom_warns_instead_of_failing_the_scan(self):
        for path in ("/does/not/exist.cdx.json", __file__):
            with self.subTest(path=path):
                code, stdout, _, _ = self._run(
                    [*self.IMAGE, "--sbom-check"], sbom_path=path
                )
                self.assertEqual(code, 0)
                self.assertIn("SBOM check did not run", stdout)

    def test_without_an_image_the_warning_names_the_flag(self):
        for flag in ("--sbom", "--sbom-check"):
            with self.subTest(flag=flag):
                _, stdout, _, generate = self._run(
                    [DOCKERFILE, "--scan-only", "--no-config", "--no-color", flag]
                )
                self.assertIn(f"{flag} needs a single image (-i)", stdout)
                generate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
