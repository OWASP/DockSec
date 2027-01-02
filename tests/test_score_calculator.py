"""Tests for the security score.

The score is the headline number a user sees, so the properties asserted here
are mostly about ordering and ceilings rather than exact values: a stack that
mounts the Docker socket must never outrank a clean one, however the weights are
later retuned.
"""

import unittest

from docksec.score_calculator import SecurityScoreCalculator


def _results(vulnerabilities=None, dockerfile_path="N/A - compose",
             dockerfile_skipped=True, image_skipped=True,
             dockerfile_output="", dockerfile_success=True):
    """Build a minimal results dict in the shape the scanner produces."""
    return {
        "dockerfile_scan": {
            "success": dockerfile_success,
            "output": dockerfile_output,
            "skipped": dockerfile_skipped,
        },
        "image_scan": {
            "success": True,
            "output": "",
            "skipped": image_skipped,
        },
        "json_data": vulnerabilities or [],
        "dockerfile_path": dockerfile_path,
    }


def _finding(severity, rule_id="CVE-0000-0000"):
    return {"Severity": severity, "VulnerabilityID": rule_id}


class TestSeverityDominatesVolume(unittest.TestCase):
    """Severity must outweigh finding count.

    The previous model deducted a flat amount per finding, so fifteen LOW
    findings (15 points) outscored three CRITICALs (30 points) only narrowly and
    fifty LOWs beat them outright. Severity now dominates.
    """

    def setUp(self):
        self.calc = SecurityScoreCalculator(skip_llm=True)

    def _score(self, vulnerabilities):
        results = _results(vulnerabilities, image_skipped=False)
        return self.calc.get_score_breakdown(results)["overall"]

    def test_one_critical_scores_worse_than_many_lows(self):
        one_critical = self._score([_finding("CRITICAL")])
        fifty_lows = self._score([_finding("LOW", f"CVE-{i}") for i in range(50)])
        self.assertLess(
            one_critical, fifty_lows,
            "a single CRITICAL must score worse than fifty LOW findings",
        )

    def test_score_is_monotonic_by_severity(self):
        scores = [self._score([_finding(level)])
                  for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
        self.assertEqual(
            scores, sorted(scores, reverse=True),
            f"scores must fall as severity rises, got {scores}",
        )

    def test_more_findings_at_a_severity_never_improve_the_score(self):
        few = self._score([_finding("HIGH", f"CVE-{i}") for i in range(2)])
        many = self._score([_finding("HIGH", f"CVE-{i}") for i in range(20)])
        self.assertLessEqual(many, few)

    def test_clean_scan_scores_full_marks(self):
        self.assertEqual(self._score([]), 100.0)


class TestUnmeasuredAxes(unittest.TestCase):
    """An axis that was not evaluated must not contribute a score.

    A compose stack has no single Dockerfile, but the Dockerfile axis used to
    fall through to a near-perfect 95 and drag the overall score up with it.
    """

    def setUp(self):
        self.calc = SecurityScoreCalculator(skip_llm=True)

    def test_dockerfile_axis_is_not_scored_without_a_dockerfile(self):
        breakdown = self.calc.get_score_breakdown(_results())
        self.assertNotIn("dockerfile", breakdown["measured_axes"])

    def test_dockerfile_axis_is_scored_when_one_was_linted(self):
        results = _results(
            dockerfile_path="Dockerfile",
            dockerfile_skipped=False,
            dockerfile_success=True,
        )
        breakdown = self.calc.get_score_breakdown(results)
        self.assertIn("dockerfile", breakdown["measured_axes"])

    def test_vulnerability_axis_is_not_scored_when_no_image_was_scanned(self):
        breakdown = self.calc.get_score_breakdown(_results(image_skipped=True))
        self.assertNotIn("vulnerabilities", breakdown["measured_axes"])

    def test_vulnerability_axis_counts_when_an_image_scan_found_nothing(self):
        breakdown = self.calc.get_score_breakdown(_results(image_skipped=False))
        self.assertIn("vulnerabilities", breakdown["measured_axes"])
        self.assertEqual(breakdown["vulnerabilities"], 100.0)

    def test_compose_output_lines_are_not_counted_as_issues(self):
        """The compose orchestrator joins a one-line summary per service, also for
        a clean Dockerfile; only the findings count (#345)."""
        results = _results(
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=True,
            dockerfile_output=(
                "--- Service: web ---\nNo Dockerfile issues found.\n\n"
                "--- Service: api ---\nNo Dockerfile issues found."
            ),
        )
        results["scan_mode"] = "compose"
        breakdown = self.calc.get_score_breakdown(results)
        self.assertEqual(breakdown["dockerfile"], 100.0)

    def test_dockerfile_axis_is_not_scored_for_empty_dockerfile(self):
        """An empty Dockerfile skips Hadolint/Trivy, so the lint axis is unmeasured."""
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from docksec.findings import empty_dockerfile_finding

        with TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("")
            finding = empty_dockerfile_finding(str(path))
            results = _results(
                vulnerabilities=[finding],
                dockerfile_path=str(path),
                dockerfile_skipped=False,
                dockerfile_success=False,
                dockerfile_output="1 Dockerfile issue(s) - HIGH: 1",
            )
            results["dockerfile_findings"] = [finding]
            breakdown = self.calc.get_score_breakdown(results)

        self.assertNotIn("dockerfile", breakdown["measured_axes"])
        self.assertEqual(breakdown["dockerfile"], 0.0)
        self.assertEqual(breakdown["vulnerabilities"], 45.0)
        self.assertLess(breakdown["overall"], 100.0)

    def test_dockerfile_axis_checks_both_findings_sources_independently(self):
        """DOCKERFILE_EMPTY in either dockerfile_findings or json_data marks the axis unmeasured."""
        from docksec.findings import empty_dockerfile_finding

        empty = empty_dockerfile_finding("Dockerfile")
        ordinary = {"VulnerabilityID": "DS002", "Severity": "HIGH"}

        for df_findings, json_data in (
            ([ordinary], [empty]),
            ([empty], [ordinary]),
        ):
            results = _results(
                vulnerabilities=json_data,
                dockerfile_path="Dockerfile",
                dockerfile_skipped=False,
                dockerfile_success=False,
                dockerfile_output="1 Dockerfile issue(s) - HIGH: 1",
            )
            results["dockerfile_findings"] = df_findings
            breakdown = self.calc.get_score_breakdown(results)
            self.assertNotIn("dockerfile", breakdown["measured_axes"])
            self.assertEqual(breakdown["dockerfile"], 0.0)

    def test_compose_scan_keeps_dockerfile_axis_when_one_service_has_empty_dockerfile(self):
        """An empty Dockerfile in one compose service must not discard other services' lint scores."""
        from docksec.findings import empty_dockerfile_finding

        empty = empty_dockerfile_finding("empty_svc (./empty/Dockerfile)")
        root = {**_finding("MEDIUM", "DL3002"), "PkgName": "dockerfile"}
        results = _results(
            vulnerabilities=[empty, root],
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=False,
            dockerfile_output=(
                "--- Service: empty_svc ---\n1 Dockerfile issue(s) - HIGH: 1\n\n"
                "--- Service: web ---\n1 Dockerfile issue(s) - MEDIUM: 1\n"
            ),
        )
        results["scan_mode"] = "compose"
        results["dockerfile_findings"] = [empty]
        results["dockerfile_scan"]["linted"] = True
        breakdown = self.calc.get_score_breakdown(results)

        self.assertIn("dockerfile", breakdown["measured_axes"])
        self.assertEqual(breakdown["dockerfile"], 90.0)

    def test_compose_scan_marks_dockerfile_axis_unmeasured_when_all_dockerfiles_are_empty(self):
        """When every compose service has an empty Dockerfile, no linters ran."""
        from docksec.findings import empty_dockerfile_finding

        empty_a = empty_dockerfile_finding("svc_a (./a/Dockerfile)")
        empty_b = empty_dockerfile_finding("svc_b (./b/Dockerfile)")
        results = _results(
            vulnerabilities=[empty_a, empty_b],
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=False,
            dockerfile_output=(
                "--- Service: svc_a ---\n1 Dockerfile issue(s) - HIGH: 1\n\n"
                "--- Service: svc_b ---\n1 Dockerfile issue(s) - HIGH: 1"
            ),
        )
        results["scan_mode"] = "compose"
        results["dockerfile_findings"] = [empty_a, empty_b]
        results["dockerfile_scan"]["linted"] = False
        breakdown = self.calc.get_score_breakdown(results)

        self.assertNotIn("dockerfile", breakdown["measured_axes"])
        self.assertEqual(breakdown["dockerfile"], 0.0)
        self.assertEqual(breakdown["vulnerabilities"], 45.0)
        self.assertLess(breakdown["overall"], 100.0)

    def test_compose_scan_ignores_error_output_when_only_empty_dockerfiles_present(self):
        """Error or status messages from another service do not count as lint results."""
        from docksec.findings import empty_dockerfile_finding

        empty = empty_dockerfile_finding("svc_a (./a/Dockerfile)")
        results = _results(
            vulnerabilities=[empty],
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=False,
            dockerfile_output=(
                "--- Service: svc_a ---\n1 Dockerfile issue(s) - HIGH: 1\n\n"
                "--- Service: svc_b ---\nScan timeout"
            ),
        )
        results["scan_mode"] = "compose"
        results["dockerfile_findings"] = [empty]
        results["dockerfile_scan"]["linted"] = False
        breakdown = self.calc.get_score_breakdown(results)

        self.assertNotIn("dockerfile", breakdown["measured_axes"])
        self.assertEqual(breakdown["dockerfile"], 0.0)

    def test_compose_scan_keeps_dockerfile_axis_when_other_service_is_clean_or_has_ds_finding(self):
        """Explicit linted=True or clean/DS-only sibling service keeps the Dockerfile axis."""
        from docksec.findings import empty_dockerfile_finding

        empty = empty_dockerfile_finding("svc_a (./a/Dockerfile)")

        # Case 1: Explicit linted=True from compose_scanner (e.g., clean sibling service)
        clean_sibling = _results(
            vulnerabilities=[empty],
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=False,
            dockerfile_output=(
                "--- Service: svc_a ---\n1 Dockerfile issue(s) - HIGH: 1\n\n"
                "--- Service: svc_b ---\nClean."
            ),
        )
        clean_sibling["scan_mode"] = "compose"
        clean_sibling["dockerfile_findings"] = [empty]
        clean_sibling["dockerfile_scan"]["linted"] = True
        breakdown_clean = self.calc.get_score_breakdown(clean_sibling)
        self.assertIn("dockerfile", breakdown_clean["measured_axes"])

        # Case 2: Sibling service with a Trivy DS finding sets linted=True
        ds_finding = {"VulnerabilityID": "DS002", "PkgName": "trivy", "Severity": "HIGH"}
        ds_sibling = _results(
            vulnerabilities=[empty, ds_finding],
            dockerfile_path="docker-compose.yml",
            dockerfile_skipped=False,
            dockerfile_success=False,
            dockerfile_output=(
                "--- Service: svc_a ---\n1 Dockerfile issue(s) - HIGH: 1\n\n"
                "--- Service: svc_b ---\n1 Dockerfile issue(s) - HIGH: 1"
            ),
        )
        ds_sibling["scan_mode"] = "compose"
        ds_sibling["dockerfile_findings"] = [empty, ds_finding]
        ds_sibling["dockerfile_scan"]["linted"] = True
        breakdown_ds = self.calc.get_score_breakdown(ds_sibling)
        self.assertIn("dockerfile", breakdown_ds["measured_axes"])

    def test_non_utf8_dockerfile_is_not_silently_dropped_to_empty(self):
        """Invalid UTF-8 bytes are replaced rather than ignored so config checks still run."""
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_bytes(b"\xff\xfe")
            content = self.calc._read_dockerfile(str(path))
            self.assertNotEqual(content, "")
            results = _results(
                dockerfile_path=str(path),
                dockerfile_skipped=False,
                dockerfile_success=True,
            )
            breakdown = self.calc.get_score_breakdown(results)
            self.assertLess(breakdown["configuration"], 100.0)


class TestDockerfileAxis(unittest.TestCase):
    """Each Dockerfile finding costs 5 points. The count used to come from the
    scan output, a one-line summary, so any number of findings cost 5 points."""

    FINDING = {**_finding("LOW", "DL3059"), "PkgName": "dockerfile"}

    def _axis(self, findings, scan_mode="full"):
        from docksec.findings import summarize

        results = _results(
            findings, dockerfile_path="Dockerfile", dockerfile_skipped=False,
            dockerfile_success=False,
            # What the scan found, before any waiver removed something.
            dockerfile_output=summarize([self.FINDING] * 3),
        )
        results["scan_mode"] = scan_mode
        return SecurityScoreCalculator().get_score_breakdown(results)["dockerfile"]

    def test_every_finding_is_counted(self):
        for count, expected in ((1, 95.0), (2, 90.0), (19, 5.0), (20, 0.0), (21, 0.0)):
            with self.subTest(count=count):
                self.assertEqual(self._axis([self.FINDING] * count), expected)

    def test_waived_findings_are_not_counted(self):
        self.assertEqual(self._axis([]), 100.0)

    def test_image_findings_are_not_counted(self):
        self.assertEqual(self._axis([{**_finding("HIGH"), "PkgName": "openssl"}]), 100.0)

    def test_compose_findings_of_a_service_with_an_image_are_counted(self):
        self.assertEqual(self._axis([self.FINDING] * 3, scan_mode="compose"), 85.0)


class TestSeverityCeilings(unittest.TestCase):
    """Unambiguous compromises cap the headline number.

    Without ceilings a weighted average rates a socket-mounted, privileged,
    host-networked stack as merely "fair".
    """

    def setUp(self):
        self.calc = SecurityScoreCalculator(skip_llm=True)

    def _score(self, rule_id, severity="CRITICAL"):
        return self.calc.get_score_breakdown(
            _results([_finding(severity, rule_id)])
        )["overall"]

    def test_container_escape_rules_cap_the_score(self):
        for rule in (
            "compose-docker-socket-mount",
            "compose-privileged",
            "compose-host-network",
            "compose-host-namespace",
            "compose-sensitive-host-mount",
            "compose-dangerous-capabilities",
        ):
            with self.subTest(rule=rule):
                self.assertLessEqual(
                    self._score(rule), 15.0,
                    f"{rule} grants host access and must cap the score",
                )

    def test_compose_plaintext_secret_caps_the_score(self):
        """The credential cap used to inspect only Dockerfile ENV, so a compose
        file with a plaintext password was never capped."""
        self.assertLessEqual(
            self._score("compose-plaintext-secret-env", severity="HIGH"), 20.0
        )

    def test_any_critical_finding_caps_the_score(self):
        self.assertLessEqual(self._score("CVE-2024-99999"), 35.0)

    def test_ceilings_are_keyed_to_real_rule_ids(self):
        """Guards against a rule rename silently disabling a ceiling."""
        from docksec.compose_scanner import ComposeScanner

        source = open(ComposeScanner.__module__.replace(".", "/") + ".py").read()
        for rule in SecurityScoreCalculator.COMPOSE_CONFIG_PENALTIES:
            with self.subTest(rule=rule):
                self.assertIn(
                    f'"{rule}"', source,
                    f"{rule} is scored but no longer emitted by the scanner",
                )


class TestComposeConfigurationAxis(unittest.TestCase):
    """Compose misconfigurations must reach the configuration axis.

    It previously read Dockerfile content only, so a compose-only scan always
    scored a clean 100 on configuration no matter what the stack did.
    """

    def setUp(self):
        self.calc = SecurityScoreCalculator(skip_llm=True)

    def test_compose_findings_reduce_the_configuration_score(self):
        clean = self.calc.get_score_breakdown(_results())["configuration"]
        dirty = self.calc.get_score_breakdown(
            _results([_finding("CRITICAL", "compose-docker-socket-mount")])
        )["configuration"]
        self.assertEqual(clean, 100.0)
        self.assertLess(dirty, clean)

    def test_a_rule_is_charged_once_regardless_of_service_count(self):
        """The weakness is a property of the configuration; charging per service
        would let a large stack score arbitrarily badly for one mistake."""
        one = self.calc.get_score_breakdown(
            _results([_finding("MEDIUM", "compose-no-non-root-user")])
        )["configuration"]
        five = self.calc.get_score_breakdown(
            _results([_finding("MEDIUM", "compose-no-non-root-user")] * 5)
        )["configuration"]
        self.assertEqual(one, five)

    def test_compose_healthcheck_key_does_not_deduct_dockerfile_healthcheck(self):
        """A Compose healthcheck: key is not a Dockerfile HEALTHCHECK.

        Compose scans currently pass the YAML as dockerfile_path (issue #550).
        The instruction parser finds no HEALTHCHECK there, so without a
        Compose YAML gate every stack with healthcheck: would lose 10.
        YAML still loses 25 for missing USER until #552 lands.
        """
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:1.31.6-alpine\n"
            "    healthcheck:\n"
            '      test: ["CMD", "true"]\n'
        )
        score = self.calc._calculate_config_score(_results(), content)
        self.assertEqual(score, 75.0)

    def test_compose_yaml_with_inline_from_does_not_deduct_dockerfile_healthcheck(self):
        """Compose detection must not key off FROM.

        dockerfile_inline can contain a FROM line while the file is still
        Compose YAML with a healthcheck: key.
        """
        content = (
            "services:\n"
            "  web:\n"
            "    build:\n"
            "      dockerfile_inline: |\n"
            "        FROM alpine:3.20\n"
            "    healthcheck:\n"
            '      test: ["CMD", "true"]\n'
        )
        score = self.calc._calculate_config_score(_results(), content)
        self.assertEqual(score, 75.0)

    def test_compose_without_healthcheck_deducts(self):
        """Compose YAML with no healthcheck: key still loses the HEALTHCHECK 10.

        YAML still loses 25 for missing USER until #552 lands.
        """
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:1.31.6-alpine\n"
        )
        score = self.calc._calculate_config_score(_results(), content)
        self.assertEqual(score, 65.0)

    def test_compose_disabled_healthcheck_deducts(self):
        """disable: true is not an active Compose healthcheck."""
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:1.31.6-alpine\n"
            "    healthcheck:\n"
            "      disable: true\n"
            '      test: ["CMD", "true"]\n'
        )
        score = self.calc._calculate_config_score(_results(), content)
        self.assertEqual(score, 65.0)

    def test_compose_healthcheck_test_none_deducts(self):
        """test: NONE disables the Compose healthcheck."""
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:1.31.6-alpine\n"
            "    healthcheck:\n"
            '      test: ["NONE"]\n'
        )
        score = self.calc._calculate_config_score(_results(), content)
        self.assertEqual(score, 65.0)

    def test_scanner_helper_disable_and_none_are_not_healthchecks(self):
        """Scoring uses the Compose scanner helper for disable and NONE."""
        from docksec.compose_scanner import _service_defines_healthcheck

        disabled = {"healthcheck": {"disable": True, "test": ["CMD", "true"]}}
        none_test = {"healthcheck": {"test": ["NONE"]}}
        active = {"healthcheck": {"test": ["CMD", "true"]}}
        self.assertFalse(_service_defines_healthcheck(disabled))
        self.assertFalse(_service_defines_healthcheck(none_test))
        self.assertTrue(_service_defines_healthcheck(active))
        self.assertEqual(
            self.calc._calculate_config_score(
                _results(),
                "services:\n  web:\n    image: nginx:1.31.6-alpine\n"
                "    healthcheck:\n      disable: true\n"
                '      test: ["CMD", "true"]\n',
            ),
            65.0,
        )
        self.assertEqual(
            self.calc._calculate_config_score(
                _results(),
                "services:\n  web:\n    image: nginx:1.31.6-alpine\n"
                "    healthcheck:\n"
                '      test: ["NONE"]\n',
            ),
            65.0,
        )

    def test_compose_malformed_healthcheck_list_or_string_deducts(self):
        """A healthcheck list or string is not a mapping, so it is missing."""
        cases = (
            'services:\n  web:\n    image: nginx:1.31.6-alpine\n'
            '    healthcheck: ["CMD", "true"]\n',
            "services:\n  web:\n    image: nginx:1.31.6-alpine\n"
            '    healthcheck: "CMD true"\n',
        )
        for content in cases:
            with self.subTest(content=content):
                with self.assertLogs(
                    "docksec.score_calculator", level="DEBUG"
                ) as captured:
                    self.assertEqual(self._compose_score(content), 65.0)
                self.assertTrue(
                    any(
                        "healthcheck is not a mapping" in line
                        for line in captured.output
                    )
                )

    _HC = '    healthcheck:\n      test: ["CMD", "true"]\n'

    def _compose_score(self, content):
        return self.calc._calculate_config_score(_results(), content)

    def test_compose_include_only_does_not_deduct_healthcheck(self):
        """Included files are not read, so their healthchecks are unknown."""
        for content in (
            "include:\n  - other.yaml\n",
            "include:\n  - other.yaml\nservices: {}\n",
            "include:\n  - other.yaml\nservices: null\n",
        ):
            with self.subTest(content=content):
                with self.assertLogs(
                    "docksec.score_calculator", level="DEBUG"
                ) as captured:
                    self.assertEqual(self._compose_score(content), 75.0)
                self.assertTrue(
                    any(
                        "deduction skipped" in line
                        and "included/external files are not read" in line
                        for line in captured.output
                    )
                )

    def test_compose_services_null_or_non_dict_are_consistent(self):
        """null and non-mapping services match: skip only when include is present."""
        cases = {
            "services: null\n": 65.0,
            "services:\n  - web\n": 65.0,
            "include:\n  - other.yaml\nservices: null\n": 75.0,
            "include:\n  - other.yaml\nservices:\n  - web\n": 75.0,
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                self.assertEqual(self._compose_score(content), expected)

    def test_compose_mixed_stack_deducts(self):
        """One healthy service does not cover another without a healthcheck."""
        content = (
            "services:\n  web:\n    image: nginx:1.31\n" + self._HC
            + "  db:\n    image: postgres:18\n"
        )
        self.assertEqual(self._compose_score(content), 65.0)
        self.assertEqual(self._compose_score(content + self._HC), 75.0)

    def test_compose_inherited_healthcheck(self):
        """extends and merge keys carry a healthcheck; overrides can drop it."""
        base = "services:\n  base:\n" + self._HC
        anchor = (
            'x-hc: &hc\n  healthcheck:\n    test: ["CMD", "true"]\n'
            "services:\n  web:\n    <<: *hc\n"
        )
        cases = {
            base + "  web:\n    extends: base\n": 75.0,
            base + "  web:\n    extends:\n      service: base\n"
                   "    healthcheck:\n      interval: 5s\n": 75.0,
            base + "  web:\n    extends: base\n"
                   "    healthcheck:\n      disable: true\n": 65.0,
            "services:\n  web:\n    extends:\n"
            "      file: common.yaml\n      service: base\n": 75.0,
            "services:\n  web:\n    extends:\n"
            "      file: common.yaml\n      service: base\n"
            "    healthcheck:\n      disable: true\n": 65.0,
            "services:\n  a:\n    extends: b\n  b:\n    extends: a\n": 65.0,
            anchor: 75.0,
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                self.assertEqual(self._compose_score(content), expected)

    def test_compose_extends_file_logs_skipped_healthcheck_deduction(self):
        """extends.file is unread, so the missing-healthcheck deduction is skipped."""
        content = (
            "services:\n  web:\n    extends:\n"
            "      file: common.yaml\n      service: base\n"
        )
        with self.assertLogs("docksec.score_calculator", level="DEBUG") as captured:
            self.assertEqual(self._compose_score(content), 75.0)
        self.assertTrue(
            any(
                "deduction skipped" in line
                and "included/external files are not read" in line
                for line in captured.output
            )
        )

    def test_compose_is_read_as_the_scanner_reads_it(self):
        """Defaults, duplicate keys and merge tags must not change the verdict."""
        web = "services:\n  web:\n" + self._HC
        cases = {
            web + "      disable: ${OFF:-true}\n": 65.0,
            web + "    image: a:1\n    image: a:2\n": 75.0,
            web + "    ports: !reset []\n": 75.0,
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                self.assertEqual(self._compose_score(content), expected)


class TestDockerfileConfigurationAxis(unittest.TestCase):
    """The root, HEALTHCHECK and base image checks must read the Dockerfile as Docker does."""

    def _configuration(self, *lines):
        content = "\n".join((*lines, "HEALTHCHECK CMD true", ""))
        calc = SecurityScoreCalculator(skip_llm=True)
        return calc._calculate_config_score(_results(), content)

    def test_only_the_final_user_counts(self):
        """`USER root` to install packages and `USER app` after it is the normal
        way to write a safe image. It used to cost the same as running as root."""
        base = "FROM alpine:3.20"
        cases = {
            ("USER root", "RUN apk add curl", "USER app"): 100.0,
            ("USER 1000:0",): 100.0,
            ("USER app", "FROM alpine:3.20 AS other", "FROM alpine:3.20"): 75.0,
            ("USER app", "USER root"): 75.0,
            ("USER 0:0",): 75.0,
            ("USER root:root",): 75.0,
            (): 75.0,
        }
        for lines, expected in cases.items():
            with self.subTest(lines=lines):
                self.assertEqual(self._configuration(base, *lines), expected)

    def test_the_final_stage_keeps_the_user_of_the_stage_it_builds_on(self):
        stages = ("FROM alpine:3.20 AS app", "USER {}", "FROM alpine:3.20 AS tool",
                  "USER {}", "FROM app")
        for app, tool, expected in (("app", "root", 100.0), ("root", "app", 75.0)):
            with self.subTest(app=app, tool=tool):
                lines = "\n".join(stages).format(app, tool)
                self.assertEqual(self._configuration(lines), expected)

    def test_a_dockerfile_that_cannot_be_split_counts_as_root(self):
        """Docker cannot build it either. Its base images are not judged.

        The HEALTHCHECK after the unclosed heredoc is not an instruction, so
        the missing-HEALTHCHECK deduction applies as well.
        """
        for image in ("alpine:3.20", "alpine", "alpine:latest"):
            with self.subTest(image=image):
                self.assertEqual(
                    self._configuration(f"FROM {image}", "USER app", "RUN <<EOF"), 65.0
                )

    def test_base_images_that_can_change(self):
        digest = "@sha256:" + "0" * 64
        cases = {
            "FROM python": 90.0,
            "FROM python AS base": 90.0,
            "FROM --platform=linux/amd64 python": 90.0,
            "FROM registry:5000/python": 90.0,
            "FROM python:latest": 85.0,
            "ARG TAG=latest\nFROM python:${TAG}": 85.0,
            "FROM python AS base\nFROM node:latest": 85.0,
            "FROM python:3.12": 100.0,
            "FROM python:latest" + digest: 100.0,
            "FROM python" + digest: 100.0,
            "FROM scratch": 100.0,
            "FROM python:3.12 AS base\nFROM base": 100.0,
            "ARG IMAGE=python:3.12\nFROM $IMAGE": 100.0,
            "ARG IMAGE\nFROM $IMAGE": 100.0,
        }
        for lines, expected in cases.items():
            with self.subTest(lines=lines):
                self.assertEqual(self._configuration(lines, "USER app"), expected)

    def _healthcheck_score(self, *lines):
        content = "\n".join((*lines, ""))
        calc = SecurityScoreCalculator(skip_llm=True)
        return calc._calculate_config_score(_results(), content)

    def test_healthcheck_none_deducts(self):
        """HEALTHCHECK NONE disables the check, so it is not a HEALTHCHECK."""
        self.assertEqual(
            self._healthcheck_score("FROM python:3.12", "USER app", "HEALTHCHECK NONE"),
            90.0,
        )

    def test_comment_only_healthcheck_mention_deducts(self):
        """A comment that names HEALTHCHECK is not an instruction."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12", "USER app", "# HEALTHCHECK CMD true"
            ),
            90.0,
        )

    def test_builder_stage_only_healthcheck_deducts(self):
        """A HEALTHCHECK in a stage that is only used to build does not ship."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12 AS build",
                "HEALTHCHECK CMD true",
                "FROM python:3.12",
                "USER app",
            ),
            90.0,
        )

    def test_healthcheck_with_interval_option_does_not_deduct(self):
        """Option tokens sit before CMD and must not hide the instruction."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12",
                "USER app",
                "HEALTHCHECK --interval=30s CMD true",
            ),
            100.0,
        )

    def test_healthcheck_inherited_from_base_stage_does_not_deduct(self):
        """The final stage keeps the HEALTHCHECK of the stage it builds on."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12 AS base",
                "HEALTHCHECK CMD true",
                "FROM base",
                "USER app",
            ),
            100.0,
        )

    def test_later_healthcheck_none_overriding_earlier_cmd_deducts(self):
        """Only the last HEALTHCHECK in the final image counts."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12",
                "USER app",
                "HEALTHCHECK CMD true",
                "HEALTHCHECK NONE",
            ),
            90.0,
        )

    def test_lowercase_healthcheck_cmd_does_not_deduct(self):
        """Dockerfile instructions are case-insensitive."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12", "USER app", "healthcheck cmd true"
            ),
            100.0,
        )

    def test_healthcheck_line_continuation_does_not_deduct(self):
        """CMD on the next line of a continued HEALTHCHECK still counts."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12",
                "USER app",
                "HEALTHCHECK --interval=30s \\",
                "CMD true",
            ),
            100.0,
        )

    def test_from_less_dockerfile_without_healthcheck_deducts(self):
        """A Dockerfile with no FROM is still a Dockerfile.

        Absence of FROM must not skip the missing-HEALTHCHECK deduction.
        """
        self.assertEqual(self._healthcheck_score("USER app"), 90.0)

    def test_dockerfile_parsing_as_yaml_services_include_is_still_judged(self):
        """services/include keys must not hide a Dockerfile HEALTHCHECK check.

        A file that mentions those keys is still a Dockerfile when it has
        FROM/USER instructions, so a missing HEALTHCHECK still deducts.
        """
        self.assertEqual(
            self._healthcheck_score(
                "services: {}",
                "include: []",
                "FROM python:3.12",
                "USER app",
            ),
            90.0,
        )

    def test_include_prefix_with_from_and_healthcheck_is_judged_as_dockerfile(self):
        """include: plus a line-start FROM/HEALTHCHECK is scored as a Dockerfile."""
        prefix = ("include: x", "FROM python:3.12")
        self.assertIsNone(
            SecurityScoreCalculator._compose_yaml_data(
                "\n".join((*prefix, "HEALTHCHECK CMD true", ""))
            )
        )
        self.assertEqual(
            self._healthcheck_score(*prefix, "HEALTHCHECK CMD true"),
            75.0,
        )
        self.assertEqual(self._healthcheck_score(*prefix), 65.0)

    def test_dockerfile_with_colons_tabs_and_anchors_is_still_judged(self):
        """YAML parse failures must fall back to the Dockerfile HEALTHCHECK path."""
        self.assertEqual(
            self._healthcheck_score(
                "FROM python:3.12",
                "USER app",
                "LABEL org.example.note=\"a:b\"",
                "RUN echo\t'&anchor *alias'",
            ),
            90.0,
        )

    def test_yaml_parser_exception_falls_back_to_dockerfile_path(self):
        """A parse failure that is not YAMLError must not crash scoring."""
        from unittest.mock import patch

        with patch("docksec.score_calculator.YAML") as yaml_cls:
            yaml_cls.return_value.load.side_effect = RuntimeError("parser boom")
            self.assertEqual(
                self._healthcheck_score(
                    "FROM python:3.12",
                    "USER app",
                    "HEALTHCHECK CMD true",
                ),
                100.0,
            )
            self.assertEqual(
                self._healthcheck_score("FROM python:3.12", "USER app"),
                90.0,
            )


class TestBundledExamples(unittest.TestCase):
    """End-to-end regression on the examples shipped with the project.

    These are what an evaluator runs first, so their scores are part of the
    product. The insecure stack scored 60.5/100 "FAIR" before this change.
    """

    @classmethod
    def setUpClass(cls):
        from docksec.compose_scanner import ComposeScanner
        cls.ComposeScanner = ComposeScanner

    def _score_compose(self, path):
        scanner = self.ComposeScanner(path)
        self.assertTrue(scanner.parse(), f"failed to parse {path}")
        findings = scanner.scan()
        calc = SecurityScoreCalculator(skip_llm=True)
        results = _results(findings, dockerfile_path=path)
        return calc.get_score_breakdown(results)["overall"], findings

    def test_insecure_example_scores_poorly(self):
        score, findings = self._score_compose(
            "examples/compose/docker-compose-insecure.yml"
        )
        self.assertLess(
            score, 25.0,
            f"a stack with a mounted Docker socket, privileged: true, host "
            f"networking and plaintext passwords scored {score}",
        )
        self.assertTrue(findings)

    def test_secure_example_scores_well(self):
        score, _ = self._score_compose(
            "examples/compose/docker-compose-secure.yml"
        )
        self.assertGreater(
            score, 70.0,
            f"the hardened example scored {score}; a secure stack must not be "
            f"penalized or the score carries no signal",
        )

    def test_secure_example_outranks_insecure_example(self):
        secure, _ = self._score_compose(
            "examples/compose/docker-compose-secure.yml"
        )
        insecure, _ = self._score_compose(
            "examples/compose/docker-compose-insecure.yml"
        )
        self.assertGreater(secure, insecure)


class TestScoreVersion(unittest.TestCase):
    """The scoring model is versioned in machine-readable output.

    Changing the model moves scores for unchanged inputs, which looks like a
    regression to anything tracking the number over time. `score_version` lets a
    consumer tell the two apart.
    """

    def test_json_report_carries_the_score_version(self):
        from docksec.report_generator import ReportGenerator
        from docksec.score_calculator import SCORE_VERSION
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            generator = ReportGenerator("test-image", tmp)
            generator.set_analysis_score(42.0)
            path = generator.generate_json_report(_results())
            with open(path) as handle:
                payload = json.load(handle)

        self.assertEqual(payload["scan_info"]["score_version"], SCORE_VERSION)

    def test_score_version_is_at_least_two(self):
        """Guards against the constant being reverted alongside the model."""
        from docksec.score_calculator import SCORE_VERSION

        self.assertGreaterEqual(SCORE_VERSION, 2)

    def test_priority_and_exploitation_signals_do_not_move_the_score(self):
        """KEV/EPSS set Priority, and Priority is not a scoring input.

        KEV annotation runs before scoring in the CLI, so this pins the
        contract the bot review asked for: whether the KEV feed was
        reachable, cached, or unavailable changes the fix order, never
        the score. That is why the KEV signal needs no SCORE_VERSION
        bump - scores for unchanged inputs do not move.
        """
        calc = SecurityScoreCalculator(skip_llm=True)
        base = [_finding("HIGH", "CVE-2021-44228"), _finding("LOW", "CVE-1")]
        kev_forced = [
            {**base[0], "Priority": "Fix Now", "KEV": True,
             "KEVDueDate": "2021-12-24", "KEVRansomware": True,
             "EPSS": 0.97, "EPSSPercentile": 0.99},
            {**base[1], "Priority": "Low Priority", "KEV": False},
        ]
        plain = calc.get_score_breakdown(
            _results(base, image_skipped=False))["overall"]
        annotated = calc.get_score_breakdown(
            _results(kev_forced, image_skipped=False))["overall"]
        self.assertEqual(plain, annotated)


class TestSecretFileIndirection(unittest.TestCase):
    """`*_FILE` variables hold a path to a secret, not a secret.

    POSTGRES_PASSWORD_FILE=/run/secrets/db_password is the Docker secrets
    pattern - the recommended alternative to a plaintext value - and flagging it
    penalized the hardened example for doing the right thing.
    """

    def setUp(self):
        from docksec.compose_scanner import ComposeScanner
        self.scanner = ComposeScanner.__new__(ComposeScanner)

    def test_secret_file_indirection_is_not_flagged(self):
        for key in ("POSTGRES_PASSWORD_FILE", "API_KEY_FILE", "DB_SECRET_PATH"):
            with self.subTest(key=key):
                self.assertFalse(self.scanner._is_secret_key(key))

    def test_plain_secret_keys_are_still_flagged(self):
        for key in ("POSTGRES_PASSWORD", "DB_PASSWORD", "API_KEY", "AUTH_TOKEN"):
            with self.subTest(key=key):
                self.assertTrue(self.scanner._is_secret_key(key))


class TestExposedPortsConfigScore(unittest.TestCase):
    """Multi-port EXPOSE lines must deduct for any sensitive port, not just the first."""

    BASE_DOCKERFILE = (
        "FROM python:3.12-slim\n"
        "USER app\n"
        "HEALTHCHECK CMD true\n"
    )

    def setUp(self):
        from docksec.score_calculator import SecurityScoreCalculator
        self.calc = SecurityScoreCalculator()

    def test_sensitive_ports_detected_across_formats(self):
        cases = [
            ("single", "EXPOSE 5432\n", 90.0),
            ("second-on-line", "EXPOSE 8080 5432\n", 90.0),
            ("tcp-suffix", "EXPOSE 8080/tcp 22/tcp\n", 90.0),
            ("udp-suffix", "EXPOSE 8080/udp 5432/udp\n", 90.0),
            ("uppercase-protocol", "EXPOSE 8080/TCP 6379/UDP\n", 90.0),
            ("line-continuation", "EXPOSE 8080 \\\n  5432/tcp\n", 90.0),
            ("comment-only", "# EXPOSE 5432\n", 100.0),
            ("inline-comment", "EXPOSE 8080 # 5432\n", 100.0),
            ("safe-multi-port", "EXPOSE 8080 8443/tcp\n", 100.0),
            ("range-covering-postgres", "EXPOSE 5400-5500\n", 90.0),
            ("safe-range-with-proto", "EXPOSE 3000-3010/tcp\n", 100.0),
            ("range-covering-ssh-with-proto", "EXPOSE 20-25/tcp\n", 90.0),
            ("reversed-range-ignored", "EXPOSE 5500-5400\n", 100.0),
            ("huge-range-overlap-no-oom", "EXPOSE 1-65535\n", 90.0),
            ("huge-safe-range-no-oom", "EXPOSE 40000-65535\n", 100.0),
            ("out-of-bounds-range-clamped", "EXPOSE 1-999999999\n", 90.0),
        ]
        for label, expose_block, expected in cases:
            with self.subTest(label=label):
                score = self.calc._calculate_config_score(
                    {}, dockerfile_content=self.BASE_DOCKERFILE + expose_block
                )
                self.assertEqual(score, expected)

    def test_score_version_bumped(self):
        from docksec.score_calculator import SCORE_VERSION
        self.assertGreaterEqual(SCORE_VERSION, 12)


class TestNonSecretTokenEnv(unittest.TestCase):
    """MAX_TOKENS and TOKENIZERS_PARALLELISM contain TOKEN but are not secrets.

    Substring matching treated them like DB_PASSWORD and capped the score at 20.
    """

    def setUp(self):
        from docksec.compose_scanner import ComposeScanner
        self.calc = SecurityScoreCalculator(skip_llm=True)
        self.scanner = ComposeScanner.__new__(ComposeScanner)

    def test_quantity_and_tokenizer_names_are_not_secret_keys(self):
        for key in (
            "MAX_TOKENS",
            "TOKENIZERS_PARALLELISM",
            "MIN_TOKENS",
            "TOKEN_LIMIT",
            "TOKEN_BUDGET",
            "NUM_TOKENS",
            "MAX_OUTPUT_TOKENS",
            "MAX_INPUT_TOKENS",
            "MAX_COMPLETION_TOKENS",
            "MAX_NEW_TOKENS",
            "CONTEXT_TOKENS",
            "TOKENS_PER_SECOND",
            "MAX_TOKENS_PER_REQUEST",
            "OPENAI_MAX_TOKENS",
            "AUTHOR",
            "AUTHORS",
            "TOKENIZER_CACHE",
            "POSTGRES_HOST_AUTH_METHOD",
            "TOKEN_TTL",
            "ACCESS_TOKEN_EXPIRE_MINUTES",
        ):
            with self.subTest(key=key):
                self.assertFalse(self.scanner._is_secret_key(key))

    def test_real_token_secret_keys_are_still_flagged(self):
        for key in (
            "API_TOKEN",
            "API_TOKENS",
            "AUTH_TOKEN",
            "ACCESS_TOKEN",
            "GITHUB_TOKEN",
            "SECRET_KEY",
            "DB_PASSWORD",
            "INPUT_TOKEN",
            "OUTPUT_TOKEN",
            "CONTEXT_TOKEN",
            "N_TOKEN",
            "SESSION_TOKEN_SIZE",
            "TOKENIZER_API_SECRET",
            "GITHUBTOKEN",
            "DBPASSWORD",
            "SECRETS",
            "PASSWORDS",
            "CREDENTIALS",
            "SLACK_TOKENS",
            "SOME_TOKENS",
            "GITHUB_TOKENS",
            "TOKENIZER_KEY",
            "OAUTH_CLIENT",
            "BASICAUTH",
            "BEARER_AUTH",
            "CUSTOM_AUTH",
            "access-key",
            "private-key",
            "PROMPT_TOKENS",
            "FOO_TOKENS_PER_BAR",
            "FOO_MAX_TOKENS",
            "APP_TOKENS_PER_MINUTE",
            "MODEL_MAX_TOKENS",
            "LLM_API_TOKEN",
            "LLM_MAX_TOKENS",
        ):
            with self.subTest(key=key):
                self.assertTrue(self.scanner._is_secret_key(key))

    def test_max_tokens_env_is_not_an_exposed_credential(self):
        content = (
            "FROM python:3.12-slim\n"
            "ENV MAX_TOKENS=4096\n"
            "ENV TOKENIZERS_PARALLELISM=false\n"
        )
        self.assertFalse(self.calc._has_exposed_credentials(content))

    def test_real_secret_env_is_still_an_exposed_credential(self):
        for line in (
            "ENV DB_PASSWORD=hunter2",
            "ENV API_TOKEN=abc",
            "ENV AUTH_TOKEN=abc",
            "ENV ACCESS_TOKEN=abc",
            "ENV GITHUB_TOKEN=ghp_abc",
            "ENV SECRET_KEY=s3cr3t",
            "ENV GITHUBTOKEN=ghp_abc",
            "ENV DBPASSWORD=hunter2",
            "ENV SECRETS=abc",
            "ENV PASSWORDS=abc",
            "ENV CREDENTIALS=abc",
            "ENV INPUT_TOKEN=abc",
            "ENV TOKENIZER_API_SECRET=s3cr3t",
            "ENV SLACK_TOKENS=abc",
            "ENV SOME_TOKENS=abc",
            "ENV GITHUB_TOKENS=abc",
            "ENV API_TOKENS=abc",
            "ENV TOKENIZER_KEY=abc",
            "ENV OAUTH_CLIENT=abc",
            "ENV BEARER_AUTH=abc",
            "ENV PROMPT_TOKENS=abc",
            "ENV FOO_TOKENS_PER_BAR=abc",
            "env DB_PASSWORD=hunter2",
            "ENV\tDB_PASSWORD=hunter2",
        ):
            with self.subTest(line=line):
                self.assertTrue(
                    self.calc._has_exposed_credentials(f"FROM alpine\n{line}\n"),
                    line,
                )

    def test_env_line_parses_every_key_value_pair(self):
        """Multi-key and continued ENV lines must not hide a later secret."""
        self.assertTrue(
            self.calc._has_exposed_credentials(
                'FROM alpine\nENV DB_PASSWORD="hunter 2"\n'
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials('FROM alpine\nENV DB_PASSWORD=""\n')
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV DB_PASSWORD hunter2\n"
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV DB_PASSWORD pass=word\n"
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                'FROM alpine\nENV DB_PASSWORD "hunter 2"\n'
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials("FROM alpine\nENV DB_PASSWORD=z \\")
        )
        self.assertFalse(
            self.calc._has_exposed_credentials("FROM alpine\nENV DB_PASSWORD\n")
        )
        self.assertFalse(self.calc._has_exposed_credentials("FROM alpine\nENV\n"))
        self.assertFalse(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV MAX_TOKENS 4096\n"
            )
        )
        self.assertFalse(
            self.calc._has_exposed_credentials(
                'FROM alpine\nENV A="x y" MAX_TOKENS=4096\n'
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV A=1 DB_PASSWORD=z\n"
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV A=1 \\\n    DB_PASSWORD=z\n"
            )
        )
        self.assertFalse(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV DB_PASSWORD_FILE=/run/secrets/x\n"
            )
        )
        self.assertTrue(
            self.calc._has_exposed_credentials(
                "FROM alpine\nENV DB_PASSWORD_FILE=/run/secrets/x DB_PASSWORD=z\n"
            )
        )

    def test_quoted_keys_and_spaced_equals_are_detected(self):
        """Quoted keys and whitespace around '=' used to skip the score cap."""
        for line in (
            'ENV "DB_PASSWORD"=hunter2',
            "ENV 'DB_PASSWORD'=hunter2",
            "ENV DB_PASSWORD =x",
            "ENV DB_PASSWORD= x",
            "ENV DB_PASSWORD = x",
            'ENV "DB_PASSWORD" hunter2',
            "ENV 'DB_PASSWORD' hunter2",
            'ENV "DB_PASSWORD" =hunter2',
            "ENV A=1 DB_PASSWORD =x",
            'ENV A=1 "DB_PASSWORD"=z',
            "ENV A 1 DB_PASSWORD=z",
        ):
            with self.subTest(line=line):
                self.assertTrue(
                    self.calc._has_exposed_credentials(f"FROM alpine\n{line}\n"),
                    line,
                )

    def test_quoted_and_spaced_max_tokens_is_still_not_a_credential(self):
        for line in (
            'ENV "MAX_TOKENS"=4096',
            "ENV MAX_TOKENS =4096",
            "ENV MAX_TOKENS= 4096",
            "ENV MAX_TOKENS = 4096",
            'ENV "MAX_TOKENS" 4096',
            "ENV A=1 MAX_TOKENS =4096",
        ):
            with self.subTest(line=line):
                self.assertFalse(
                    self.calc._has_exposed_credentials(f"FROM alpine\n{line}\n"),
                    line,
                )

    def test_max_tokens_does_not_cap_the_score(self):
        import os
        import tempfile

        content = (
            "FROM python:3.12-slim\n"
            "USER nobody\n"
            "HEALTHCHECK CMD true\n"
            "ENV MAX_TOKENS=4096\n"
            "ENV TOKENIZERS_PARALLELISM=false\n"
        )
        handle, path = tempfile.mkstemp(prefix="Dockerfile.")
        try:
            os.write(handle, content.encode("utf-8"))
            os.close(handle)
            results = _results(
                dockerfile_path=path,
                dockerfile_skipped=False,
                dockerfile_success=True,
                image_skipped=False,
            )
            overall = self.calc.get_score_breakdown(results)["overall"]
            self.assertGreater(
                overall, 20.0,
                f"MAX_TOKENS capped the score at {overall}",
            )
        finally:
            os.unlink(path)

    def test_real_secret_env_still_caps_the_score(self):
        import os
        import tempfile

        content = (
            "FROM python:3.12-slim\n"
            "USER nobody\n"
            "HEALTHCHECK CMD true\n"
            "ENV DB_PASSWORD=hunter2\n"
        )
        handle, path = tempfile.mkstemp(prefix="Dockerfile.")
        try:
            os.write(handle, content.encode("utf-8"))
            os.close(handle)
            results = _results(
                dockerfile_path=path,
                dockerfile_skipped=False,
                dockerfile_success=True,
                image_skipped=False,
            )
            overall = self.calc.get_score_breakdown(results)["overall"]
            self.assertLessEqual(overall, 20.0)
        finally:
            os.unlink(path)

    def test_multi_key_env_secret_still_caps_the_score(self):
        import os
        import tempfile

        content = (
            "FROM python:3.12-slim\n"
            "USER nobody\n"
            "HEALTHCHECK CMD true\n"
            "ENV A=1 DB_PASSWORD=hunter2\n"
        )
        handle, path = tempfile.mkstemp(prefix="Dockerfile.")
        try:
            os.write(handle, content.encode("utf-8"))
            os.close(handle)
            results = _results(
                dockerfile_path=path,
                dockerfile_skipped=False,
                dockerfile_success=True,
                image_skipped=False,
            )
            overall = self.calc.get_score_breakdown(results)["overall"]
            self.assertLessEqual(overall, 20.0)
        finally:
            os.unlink(path)

    def test_spaced_equals_secret_env_still_caps_the_score(self):
        import os
        import tempfile

        content = (
            "FROM python:3.12-slim\n"
            "USER nobody\n"
            "HEALTHCHECK CMD true\n"
            "ENV DB_PASSWORD =hunter2\n"
        )
        handle, path = tempfile.mkstemp(prefix="Dockerfile.")
        try:
            os.write(handle, content.encode("utf-8"))
            os.close(handle)
            results = _results(
                dockerfile_path=path,
                dockerfile_skipped=False,
                dockerfile_success=True,
                image_skipped=False,
            )
            overall = self.calc.get_score_breakdown(results)["overall"]
            self.assertLessEqual(overall, 20.0)
        finally:
            os.unlink(path)


class TestAddInstructionConfigScore(unittest.TestCase):
    """Only an ADD instruction costs points, not a line that starts with "add"."""

    def _configuration(self, *lines):
        content = "\n".join(
            ("FROM alpine:3.20", "USER app", "HEALTHCHECK CMD true", *lines, "")
        )
        calc = SecurityScoreCalculator(skip_llm=True)
        return calc._calculate_config_score(_results(), content)

    def test_a_line_inside_another_instruction_is_not_an_add(self):
        cases = {
            "continuation": ("RUN git \\", "    add app.py"),
            "uppercase continuation": ("RUN echo \\", "ADD app.py /app/"),
            "comment in between": ("RUN apk \\", "  # tools", "  add curl"),
            "heredoc": ("RUN <<EOF", "add app.py", "EOF"),
        }
        for label, lines in cases.items():
            with self.subTest(label):
                self.assertEqual(self._configuration(*lines), 100.0)

    def test_an_add_instruction_still_deducts(self):
        cases = {
            "uppercase": ("ADD app.py /app/",),
            "lowercase and indented": ("  add app.py /app/",),
            "continued": ("ADD \\", "  app.py /app/"),
            "after a continued RUN": ("RUN git \\", "  add app.py", "ADD a /a"),
            "with a heredoc": ("ADD <<EOF /app/file", "text", "EOF"),
            "two of them": ("ADD a /a", "ADD b /b"),
            "in an earlier stage": (
                "ADD a /a", "FROM alpine:3.20", "USER app", "HEALTHCHECK CMD true"
            ),
        }
        for label, lines in cases.items():
            with self.subTest(label):
                self.assertEqual(self._configuration(*lines), 95.0)

    def test_a_comment_and_onbuild_do_not_deduct(self):
        for line in ("# ADD app.py /app/", "ONBUILD ADD app.py /app/"):
            with self.subTest(line):
                self.assertEqual(self._configuration(line), 100.0)

    def test_add_is_not_judged_when_the_dockerfile_cannot_be_split(self):
        """Docker cannot build it either. Same rule as for its base images."""
        self.assertEqual(
            self._configuration("ADD a /a", "RUN <<EOF"),
            self._configuration("RUN <<EOF"),
        )

    def test_score_version_bumped(self):
        from docksec.score_calculator import SCORE_VERSION
        self.assertGreaterEqual(SCORE_VERSION, 13)


class TestHeredocAndBomInstructionParsing(unittest.TestCase):
    """EXPOSE and ENV inside a heredoc are not Dockerfile instructions.

    A leading UTF-8 BOM must not hide a real instruction.
    """

    BASE = (
        "FROM python:3.12-slim\n"
        "USER app\n"
        "HEALTHCHECK CMD true\n"
    )

    def setUp(self):
        self.calc = SecurityScoreCalculator(skip_llm=True)

    def test_expose_inside_heredoc_is_not_an_exposed_port(self):
        content = self.BASE + "RUN <<EOF\nEXPOSE 5432\nEOF\n"
        self.assertNotIn("5432", self.calc._exposed_ports(content))
        self.assertEqual(
            self.calc._calculate_config_score({}, dockerfile_content=content),
            100.0,
        )

    def test_env_inside_heredoc_is_not_an_exposed_credential(self):
        content = self.BASE + "RUN <<EOF\nENV PASSWORD=example\nEOF\n"
        self.assertFalse(self.calc._has_exposed_credentials(content))
        self.assertIsNone(self.calc._severity_ceiling([], content))
        self.assertEqual(
            self.calc._calculate_config_score({}, dockerfile_content=content),
            100.0,
        )

    def test_leading_bom_does_not_hide_expose(self):
        self.assertEqual(self.calc._exposed_ports("\ufeffEXPOSE 5432"), {"5432"})

    def test_leading_bom_does_not_hide_env_credentials(self):
        self.assertTrue(
            self.calc._has_exposed_credentials("\ufeffENV PASSWORD=example")
        )

    def test_unclosed_heredoc_still_penalizes_expose_and_env_before_it(self):
        """An unclosed heredoc must not hide EXPOSE or ENV that appear before it.

        Returning no instructions on DockerfileError would skip those checks
        and give a malformed Dockerfile a better configuration score.
        """
        broken = self.BASE + "RUN <<EOF\necho still open\n"
        with_issues = (
            self.BASE
            + "EXPOSE 5432\n"
            + "ENV PASSWORD=example\n"
            + "RUN <<EOF\necho still open\n"
        )
        self.assertIn("5432", self.calc._exposed_ports(with_issues))
        self.assertTrue(self.calc._has_exposed_credentials(with_issues))
        self.assertEqual(self.calc._severity_ceiling([], with_issues), 20.0)
        self.assertLess(
            self.calc._calculate_config_score({}, dockerfile_content=with_issues),
            self.calc._calculate_config_score({}, dockerfile_content=broken),
        )


class TestScoreCalculatorProvenanceImports(unittest.TestCase):
    """score_calculator imports provenance symbols explicitly, with no cycle."""

    def test_instructions_and_dockerfile_error_are_imported_from_provenance(self):
        import docksec.score_calculator as score_calculator
        from docksec.provenance import DockerfileError, _instructions

        self.assertIs(score_calculator.DockerfileError, DockerfileError)
        self.assertIs(score_calculator._instructions, _instructions)

    def test_importing_both_modules_in_either_order_does_not_cycle(self):
        import subprocess
        import sys

        for first, second in (
            ("docksec.score_calculator", "docksec.provenance"),
            ("docksec.provenance", "docksec.score_calculator"),
        ):
            with self.subTest(order=f"{first} then {second}"):
                script = (
                    f"import {first}\n"
                    f"import {second}\n"
                    "from docksec.provenance import DockerfileError, _instructions\n"
                    "from docksec.score_calculator import SecurityScoreCalculator\n"
                    "assert callable(_instructions)\n"
                    "assert issubclass(DockerfileError, Exception)\n"
                    "assert SecurityScoreCalculator is not None\n"
                )
                result = subprocess.run(
                    [sys.executable, "-c", script],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
