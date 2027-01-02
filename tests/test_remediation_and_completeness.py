"""Tests for the fix plan and the completeness record.

Together these turn "here is a severity table" into "here is what to run, and
here is what I could not check".
"""

import json
import tempfile
import unittest
from pathlib import Path

from docksec import completeness as completeness_mod
from docksec.remediation import (
    _best_fixed_version,
    _compose_dockerfile_origin,
    _looks_like_compose_file,
    _service_from_target,
    _upgrade_command,
    build_plan,
    suggest_base_image_pin,
)


def _vuln(pkg, installed, fixed, severity="HIGH", vuln_id="CVE-0000-0001", target="debian"):
    return {
        "VulnerabilityID": vuln_id, "PkgName": pkg, "InstalledVersion": installed,
        "FixedVersion": fixed, "Severity": severity, "Target": target,
    }


def _rule(rule_id, severity="HIGH", line=None, target="Dockerfile"):
    return {
        "VulnerabilityID": rule_id, "PkgName": "dockerfile", "Severity": severity,
        "Line": line, "Target": target, "Title": rule_id,
    }


class TestFixedVersionSelection(unittest.TestCase):
    """Trivy reports every fixed version across an advisory's ranges, so npm
    findings arrive as "10.2.1, 9.0.6, 8.0.5, ...". Pasting the list produces a
    command that cannot run."""

    def test_single_version_passes_through(self):
        self.assertEqual(_best_fixed_version("1.2.3"), "1.2.3")

    def test_highest_of_several_is_chosen(self):
        self.assertEqual(
            _best_fixed_version("10.2.1, 9.0.6, 8.0.5, 7.4.7, 3.1.3"), "10.2.1"
        )

    def test_numeric_segments_compare_numerically(self):
        """String comparison would rank 9.0.6 above 10.2.1."""
        self.assertEqual(_best_fixed_version("9.0.6, 10.2.1"), "10.2.1")

    def test_debian_style_versions_are_handled(self):
        self.assertEqual(
            _best_fixed_version("1.5.2-6+deb12u1, 1.5.2-6+deb12u2"),
            "1.5.2-6+deb12u2",
        )

    def test_digits_next_to_letters_compare_numerically(self):
        """String comparison would rank deb12u9 above deb12u10, and r9 above r10."""
        for lower, higher in (
            ("7.88.1-10+deb12u4", "7.88.1-10+deb12u15"),
            ("3.0.11-1~deb12u9", "3.0.11-1~deb12u10"),
            ("1:9.2p1-2+deb12u9", "1:9.2p1-2+deb12u10"),
            ("1.36.1-r9", "1.36.1-r10"),
            ("2.0.0-beta.9", "2.0.0-beta.10"),
            ("2.0.0b9", "2.0.0b10"),
            ("1.2.3-4.el9", "1.2.3-4.1.el9"),
        ):
            with self.subTest(higher=higher):
                self.assertEqual(_best_fixed_version(f"{lower}, {higher}"), higher)
                self.assertEqual(_best_fixed_version(f"{higher}, {lower}"), higher)

    def test_a_stable_version_is_preferred_to_a_pre_release(self):
        for fixed, expected in (
            ("4.19.2, 5.0.0-beta.3", "4.19.2"),
            ("8.5.99, 9.0.86, 10.1.19, 11.0.0-M17", "10.1.19"),
            ("16.0.10, 16.1.0-canary.19", "16.0.10"),
            ("1.9.5, 2.0.0rc1", "1.9.5"),
            ("1.9.5, 2.0.0b1", "1.9.5"),
            ("5.0.0-beta.3, 5.0.0", "5.0.0"),
            # Letters that don't mark a pre-release.
            ("1.1.1a, 1.1.1b", "1.1.1b"),
            ("4.1.99.Final, 4.1.100.Final", "4.1.100.Final"),
            # Nothing stable to choose.
            ("5.0.0-alpha.8, 5.0.0-beta.3", "5.0.0-beta.3"),
        ):
            with self.subTest(fixed=fixed):
                self.assertEqual(_best_fixed_version(fixed), expected)


class TestUpgradeCommands(unittest.TestCase):
    def test_commands_are_runnable_per_ecosystem(self):
        cases = {
            "apt": "apt-get install --only-upgrade -y openssl=1.1.1w",
            "apk": "apk add --no-cache openssl=1.1.1w",
            "npm": "npm install openssl@1.1.1w",
            "pip": "pip install --upgrade openssl==1.1.1w",
        }
        for manager, expected in cases.items():
            with self.subTest(manager=manager):
                self.assertEqual(_upgrade_command("openssl", "1.1.1w", manager), expected)

    def test_unknown_ecosystem_still_states_the_change(self):
        command = _upgrade_command("openssl", "1.1.1w", None)
        self.assertIn("openssl", command)
        self.assertIn("1.1.1w", command)


class TestPackageManagerHint(unittest.TestCase):
    def test_the_detected_os_decides_and_not_the_image_name(self):
        cases = {
            "payment-adapter:1.4 (alpine 3.22.8)": "apk add --no-cache",
            "web (payment-adapter:1.4 (alpine 3.22.8))": "apk add --no-cache",
            "debian-mirror:2 (alpine 3.22.8)": "apk add --no-cache",
            "captcha:1 (redhat 9.4)": "yum update -y",
            "amazonlinux:2023 (amazon 2023.5 (Amazon Linux))": "yum update -y",
            "python:3.12-slim (debian 12.4)": "apt-get install",
            # No command is known for this family, so none is guessed.
            "node-tools:1 (opensuse-leap 15.6)": "upgrade ",
            "adapter/package-lock.json": "npm install",
            "alpine-ski/requirements.txt": "pip install",
            "adapter (Node.js)": "npm install",
            "adapter (app/requirements.txt)": "pip install",
        }
        for target, command in cases.items():
            with self.subTest(target=target):
                plan = build_plan([{
                    "VulnerabilityID": "CVE-1", "Severity": "HIGH", "PkgName": "busybox",
                    "InstalledVersion": "1.37.0-r12", "FixedVersion": "1.37.0-r13",
                    "Target": target,
                }])
                self.assertTrue(plan.package_upgrades[0]["command"].startswith(command))

    def test_the_name_of_a_program_does_not_pick_a_package_manager(self):
        """Trivy names a Go or Rust program by its path. For the Go packages in
        bin/node_exporter, the plan said `npm install stdlib@1.27.5`."""
        targets = [
            "bin/node_exporter",
            "web (bin/node_exporter)",
            "usr/local/bin/python-launcher",
            "usr/bin/yarn-audit",
            "app/requirements-server",
            "app/NodeManager.deps.json",
        ]
        for target in targets:
            with self.subTest(target=target):
                plan = build_plan([_vuln("stdlib", "v1.20.4", "1.27.5", target=target)])
                self.assertEqual(plan.package_upgrades[0]["command"], "upgrade stdlib to 1.27.5")

    def test_ecosystem_and_lock_file_targets_keep_their_command(self):
        cases = {
            "Node.js": "npm install pkg@2.0",
            "app/yarn.lock": "npm install pkg@2.0",
            "Python": "pip install --upgrade pkg==2.0",
            "web (Python)": "pip install --upgrade pkg==2.0",
            "app/Pipfile.lock": "pip install --upgrade pkg==2.0",
            "src/go.mod": "go get pkg@v2.0",
        }
        for target, command in cases.items():
            with self.subTest(target=target):
                plan = build_plan([_vuln("pkg", "1.0", "2.0", target=target)])
                self.assertEqual(plan.package_upgrades[0]["command"], command)


class TestFixPlan(unittest.TestCase):
    def test_one_command_per_package_not_per_cve(self):
        """Eight CVEs against tar produced eight `npm install tar@...` lines."""
        findings = [
            _vuln("tar", "6.2.1", "7.5.3", vuln_id="CVE-1", target="node-pkg"),
            _vuln("tar", "6.2.1", "7.5.21", vuln_id="CVE-2", target="node-pkg"),
            _vuln("tar", "6.2.1", "7.5.10", vuln_id="CVE-3", target="node-pkg"),
        ]
        plan = build_plan(findings)
        self.assertEqual(len(plan.package_upgrades), 1)
        # One upgrade must satisfy every finding against the package.
        self.assertEqual(plan.package_upgrades[0]["fixed"], "7.5.21")
        self.assertEqual(plan.package_upgrades[0]["finding_count"], 3)

    def test_command_uses_the_highest_distro_revision(self):
        """deb12u4 was kept although another finding needs deb12u15."""
        target = "python:3.12-slim (debian 12.4)"
        findings = [
            _vuln("curl", "7.88.1-10+deb12u1", "7.88.1-10+deb12u4", vuln_id="CVE-1", target=target),
            _vuln("curl", "7.88.1-10+deb12u1", "7.88.1-10+deb12u15", vuln_id="CVE-2", target=target),
        ]
        for order in (findings, findings[::-1]):
            command = build_plan(order).package_upgrades[0]["command"]
            self.assertEqual(
                command, "apt-get install --only-upgrade -y curl=7.88.1-10+deb12u15"
            )

    def test_a_release_ranks_above_its_own_pre_release(self):
        """The beta that fixes one finding must not hide that another needs 5.0.0."""
        findings = [
            _vuln("express", "4.17.0", "5.0.0-beta.3", vuln_id="CVE-A", target="Node.js"),
            _vuln("express", "4.17.0", "5.0.0", vuln_id="CVE-B", target="Node.js"),
        ]
        for order in (findings, findings[::-1]):
            command = build_plan(order).package_upgrades[0]["command"]
            self.assertEqual(command, "npm install express@5.0.0")

    def test_compose_images_keep_their_own_fix_commands(self):
        """Two images with BusyBox on different Alpine releases were folded into
        one command carrying the other image's version (#388)."""
        app = dict(_vuln("busybox", "1.37.0-r31", "1.37.0-r35", vuln_id="CVE-1",
                         target="app (umami:latest (alpine 3.21.3))"), Image="umami:latest")
        app_2 = dict(_vuln("busybox", "1.37.0-r31", "1.37.0-r33", vuln_id="CVE-2",
                           target="app (umami:latest (alpine 3.21.3))"), Image="umami:latest")
        db = dict(_vuln("busybox", "1.37.0-r31", "1.38.0-r12", vuln_id="CVE-1",
                        target="db (postgres:15-alpine (alpine 3.22.1))"), Image="postgres:15-alpine")
        plan = build_plan([db, app, app_2])
        commands = {
            item["image"]: (item["command"], item["finding_count"])
            for item in plan.package_upgrades
        }
        self.assertEqual(commands, {
            "umami:latest": ("apk add --no-cache busybox=1.37.0-r35", 2),
            "postgres:15-alpine": ("apk add --no-cache busybox=1.38.0-r12", 1),
        })
        self.assertEqual(plan.resolved_count, 3)

    def test_same_name_in_two_ecosystems_keeps_two_commands(self):
        """Debian and npm both have a package called tar. One command for both
        carried the npm version to apt-get, and claimed to fix both."""
        debian = _vuln("tar", "1.34+dfsg-1.2", "1.34+dfsg-1.2+deb12u1", vuln_id="CVE-1",
                       target="app:1 (debian 12.4)")
        npm = _vuln("tar", "6.1.11", "6.2.1", vuln_id="CVE-2", target="Node.js")
        expected = {
            "apt-get install --only-upgrade -y tar=1.34+dfsg-1.2+deb12u1": ["CVE-1"],
            "npm install tar@6.2.1": ["CVE-2"],
        }
        for order in ([debian, npm], [npm, debian]):
            with self.subTest(first=order[0]["Target"]):
                plan = build_plan(order)
                self.assertEqual(
                    {item["command"]: item["ids"] for item in plan.package_upgrades}, expected
                )
                self.assertEqual(plan.resolved_count, 2)

    def test_order_of_same_name_commands_does_not_depend_on_the_findings(self):
        findings = [
            _vuln("tar", "1.34", "1.35", vuln_id="CVE-1", target="app:1 (debian 12.4)"),
            _vuln("tar", "6.1.11", "6.2.1", vuln_id="CVE-2", target="Node.js"),
        ]
        first, second = (
            [item["command"] for item in build_plan(order).package_upgrades]
            for order in (findings, findings[::-1])
        )
        self.assertEqual(first, second)

    def test_compose_service_keeps_a_command_per_ecosystem(self):
        debian = dict(_vuln("tar", "1.34", "1.35", vuln_id="CVE-1",
                            target="web (app:1 (debian 12.4))"), Image="app:1")
        npm = dict(_vuln("tar", "6.1.11", "6.2.1", vuln_id="CVE-2",
                         target="web (Node.js)"), Image="app:1")
        plan = build_plan([debian, npm])
        self.assertEqual(
            sorted(item["command"] for item in plan.package_upgrades),
            ["apt-get install --only-upgrade -y tar=1.35", "npm install tar@6.2.1"],
        )

    def test_single_image_findings_name_no_image(self):
        findings = [
            _vuln("busybox", "1.37.0-r31", "1.37.0-r35", vuln_id="CVE-1", target="alpine"),
            _vuln("busybox", "1.37.0-r31", "1.38.0-r12", vuln_id="CVE-2", target="alpine"),
        ]
        (entry,) = build_plan(findings).package_upgrades
        self.assertIsNone(entry["image"])
        self.assertEqual(entry["fixed"], "1.38.0-r12")

    def test_dockerfile_rules_produce_edits(self):
        plan = build_plan([_rule("DS002", line=7), _rule("DS026", "LOW")])
        rules = [edit["rule"] for edit in plan.dockerfile_edits]
        self.assertIn("DS002", rules)
        self.assertIn("DS026", rules)

    def test_compose_rules_produce_edits(self):
        finding = _rule("compose-privileged", "CRITICAL", target="compose.yml:db:4")
        plan = build_plan([finding])
        self.assertEqual(len(plan.compose_edits), 1)
        self.assertEqual(plan.compose_edits[0]["services"], ["db"])

    def test_edits_are_deduplicated_by_rule(self):
        """A rule firing on three services is still one change to make."""
        findings = [_rule("compose-no-non-root-user", target=f"c.yml:svc{i}:1") for i in range(3)]
        plan = build_plan(findings)
        (edit,) = plan.compose_edits
        self.assertEqual(edit["services"], ["svc0", "svc1", "svc2"])
        self.assertIn("resolves all 3", plan.completion_claim())

    def test_dockerfile_edit_names_every_line_of_its_rule(self):
        """Only the first line was named, and the claim counted one finding (#391)."""
        findings = [_rule("DL3059", "LOW", line=line) for line in (60, 20, 22)]
        plan = build_plan(findings + [_rule("DL9999", "LOW", line=1)])
        (edit,) = plan.dockerfile_edits
        self.assertEqual(edit["lines"], [20, 22, 60])
        self.assertEqual(plan.total_count, 4)
        self.assertIn("resolves 3 of 4", plan.completion_claim())

    def test_compose_dockerfile_edits_stay_per_service_and_file(self):
        """Same rule on the same line in two service Dockerfiles was one edit
        attributed to docker-compose.yml (#763)."""
        findings = [
            _rule("DS002", line=12, target="web (web/Dockerfile)"),
            _rule("DS002", line=12, target="api (api/Dockerfile)"),
        ]
        plan = build_plan(findings, dockerfile_path="docker-compose.yml")
        edits = {
            (edit.get("service"), edit["file"]): edit["lines"]
            for edit in plan.dockerfile_edits
        }
        self.assertEqual(edits, {
            ("web", "web/Dockerfile"): [12],
            ("api", "api/Dockerfile"): [12],
        })
        self.assertEqual(plan.resolved_count, 2)
        self.assertTrue(all(
            edit["file"] != "docker-compose.yml" for edit in plan.dockerfile_edits
        ))

    def test_compose_dockerfile_edit_still_merges_lines_in_one_file(self):
        findings = [
            _rule("DL3059", "LOW", line=20, target="web (web/Dockerfile)"),
            _rule("DL3059", "LOW", line=22, target="web (web/Dockerfile)"),
        ]
        plan = build_plan(findings, dockerfile_path="compose.yaml")
        (edit,) = plan.dockerfile_edits
        self.assertEqual(edit["file"], "web/Dockerfile")
        self.assertEqual(edit["service"], "web")
        self.assertEqual(edit["lines"], [20, 22])
        self.assertEqual(edit["finding_count"], 2)

    def test_single_dockerfile_edits_keep_one_entry_per_rule(self):
        findings = [_rule("DL3059", "LOW", line=line) for line in (20, 22)]
        plan = build_plan(findings, dockerfile_path="Dockerfile")
        (edit,) = plan.dockerfile_edits
        self.assertEqual(edit["file"], "Dockerfile")
        self.assertIsNone(edit.get("service"))
        self.assertEqual(edit["lines"], [20, 22])

    def test_findings_without_a_mechanical_fix_are_counted_unresolved(self):
        findings = [
            _vuln("zlib", "1.2.11", None, vuln_id="CVE-NOFIX"),
            _vuln("openssl", "1.1.1", "1.1.1w", vuln_id="CVE-FIX"),
        ]
        plan = build_plan(findings)
        self.assertEqual(len(plan.unresolved), 1)
        self.assertEqual(plan.unresolved[0]["id"], "CVE-NOFIX")

    def test_edits_are_ordered_by_severity(self):
        plan = build_plan([_rule("DS026", "LOW"), _rule("DS002", "HIGH"), _rule("DS031", "CRITICAL")])
        severities = [edit["severity"] for edit in plan.dockerfile_edits]
        self.assertEqual(severities, ["CRITICAL", "HIGH", "LOW"])


class TestCompletionClaim(unittest.TestCase):
    """The user needs to know when they are done, and what is left."""

    def test_claim_when_everything_is_fixable(self):
        plan = build_plan([_vuln("openssl", "1.1.1", "1.1.1w")])
        self.assertIn("resolves all 1", plan.completion_claim())

    def test_claim_names_the_remainder(self):
        plan = build_plan([
            _vuln("openssl", "1.1.1", "1.1.1w", vuln_id="CVE-A"),
            _vuln("zlib", "1.2.11", None, vuln_id="CVE-B"),
        ])
        claim = plan.completion_claim()
        self.assertIn("resolves 1 of 2", claim)
        self.assertIn("1 has no", claim)

    def test_claim_pluralizes_correctly(self):
        plan = build_plan([
            _vuln("openssl", "1.1.1", "1.1.1w", vuln_id="CVE-A"),
            _vuln("zlib", "1.2.11", None, vuln_id="CVE-B"),
            _vuln("curl", "7.0", None, vuln_id="CVE-C"),
        ])
        self.assertIn("2 have no", plan.completion_claim())

    def test_no_claim_when_there_are_no_findings(self):
        self.assertEqual(build_plan([]).completion_claim(), "")

    def test_claim_is_honest_when_nothing_is_fixable(self):
        plan = build_plan([_vuln("zlib", "1.2.11", None, vuln_id="CVE-B")])
        self.assertIn("No mechanical fix", plan.completion_claim())


class TestCompleteness(unittest.TestCase):
    """A scanner that hides its blind spots cannot be trusted as a merge gate."""

    def test_clean_scan_is_complete(self):
        results = {
            "json_data": [], "image_scan": {"skipped": False, "success": True},
            "scan_mode": "image_only",
        }
        record = completeness_mod.build(results)
        self.assertTrue(record.is_complete)
        self.assertFalse(record.has_detection_gap)

    def test_failed_compose_services_are_a_detection_gap(self):
        results = {
            "json_data": [],
            "image_scan": {"skipped": True},
            "failed_services": [{"service": "web"}, {"service": "db"}],
            "total_services": 2,
        }
        record = completeness_mod.build(results)
        self.assertTrue(record.has_detection_gap)
        self.assertIn("2 of 2", " ".join(record.messages()))

    def test_scanner_error_is_a_detection_gap(self):
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": True}},
            dockerfile_errors=["Hadolint not found in PATH"],
        )
        self.assertTrue(record.has_detection_gap)

    def test_unfixable_findings_are_a_remediation_gap_not_a_detection_gap(self):
        """The findings list is complete; only the advice attached to it is
        short."""
        results = {
            "json_data": [
                {"VulnerabilityID": "CVE-1", "FixedVersion": None},
                {"VulnerabilityID": "CVE-2", "FixedVersion": None},
            ],
            "image_scan": {"skipped": False, "success": True},
        }
        record = completeness_mod.build(results)
        self.assertTrue(record.has_remediation_gap)
        self.assertFalse(record.has_detection_gap)

    def test_unfixable_count_includes_packages_without_a_cve_but_no_rules(self):
        record = completeness_mod.build({
            "json_data": [
                {"VulnerabilityID": "GHSA-5mrr-rgp6-x4gr", "PkgName": "marsdb", "FixedVersion": None},
                {"VulnerabilityID": "DS002", "PkgName": "dockerfile", "FixedVersion": None},
                {"VulnerabilityID": "compose-privileged", "PkgName": "docker-compose", "FixedVersion": None},
            ],
            "image_scan": {"skipped": False, "success": True},
        })
        self.assertIn("1 finding(s) have no fixed version", " ".join(record.messages()))

    def test_unrated_findings_are_a_remediation_gap_not_a_detection_gap(self):
        """They were found; only the rating is missing. A detection gap would
        fail --incomplete-policy fail on images like python:3.12-slim."""
        record = completeness_mod.build({
            "json_data": [], "unrated_count": 29,
            "image_scan": {"skipped": False, "success": True},
        })
        self.assertIn("29 finding(s) have no severity rating", " ".join(record.messages()))
        self.assertTrue(record.has_remediation_gap)
        self.assertFalse(record.has_detection_gap)

    def test_epss_failure_is_a_remediation_gap(self):
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": False, "success": True}},
            epss_enabled=True, epss_annotated=0, epss_candidates=5,
        )
        self.assertTrue(record.has_remediation_gap)

    def test_kev_failure_is_a_remediation_gap(self):
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": False, "success": True}},
            kev_enabled=True, kev_available=False, kev_candidates=5,
        )
        self.assertTrue(record.has_remediation_gap)
        self.assertIn(
            "KEV_UNAVAILABLE", [gap["code"] for gap in record.gaps]
        )

    def test_disabled_kev_is_not_a_gap(self):
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": False, "success": True}},
            kev_enabled=False, kev_available=False, kev_candidates=5,
        )
        self.assertFalse(record.has_remediation_gap)

    def test_disabled_epss_is_not_a_gap(self):
        """Opting out is a choice, not a shortfall."""
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": False, "success": True}},
            epss_enabled=False, epss_annotated=0, epss_candidates=5,
        )
        self.assertFalse(record.has_remediation_gap)

    def test_serialized_form_carries_the_flags(self):
        record = completeness_mod.build(
            {"json_data": [], "image_scan": {"skipped": True}},
            dockerfile_errors=["boom"],
        )
        payload = record.to_dict()
        self.assertFalse(payload["complete"])
        self.assertTrue(payload["has_detection_gap"])
        self.assertTrue(payload["gaps"])

    def test_coverage_notes_state_limits_unconditionally(self):
        """These are the tool's standing limits, not failures - an evaluator
        should not have to infer scope from an empty findings list."""
        notes = completeness_mod.coverage_notes(
            {"scan_mode": "image_only", "image_scan": {"skipped": False}}, ai_ran=False
        )
        joined = " ".join(notes)
        self.assertIn("reachability", joined)
        self.assertIn("Dockerfile was not analyzed", joined)
        self.assertIn("AI analysis did not run", joined)

    def test_coverage_notes_drop_the_ai_note_when_ai_ran(self):
        notes = completeness_mod.coverage_notes(
            {"scan_mode": "full", "image_scan": {"skipped": False}}, ai_ran=True
        )
        self.assertNotIn("AI analysis did not run", " ".join(notes))

    def test_compose_coverage_note_matches_chain_detection(self):
        notes = completeness_mod.coverage_notes(
            {"scan_mode": "compose", "image_scan": {"skipped": False}}, ai_ran=True
        )
        note = next(n for n in notes if n.startswith("Compose scan:"))
        self.assertNotIn("analyzed individually", note)
        self.assertNotIn("not yet modeled", note)
        self.assertIn("rule-based", note)
        self.assertIn("Dockerfile", note)
        self.assertIn("firewalls", note)

    def test_coverage_notes_record_skipped_linters_for_empty_dockerfile(self):
        from docksec.findings import empty_dockerfile_finding

        finding = empty_dockerfile_finding("Dockerfile")
        notes = completeness_mod.coverage_notes(
            {
                "scan_mode": "full",
                "image_scan": {"skipped": True},
                "dockerfile_findings": [finding],
                "json_data": [finding],
            },
            ai_ran=False,
        )
        self.assertTrue(
            any("Dockerfile linters" in n and "no instructions" in n for n in notes)
        )

    def test_coverage_notes_check_both_findings_sources_independently(self):
        from docksec.findings import empty_dockerfile_finding

        empty = empty_dockerfile_finding("Dockerfile")
        ordinary = {"VulnerabilityID": "DS002", "Severity": "HIGH"}

        for df_findings, json_data in (
            ([ordinary], [empty]),
            ([empty], [ordinary]),
        ):
            notes = completeness_mod.coverage_notes(
                {
                    "scan_mode": "full",
                    "image_scan": {"skipped": True},
                    "dockerfile_findings": df_findings,
                    "json_data": json_data,
                },
                ai_ran=False,
            )
            self.assertTrue(
                any("Dockerfile linters" in n and "no instructions" in n for n in notes)
            )


class TestServiceFromTarget(unittest.TestCase):
    def test_extracts_service_with_colons_in_path(self):
        cases = {
            "compose.yml:db:4": "db",
            "/repo/docker-compose.yml:web:12": "web",
            r"C:\repo\docker-compose.yml:web:12": "web",
            "/repo/dir:1/compose.yml:api:5": "api",
            "compose.yml:db": None,
            "": None,
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(_service_from_target(target), expected)

    def test_compose_dockerfile_origin_splits_service_and_path(self):
        self.assertEqual(
            _compose_dockerfile_origin("web (web/Dockerfile)"),
            ("web", "web/Dockerfile"),
        )
        self.assertEqual(
            _compose_dockerfile_origin(r"api (C:\repo\api\Dockerfile)"),
            ("api", r"C:\repo\api\Dockerfile"),
        )
        for target in ("Dockerfile", "my service (Dockerfile)", "web (   )", None, ""):
            with self.subTest(target=target):
                self.assertEqual(_compose_dockerfile_origin(target), (None, None))

    def test_compose_filenames_are_recognised(self):
        self.assertTrue(_looks_like_compose_file("docker-compose.yml"))
        self.assertTrue(_looks_like_compose_file("/repo/compose.yaml"))
        self.assertFalse(_looks_like_compose_file("web/Dockerfile"))
        self.assertFalse(_looks_like_compose_file("Dockerfile"))


class TestSuggestBaseImagePin(unittest.TestCase):
    def _suggest(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(content, encoding="utf-8")
            return suggest_base_image_pin(str(path))

    def test_mutable_and_untagged_images_return_suggestion(self):
        cases = {
            "FROM python:latest\n": "FROM python:<explicit-version>",
            "FROM --platform=linux/amd64 python:latest\n": "FROM python:<explicit-version>",
            "FROM python\n": "FROM python:<explicit-version>",
            "FROM localhost:5000/app\n": "FROM localhost:5000/app:<explicit-version>",
            "FROM localhost:5000/app:LATEST\n": "FROM localhost:5000/app:<explicit-version>",
            "ARG BASE=python\nFROM --platform=$BUILDPLATFORM ${BASE}:latest\n": (
                "FROM python:<explicit-version>"
            ),
            "FROM python:latest AS build\nFROM alpine:3.20\n": "FROM python:<explicit-version>",
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                suggestion = self._suggest(content)
                self.assertIsNotNone(suggestion)
                self.assertTrue(suggestion.startswith(expected))

    def test_pinned_and_digest_images_return_none(self):
        cases = (
            "FROM python:3.12\n",
            "FROM --platform=linux/amd64 python:3.12\n",
            "FROM python@sha256:0123456789abcdef\n",
            "FROM python:latest@sha256:0123456789abcdef\n",
            "FROM localhost:5000/app:1.0\n",
            "FROM alpine:3.20 AS build\nFROM python:latest\n",
            "FROM scratch\n",
        )
        for content in cases:
            with self.subTest(content=content):
                self.assertIsNone(self._suggest(content))

    def test_unclosed_heredoc_returns_none(self):
        self.assertIsNone(self._suggest("FROM python:3.12\nRUN <<EOF\nhello\n"))


class TestOsPackageInventory(unittest.TestCase):
    """A distroless/scratch image scans "clean" because Trivy finds no OS
    package inventory to check; the report must say so instead of
    presenting an unqualified clean result."""

    def _fixture(self, name):
        path = Path(__file__).parent / "fixtures" / name
        return json.loads(path.read_text())

    def test_distroless_fixture_has_no_os_package_inventory(self):
        report = self._fixture("trivy_distroless_static.json")
        self.assertFalse(completeness_mod.has_os_package_inventory(report))

    def test_python_slim_fixture_has_os_package_inventory(self):
        report = self._fixture("trivy_python_slim.json")
        self.assertTrue(completeness_mod.has_os_package_inventory(report))

    def test_known_os_family_counts_even_without_results(self):
        # A clean image may produce no Results at all; the detected OS
        # family still proves the inventory was readable.
        report = {"Metadata": {"OS": {"Family": "alpine"}}, "Results": None}
        self.assertTrue(completeness_mod.has_os_package_inventory(report))

    def test_missing_inventory_is_a_detection_gap(self):
        results = {
            "json_data": [],
            "image_scan": {
                "skipped": False,
                "success": True,
                "os_package_inventory": False,
            },
        }
        record = completeness_mod.build(results)
        self.assertTrue(record.has_detection_gap)
        self.assertIn(
            "NO_OS_PACKAGE_INVENTORY", [gap["code"] for gap in record.gaps]
        )
        self.assertIn("distroless", " ".join(record.messages()))

    def test_present_inventory_is_not_a_gap(self):
        results = {
            "json_data": [],
            "image_scan": {
                "skipped": False,
                "success": True,
                "os_package_inventory": True,
            },
        }
        self.assertTrue(completeness_mod.build(results).is_complete)

    def test_explicit_unknown_inventory_is_not_a_gap(self):
        # The scanner ran but could not determine the inventory state
        # (e.g. Trivy returned empty stdout): an explicit None must
        # not mark an otherwise clean scan incomplete on a guess.
        results = {
            "json_data": [],
            "image_scan": {
                "skipped": False,
                "success": True,
                "os_package_inventory": None,
            },
        }
        self.assertTrue(completeness_mod.build(results).is_complete)

    def test_false_flag_round_trips_through_cache(self):
        # A cached distroless result must report the same gap on a rerun:
        # ScanResultsCache stores the whole results dict (deepcopy + JSON),
        # so os_package_inventory=False must survive a save/load cycle and
        # still produce NO_OS_PACKAGE_INVENTORY from completeness.build.
        from docksec.docker_scanner import ScanResultsCache

        results = {
            "json_data": [],
            "image_scan": {
                "skipped": False,
                "success": True,
                "os_package_inventory": False,
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            ScanResultsCache(tmp).set("sha256:distroless", results)
            # Fresh instance: forces a reload from the JSON cache file.
            cached = ScanResultsCache(tmp).get("sha256:distroless")
        self.assertIsNotNone(cached)
        cached_results = cached["results"]
        self.assertIs(
            cached_results["image_scan"]["os_package_inventory"], False
        )
        record = completeness_mod.build(cached_results)
        self.assertIn(
            "NO_OS_PACKAGE_INVENTORY", [gap["code"] for gap in record.gaps]
        )

    def test_unknown_inventory_state_is_not_a_gap(self):
        # Older/cached results carry no flag; absence of evidence is not
        # reported as a gap.
        results = {
            "json_data": [],
            "image_scan": {"skipped": False, "success": True},
        }
        self.assertTrue(completeness_mod.build(results).is_complete)


if __name__ == "__main__":
    unittest.main()
