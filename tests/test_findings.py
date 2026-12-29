"""Tests for structured Dockerfile findings.

Hadolint output was a text blob excluded from the gate, SARIF, and --json, and
Trivy's config scanner was not run at all - so CI could pass on a root-user,
secret-carrying Dockerfile.
"""

import json
import unittest

from docksec.findings import (
    HADOLINT_SEVERITY,
    HADOLINT_TRIVY_COLLISIONS,
    deduplicate,
    parse_hadolint_json,
    parse_trivy_config_json,
    summarize,
)


def _hadolint(code, level="warning", line=1, message="msg"):
    return {"code": code, "level": level, "line": line, "message": message,
            "file": "Dockerfile", "column": 1}


def _trivy_result(misconfigs, target="Dockerfile"):
    return json.dumps({"Results": [{"Target": target, "Misconfigurations": misconfigs}]})


def _misconfig(rule_id, severity="HIGH", line=None, title="t", resolution="fix it"):
    return {
        "ID": rule_id,
        "AVDID": f"AVD-{rule_id}",
        "Title": title,
        "Description": "d",
        "Severity": severity,
        "Resolution": resolution,
        "PrimaryURL": f"https://avd.aquasec.com/misconfig/{rule_id.lower()}",
        "CauseMetadata": {"StartLine": line} if line else {},
    }


class TestHadolintParsing(unittest.TestCase):
    def test_findings_use_the_shared_shape(self):
        """Report writers, the score calculator, waivers, and the SARIF mapper
        all read one shape; a Dockerfile finding must not need special cases."""
        findings = parse_hadolint_json(json.dumps([_hadolint("DL3002")]), "Dockerfile")
        self.assertEqual(len(findings), 1)
        for key in ("VulnerabilityID", "Severity", "Title", "Target", "PkgName"):
            self.assertIn(key, findings[0])

    def test_severity_mapping_is_conservative(self):
        """Hadolint reports lint levels. Inflating them into HIGH is how a gate
        gets switched off."""
        self.assertEqual(HADOLINT_SEVERITY["error"], "HIGH")
        self.assertEqual(HADOLINT_SEVERITY["warning"], "MEDIUM")
        self.assertEqual(HADOLINT_SEVERITY["info"], "LOW")
        self.assertEqual(HADOLINT_SEVERITY["style"], "LOW")

    def test_unknown_level_falls_back_to_low(self):
        findings = parse_hadolint_json(
            json.dumps([_hadolint("DL9999", level="mystery")]), "Dockerfile"
        )
        self.assertEqual(findings[0]["Severity"], "LOW")

    def test_line_numbers_are_preserved(self):
        findings = parse_hadolint_json(json.dumps([_hadolint("DL3002", line=7)]), "Dockerfile")
        self.assertEqual(findings[0]["Line"], 7)

    def test_empty_and_malformed_input_are_survivable(self):
        for raw in ("", "   ", "[]", "not json", '{"not": "a list"}'):
            with self.subTest(raw=raw):
                self.assertEqual(parse_hadolint_json(raw, "Dockerfile"), [])


class TestTrivyConfigParsing(unittest.TestCase):
    def test_severity_and_resolution_are_carried(self):
        raw = _trivy_result([_misconfig("DS002", "HIGH", 7, resolution="Add USER")])
        findings = parse_trivy_config_json(raw, "Dockerfile")
        self.assertEqual(findings[0]["Severity"], "HIGH")
        self.assertEqual(findings[0]["Remediation"], "Add USER")
        self.assertEqual(findings[0]["Line"], 7)

    def test_missing_line_is_none_not_zero(self):
        """Whole-file rules such as DS026 have no line; 0 would render as a real
        position."""
        raw = _trivy_result([_misconfig("DS026", "LOW")])
        self.assertIsNone(parse_trivy_config_json(raw, "Dockerfile")[0]["Line"])

    def test_results_for_other_files_are_filtered_out(self):
        """trivy config scans a directory, so it can report on files beside the
        Dockerfile."""
        payload = json.dumps({"Results": [
            {"Target": "Dockerfile", "Misconfigurations": [_misconfig("DS002")]},
            {"Target": "other.yaml", "Misconfigurations": [_misconfig("DS999")]},
        ]})
        findings = parse_trivy_config_json(payload, "Dockerfile", target_basename="Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in findings], ["DS002"])

    def test_malformed_input_is_survivable(self):
        for raw in ("", "not json", "{}", '{"Results": null}'):
            with self.subTest(raw=raw):
                self.assertEqual(parse_trivy_config_json(raw, "Dockerfile"), [])


class TestDeduplication(unittest.TestCase):
    """Both scanners run because neither is a superset; where they overlap the
    Trivy finding wins, since its IDs are stable and its severities are real."""

    def test_overlapping_hadolint_finding_is_dropped(self):
        hadolint = parse_hadolint_json(json.dumps([_hadolint("DL3002", line=7)]), "Dockerfile")
        trivy = parse_trivy_config_json(_trivy_result([_misconfig("DS002", "HIGH", 7)]), "Dockerfile")
        merged, dropped = deduplicate(hadolint, trivy)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DS002", ids)
        self.assertNotIn("DL3002", ids)
        self.assertEqual(dropped, 1)

    def test_unique_hadolint_findings_are_kept(self):
        """Hadolint alone catches unpinned apt versions and uncleaned apt
        lists; dropping it wholesale would lose real coverage."""
        hadolint = parse_hadolint_json(
            json.dumps([_hadolint("DL3008"), _hadolint("DL3009", level="info")]),
            "Dockerfile",
        )
        trivy = parse_trivy_config_json(_trivy_result([_misconfig("DS002")]), "Dockerfile")
        merged, dropped = deduplicate(hadolint, trivy)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DL3008", ids)
        self.assertIn("DL3009", ids)
        self.assertEqual(dropped, 0)

    def test_hadolint_line_is_transferred_when_trivy_lacks_one(self):
        """Position data must not be lost along with the duplicate."""
        hadolint = parse_hadolint_json(json.dumps([_hadolint("DL3002", line=12)]), "Dockerfile")
        trivy = parse_trivy_config_json(_trivy_result([_misconfig("DS002", "HIGH")]), "Dockerfile")
        merged, _ = deduplicate(hadolint, trivy)
        ds002 = next(f for f in merged if f["VulnerabilityID"] == "DS002")
        self.assertEqual(ds002["Line"], 12)

    def test_hadolint_kept_when_the_trivy_counterpart_did_not_fire(self):
        hadolint = parse_hadolint_json(json.dumps([_hadolint("DL3002")]), "Dockerfile")
        merged, dropped = deduplicate(hadolint, [])
        self.assertEqual([f["VulnerabilityID"] for f in merged], ["DL3002"])
        self.assertEqual(dropped, 0)

    def test_collision_map_targets_look_like_trivy_rules(self):
        for hadolint_id, trivy_id in HADOLINT_TRIVY_COLLISIONS.items():
            with self.subTest(rule=hadolint_id):
                self.assertTrue(hadolint_id.startswith("DL"))
                self.assertTrue(trivy_id.startswith("DS"))


class TestRuleIdNormalization(unittest.TestCase):
    """Trivy changed its misconfiguration ID format between releases.

    0.68 emits "DS001" with an AVDID; 0.74 emits "DS-0001" and no AVDID. The
    collision map and the fix table are keyed on one spelling, so without
    normalization an upgrade silently stops both from matching - which is how
    the pinned container produced 16 findings where a local run produced 10.
    """

    def test_both_trivy_formats_normalize_to_one(self):
        from docksec.findings import normalize_rule_id

        for raw in ("DS001", "DS-0001", "AVD-DS-0001", "ds-0001"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_rule_id(raw), "DS001")

    def test_zero_padding_is_canonicalized(self):
        from docksec.findings import normalize_rule_id

        self.assertEqual(normalize_rule_id("DS-0026"), "DS026")
        self.assertEqual(normalize_rule_id("DS026"), "DS026")

    def test_non_trivy_ids_pass_through(self):
        from docksec.findings import normalize_rule_id

        for raw in ("CVE-2021-44228", "DL3002", "GHSA-xxxx-yyyy"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_rule_id(raw), raw.upper())

    def test_new_format_findings_still_deduplicate(self):
        """The end-to-end consequence: with the new ID format, a DL3002/DS002
        collision must still be caught."""
        hadolint = parse_hadolint_json(json.dumps([_hadolint("DL3002", line=7)]), "Dockerfile")
        trivy_new_format = parse_trivy_config_json(
            json.dumps({"Results": [{"Target": "Dockerfile", "Misconfigurations": [{
                "ID": "DS-0002", "Title": "t", "Severity": "HIGH",
                "CauseMetadata": {"StartLine": 7},
            }]}]}),
            "Dockerfile",
        )
        merged, dropped = deduplicate(hadolint, trivy_new_format)
        self.assertEqual(dropped, 1, "new-format Trivy ID failed to match the collision map")
        self.assertEqual([f["VulnerabilityID"] for f in merged], ["DS002"])

    def test_fix_table_keys_match_normalized_ids(self):
        """The remediation table is keyed the same way, so a normalized ID must
        find its entry."""
        from docksec.findings import normalize_rule_id
        from docksec.remediation import DOCKERFILE_FIXES

        self.assertIn(normalize_rule_id("DS-0002"), DOCKERFILE_FIXES)
        self.assertIn(normalize_rule_id("DS-0031"), DOCKERFILE_FIXES)


class TestSummary(unittest.TestCase):
    def test_empty_summary(self):
        self.assertIn("No Dockerfile issues", summarize([]))

    def test_summary_counts_by_severity(self):
        findings = [
            {"Severity": "CRITICAL"}, {"Severity": "HIGH"}, {"Severity": "HIGH"},
        ]
        text = summarize(findings)
        self.assertIn("3 Dockerfile issue(s)", text)
        self.assertIn("CRITICAL: 1", text)
        self.assertIn("HIGH: 2", text)


class TestAiModelDockerfileRules(unittest.TestCase):
    """Static Dockerfile checks for AI model serving (#282)."""

    def test_pickle_model_copy_positive_cases(self):
        from docksec.findings import RULE_PICKLE_MODEL_FILE, scan_ai_dockerfile_rules

        cases = [
            "COPY model.pt /app/model.pt",
            "COPY model.pth /app/models/model.pth",
            "ADD models/classifier.pkl /app/models/",
            "COPY --chown=nobody:nogroup data.pickle /app/",
            "COPY estimator.joblib /app/estimator.joblib",
            "COPY weights/pytorch_model.bin /app/weights/pytorch_model.bin",
            'COPY ["models/model.bin", "/app/models/model.bin"]',
        ]
        for line in cases:
            with self.subTest(line=line):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{line}\n", "Dockerfile")
                self.assertEqual([f["VulnerabilityID"] for f in found], [RULE_PICKLE_MODEL_FILE])
                self.assertEqual(found[0]["Severity"], "MEDIUM")
                self.assertEqual(found[0]["Line"], 2)

    def test_pickle_model_copy_negative_cases(self):
        from docksec.findings import scan_ai_dockerfile_rules

        cases = [
            "COPY models/model.safetensors /app/models/model.safetensors",
            "COPY app.bin /usr/local/bin/app.bin",
            "COPY requirements.txt /app/requirements.txt",
            "COPY src/ /app/src/",
        ]
        for line in cases:
            with self.subTest(line=line):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{line}\n", "Dockerfile")
                self.assertEqual(found, [])

    def test_unverified_model_download_positive_cases(self):
        from docksec.findings import RULE_UNVERIFIED_MODEL_DOWNLOAD, scan_ai_dockerfile_rules

        cases = [
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors",
            "RUN wget https://cdn-lfs.hf.co/repos/ab/cd/model.bin",
            "RUN huggingface-cli download org/repo --local-dir /app/models",
            "RUN huggingface-cli download org/repo --revision main --local-dir /app/models",
            "RUN curl -fsSL -o m.pt https://example.com/releases/m.pt",
        ]
        for line in cases:
            with self.subTest(line=line):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{line}\n", "Dockerfile")
                self.assertEqual(
                    [f["VulnerabilityID"] for f in found], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
                )
                self.assertEqual(found[0]["Severity"], "MEDIUM")
                self.assertEqual(found[0]["Line"], 2)

    def test_unverified_model_download_negative_cases(self):
        from docksec.findings import scan_ai_dockerfile_rules

        sha = "0123456789abcdef0123456789abcdef01234567"
        cases = [
            f"RUN curl -fsSL -o m.safetensors https://huggingface.co/org/repo/resolve/{sha}/m.safetensors",
            f"RUN huggingface-cli download org/repo --revision {sha} --local-dir /app/models",
            (
                "RUN curl -fsSL -o m.safetensors https://huggingface.co/org/repo/resolve/main/m.safetensors \\\n"
                "    && echo 'deadbeef  m.safetensors' | sha256sum -c -"
            ),
            "RUN curl -fsSL https://example.com/install.sh",
        ]
        for block in cases:
            with self.subTest(block=block):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{block}\n", "Dockerfile")
                self.assertEqual(found, [])

    def test_unverified_model_download_chained_commands(self):
        from docksec.findings import RULE_UNVERIFIED_MODEL_DOWNLOAD, scan_ai_dockerfile_rules

        sha = "0123456789abcdef0123456789abcdef01234567"
        # One pinned download plus one unverified download must still flag the unverified one.
        mixed = (
            "FROM python:3.12\n"
            f"RUN curl -fsSL -o a.safetensors https://huggingface.co/org/repo/resolve/{sha}/a.safetensors "
            "&& curl -fsSL -o b.safetensors https://huggingface.co/org/repo/resolve/main/b.safetensors\n"
        )
        found = scan_ai_dockerfile_rules(mixed, "Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in found], [RULE_UNVERIFIED_MODEL_DOWNLOAD])

        # Two downloads where only one is checksum-verified must still flag the other.
        partial_checksum = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o a.safetensors https://huggingface.co/org/repo/resolve/main/a.safetensors "
            "&& curl -fsSL -o b.safetensors https://huggingface.co/org/repo/resolve/main/b.safetensors "
            "&& echo 'deadbeef  a.safetensors' | sha256sum -c -\n"
        )
        found_partial = scan_ai_dockerfile_rules(partial_checksum, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_partial], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Two downloads both verified individually should pass clean.
        both_verified = (
            "FROM python:3.12\n"
            f"RUN curl -fsSL -o a.safetensors https://huggingface.co/org/repo/resolve/{sha}/a.safetensors "
            f"&& huggingface-cli download org/other --revision {sha} --local-dir /app/models\n"
        )
        self.assertEqual(scan_ai_dockerfile_rules(both_verified, "Dockerfile"), [])

        # Single download with an unrelated checksum file must still flag.
        unrelated_checksum = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& echo 'deadbeef  other.txt' | sha256sum -c -\n"
        )
        found_unrelated = scan_ai_dockerfile_rules(unrelated_checksum, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_unrelated], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Checksum bypassed with `|| true` must still flag.
        or_true = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& echo 'deadbeef  model.safetensors' | sha256sum -c - || true\n"
        )
        found_or_true = scan_ai_dockerfile_rules(or_true, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_or_true], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Checksum inside an `||` branch must still flag.
        in_or_branch = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "|| echo 'deadbeef  model.safetensors' | sha256sum -c -\n"
        )
        found_in_or = scan_ai_dockerfile_rules(in_or_branch, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_in_or], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Checksum placed BEFORE the download must still flag.
        check_before_download = (
            "FROM python:3.12\n"
            "RUN echo 'deadbeef  model.safetensors' | sha256sum -c - "
            "&& curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors\n"
        )
        found_before = scan_ai_dockerfile_rules(check_before_download, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_before], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Checksum followed by `;` is not gating and must still flag.
        semicolon_after_check = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& echo 'deadbeef  model.safetensors' | sha256sum -c - ; echo done\n"
        )
        found_semi = scan_ai_dockerfile_rules(semicolon_after_check, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_semi], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Checksum piped to another command (not the pipe sink) must still flag.
        not_pipe_sink = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& sha256sum -c model.safetensors.sha256 | tee verify.log\n"
        )
        found_not_sink = scan_ai_dockerfile_rules(not_pipe_sink, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in found_not_sink], [RULE_UNVERIFIED_MODEL_DOWNLOAD]
        )

        # Quoted `;` inside echo must not split the command, and valid sink passes.
        quoted_semi_valid = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& echo 'note;keep' >/dev/null "
            "&& echo 'deadbeef  model.safetensors' | sha256sum -c -\n"
        )
        self.assertEqual(scan_ai_dockerfile_rules(quoted_semi_valid, "Dockerfile"), [])

        # Direct checksum file named `<model>.sha256` passes cleanly.
        checksum_file_valid = (
            "FROM python:3.12\n"
            "RUN curl -fsSL -o model.safetensors https://huggingface.co/org/repo/resolve/main/model.safetensors "
            "&& sha256sum -c model.safetensors.sha256\n"
        )
        self.assertEqual(scan_ai_dockerfile_rules(checksum_file_valid, "Dockerfile"), [])

    def test_model_api_credential_positive_cases(self):
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_ai_dockerfile_rules

        cases = [
            "ARG HF_TOKEN=hf_example123",
            "ARG A=1 HF_TOKEN=hf_example123",
            "ENV HUGGING_FACE_HUB_TOKEN=hf_example123",
            'ENV OPENAI_API_KEY="sk-example123"',
            "ENV ANTHROPIC_API_KEY sk-ant-example123",
            "ENV FOO=bar HF_TOKEN=hf_example123",
        ]
        for line in cases:
            with self.subTest(line=line):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{line}\n", "Dockerfile")
                self.assertEqual([f["VulnerabilityID"] for f in found], [RULE_MODEL_API_CREDENTIAL])
                self.assertEqual(found[0]["Severity"], "HIGH")
                self.assertEqual(found[0]["Line"], 2)

    def test_model_api_credential_negative_cases(self):
        from docksec.findings import scan_ai_dockerfile_rules

        cases = [
            "ARG HF_TOKEN",
            'ARG HF_TOKEN=""',
            "ENV OPENAI_API_KEY=$OPENAI_API_KEY",
            "ENV ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}",
            "ENV MODEL_NAME=llama3",
        ]
        for line in cases:
            with self.subTest(line=line):
                found = scan_ai_dockerfile_rules(f"FROM python:3.12\n{line}\n", "Dockerfile")
                self.assertEqual(found, [])

    def test_credential_rule_deduplicates_with_trivy_ds031_on_same_line(self):
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_ai_dockerfile_rules

        dockerfile = "FROM python:3.12\nENV OPENAI_API_KEY=sk-example123\n"
        ai_findings = scan_ai_dockerfile_rules(dockerfile, "Dockerfile")
        trivy = parse_trivy_config_json(
            _trivy_result(
                [
                    _misconfig(
                        "DS-0031",
                        "CRITICAL",
                        line=2,
                        title="Secret in ENV 'OPENAI_API_KEY'",
                    )
                ]
            ),
            "Dockerfile",
        )
        merged, dropped = deduplicate([], trivy, ai_findings)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DS031", ids)
        self.assertNotIn(RULE_MODEL_API_CREDENTIAL, ids)
        self.assertEqual(dropped, 1)

    def test_credential_rule_kept_on_multi_var_env_when_ds031_targets_other_var(self):
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_ai_dockerfile_rules

        dockerfile = "FROM python:3.12\nENV FOO=secret HF_TOKEN=hf_example123\n"
        ai_findings = scan_ai_dockerfile_rules(dockerfile, "Dockerfile")
        trivy = parse_trivy_config_json(
            _trivy_result(
                [
                    _misconfig(
                        "DS031",
                        "CRITICAL",
                        line=2,
                        title="Secret in ENV 'FOO'",
                    )
                ]
            ),
            "Dockerfile",
        )
        merged, dropped = deduplicate([], trivy, ai_findings)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DS031", ids)
        self.assertIn(RULE_MODEL_API_CREDENTIAL, ids)
        self.assertEqual(dropped, 0)

    def test_credential_rule_not_suppressed_by_non_secret_trivy_finding(self):
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_ai_dockerfile_rules

        dockerfile = "FROM python:3.12\nENV HF_TOKEN=hf_example123\n"
        ai_findings = scan_ai_dockerfile_rules(dockerfile, "Dockerfile")
        trivy = parse_trivy_config_json(
            _trivy_result(
                [
                    _misconfig(
                        "DS099",
                        "LOW",
                        line=2,
                        title="Avoid setting token or secret in generic note",
                    )
                ]
            ),
            "Dockerfile",
        )
        merged, dropped = deduplicate([], trivy, ai_findings)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DS099", ids)
        self.assertIn(RULE_MODEL_API_CREDENTIAL, ids)
        self.assertEqual(dropped, 0)

    def test_unreadable_and_non_utf8_dockerfile_records_error(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from docksec import completeness
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_dockerfile_findings

        with (
            patch("docksec.findings.run_hadolint", return_value=(True, [], None)),
            patch("docksec.findings.run_trivy_config", return_value=(True, [], None)),
        ):
            _, missing_errors = scan_dockerfile_findings("nonexistent-dockerfile-for-test")
            self.assertTrue(
                any("Could not read Dockerfile for AI checks" in err for err in missing_errors)
            )
            missing_comp = completeness.build({}, dockerfile_errors=missing_errors)
            self.assertTrue(missing_comp.has_detection_gap)
            self.assertFalse(missing_comp.is_complete)
            self.assertEqual(missing_comp.gaps[0]["code"], "DOCKERFILE_SCANNER_FAILED")

            with tempfile.TemporaryDirectory() as tmp:
                bad_file = Path(tmp) / "Dockerfile"
                bad_file.write_bytes(
                    b"# comment with stray byte \xff\nFROM python:3.12\nENV HF_TOKEN=hf_example123\n"
                )
                findings, decode_errors = scan_dockerfile_findings(str(bad_file))
                self.assertEqual(decode_errors, [])
                self.assertEqual(
                    [f["VulnerabilityID"] for f in findings], [RULE_MODEL_API_CREDENTIAL]
                )

    def test_scan_dockerfile_findings_keeps_ai_credential_when_trivy_fails(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_dockerfile_findings

        with tempfile.TemporaryDirectory() as tmp:
            dockerfile = Path(tmp) / "Dockerfile"
            dockerfile.write_text("FROM python:3.12\nENV HF_TOKEN=hf_example123\n", encoding="utf-8")
            with (
                patch("docksec.findings.run_hadolint", return_value=(True, [], None)),
                patch(
                    "docksec.findings.run_trivy_config",
                    return_value=(False, [], "Trivy not found in PATH"),
                ),
            ):
                findings, errors = scan_dockerfile_findings(str(dockerfile))

        self.assertEqual([f["VulnerabilityID"] for f in findings], [RULE_MODEL_API_CREDENTIAL])
        self.assertEqual(errors, ["Trivy not found in PATH"])

    def test_cli_exits_3_when_ai_dockerfile_read_fails_under_incomplete_policy_fail(self):
        import builtins
        import sys
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from docksec import cli

        real_open = builtins.open

        with tempfile.TemporaryDirectory() as tmp:
            dockerfile = Path(tmp) / "Dockerfile"
            dockerfile.write_text("FROM python:3.12\nUSER nobody\n", encoding="utf-8")

            def _fail_ai_read(file, *args, **kwargs):
                if str(file) == str(dockerfile) and kwargs.get("errors") == "replace":
                    raise OSError("permission denied")
                return real_open(file, *args, **kwargs)

            argv = [
                "docksec",
                str(dockerfile),
                "--scan-only",
                "--incomplete-policy",
                "fail",
                "--output",
                tmp,
            ]
            with (
                patch.object(sys, "argv", argv),
                patch("docksec.findings.run_hadolint", return_value=(True, [], None)),
                patch("docksec.findings.run_trivy_config", return_value=(True, [], None)),
                patch("builtins.open", side_effect=_fail_ai_read),
            ):
                try:
                    exit_code = cli.main()
                except SystemExit as exc:
                    exit_code = exc.code

        self.assertEqual(exit_code, 3)

    def test_scan_dockerfile_findings_succeeds_on_readable_file_and_reports_dir_error(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_dockerfile_findings

        with tempfile.TemporaryDirectory() as tmp:
            dockerfile = Path(tmp) / "Dockerfile"
            dockerfile.write_text("FROM python:3.12\nENV HF_TOKEN=hf_example123\n", encoding="utf-8")
            with (
                patch("docksec.findings.run_hadolint", return_value=(True, [], None)),
                patch("docksec.findings.run_trivy_config", return_value=(True, [], None)),
            ):
                findings, errors = scan_dockerfile_findings(str(dockerfile))
                self.assertEqual(errors, [])
                self.assertEqual(
                    [f["VulnerabilityID"] for f in findings], [RULE_MODEL_API_CREDENTIAL]
                )

                _, dir_errors = scan_dockerfile_findings(tmp)
                self.assertTrue(
                    any("Could not read Dockerfile for AI checks" in err for err in dir_errors)
                )

    def test_copy_bracket_fallback_and_empty_input(self):
        from docksec.findings import RULE_PICKLE_MODEL_FILE, scan_ai_dockerfile_rules

        self.assertEqual(scan_ai_dockerfile_rules("", "Dockerfile"), [])
        found = scan_ai_dockerfile_rules("COPY [a-z].pt /app/\n", "Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in found], [RULE_PICKLE_MODEL_FILE])

    def test_credential_rule_kept_when_trivy_ds031_is_on_different_line(self):
        from docksec.findings import RULE_MODEL_API_CREDENTIAL, scan_ai_dockerfile_rules

        dockerfile = "FROM python:3.12\nARG HF_TOKEN=hf_example123\nENV OTHER=secret\n"
        ai_findings = scan_ai_dockerfile_rules(dockerfile, "Dockerfile")
        trivy = parse_trivy_config_json(
            _trivy_result([_misconfig("DS031", "CRITICAL", line=3, title="Secret in ENV")]),
            "Dockerfile",
        )
        merged, dropped = deduplicate([], trivy, ai_findings)
        ids = [f["VulnerabilityID"] for f in merged]
        self.assertIn("DS031", ids)
        self.assertIn(RULE_MODEL_API_CREDENTIAL, ids)
        self.assertEqual(dropped, 0)

    def test_findings_match_output_contract_and_have_remediation(self):
        from docksec.findings import (
            RULE_MODEL_API_CREDENTIAL,
            RULE_PICKLE_MODEL_FILE,
            RULE_UNVERIFIED_MODEL_DOWNLOAD,
            scan_ai_dockerfile_rules,
        )
        from docksec.remediation import DOCKERFILE_FIXES
        from tests.test_output_contract import REQUIRED_FINDING_KEYS

        dockerfile = (
            "FROM python:3.12\n"
            "ARG HF_TOKEN=hf_example123\n"
            "COPY models/a.pkl /app/models/\n"
            "RUN huggingface-cli download org/repo --local-dir /app/models\n"
        )
        findings = scan_ai_dockerfile_rules(dockerfile, "Dockerfile")
        self.assertEqual(len(findings), 3)
        for finding in findings:
            self.assertFalse(REQUIRED_FINDING_KEYS - set(finding))
        for rule_id in (
            RULE_PICKLE_MODEL_FILE,
            RULE_UNVERIFIED_MODEL_DOWNLOAD,
            RULE_MODEL_API_CREDENTIAL,
        ):
            self.assertIn(rule_id, DOCKERFILE_FIXES)

    def test_example_ai_dockerfiles(self):
        from pathlib import Path

        from docksec.findings import (
            RULE_MODEL_API_CREDENTIAL,
            RULE_PICKLE_MODEL_FILE,
            RULE_UNVERIFIED_MODEL_DOWNLOAD,
            scan_ai_dockerfile_rules,
        )

        insecure = Path("examples/dockerfile/Dockerfile.ai-insecure").read_text(encoding="utf-8")
        hardened = Path("examples/dockerfile/Dockerfile.ai-hardened").read_text(encoding="utf-8")

        insecure_ids = {f["VulnerabilityID"] for f in scan_ai_dockerfile_rules(insecure, "Dockerfile.ai-insecure")}
        self.assertEqual(
            insecure_ids,
            {RULE_MODEL_API_CREDENTIAL, RULE_PICKLE_MODEL_FILE, RULE_UNVERIFIED_MODEL_DOWNLOAD},
        )
        self.assertEqual(scan_ai_dockerfile_rules(hardened, "Dockerfile.ai-hardened"), [])


if __name__ == "__main__":
    unittest.main()
