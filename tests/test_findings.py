"""Tests for structured Dockerfile findings.

Hadolint output was a text blob excluded from the gate, SARIF, and --json, and
Trivy's config scanner was not run at all - so CI could pass on a root-user,
secret-carrying Dockerfile.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docksec.findings import (
    AI_BAKED_CREDENTIAL_RULE,
    AI_PICKLE_MODEL_RULE,
    AI_UNVERIFIED_DOWNLOAD_RULE,
    HADOLINT_SEVERITY,
    HADOLINT_TRIVY_COLLISIONS,
    check_ai_dockerfile_content,
    deduplicate,
    deduplicate_ai_findings,
    dockerfile_has_instructions,
    empty_dockerfile_finding,
    parse_hadolint_json,
    parse_trivy_config_json,
    report,
    run_hadolint,
    run_trivy_config,
    scan_ai_dockerfile_findings,
    scan_dockerfile_findings,
    summarize,
)
from docksec.remediation import build_plan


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
        """A Dockerfile of the same name in a subfolder is another file too."""
        payload = json.dumps({"Results": [
            {"Target": "Dockerfile", "Misconfigurations": [_misconfig("DS002")]},
            {"Target": "other.yaml", "Misconfigurations": [_misconfig("DS999")]},
            {"Target": "services/api/Dockerfile", "Misconfigurations": [_misconfig("DS031")]},
        ]})
        findings = parse_trivy_config_json(payload, "Dockerfile", trivy_target="Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in findings], ["DS002"])

    def test_malformed_input_is_survivable(self):
        for raw in ("", "not json", "{}", '{"Results": null}'):
            with self.subTest(raw=raw):
                self.assertEqual(parse_trivy_config_json(raw, "Dockerfile"), [])


class TestUnreadableScannerOutput(unittest.TestCase):
    """Output that cannot be read is a failed scan, not a clean one."""

    HADOLINT = json.dumps([_hadolint("DL3002")])
    TRIVY = _trivy_result([_misconfig("DS002")])

    def _run(self, scan, stdout, returncode):
        result = subprocess.CompletedProcess([], returncode, stdout=stdout, stderr="")
        with patch("docksec.findings.subprocess.run", return_value=result):
            return scan("Dockerfile")

    def test_incomplete_or_unexpected_output_is_a_failure(self):
        for scan, stdout, returncode in (
            (run_hadolint, self.HADOLINT[:-5], -9),
            (run_hadolint, "not json", 0),
            (run_hadolint, "{}", 0),
            (run_trivy_config, self.TRIVY[:-5], -9),
            (run_trivy_config, "Usage: trivy config", 0),
            (run_trivy_config, "[]", 0),
        ):
            with self.subTest(scan=scan.__name__, stdout=stdout):
                ok, findings, error = self._run(scan, stdout, returncode)
                self.assertFalse(ok)
                self.assertEqual(findings, [])
                self.assertIn("not valid JSON", error)

    def test_complete_output_is_read(self):
        """Hadolint exits 1 when it finds something, which is not a failure."""
        for scan, stdout, returncode, expected in (
            (run_hadolint, self.HADOLINT, 1, ["DL3002"]),
            (run_hadolint, "[]", 0, []),
            (run_trivy_config, self.TRIVY, 0, ["DS002"]),
            (run_trivy_config, _trivy_result([]), 0, []),
        ):
            with self.subTest(scan=scan.__name__, stdout=stdout):
                ok, findings, error = self._run(scan, stdout, returncode)
                self.assertTrue(ok)
                self.assertEqual([f["VulnerabilityID"] for f in findings], expected)
                self.assertIsNone(error)

    def test_dockerfile_trivy_did_not_read_is_a_failure(self):
        """Trivy leaves out a file it cannot parse and still exits 0."""
        other = _trivy_result([], target="services/api/Dockerfile")
        for stdout in ("", "{}", '{"Results": null}', other):
            with self.subTest(stdout=stdout):
                ok, findings, error = self._run(run_trivy_config, stdout, 0)
                self.assertFalse(ok)
                self.assertEqual(findings, [])
                self.assertIn("Trivy", error)

    def test_failed_scanner_is_not_reported_as_no_issues(self):
        for errors, said in (([], True), (["Hadolint failed"], False)):
            with self.subTest(errors=errors), patch("docksec.findings.ui") as ui:
                report([], errors)
                self.assertEqual(ui.success.called, said)


class TestTrivyConfigCommand(unittest.TestCase):
    """Trivy gets one file. With its folder, it reads every Dockerfile below."""

    def _command(self, path, name):
        result = subprocess.CompletedProcess([], 0, stdout=_trivy_result([], target=name), stderr="")
        with patch("docksec.findings.subprocess.run", return_value=result) as run:
            self.assertEqual(run_trivy_config(str(path)), (True, [], None))
        return run.call_args.args[0]

    def test_only_the_dockerfile_is_scanned(self):
        with tempfile.TemporaryDirectory() as folder:
            dockerfile = Path(folder).resolve() / "Dockerfile"
            dockerfile.write_text("FROM scratch\n", encoding="utf-8")
            self.assertEqual(self._command(dockerfile, "Dockerfile")[-1], str(dockerfile))

    def test_target_can_be_the_path(self):
        """Trivy uses the base name today. With a single file, its path means the
        same file."""
        path = os.path.realpath("/repo/Dockerfile")
        result = subprocess.CompletedProcess(
            [], 0, stdout=_trivy_result([_misconfig("DS002")], target=path), stderr="")
        with patch("docksec.findings.subprocess.run", return_value=result):
            ok, findings, error = run_trivy_config("/repo/Dockerfile")
        self.assertTrue(ok, error)
        self.assertEqual([f["VulnerabilityID"] for f in findings], ["DS002"])

    def test_name_is_not_used_as_a_pattern(self):
        """The pattern is a regular expression, which "+" and "(" change."""
        for name in ("Dockerfile+gpu", "Dockerfile(1)", "c++.build", "a,b"):
            with self.subTest(name=name):
                command = self._command(f"/repo/{name}", name)
                self.assertEqual(command[command.index("--file-patterns") + 1], "dockerfile:.*")

    def test_symbolic_link_is_resolved(self):
        with tempfile.TemporaryDirectory() as folder:
            dockerfile = Path(folder).resolve() / "Dockerfile.prod"
            dockerfile.write_text("FROM scratch\n", encoding="utf-8")
            link = dockerfile.with_name("Dockerfile")
            try:
                link.symlink_to(dockerfile)
            except OSError:
                self.skipTest("symbolic links are not available")
            self.assertEqual(self._command(link, "Dockerfile.prod")[-1], str(dockerfile))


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



class TestEmptyDockerfile(unittest.TestCase):
    def test_empty_and_comment_only_dockerfiles_have_no_instructions(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as directory:
            for name, content in (
                ("empty", ""),
                ("whitespace", " \n\t\n"),
                ("comments", "# syntax=docker/dockerfile:1\n"
                 "\n# no instructions\n"),
            ):
                path = Path(directory) / name
                path.write_text(content)
                self.assertFalse(dockerfile_has_instructions(str(path)))

    def test_dockerfile_with_an_instruction_is_scannable(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("# comment\nFROM alpine:3.20\n")
            self.assertTrue(dockerfile_has_instructions(str(path)))

    def test_unreadable_dockerfile_is_left_for_scanners_to_report(self):
        from unittest.mock import patch

        with patch(
            "builtins.open", side_effect=PermissionError("read denied")
        ):
            self.assertTrue(dockerfile_has_instructions("Dockerfile"))

    def test_non_utf8_bytes_are_not_misclassified_as_empty(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as directory:
            invalid_only = Path(directory) / "Dockerfile.invalid"
            invalid_only.write_bytes(b"\xff\xfe")
            self.assertTrue(dockerfile_has_instructions(str(invalid_only)))

            comment_with_invalid = Path(directory) / "Dockerfile.comment"
            comment_with_invalid.write_bytes(b"# \xff\xfe\n")
            self.assertFalse(dockerfile_has_instructions(str(comment_with_invalid)))

    def test_scan_reports_a_structured_finding_without_running_tools(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch

        with TemporaryDirectory() as directory:
            path = Path(directory) / "Dockerfile"
            path.write_text("")
            with patch("docksec.findings.run_hadolint") as hadolint, patch(
                "docksec.findings.run_trivy_config"
            ) as trivy:
                findings, errors = scan_dockerfile_findings(str(path))

            hadolint.assert_not_called()
            trivy.assert_not_called()
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 1)
            self.assertEqual(
                findings[0]["VulnerabilityID"], "DOCKERFILE_EMPTY"
            )
            self.assertEqual(findings[0]["Severity"], "HIGH")

    def test_empty_finding_uses_the_shared_finding_shape(self):
        finding = empty_dockerfile_finding("Dockerfile")
        for key in (
            "VulnerabilityID", "Severity", "Title", "Target", "PkgName"
        ):
            self.assertIn(key, finding)

class TestAIDockerfileChecks(unittest.TestCase):
    """Tests for static AI model serving Dockerfile checks."""

    _HF_BASE = "https://huggingface.co"
    _HF_CDN = "https://cdn-lfs.hf.co"
    _STORAGE_BASE = "https://storage.example.com"
    _EXAMPLE_BASE = "https://example.com"

    def test_pickle_model_copy_and_add_positive_cases(self):
        cases = [
            "COPY ./weights/model.pt /app/models/model.pt",
            "COPY ./weights/model.pth /app/models/",
            "COPY ./artifacts/classifier.pkl /app/model.pkl",
            "COPY ./artifacts/pipeline.pickle /app/",
            "COPY ./artifacts/scaler.joblib /app/",
            "ADD ./models/pytorch_model.bin /app/models/pytorch_model.bin",
            "COPY --chown=app:app ./checkpoints/adapter_model.bin /srv/weights/",
            'COPY ["weights/model.pt", "/app/models/model.pt"]',
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertIn(AI_PICKLE_MODEL_RULE, rule_ids)
                match = [f for f in findings if f["VulnerabilityID"] == AI_PICKLE_MODEL_RULE][0]
                self.assertEqual(match["Severity"], "MEDIUM")
                self.assertEqual(match["Line"], 2)
                self.assertIn("safetensors", match["Description"].lower())

    def test_pickle_model_copy_negative_cases(self):
        cases = [
            "COPY ./models/model.safetensors /app/models/model.safetensors",
            "COPY ./models/model.onnx /app/models/model.onnx",
            "COPY ./models/model.gguf /app/models/model.gguf",
            "COPY ./tools/helper.bin /usr/local/bin/helper.bin",
            "COPY ./requirements.txt /app/requirements.txt",
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertNotIn(AI_PICKLE_MODEL_RULE, rule_ids)

    def test_unverified_model_download_positive_cases(self):
        cases = [
            f"RUN curl -fsSL {self._HF_BASE}/org/model/resolve/main/model.safetensors -o /models/model.safetensors",
            f"RUN wget -q {self._HF_CDN}/repos/abc/model.safetensors -O /models/model.safetensors",
            "RUN huggingface-cli download org/model --local-dir /models",
            "RUN hf download org/model --revision main --local-dir /models",
            f"RUN curl -fsSL {self._STORAGE_BASE}/weights/llama.gguf -o /models/llama.gguf",
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertIn(AI_UNVERIFIED_DOWNLOAD_RULE, rule_ids)
                match = [f for f in findings if f["VulnerabilityID"] == AI_UNVERIFIED_DOWNLOAD_RULE][0]
                self.assertEqual(match["Severity"], "MEDIUM")
                self.assertEqual(match["Line"], 2)

    def test_unverified_model_download_negative_cases(self):
        pinned_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        cases = [
            f"RUN curl -fsSL {self._HF_BASE}/org/model/resolve/{pinned_sha}/model.safetensors -o /models/model.safetensors",
            f"RUN huggingface-cli download org/model --revision {pinned_sha} --local-dir /models",
            f"RUN hf download org/model --revision={pinned_sha} --local-dir /models",
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/model/resolve/main/model.safetensors "
                "-o /models/model.safetensors && echo '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  /models/model.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN wget -q {self._STORAGE_BASE}/weights/llama.gguf -O /models/llama.gguf "
                "&& sha256sum --check /models/SHA256SUMS"
            ),
            f"RUN curl -fsSL {self._EXAMPLE_BASE}/install.sh -o /tmp/install.sh",
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertNotIn(AI_UNVERIFIED_DOWNLOAD_RULE, rule_ids)

    def test_baked_ai_credential_positive_cases(self):
        cases = [
            "ENV HF_TOKEN=hf_exampletoken123456",
            "ENV HUGGING_FACE_HUB_TOKEN hf_exampletoken123456",
            'ARG OPENAI_API_KEY="sk-example123456"',
            "ARG BASE_TAG=3.12 HF_TOKEN=hf_exampletoken123456",
            "ENV ANTHROPIC_API_KEY=sk-ant-example123456",
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertIn(AI_BAKED_CREDENTIAL_RULE, rule_ids)
                match = [f for f in findings if f["VulnerabilityID"] == AI_BAKED_CREDENTIAL_RULE][0]
                self.assertEqual(match["Severity"], "HIGH")
                self.assertEqual(match["Line"], 2)

    def test_baked_ai_credential_negative_cases(self):
        cases = [
            "ARG HF_TOKEN",
            "ARG OPENAI_API_KEY=",
            'ENV HF_TOKEN=""',
            "ENV OPENAI_API_KEY=$OPENAI_API_KEY",
            "ENV ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}",
            "ENV MODEL_NAME=meta-llama/Llama-3",
        ]
        for line in cases:
            with self.subTest(line=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                rule_ids = [f["VulnerabilityID"] for f in findings]
                self.assertNotIn(AI_BAKED_CREDENTIAL_RULE, rule_ids)

    def test_baked_credential_deduplicated_against_trivy_ds031(self):
        dockerfile = "FROM python:3.12-slim\nENV HF_TOKEN=hf_exampletoken123456\n"
        ai_findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
        trivy_findings = parse_trivy_config_json(
            _trivy_result([_misconfig("DS031", "HIGH", line=2)]),
            "Dockerfile",
        )
        merged, dropped = deduplicate_ai_findings(ai_findings, trivy_findings)
        self.assertEqual(dropped, 1)
        self.assertEqual([f["VulnerabilityID"] for f in merged], ["DS031"])

        # Different line must not be dropped.
        trivy_other_line = parse_trivy_config_json(
            _trivy_result([_misconfig("DS031", "HIGH", line=9)]),
            "Dockerfile",
        )
        merged2, dropped2 = deduplicate_ai_findings(ai_findings, trivy_other_line)
        self.assertEqual(dropped2, 0)
        self.assertEqual(
            sorted(f["VulnerabilityID"] for f in merged2),
            sorted(["DS031", AI_BAKED_CREDENTIAL_RULE]),
        )

    def test_ai_findings_match_shared_shape_remediation_docs_and_examples(self):
        repo_root = Path(__file__).resolve().parent.parent
        for rule_id in (
            AI_PICKLE_MODEL_RULE,
            AI_UNVERIFIED_DOWNLOAD_RULE,
            AI_BAKED_CREDENTIAL_RULE,
        ):
            doc_path = repo_root / "docs" / "rules" / f"{rule_id}.md"
            self.assertTrue(doc_path.is_file(), f"Missing rule doc: {doc_path}")

        insecure_path = repo_root / "examples" / "dockerfile" / "Dockerfile.ai-serving-insecure"
        hardened_path = repo_root / "examples" / "dockerfile" / "Dockerfile.ai-serving-hardened"
        self.assertTrue(insecure_path.is_file())
        self.assertTrue(hardened_path.is_file())

        insecure_findings = scan_ai_dockerfile_findings(str(insecure_path))
        found_ids = {f["VulnerabilityID"] for f in insecure_findings}
        self.assertEqual(
            found_ids,
            {
                AI_PICKLE_MODEL_RULE,
                AI_UNVERIFIED_DOWNLOAD_RULE,
                AI_BAKED_CREDENTIAL_RULE,
            },
        )
        for finding in insecure_findings:
            self.assertEqual(finding["Source"], "docksec-ai-rules")
            self.assertIn("docs/rules/", finding["PrimaryURL"])
            self.assertIsInstance(finding["Line"], int)

        plan = build_plan(insecure_findings)
        self.assertEqual(len(plan.dockerfile_edits), 3)

        hardened_findings = scan_ai_dockerfile_findings(str(hardened_path))
        self.assertEqual(hardened_findings, [])

    def test_heredoc_continuations_and_escape_directive(self):
        # Heredoc body must be checked as RUN, not parsed as top-level ENV.
        dockerfile = (
            "FROM python:3.12-slim\n"
            "RUN <<EOF\n"
            "ENV HF_TOKEN=hf_not_a_dockerfile_env\n"
            f"curl -fsSL {self._HF_BASE}/org/model/resolve/main/model.safetensors -o /models/m.safetensors\n"
            "EOF\n"
        )
        findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
        rule_ids = [f["VulnerabilityID"] for f in findings]
        self.assertEqual(rule_ids, [AI_UNVERIFIED_DOWNLOAD_RULE])
        self.assertEqual(findings[0]["Line"], 2)

        # Blank and comment lines inside backslash continuation must not break COPY.
        cont_df = (
            "FROM python:3.12-slim\n"
            "COPY \\\n"
            "\n"
            "# model weights\n"
            "./models/model.pt /app/models/\n"
        )
        cont_findings = check_ai_dockerfile_content(cont_df, "Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in cont_findings], [AI_PICKLE_MODEL_RULE])
        self.assertEqual(cont_findings[0]["Line"], 2)

        # Backtick escape parser directive.
        esc_df = (
            "# escape=`\n"
            "FROM python:3.12-slim\n"
            "COPY `\n"
            "./models/model.pt /app/models/\n"
        )
        esc_findings = check_ai_dockerfile_content(esc_df, "Dockerfile")
        self.assertEqual([f["VulnerabilityID"] for f in esc_findings], [AI_PICKLE_MODEL_RULE])
        self.assertEqual(esc_findings[0]["Line"], 3)

    def test_edge_cases_bin_substrings_exec_run_partial_checksum_and_fallbacks(self):
        # Non-model .bin files containing 'llm' or 'weight' as substrings must not trigger.
        clean_bin = (
            "FROM python:3.12-slim\n"
            "COPY ./tools/installmgr.bin /usr/local/bin/\n"
            "COPY ./data/overweight.bin /usr/local/bin/\n"
            f"RUN curl -fsSL {self._HF_BASE}/api/models/meta-llama/Llama-3\n"
            "ENV HF_TOKEN=${HF_TOKEN:-}\n"
            "ENV OPENAI_API_KEY=${OPENAI_API_KEY-}\n"
        )
        self.assertEqual(check_ai_dockerfile_content(clean_bin, "Dockerfile"), [])

        # JSON exec-form RUN with huggingface-cli / hf download.
        exec_df = (
            "FROM python:3.12-slim\n"
            'RUN ["huggingface-cli", "download", "org/model", "--local-dir", "/models"]\n'
            'RUN ["hf", "download", "org/model", "--revision", "abcdef0"]\n'
        )
        exec_findings = check_ai_dockerfile_content(exec_df, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in exec_findings],
            [AI_UNVERIFIED_DOWNLOAD_RULE, AI_UNVERIFIED_DOWNLOAD_RULE],
        )

        # Two downloads in one RUN where only one has an inline sha256sum check.
        partial_df = (
            "FROM python:3.12-slim\n"
            f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
            f"&& curl -fsSL {self._HF_BASE}/org/b/resolve/main/b.safetensors -o /models/b.safetensors "
            "&& echo 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  /models/a.safetensors' | sha256sum -c -\n"
        )
        partial_findings = check_ai_dockerfile_content(partial_df, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in partial_findings],
            [AI_UNVERIFIED_DOWNLOAD_RULE],
        )

        # Multi-pair ENV and non-empty fallback default both flag baked credentials.
        multi_env = (
            "FROM python:3.12-slim\n"
            "ENV HF_TOKEN=hf_one OPENAI_API_KEY=sk-two\n"
            "ENV ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-sk-ant-default}\n"
        )
        multi_findings = check_ai_dockerfile_content(multi_env, "Dockerfile")
        self.assertEqual(len(multi_findings), 3)
        self.assertTrue(
            all(f["VulnerabilityID"] == AI_BAKED_CREDENTIAL_RULE for f in multi_findings)
        )

    def test_deduplication_handles_unnormalized_ids_and_multiline_env_spans(self):
        # Unnormalized Trivy ID (AVD-DS-0031) without 'secret' in title.
        dockerfile = "FROM python:3.12-slim\nENV HF_TOKEN=hf_exampletoken123456\n"
        ai_findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
        raw_trivy = [
            {
                "VulnerabilityID": "AVD-DS-0031",
                "Title": "Hardcoded value in ENV",
                "Line": 2,
                "Source": "trivy-config",
            }
        ]
        merged, dropped = deduplicate_ai_findings(ai_findings, raw_trivy)
        self.assertEqual(dropped, 1)
        self.assertEqual(len(merged), 1)

        # Multi-line ENV where Trivy reports DS031 on a continuation line.
        trivy_cont = parse_trivy_config_json(
            _trivy_result([_misconfig("DS031", "HIGH", line=3)]),
            "Dockerfile",
        )
        merged_span, dropped_span = deduplicate_ai_findings(
            ai_findings, trivy_cont, line_spans={2: (2, 3)}
        )
        self.assertEqual(dropped_span, 1)
        self.assertEqual([f["VulnerabilityID"] for f in merged_span], ["DS031"])

    def test_checksum_and_heredoc_adversarial_edge_cases(self):
        # Inline variable/short-hash stdin checksum must not suppress a second unverified download.
        var_partial = (
            "FROM python:3.12-slim\n"
            f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
            f"&& curl -fsSL {self._HF_BASE}/org/b/resolve/main/b.safetensors -o /models/b.safetensors "
            '&& echo "$EXPECTED_SHA  /models/a.safetensors" | sha256sum -c -\n'
        )
        self.assertEqual(
            [f["VulnerabilityID"] for f in check_ai_dockerfile_content(var_partial, "Dockerfile")],
            [AI_UNVERIFIED_DOWNLOAD_RULE],
        )

        # Unrelated sha256sum before curl -c (cookie jar) must not count as checksum verification.
        cookie_jar = (
            "FROM python:3.12-slim\n"
            "RUN sha256sum /tmp/something.txt "
            f"&& curl -c /tmp/cookies -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /m.safetensors\n"
        )
        self.assertEqual(
            [f["VulnerabilityID"] for f in check_ai_dockerfile_content(cookie_jar, "Dockerfile")],
            [AI_UNVERIFIED_DOWNLOAD_RULE],
        )

        # Space-indented EOF inside <<EOF must not prematurely close the heredoc.
        indented_eof = (
            "FROM python:3.12-slim\n"
            "RUN <<EOF\n"
            "echo hi\n"
            "  EOF\n"
            "ENV HF_TOKEN=inside_heredoc\n"
            "EOF\n"
            "COPY ./models/model.pt /app/models/\n"
        )
        findings = check_ai_dockerfile_content(indented_eof, "Dockerfile")
        self.assertEqual([(f["VulnerabilityID"], f["Line"]) for f in findings], [(AI_PICKLE_MODEL_RULE, 7)])

    def test_quoted_bitshift_escaped_backslash_and_dev_stdin(self):
        # Quoted heredoc delimiter (RUN <<'EOF') must still be parsed as a heredoc.
        quoted_hd = (
            "FROM python:3.12-slim\n"
            "RUN <<'EOF'\n"
            "ENV HF_TOKEN=inside_quoted_heredoc\n"
            f"curl -fsSL {self._HF_BASE}/org/model/resolve/main/model.safetensors -o /models/m.safetensors\n"
            "EOF\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(quoted_hd, "Dockerfile")],
            [(AI_UNVERIFIED_DOWNLOAD_RULE, 2)],
        )

        # Quoted << inside RUN must not swallow subsequent instructions as a heredoc.
        bitshift_df = (
            "FROM python:3.12-slim\n"
            'RUN python3 -c "x = a << b"\n'
            "COPY ./models/model.pt /app/models/\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(bitshift_df, "Dockerfile")],
            [(AI_PICKLE_MODEL_RULE, 3)],
        )

        # Escaped trailing backslash (\\) must not be treated as a line continuation.
        escaped_bs_df = (
            "FROM python:3.12-slim\n"
            "RUN echo foo\\\\\n"
            "COPY ./models/model.pt /app/models/\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(escaped_bs_df, "Dockerfile")],
            [(AI_PICKLE_MODEL_RULE, 3)],
        )

        # /dev/stdin with a short bogus hash must not count as a manifest checksum.
        dev_stdin_df = (
            "FROM python:3.12-slim\n"
            f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
            '&& echo "deadbeef  /models/a.safetensors" | sha256sum -c /dev/stdin\n'
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(dev_stdin_df, "Dockerfile")],
            [(AI_UNVERIFIED_DOWNLOAD_RULE, 2)],
        )

        # Quoted "-" or "/dev/stdin" with a bogus hash must not count as a manifest checksum.
        for stdin_arg in ('"-"', "'/dev/stdin'"):
            quoted_stdin_df = (
                "FROM python:3.12-slim\n"
                f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
                f'&& echo "deadbeef  /models/a.safetensors" | sha256sum -c {stdin_arg}\n'
            )
            self.assertEqual(
                [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(quoted_stdin_df, "Dockerfile")],
                [(AI_UNVERIFIED_DOWNLOAD_RULE, 2)],
            )

        # Repeated --revision where the last flag overrides with a branch name must still be flagged.
        override_rev_df = (
            "FROM python:3.12-slim\n"
            "RUN huggingface-cli download org/model "
            "--revision a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 --revision main\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(override_rev_df, "Dockerfile")],
            [(AI_UNVERIFIED_DOWNLOAD_RULE, 2)],
        )

    def test_heredoc_only_parsed_on_supported_instructions(self):
        label_df = (
            "FROM python:3.12-slim\n"
            "LABEL note=<<EOF\n"
            f"RUN curl -fsSL {self._HF_BASE}/org/model/resolve/main/model.safetensors -o /models/m.safetensors\n"
            "EOF\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(label_df, "Dockerfile")],
            [(AI_UNVERIFIED_DOWNLOAD_RULE, 3)],
        )

        onbuild_df = (
            "FROM python:3.12-slim\n"
            "ONBUILD RUN <<EOF\n"
            "ENV HF_TOKEN=inside_onbuild_heredoc\n"
            "EOF\n"
            "COPY ./models/model.pt /app/models/\n"
        )
        self.assertEqual(
            [(f["VulnerabilityID"], f["Line"]) for f in check_ai_dockerfile_content(onbuild_df, "Dockerfile")],
            [(AI_PICKLE_MODEL_RULE, 5)],
        )

    def test_scan_dockerfile_findings_reports_unreadable_file_error(self):
        from unittest.mock import patch
        from docksec.findings import scan_dockerfile_findings

        with (
            patch("docksec.findings.run_hadolint", return_value=(True, [], None)),
            patch("docksec.findings.run_trivy_config", return_value=(True, [], None)),
        ):
            findings, errors = scan_dockerfile_findings(
                "/nonexistent/docksec/Dockerfile"
            )
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("Could not read Dockerfile for AI checks", errors[0])

    def test_multiple_unverified_downloads_in_single_run_emit_separate_findings(self):
        dockerfile = (
            "FROM python:3.12-slim\n"
            f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
            f"&& curl -fsSL {self._HF_BASE}/org/b/resolve/main/b.safetensors -o /models/b.safetensors\n"
        )
        findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
        self.assertEqual(
            [f["VulnerabilityID"] for f in findings],
            [AI_UNVERIFIED_DOWNLOAD_RULE, AI_UNVERIFIED_DOWNLOAD_RULE],
        )

    def test_checksum_ordering_and_target_matching_edge_cases(self):
        sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        must_flag = [
            # Checksum before download must not verify a later download.
            (
                f"RUN echo '{sha}  /models/m.safetensors' | sha256sum -c - "
                f"&& curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors"
            ),
            # Unrelated manifest in /tmp does not verify /models/m.safetensors.
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                "&& sha256sum -c /tmp/other.sha256"
            ),
            # Second download without matching checksum is still flagged.
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/a/resolve/main/a.safetensors -o /models/a.safetensors "
                f"&& echo '{sha}  /models/a.safetensors' | sha256sum -c - "
                f"&& curl -fsSL {self._HF_BASE}/org/b/resolve/main/b.safetensors -o /models/b.safetensors"
            ),
            # Commented-out checksum does not verify.
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                "# && sha256sum -c /models/SHA256SUMS"
            ),
            # Subshell cd must not leak outer cwd.
            (
                f"RUN cd /models && (cd /tmp && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o m.safetensors) && sha256sum -c /models/SHA256SUMS"
            ),
            # Non-model file inline checksum under --local-dir must not clear hf download.
            (
                "RUN huggingface-cli download org/model --local-dir /models "
                f"&& echo '{sha}  /models/README.md' | sha256sum -c -"
            ),
            # Parent/root --local-dir must not match arbitrary paths.
            (
                "RUN huggingface-cli download org/model --local-dir / "
                f"&& echo '{sha}  /models/model.safetensors' | sha256sum -c -"
            ),
            (
                "RUN huggingface-cli download org/model --local-dir .. "
                f"&& echo '{sha}  ../model.safetensors' | sha256sum -c -"
            ),
        ]
        for line in must_flag:
            with self.subTest(must_flag=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                self.assertEqual(
                    [f["VulnerabilityID"] for f in findings],
                    [AI_UNVERIFIED_DOWNLOAD_RULE],
                )

        must_pass = [
            (
                f"RUN cd /models && curl -fsSLO {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  m.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o m.safetensors && sha256sum -c SHA256SUMS"
            ),
            (
                f"RUN wget -qO /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN wget -P /models {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                "RUN huggingface-cli download org/model --local-dir /models "
                f"&& echo '{sha}  /models/model.safetensors' | sha256sum -c -"
            ),
        ]
        for line in must_pass:
            with self.subTest(must_pass=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                self.assertEqual(findings, [])

    def test_brace_groups_inline_stdin_and_curl_option_edge_cases(self):
        sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        must_flag = [
            # Brace group { cd /tmp; ...; } must not leak outer /models cwd.
            (
                f"RUN cd /models && {{ cd /tmp; curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o m.safetensors; } && sha256sum -c /models/SHA256SUMS"
            ),
            # echo ... | sha256sum -c /tmp/other.sha256 ignores stdin, so m.safetensors is unverified.
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c /tmp/other.sha256"
            ),
            # Redirections (2>&1, > /dev/null) and b2sum -l 256 must not be treated as manifest paths in cwd.
            (
                f"RUN curl -fsSLO {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /tmp/other.sha256 2>&1"
            ),
            (
                f"RUN cd /models && curl -fsSLO {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /tmp/other.sha256 > /dev/null"
            ),
            (
                f"RUN curl -fsSLO {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& b2sum -l 256 -c /tmp/other.sha256"
            ),
            # Uppercase -C is not --check, and -cMANIFEST is not stdin.
            (
                f"RUN curl -fsSLO {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  m.safetensors' | sha256sum -C -"
            ),
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -cMANIFEST"
            ),
            # Bundled -cl 256 (b2sum) and -ca 256 (shasum) must not fabricate cwd manifest paths.
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && b2sum -cl 256 /tmp/other.sha256"
            ),
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && shasum -ca 256 /tmp/other.sha256"
            ),
            # curl -fsSLOo /tmp/evil.safetensors writes to /tmp, not /models/m.safetensors.
            (
                f"RUN cd /models && curl -fsSLOo /tmp/evil.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS"
            ),
            # Quoted operators inside -H or echo must not be split into fake checksum steps.
            (
                f'RUN curl -fsSL -o /models/m.safetensors -H "X-Note: a; sha256sum -c /models/SHA256SUMS" '
                f"{self._HF_BASE}/org/m/resolve/main/m.safetensors"
            ),
            (
                f"RUN curl -fsSL -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                '&& echo "foo && sha256sum -c /models/SHA256SUMS"'
            ),
            # curl --output-dir writes outside cwd, so cwd manifest must not verify it.
            (
                f"RUN cd /models && curl --output-dir /tmp -O {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS"
            ),
            # curl --url=<url> must still be detected as an unverified model download.
            (
                f"RUN curl --url={self._HF_BASE}/org/m/resolve/main/m.safetensors -o /tmp/m.safetensors"
            ),
            # Checksum failure swallowed by || true must not count as verified.
            (
                f"RUN curl -fsSL -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS || true"
            ),
            (
                f"RUN curl -fsSL -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c - || true"
            ),
            # Wrapped, conditional, and piped curl calls must still be detected.
            (
                f"RUN if true; then curl -fsSL -o /tmp/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors; fi"
            ),
            (
                f"RUN timeout 60 curl -fsSL -o /tmp/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors"
            ),
            (
                f"RUN env curl -fsSL -o /tmp/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors"
            ),
            # Manifest checksum piped to cat/true discards exit code in /bin/sh.
            (
                f"RUN curl -fsSL -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS | cat"
            ),
            (
                f"RUN curl -fsSL -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS | true"
            ),
        ]
        for line in must_flag:
            with self.subTest(must_flag=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                self.assertEqual(
                    [f["VulnerabilityID"] for f in findings],
                    [AI_UNVERIFIED_DOWNLOAD_RULE],
                )

        must_pass = [
            # Attached manifest without slash/dot and clustered flags before path.
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && sha256sum -cSHA256SUMS"
            ),
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && sha256sum -cs/models/SHA256SUMS"
            ),
            # curl proxy/header URLs and -OO must not shift URL-to-output pairing.
            (
                f"RUN curl -fsSL -x {'http'}://proxy.internal:8080 -H 'Referer: {self._EXAMPLE_BASE}' "
                f"{self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN curl -fsSL -OO {self._HF_BASE}/org/a/resolve/main/a.safetensors "
                f"{self._HF_BASE}/org/b/resolve/main/b.safetensors "
                f"&& echo '{sha}  a.safetensors' | sha256sum -c - "
                f"&& echo '{sha}  b.safetensors' | sha256sum -c -"
            ),
            # Command substitution $(...) must not reset cwd.
            (
                f"RUN cd /models && EXPECTED=$(cat /tmp/hash) "
                f"&& curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o m.safetensors "
                '&& echo "$EXPECTED  m.safetensors" | sha256sum -c -'
            ),
            # --local-dir . with relative cwd matches relative model file and manifest.
            (
                "RUN huggingface-cli download org/model --local-dir . "
                f"&& echo '{sha}  model.safetensors' | sha256sum -c -"
            ),
            (
                "RUN huggingface-cli download org/model --local-dir . "
                "&& sha256sum -c SHA256SUMS"
            ),
            # Clustered inline checksum flags (-cw -) and attached curl/wget value opts.
            (
                f"RUN curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors -o /models/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -cw -"
            ),
            (
                f"RUN curl -XPOST -x{'http'}://proxy:8080 -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f'RUN wget --header="Referer: {self._HF_BASE}/org/x/resolve/main/x.safetensors" '
                f"{self._EXAMPLE_BASE}/readme.txt"
            ),
            (
                f"RUN wget -UOPERA {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  m.safetensors' | sha256sum -c -"
            ),
            # Clustered curl short flags with value opts not at index 0 (-fsSLXPOST, -fsSLx, -fsSLH, -fsSLOo).
            (
                f"RUN curl -fsSLXPOST -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN curl -fsSLx {'http'}://proxy:8080 -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f'RUN curl -fsSLH"X-Foo: bar" -o /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors '
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            (
                f"RUN curl -fsSLOo /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                f"&& echo '{sha}  /models/m.safetensors' | sha256sum -c -"
            ),
            # Valid bundled b2sum -cl256 / shasum -ca256 targeting the download directory.
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && b2sum -cl256 /models/BLAKE2SUMS"
            ),
            (
                f"RUN cd /models && curl -fsSL {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "-o /models/m.safetensors && shasum -ca256 /models/SHA256SUMS"
            ),
            # wget with -U curl must still be parsed as wget, and curl --output-dir matching manifest passes.
            (
                f"RUN wget -U curl -O /models/m.safetensors {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS"
            ),
            (
                f"RUN curl --output-dir=/models -O {self._HF_BASE}/org/m/resolve/main/m.safetensors "
                "&& sha256sum -c /models/SHA256SUMS"
            ),
        ]
        for line in must_pass:
            with self.subTest(must_pass=line):
                dockerfile = f"FROM python:3.12-slim\n{line}\n"
                findings = check_ai_dockerfile_content(dockerfile, "Dockerfile")
                self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
