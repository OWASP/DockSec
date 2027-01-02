"""Tests for the base-image signature and provenance checks.

No test runs cosign or touches a registry. The error messages below are copied
from cosign 2.6.2 and 3.1.7 run against real images, because telling "unsigned",
"wrong signer" and "could not check" apart depends on that text.
"""

import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from docksec import completeness, provenance
from docksec.baseline import fingerprint
from docksec.project_config import TrustPolicyEntry
from tests.test_output_contract import REQUIRED_FINDING_KEYS

DISTROLESS_SIGNER = "keyless@distroless.iam.gserviceaccount.com"
GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
WORKFLOW = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"

NO_SIGNATURE = (
    "Error: no signatures found\nerror during command execution: no signatures found"
)
NO_SIGNATURE_V3 = "Error: no matching signatures exist"
NO_ATTESTATION = "Error: no matching attestations: \nerror during command execution: no matching attestations: "
NO_BUNDLE_V2 = "Error: no valid bundles exist in registry"
OTHER_PREDICATE = (
    "Error: none of the attestations matched the predicate type: slsaprovenance1, "
    "found: https://spdx.dev/Document"
)
WRONG_SIGNER = (
    "Error: no matching signatures: none of the expected identities matched what was "
    f"in the certificate, got subjects [{DISTROLESS_SIGNER}] with issuer https://accounts.google.com"
)
# The newer bundle format words it differently and exits 1 instead of 12.
WRONG_SIGNER_BUNDLE = (
    "Error: no matching attestations: failed to verify certificate identity: no matching "
    f'CertificateIdentity found, last error: expected SAN value "x", got "{WORKFLOW}"'
)
KEY_SIGNED_V2 = "Error: no matching signatures: nil certificate provided"
KEY_SIGNED_V3 = (
    "Error: no matching signatures: x509: unsupported public key type: <nil>"
)
DENIED = (
    "Error: GET https://ghcr.io/token?scope=repository%3Aacme%2Fapp%3Apull&service=ghcr.io: "
    "DENIED: requested access to the resource is denied"
)


class FakeCosign:
    """Stands in for ``provenance._run_cosign`` and records the calls.

    ``signature`` and ``provenance`` are the answers as ``(expected, any)``: what
    cosign says when asked for the expected identity, and for any identity. None
    means it verified.
    """

    def __init__(self, signature, attestation=(NO_ATTESTATION, NO_ATTESTATION)):
        self.answers = {"verify": signature, "verify-attestation": attestation}
        self.calls = []

    def __call__(self, arguments):
        self.calls.append(arguments)
        any_signer = "--certificate-identity-regexp=.*" in arguments
        error = self.answers[arguments[0]][1 if any_signer else 0]
        return error is None, error or ""


def entry(image="ghcr.io/acme/*", subject=WORKFLOW, **kwargs):
    return TrustPolicyEntry(
        image=image, issuer=GITHUB_ISSUER, subject=subject, **kwargs
    )


def check(fake, image="ghcr.io/acme/app:1", policy=None, major=3):
    with patch("docksec.provenance._run_cosign", side_effect=fake):
        return provenance.check_image(
            image, [entry()] if policy is None else policy, major
        )


class TestVerdicts(unittest.TestCase):
    def test_expected_signer_is_verified(self):
        result = check(FakeCosign((None, None)))
        self.assertEqual(result.status, provenance.VERIFIED)
        self.assertEqual(result.signer, WORKFLOW)
        self.assertEqual(provenance.to_findings([result]), [])

    def test_unsigned_is_medium(self):
        for message in (NO_SIGNATURE, NO_SIGNATURE_V3):
            with self.subTest(message=message):
                result = check(FakeCosign((message, message)))
                self.assertEqual(result.status, provenance.UNSIGNED)
                finding = provenance.to_findings([result])[0]
                self.assertEqual(finding["VulnerabilityID"], "image-unsigned")
                self.assertEqual(finding["Severity"], "MEDIUM")

    def test_signer_outside_the_policy_is_high(self):
        result = check(FakeCosign((WRONG_SIGNER, None)))
        self.assertEqual(result.status, provenance.UNEXPECTED)
        finding = provenance.to_findings([result])[0]
        self.assertEqual(finding["VulnerabilityID"], "image-unexpected-signer")
        self.assertEqual(finding["Severity"], "HIGH")
        self.assertIn(DISTROLESS_SIGNER, finding["Description"])
        self.assertIn(WORKFLOW, finding["Description"])

    def test_mismatch_is_recognised_in_the_bundle_format(self):
        result = check(FakeCosign((WRONG_SIGNER_BUNDLE, None)))
        self.assertEqual(result.status, provenance.UNEXPECTED)
        self.assertEqual(result.signer, WORKFLOW)

    def test_mismatch_needs_a_signature_that_is_valid_for_someone(self):
        """A mismatch message alone is not proof: the signature may be invalid."""
        result = check(
            FakeCosign((WRONG_SIGNER, "Error: x509: certificate has expired"))
        )
        self.assertEqual(result.status, provenance.NOT_CHECKED)

    def test_registry_error_is_not_a_finding_and_not_a_pass(self):
        result = check(FakeCosign((DENIED, DENIED), (DENIED, DENIED)))
        self.assertEqual(result.status, provenance.NOT_CHECKED)
        self.assertEqual(result.reason_kind, provenance.FAILED)
        self.assertIn("DENIED", result.reason)
        self.assertEqual(provenance.to_findings([result]), [])

    def test_error_during_the_policy_check_is_not_a_mismatch(self):
        """The registry fails once and then recovers. Reporting the working
        second run as "signed by someone else" would be a false HIGH."""
        result = check(FakeCosign((DENIED, None), (DENIED, None)))
        self.assertEqual(result.status, provenance.NOT_CHECKED)

    def test_unsigned_needs_both_checks_to_be_conclusive(self):
        result = check(FakeCosign((NO_SIGNATURE, NO_SIGNATURE), (DENIED, DENIED)))
        self.assertEqual(result.signature, provenance.UNSIGNED)
        self.assertEqual(result.status, provenance.NOT_CHECKED)

    def test_provenance_alone_counts(self):
        """ghcr.io/owasp/docksec itself has provenance and no signature."""
        result = check(FakeCosign((NO_SIGNATURE, NO_SIGNATURE), (None, None)))
        self.assertEqual(result.signature, provenance.UNSIGNED)
        self.assertEqual(result.provenance, provenance.VERIFIED)
        self.assertEqual(result.status, provenance.VERIFIED)
        self.assertEqual(result.signer, WORKFLOW)

    def test_provenance_from_another_builder_is_high(self):
        result = check(
            FakeCosign((NO_SIGNATURE, NO_SIGNATURE), (WRONG_SIGNER_BUNDLE, None))
        )
        self.assertEqual(result.status, provenance.UNEXPECTED)

    def test_every_wording_for_no_provenance_is_known(self):
        for message in (NO_ATTESTATION, OTHER_PREDICATE, NO_BUNDLE_V2):
            with self.subTest(message=message):
                result = check(
                    FakeCosign((NO_SIGNATURE, NO_SIGNATURE), (message, message))
                )
                self.assertEqual(result.status, provenance.UNSIGNED)

    def test_key_signed_image_is_not_called_unsigned(self):
        for message in (KEY_SIGNED_V2, KEY_SIGNED_V3):
            with self.subTest(message=message):
                result = check(FakeCosign((message, message)), policy=[])
                self.assertEqual(result.status, provenance.NOT_CHECKED)
                self.assertEqual(result.reason_kind, provenance.SKIPPED)
                self.assertIn("signed with a key", result.reason)

    def test_a_key_does_not_satisfy_a_policy(self):
        """Anyone can sign with a key of their own. If that ended up as "not
        checked", it would be a way around the policy."""
        for message in (KEY_SIGNED_V2, KEY_SIGNED_V3):
            with self.subTest(message=message):
                result = check(FakeCosign((message, message)))
                self.assertEqual(result.status, provenance.UNEXPECTED)
                description = provenance.to_findings([result])[0]["Description"]
                self.assertIn("signed by a key pair", description)

    def test_a_failure_on_one_entry_does_not_hide_the_next(self):
        class FirstEntryFails(FakeCosign):
            first = ""

            def __call__(self, arguments):
                self.calls.append(arguments)
                if (
                    arguments[0] == "verify"
                    and "--certificate-identity=new" in arguments
                ):
                    return True, ""
                return False, self.first

        for message in (DENIED, NO_SIGNATURE, KEY_SIGNED_V3, "Error: something new"):
            with self.subTest(message=message):
                fake = FirstEntryFails((None, None))
                fake.first = message
                result = check(
                    fake, policy=[entry(subject="old"), entry(subject="new")]
                )
                self.assertEqual(result.status, provenance.VERIFIED)
                self.assertEqual(result.signer, "new")

    def test_a_failure_on_any_entry_leaves_the_image_unchecked(self):
        """The entry that failed may be the one that would have verified."""

        class SecondEntryFails(FakeCosign):
            def __call__(self, arguments):
                if "--certificate-identity=new" in arguments:
                    return False, DENIED
                if "--certificate-identity=old" in arguments:
                    return False, WRONG_SIGNER
                return True, ""

        result = check(
            SecondEntryFails((None, None)),
            policy=[entry(subject="old"), entry(subject="new")],
        )
        self.assertEqual(result.status, provenance.NOT_CHECKED)
        self.assertEqual(result.reason_kind, provenance.FAILED)

    def test_signed_image_without_a_policy_is_reported_but_not_a_finding(self):
        result = check(FakeCosign((WRONG_SIGNER, None)), policy=[])
        self.assertEqual(result.status, provenance.SIGNED)
        self.assertEqual(provenance.to_findings([result]), [])

    def test_any_matching_entry_is_enough(self):
        """Two entries for one image cover a signer that is being replaced."""

        class SecondSignerOnly(FakeCosign):
            def __call__(self, arguments):
                self.calls.append(arguments)
                if (
                    arguments[0] == "verify"
                    and "--certificate-identity=new" in arguments
                ):
                    return True, ""
                return False, WRONG_SIGNER

        result = check(
            SecondSignerOnly((None, None)),
            policy=[entry(subject="old"), entry(subject="new")],
        )
        self.assertEqual(result.status, provenance.VERIFIED)
        self.assertEqual(result.signer, "new")


class TestCosignCalls(unittest.TestCase):
    def test_older_cosign_also_looks_for_github_attestations(self):
        """cosign 2 says "no matching attestations" for them without this flag."""
        for major, expected in ((2, True), (3, False)):
            with self.subTest(major=major):
                fake = FakeCosign((NO_SIGNATURE, NO_SIGNATURE))
                check(fake, major=major)
                used = any("--new-bundle-format" in call for call in fake.calls)
                self.assertEqual(used, expected)

    def test_regular_expression_must_match_the_whole_identity(self):
        """cosign searches for the pattern, so it has to be anchored here."""
        fake = FakeCosign((None, None), (None, None))
        check(
            fake,
            policy=[entry(subject=None, subject_regexp="https://github.com/acme/.*")],
        )
        self.assertIn(
            "--certificate-identity-regexp=^(?:https://github.com/acme/.*)$",
            fake.calls[0],
        )

    def test_environment_cannot_change_the_verdict(self):
        environment = {
            "PATH": "/bin",
            "COSIGN_CERTIFICATE_IDENTITY_REGEXP": ".*",
            "COSIGN_INSECURE_IGNORE_TLOG": "true",
            "COSIGN_REPOSITORY": "ghcr.io/acme/signatures",
        }
        done = subprocess.CompletedProcess([], 0, "", "")
        with (
            patch.dict(os.environ, environment, clear=True),
            patch("docksec.provenance.subprocess.run", return_value=done) as run,
        ):
            provenance._run_cosign(["verify", "x"])
        self.assertEqual(
            run.call_args.kwargs["env"],
            {"PATH": "/bin", "COSIGN_REPOSITORY": "ghcr.io/acme/signatures"},
        )

    def test_a_cosign_that_hangs_or_breaks_does_not_raise(self):
        for error in (
            subprocess.TimeoutExpired("cosign", 60),
            OSError("exec format error"),
        ):
            with (
                self.subTest(error=error),
                patch("docksec.provenance.subprocess.run", side_effect=error),
            ):
                ok, message = provenance._run_cosign(["verify", "x"])
                self.assertFalse(ok)
                self.assertIn("cosign", message)

    def test_version_is_read_from_cosign(self):
        done = subprocess.CompletedProcess([], 0, "GitVersion:    v2.6.2\n", "")
        with (
            patch("docksec.provenance.shutil.which", return_value="/bin/cosign"),
            patch("docksec.provenance.subprocess.run", return_value=done),
        ):
            self.assertEqual(provenance.cosign_major_version(), 2)


class TestTrustPolicy(unittest.TestCase):
    def test_docker_hub_names_are_the_same_image_however_written(self):
        for reference in (
            "python:3.12",
            "docker.io/python",
            "index.docker.io/library/python@sha256:ab",
        ):
            self.assertEqual(
                provenance.canonical_repository(reference), "docker.io/library/python"
            )
        self.assertEqual(
            provenance.canonical_repository("acme/app"), "docker.io/acme/app"
        )
        self.assertEqual(
            provenance.canonical_repository("localhost:5000/app:1"),
            "localhost:5000/app",
        )

    def test_patterns_match_the_repository(self):
        cases = [
            ("ghcr.io/acme/*", "ghcr.io/acme/team/app:1", True),
            ("ghcr.io/acme/*", "ghcr.io/acme-evil/app:1", False),
            ("python", "docker.io/library/python:3.12", True),
            ("docker.io/library/*", "python:3.12", True),
            ("python", "evil/python:3.12", False),
        ]
        for pattern, reference, expected in cases:
            with self.subTest(pattern=pattern, reference=reference):
                matched = provenance.matching_entries(reference, [entry(image=pattern)])
                self.assertEqual(bool(matched), expected)

    def test_defaults_apply_only_to_the_documented_registries(self):
        matched = provenance.matching_entries("gcr.io/distroless/static-debian12", [])
        self.assertEqual([m.subject for m in matched], [DISTROLESS_SIGNER])
        self.assertTrue(
            provenance.matching_entries("cgr.dev/chainguard/static:latest", [])
        )
        self.assertEqual(provenance.matching_entries("cgr.dev/acme.com/static", []), [])
        self.assertEqual(provenance.matching_entries("python:3.12", []), [])

    def test_project_entries_replace_the_defaults(self):
        mine = entry(image="gcr.io/distroless/*")
        self.assertEqual(
            provenance.matching_entries("gcr.io/distroless/static", [mine]), [mine]
        )


class TestBaseImages(unittest.TestCase):
    def images(self, dockerfile):
        return provenance.find_base_images(dockerfile)

    def test_line_with_only_a_backslash_does_not_crash(self):
        self.assertEqual(self.images("FROM alpine\n\\\n"), [(1, "alpine", "alpine")])

    def test_stages_and_scratch_are_not_base_images(self):
        dockerfile = (
            "FROM --platform=$BUILDPLATFORM golang:1.24 AS Build\n"
            "FROM build AS test\n"
            "FROM scratch\n"
            "FROM alpine:3.22\n"
        )
        self.assertEqual(
            self.images(dockerfile),
            [(1, "golang:1.24", "golang:1.24"), (4, "alpine:3.22", "alpine:3.22")],
        )

    def test_build_arguments(self):
        dockerfile = (
            'ARG REGISTRY="ghcr.io/acme" TAG=1\n'
            "ARG BASE=${REGISTRY}/base\n"
            "ARG EMPTY\n"
            "FROM ${BASE}:${TAG}\n"
            "ARG TAG=2\n"
            "FROM $BASE:$TAG\n"
            "FROM app:${EMPTY:-dev}\n"
            "FROM app${TAG:+-slim}\n"
            "FROM ${EMPTY}\n"
        )
        self.assertEqual(
            [resolved for _, _, resolved in self.images(dockerfile)],
            ["ghcr.io/acme/base:1", "ghcr.io/acme/base:1", "app:dev", "app-slim", None],
        )

    def test_from_inside_a_run_is_not_an_instruction(self):
        dockerfile = (
            "FROM postgres:17\n"
            "RUN psql <<-'SQL'\n"
            "\tSELECT *\n"
            "\tFROM users;\n"
            "\tSQL\n"
            "RUN echo \\\n"
            "# a comment\n"
            "\n"
            "FROM nowhere\n"
            "from alpine:3.22\n"
        )
        self.assertEqual([line for line, _, _ in self.images(dockerfile)], [1, 10])

    def lines(self, dockerfile):
        return [line for line, _, _ in self.images(dockerfile)]

    def test_heredoc_ends_only_at_its_own_terminator(self):
        """An indented or padded terminator is part of the body, unless ``<<-``
        allows leading tabs."""
        for opening, inside in (
            ("<<EOF", "  EOF"),
            ("<<EOF", "EOF "),
            ("<<-EOF", " EOF"),
        ):
            with self.subTest(opening=opening, inside=inside):
                dockerfile = (
                    f"FROM a\nRUN {opening}\n{inside}\nFROM body\nEOF\nFROM b\n"
                )
                self.assertEqual(self.lines(dockerfile), [1, 6])

    def test_what_only_looks_like_a_heredoc_hides_nothing(self):
        for run in (
            'RUN echo "a <<EOF b"',
            'RUN echo "a \\" <<EOF"',
            "RUN echo 'a <<EOF'",
            "RUN echo \\<<EOF",
            "RUN echo 1 << 2",
            "RUN cat <<",
            "RUN cat <<;echo ok",
            "RUN echo $((1 << 2))",
            "RUN echo $(( 1<<8 ))",
            "RUN echo $(( (1<<8) + (2<<4) ))",
            "RUN echo $(( $(( 1<<8 )) + 1 ))",
            'RUN echo $(( "1<<8" ))',
            "RUN echo $(( 1 + \\2 ))",
            "RUN echo $(( 1<<8 ) + 1 ))",
            "RUN echo $((1<<8))",
            "RUN echo ok # <<EOF",
            "RUN echo ok;# <<EOF",
            "RUN cat <<<EOF",
            "RUN cat <<<<EOF",
            "RUN echo x<<EOF",
            "RUN echo 1a<<EOF",
            "RUN echo foo=1<<EOF",
            'RUN ["echo", "<<EOF"]',
            "RUN cat <<'EOF",
            "COPY << /etc/app.conf",
            "COPY <<'EOF /etc/app.conf",
            "ONBUILD",
            "LABEL a=<<EOF",
            "CMD <<EOF",
        ):
            with self.subTest(run=run):
                self.assertEqual(self.lines(f"FROM a\n{run}\nFROM b\n"), [1, 3])

    def test_other_heredoc_forms(self):
        for run, body in (
            ("RUN python3 <<'PY' && echo ok", "FROM x\nPY"),
            ('RUN <<"E.O-F"', "FROM x\nE.O-F"),
            ('RUN cat <<"E\\"OF"', 'FROM x\nE"OF'),
            ('RUN cat <<"E\\\\OF"', "FROM x\nE\\OF"),
            ("RUN 3<<EOF cat", "FROM x\nEOF"),
            ("RUN cat <<\\EOF", "FROM x\nEOF"),
            ("RUN cat <<-\\EOF", "\tFROM x\n\tEOF"),
            ("RUN cat <<E\\OF", "FROM x\nEOF"),
            ("RUN cat <<E'O'F", "FROM x\nEOF"),
            ("RUN cat <<EOF>/tmp/a", "FROM x\nEOF"),
            ("RUN cat <<EOF>>/tmp/a", "FROM x\nEOF"),
            ("RUN cat <<EOF;echo ok", "FROM x\nEOF"),
            ("RUN cat <<EOF|wc -l", "FROM x\nEOF"),
            ("RUN cat <<EOF&&echo ok", "FROM x\nEOF"),
            ("RUN (cat <<EOF)", "FROM x\nEOF"),
            ("RUN echo $(cat <<EOF)", "FROM x\nEOF"),
            ("RUN cat <<A>/tmp/a && cat <<B>/tmp/b", "FROM x\nA\nFROM y\nB"),
            ("RUN echo foo#bar <<EOF", "FROM x\nEOF"),
            ("RUN echo \\# <<EOF", "FROM x\nEOF"),
            ("RUN cat <<'EOF>a'", "FROM x\nEOF>a"),
            ("RUN echo $(( (1<<8) )) && cat <<EOF", "FROM x\nEOF"),
            ("RUN [ -f /tmp/a ] && cat <<EOF", "FROM x\nEOF"),
            ("COPY <<A <<B /etc/", "FROM x\nA\nFROM y\nB"),
            ("COPY <<'EOF' /etc/app.conf", "FROM x\nEOF"),
            ("COPY <<-EOF /etc/app.conf", "\tFROM x\n\tEOF"),
            ("COPY <<\\EOF /etc/app.conf", "FROM x\nEOF"),
            ("ONBUILD RUN <<EOF", "FROM x\nEOF"),
        ):
            with self.subTest(run=run):
                dockerfile = f"FROM a\n{run}\n{body}\nFROM b\n"
                self.assertEqual(self.lines(dockerfile), [1, dockerfile.count("\n")])

    def test_undecidable_dockerfiles_are_an_error(self):
        for dockerfile in (
            "FROM a\nRUN <<EOF\nFROM b\n",
            "FROM a\nRUN cat <<\\EOF\nFROM b\n",
            "FROM a\nRUN cat <<EOF>/tmp/a\nFROM b\n",
            "ARG A=1\n",
            "",
        ):
            with self.subTest(dockerfile=dockerfile):
                with self.assertRaises(provenance.DockerfileError):
                    self.images(dockerfile)

    def test_continued_from_reports_its_first_line(self):
        self.assertEqual(
            self.images("\n# base\nFROM \\\n  alpine:3.22 \\\n  AS base\nFROM base\n"),
            [(3, "alpine:3.22", "alpine:3.22")],
        )

    def test_escape_directive(self):
        dockerfile = "# escape=`\nFROM alpine:3.22\nCOPY a C:\\\nFROM busybox:1\n"
        self.assertEqual([line for line, _, _ in self.images(dockerfile)], [2, 4])

    def test_trailing_backslash_delimiter_under_backtick_escape(self):
        dockerfile = "# escape=`\nFROM alpine:3.22\nRUN cat <<\\\nFROM busybox:1\n"
        self.assertEqual(self.lines(dockerfile), [2, 4])


class TestCheckImages(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dockerfile = os.path.join(folder.name, "Dockerfile")

    def run_checks(self, dockerfile=None, image=None, cosign=3, fake=None, **kwargs):
        path = None
        if dockerfile is not None:
            path = self.dockerfile
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(dockerfile)
        fake = fake or FakeCosign((NO_SIGNATURE, NO_SIGNATURE))
        with (
            patch("docksec.provenance._run_cosign", side_effect=fake),
            patch("docksec.provenance.cosign_major_version", return_value=cosign),
        ):
            return provenance.check_images(path, image, **kwargs), fake

    def test_offline_never_runs_cosign(self):
        checks, fake = self.run_checks(
            "FROM alpine:3.22\n", image="app:1", offline=True
        )
        self.assertEqual(fake.calls, [])
        self.assertEqual([c.status for c in checks], [provenance.NOT_CHECKED] * 2)
        self.assertEqual({c.reason_kind for c in checks}, {provenance.SKIPPED})

    def test_missing_cosign_is_not_a_pass(self):
        checks, fake = self.run_checks("FROM alpine:3.22\n", cosign=None)
        self.assertEqual(fake.calls, [])
        self.assertEqual(checks[0].reason_kind, provenance.UNAVAILABLE)
        self.assertIn("cosign is not installed", checks[0].reason)
        self.assertEqual(provenance.to_findings(checks), [])

    def test_unresolved_argument_is_not_checked(self):
        checks, _ = self.run_checks("ARG BASE\nFROM ${BASE}\n")
        self.assertEqual(checks[0].status, provenance.NOT_CHECKED)
        self.assertEqual(checks[0].image, "${BASE}")

    def test_unreadable_dockerfile_does_not_drop_the_other_checks(self):
        path = "/nonexistent/Dockerfile"
        for offline, kind in ((False, provenance.FAILED), (True, provenance.SKIPPED)):
            with patch("docksec.provenance.cosign_major_version", return_value=None):
                checks = provenance.check_images(path, "app:1", offline=offline)
            self.assertEqual([c.image for c in checks], [path, "app:1"])
            self.assertEqual(checks[0].reason_kind, kind)

    def test_reference_cannot_pass_for_a_flag(self):
        checks, fake = self.run_checks("ARG X=--key=evil.pub\nFROM $X\n")
        self.assertEqual(fake.calls, [])
        self.assertEqual(checks[0].status, provenance.NOT_CHECKED)

    def test_repeated_base_image_is_checked_once(self):
        checks, _ = self.run_checks("FROM alpine:3.22 AS a\nFROM alpine:3.22\n")
        self.assertEqual([c.line for c in checks], [1])

    def _image(self, digests):
        done = subprocess.CompletedProcess([], 0, json.dumps(digests), "")
        with patch("docksec.provenance.subprocess.run", return_value=done):
            return self.run_checks(image="acme/app:1")

    def test_scanned_image_is_verified_by_the_digest_it_has_locally(self):
        """The tag may have moved since the image was pulled."""
        checks, fake = self._image(["other/app@sha256:aa", "acme/app@sha256:bb"])
        self.assertEqual({call[1] for call in fake.calls}, {"acme/app@sha256:bb"})
        self.assertEqual(checks[0].to_dict()["reference"], "acme/app@sha256:bb")
        self.assertEqual(provenance.to_findings(checks)[0]["Target"], "acme/app:1")
        self.assertEqual(checks[0].status, provenance.UNSIGNED)

    def test_locally_built_image_is_a_note(self):
        for digests in ([], None):
            checks, fake = self._image(digests)
            self.assertEqual(fake.calls, [])
            self.assertEqual(checks[0].reason_kind, provenance.SKIPPED)

    def test_docker_that_cannot_answer_is_a_failure(self):
        """Otherwise a stopped daemon would look like a locally built image, and
        the check would be skipped with exit 0."""
        answers = (
            FileNotFoundError("docker"),
            subprocess.TimeoutExpired("docker", 30),
            subprocess.CompletedProcess(
                [], 1, "", "Cannot connect to the Docker daemon"
            ),
            subprocess.CompletedProcess([], 0, "", ""),
        )
        for answer in answers:
            with (
                self.subTest(answer=answer),
                patch("docksec.provenance.subprocess.run", side_effect=[answer]),
            ):
                checks, fake = self.run_checks(image="acme/app:1")
                self.assertEqual(fake.calls, [])
                self.assertEqual(checks[0].status, provenance.NOT_CHECKED)
                self.assertEqual(checks[0].reason_kind, provenance.FAILED)


class TestFindingsAndCompleteness(unittest.TestCase):
    def _findings(self):
        checks = [
            provenance.ImageCheck("python:3.12", line=1, status=provenance.UNSIGNED),
            provenance.ImageCheck("node:22", line=5, status=provenance.UNSIGNED),
        ]
        return provenance.to_findings(checks, "Dockerfile")

    def test_findings_have_the_shared_shape(self):
        for finding in self._findings():
            self.assertEqual(REQUIRED_FINDING_KEYS - set(finding), set())
            self.assertEqual(finding["Target"], "Dockerfile")
        self.assertEqual([f["Line"] for f in self._findings()], [1, 5])

    def test_a_baseline_does_not_hide_a_second_unsigned_image(self):
        first, second = self._findings()
        self.assertNotEqual(fingerprint(first), fingerprint(second))

    def test_every_rule_has_a_documentation_page(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(
            os.path.join(root, "docs", "rules", "README.md"), encoding="utf-8"
        ) as handle:
            index = handle.read()
        for rule in (provenance.RULE_UNSIGNED, provenance.RULE_WRONG_SIGNER):
            self.assertTrue(
                os.path.isfile(os.path.join(root, "docs", "rules", f"{rule}.md"))
            )
            self.assertIn(f"({rule}.md)", index)

    def test_failed_checks_are_gaps_and_skipped_ones_are_notes(self):
        def results(kind):
            return {
                "image_scan": {"skipped": True},
                "image_signatures": [
                    provenance.ImageCheck(
                        "alpine:3.22", reason="because", reason_kind=kind
                    ).to_dict()
                ],
            }

        failed, skipped = results(provenance.FAILED), results(provenance.SKIPPED)
        self.assertTrue(completeness.build(failed).has_detection_gap)
        self.assertTrue(
            completeness.build(results(provenance.UNAVAILABLE)).has_detection_gap
        )
        self.assertFalse(completeness.build(skipped).has_detection_gap)
        note = "Image signatures not checked: alpine:3.22 (because)."
        self.assertIn(note, completeness.coverage_notes(skipped))
        self.assertNotIn(note, completeness.coverage_notes(failed))


class TestCommandLine(unittest.TestCase):
    """The real CLI, with the scanners and cosign replaced."""

    def run_cli(self, *arguments, config="", fake=None, cosign=3):
        import contextlib
        import io

        from docksec import cli

        with tempfile.TemporaryDirectory() as folder:
            dockerfile = os.path.join(folder, "Dockerfile")
            with open(dockerfile, "w", encoding="utf-8") as handle:
                handle.write("FROM ghcr.io/acme/app:1\n")
            config_file = os.path.join(folder, "docksec.yml")
            with open(config_file, "w", encoding="utf-8") as handle:
                handle.write(config)
            fake = fake or FakeCosign((NO_SIGNATURE, NO_SIGNATURE))
            argv = [
                "docksec",
                dockerfile,
                "--scan-only",
                "--json",
                "--no-epss",
                "--config",
                config_file,
                "--output-dir",
                folder,
                *arguments,
            ]
            stdout, code = io.StringIO(), 0
            with (
                patch("sys.argv", argv),
                patch.dict(os.environ),
                patch(
                    "docksec.docker_scanner.DockerSecurityScanner._check_tools",
                    return_value=[],
                ),
                patch(
                    "docksec.findings.scan_dockerfile_findings", return_value=([], [])
                ),
                patch("docksec.provenance.cosign_major_version", return_value=cosign),
                patch("docksec.provenance._run_cosign", side_effect=fake),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                try:
                    cli.main()
                except SystemExit as exc:
                    code = exc.code or 0
            return code, json.loads(stdout.getvalue()), fake

    POLICY = (
        "trust_policy:\n"
        "  - image: ghcr.io/acme/*\n"
        f"    issuer: {GITHUB_ISSUER}\n"
        f"    subject: {WORKFLOW}\n"
    )

    def test_off_by_default(self):
        code, payload, fake = self.run_cli("--fail-on", "low")
        self.assertEqual((code, fake.calls), (0, []))
        self.assertNotIn("image_signatures", payload)

    def test_flag_turns_it_on_and_the_gate_sees_the_finding(self):
        code, payload, _ = self.run_cli("--verify-images", "--fail-on", "medium")
        self.assertEqual(code, 1)
        self.assertEqual(payload["image_signatures"][0]["status"], "unsigned")
        self.assertEqual(
            [v["VulnerabilityID"] for v in payload["vulnerabilities"]],
            ["image-unsigned"],
        )

    def test_a_trust_policy_turns_it_on(self):
        code, payload, _ = self.run_cli(
            "--fail-on",
            "high",
            config=self.POLICY,
            fake=FakeCosign((WRONG_SIGNER, None)),
        )
        self.assertEqual(code, 1)
        self.assertEqual(payload["vulnerabilities"][0]["Severity"], "HIGH")

    def test_config_can_switch_it_off(self):
        _, payload, fake = self.run_cli(config=self.POLICY + "verify_images: false\n")
        self.assertEqual(fake.calls, [])
        self.assertNotIn("image_signatures", payload)

    def test_rule_can_be_disabled(self):
        code, payload, _ = self.run_cli(
            "--verify-images",
            "--fail-on",
            "low",
            config="rules:\n  disabled: [image-unsigned]\n",
        )
        self.assertEqual((code, payload["vulnerabilities"]), (0, []))

    def test_offline_does_not_fail_the_scan(self):
        code, payload, fake = self.run_cli(
            "--verify-images", "--offline", "--incomplete-policy", "fail"
        )
        self.assertEqual((code, fake.calls), (0, []))
        self.assertEqual(payload["image_signatures"][0]["status"], "not_checked")

    def test_a_failed_check_is_an_incomplete_scan(self):
        """Exit 3 also when --fail-on found nothing, or a trust policy that could
        not be applied would let the build pass."""
        fake = FakeCosign((DENIED, DENIED), (DENIED, DENIED))
        for arguments in ((), ("--fail-on", "high")):
            code, payload, _ = self.run_cli(*arguments, config=self.POLICY, fake=fake)
            self.assertEqual(code, 3)
            gaps = payload["scan_info"]["completeness"]["gaps"]
            self.assertIn("IMAGE_SIGNATURE_NOT_CHECKED", [gap["code"] for gap in gaps])

    def test_missing_cosign_only_fails_the_scan_when_asked_to(self):
        code, payload, _ = self.run_cli("--verify-images", cosign=None)
        self.assertEqual(code, 0)
        self.assertTrue(payload["scan_info"]["completeness"]["has_detection_gap"])
        code, _, _ = self.run_cli(
            "--verify-images", "--incomplete-policy", "fail", cosign=None
        )
        self.assertEqual(code, 3)

    def test_a_policy_that_a_compose_scan_cannot_apply_is_a_gap(self):
        import contextlib
        import io

        from docksec import cli

        with tempfile.TemporaryDirectory() as folder:
            compose = os.path.join(folder, "docker-compose.yml")
            with open(compose, "w", encoding="utf-8") as handle:
                handle.write("services:\n  web:\n    image: ghcr.io/acme/app:1\n")
            config_file = os.path.join(folder, "docksec.yml")
            with open(config_file, "w", encoding="utf-8") as handle:
                handle.write(self.POLICY)
            scan = {
                "scan_mode": "compose",
                "json_data": [],
                "failed_services": [],
                "image_scan": {"success": True, "skipped": False},
                "dockerfile_scan": {"success": True, "skipped": True, "output": ""},
            }
            for extra, expected in (((), 0), (("--incomplete-policy", "fail"), 3)):
                argv = [
                    "docksec",
                    "--compose",
                    compose,
                    "--scan-only",
                    "--json",
                    "--no-epss",
                    "--config",
                    config_file,
                    "--output-dir",
                    folder,
                    *extra,
                ]
                stdout, code = io.StringIO(), 0
                with (
                    patch("sys.argv", argv),
                    patch.dict(os.environ),
                    patch(
                        "docksec.docker_scanner.DockerSecurityScanner._check_tools",
                        return_value=[],
                    ),
                    patch(
                        "docksec.compose_scanner.ComposeOrchestrator.run_full_scan",
                        return_value=json.loads(json.dumps(scan)),
                    ),
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    try:
                        cli.main()
                    except SystemExit as exc:
                        code = exc.code or 0
                self.assertEqual(code, expected)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(
                    payload["image_signatures"][0]["status"], "not_checked"
                )
                gaps = payload["scan_info"]["completeness"]["gaps"]
                self.assertIn(
                    "IMAGE_SIGNATURE_NOT_CHECKED", [gap["code"] for gap in gaps]
                )

    def test_json_report_file_has_the_results(self):
        with tempfile.TemporaryDirectory() as folder:
            self.run_cli("--verify-images", "--format", "json", "--output-dir", folder)
            reports = [
                n for n in os.listdir(folder) if n.endswith(".json") and n[0] != "."
            ]
            with open(os.path.join(folder, reports[0]), encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(report["image_signatures"][0]["status"], "unsigned")


if __name__ == "__main__":
    unittest.main()
