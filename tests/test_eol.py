"""Tests for the end-of-life base image check.

No test here makes a network call. The API responses come from
tests/fixtures/eol, trimmed copies of real endoflife.date responses, and the
date is fixed so the expected severities do not drift as time passes.
"""

import contextlib
import http.client
import json
import os
import tempfile
import time
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import MagicMock, patch

from docksec import completeness, eol

FIXTURES = Path(__file__).parent / "fixtures" / "eol"
TODAY = date(2026, 12, 26)


def _releases(product):
    path = FIXTURES / f"{product}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))["result"]["releases"]


class _DockerfileTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.cache_dir = os.path.join(self._tmp.name, "results")
        fetch = patch("docksec.eol._fetch_releases", side_effect=_releases)
        self.fetch = fetch.start()
        self.addCleanup(fetch.stop)

    def scan(self, content, today=TODAY, **kwargs):
        path = os.path.join(self._tmp.name, "Dockerfile")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return eol.scan(path, cache_dir=self.cache_dir, today=today, **kwargs)


class TestAcceptance(_DockerfileTestCase):
    def test_python_38_is_a_high_finding_with_the_date_and_an_upgrade(self):
        findings, summary = self.scan("FROM python:3.8-slim\nRUN pip install flask\n")

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["VulnerabilityID"], "DOCKSEC-EOL-BASE")
        self.assertEqual(finding["Severity"], "HIGH")
        self.assertEqual(finding["Line"], 1)
        self.assertEqual(finding["Target"], "Dockerfile")
        self.assertIn("2024-10-07", finding["Description"])
        self.assertIn("3.11 or newer", finding["Remediation"])
        self.assertIn("2024-10-07", finding["Remediation"])
        self.assertEqual(finding["PrimaryURL"], "https://endoflife.date/python")
        self.assertEqual(summary["checked"], 1)

    def test_python_313_has_no_finding(self):
        findings, summary = self.scan("FROM python:3.13-slim\n")

        self.assertEqual(findings, [])
        self.assertEqual(summary["checked"], 1)
        self.assertEqual(summary["skipped"], {})

    def test_ubuntu_and_alpine_as_the_primary_image(self):
        cases = {
            "FROM ubuntu:20.04\n": ("HIGH", "ubuntu 20.04"),
            "FROM ubuntu:22.04\n": None,
            "FROM ubuntu:24.04\n": None,
            "FROM alpine:3.20\n": ("HIGH", "alpine-linux 3.20"),
            "FROM alpine:3.23\n": None,
        }
        for content, expected in cases.items():
            with self.subTest(content=content):
                findings, summary = self.scan(content)

                self.assertEqual(summary["checked"], 1)
                self.assertEqual(summary["skipped"], {})
                if expected is None:
                    self.assertEqual(findings, [])
                else:
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["Severity"], expected[0])
                    self.assertIn(expected[1], findings[0]["Title"])

    def test_a_release_name_gives_the_same_finding_as_its_number(self):
        cases = {
            "ubuntu:trusty": ("ubuntu:14.04", "ubuntu 14.04"),
            "debian:wheezy": ("debian:7", "debian 7"),
            "centos:centos7": ("centos:7", "centos 7"),
        }
        for by_name, (by_number, release) in cases.items():
            for reference in (by_name, by_number):
                with self.subTest(reference=reference):
                    findings, summary = self.scan(f"FROM {reference}\n")

                    self.assertEqual([f["Severity"] for f in findings], ["HIGH"])
                    self.assertIn(release, findings[0]["Title"])
                    self.assertEqual(summary["skipped"], {})

    def test_a_major_only_tag_is_checked_against_its_newest_cycle(self):
        findings, summary = self.scan("FROM python:3-slim\n")

        self.assertEqual(findings, [])
        self.assertEqual(summary["checked"], 1)
        self.assertEqual(summary["skipped"], {})

    def test_unmappable_references_are_skipped_and_counted(self):
        findings, summary = self.scan(
            "FROM python@sha256:0123abcd AS a\n"
            "FROM ghcr.io/acme/base:1.0 AS b\n"
            "FROM bitnami/python:3.8 AS c\n"
            "FROM python:latest AS d\n"
            "FROM python:3.13-slim\n"
        )

        self.assertEqual(findings, [])
        self.assertEqual(
            summary["skipped"],
            {
                eol.SKIP_DIGEST_ONLY: 1,
                eol.SKIP_REGISTRY: 2,
                eol.SKIP_NO_VERSION: 1,
            },
        )

    def test_the_finding_keeps_the_output_contract(self):
        from tests.test_output_contract import REQUIRED_FINDING_KEYS

        findings, _ = self.scan("FROM python:3.8\n")

        self.assertTrue(REQUIRED_FINDING_KEYS.issubset(findings[0]))
        self.assertEqual(findings[0]["PkgName"], "dockerfile")
        self.assertIsNone(findings[0]["FixedVersion"])


    def test_an_official_image_from_ecr_public_gives_the_same_finding(self):
        hub, _ = self.scan("FROM python:3.8-slim-buster\n")
        mirror = "public.ecr.aws/docker/library/python:3.8-slim-buster"
        found, summary = self.scan(f"FROM {mirror}\n")

        self.assertEqual(summary["skipped"], {})
        self.assertEqual([f["Severity"] for f in found], [f["Severity"] for f in hub])
        self.assertIn(mirror, found[0]["Title"])
        self.assertEqual(
            eol.releases_for(mirror), eol.releases_for("python:3.8-slim-buster")
        )


class TestSeverity(_DockerfileTestCase):
    def test_within_the_warning_window_is_medium(self):
        findings, _ = self.scan("FROM python:3.11-slim\n", today=date(2027, 9, 1))

        self.assertEqual(findings[0]["Severity"], "MEDIUM")
        self.assertIn("in 60 day(s)", findings[0]["Description"])
        self.assertIn("3.12 or newer", findings[0]["Remediation"])

    def test_outside_the_warning_window_has_no_finding(self):
        findings, _ = self.scan("FROM python:3.11-slim\n", today=date(2027, 7, 1))

        self.assertEqual(findings, [])

    def test_a_build_stage_is_one_level_lower(self):
        findings, _ = self.scan(
            "FROM node:18 AS assets\nRUN npm ci\n"
            "FROM python:3.13-slim\nCOPY --from=assets /app/dist /srv\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["Severity"], "MEDIUM")
        self.assertIn("build stage", findings[0]["Description"])
        self.assertIn("22 or newer", findings[0]["Remediation"])

    def test_a_final_stage_built_on_an_earlier_stage_ships_its_image(self):
        findings, _ = self.scan(
            "FROM python:3.8-slim AS base\n"
            "FROM node:24 AS assets\n"
            "FROM base AS final\n"
        )

        self.assertEqual([f["Severity"] for f in findings], ["HIGH"])

    def test_an_unresolved_final_stage_does_not_downgrade_other_images(self):
        # The shipped image is unknown, so no image can be called a build stage.
        cases = (
            "FROM python:3.8-slim AS build\nFROM ${BASE} AS runtime\nFROM runtime\n",
            "FROM python:3.8-slim AS build\nFROM ${BASE}\n",
        )
        for content in cases:
            with self.subTest(content=content):
                findings, _ = self.scan(content)

                self.assertEqual([f["Severity"] for f in findings], ["HIGH"])
                self.assertNotIn("build stage", findings[0]["Description"])

    def test_a_scratch_final_stage_still_downgrades_build_stages(self):
        findings, _ = self.scan(
            "FROM python:3.8-slim AS build\nFROM scratch AS runtime\nFROM runtime\n"
        )

        self.assertEqual([f["Severity"] for f in findings], ["MEDIUM"])

    def test_a_heredoc_line_starting_with_from_is_not_a_stage(self):
        # Read as a stage, it would make the shipped image look like a build
        # stage, and its HIGH finding would pass --fail-on high as MEDIUM.
        cases = {
            "python": "RUN python3 <<EOF\nfrom os import path\nEOF\n",
            "sql": "RUN psql <<-'SQL'\n\tSELECT id\n\tFROM users;\n\tSQL\n",
            "copy": "COPY <<EOF /app/main.py\nfrom flask import Flask\nEOF\n",
            "escaped": "RUN cat <<\\EOF\nFROM scratch\nEOF\n",
            "redirect": "RUN cat <<EOF>/tmp/a\nFROM scratch\nEOF\n",
            "arith": "RUN echo $(( 1<<8 ))\n",
            "comment": "RUN echo ok # <<EOF\n",
        }
        for name, heredoc in cases.items():
            with self.subTest(heredoc=name):
                findings, summary = self.scan(f"FROM python:3.8-slim\n{heredoc}USER 1000\n")

                self.assertEqual([f["Severity"] for f in findings], ["HIGH"])
                self.assertNotIn("build stage", findings[0]["Description"])
                self.assertEqual(summary["skipped"], {})

    def test_an_arg_default_built_from_another_arg_is_checked(self):
        findings, summary = self.scan(
            "ARG PY=3.8\nARG TAG=${PY}-slim\nFROM python:${TAG}\n"
        )

        self.assertEqual([f["Severity"] for f in findings], ["HIGH"])
        self.assertIn("python:3.8-slim", findings[0]["Title"])
        self.assertEqual(summary["skipped"], {})

    def test_the_nearest_supported_release_skips_releases_that_are_also_eol(self):
        findings, _ = self.scan("FROM node:18-alpine\n")

        self.assertIn("22 or newer", findings[0]["Remediation"])


class TestCycleData(unittest.TestCase):
    def test_eol_without_a_date_is_high(self):
        cycles = [{"name": "1", "isEol": True, "eolFrom": None}, {"name": "2"}]
        image = eol.BaseImage("redis:1", 3, True)

        finding, matched = eol.evaluate(
            image, eol.Release("redis", version="1"), cycles, "Dockerfile", TODAY
        )

        self.assertTrue(matched)
        self.assertEqual(finding["Severity"], "HIGH")
        self.assertIn("is end of life", finding["Description"])
        self.assertIn("2 or newer", finding["Remediation"])

    def test_a_major_only_tag_floats_to_the_newest_cycle_under_it(self):
        cycles = [
            {"name": "2.6", "isEol": True, "eolFrom": "2013-10-29"},
            {"name": "2.7", "isEol": True, "eolFrom": "2020-01-01"},
            {"name": "3.13", "isEol": False, "eolFrom": "2029-10-31"},
        ]
        image = eol.BaseImage("python:2", 1, True)

        finding, matched = eol.evaluate(
            image, eol.Release("python", version="2"), cycles, "Dockerfile", TODAY
        )

        self.assertTrue(matched)
        self.assertIn("python 2.7", finding["Title"])

    def test_no_date_and_not_eol_is_supported(self):
        cycles = [{"name": "8.12", "isEol": False, "eolFrom": None}]
        image = eol.BaseImage("redis:8.12", 1, True)

        finding, matched = eol.evaluate(
            image, eol.Release("redis", version="8.12"), cycles, "Dockerfile", TODAY
        )

        self.assertTrue(matched)
        self.assertIsNone(finding)


class TestTagMapping(unittest.TestCase):
    def test_versions_and_codenames(self):
        cases = {
            "python:3.9-slim": [eol.Release("python", version="3.9")],
            "node:18-alpine3.20": [
                eol.Release("nodejs", version="18"),
                eol.Release("alpine-linux", version="3.20"),
            ],
            "debian:buster": [eol.Release("debian", codename="buster")],
            "debian:12.5-slim": [eol.Release("debian", version="12.5")],
            "python:3.11-slim-bookworm": [
                eol.Release("python", version="3.11"),
                eol.Release("debian", codename="bookworm"),
            ],
            "ubuntu:mantic-20240530": [eol.Release("ubuntu", codename="mantic")],
            "centos:centos7.9.2009": [eol.Release("centos", version="7.9.2009")],
            "docker.io/library/redis:7.2.4": [eol.Release("redis", version="7.2.4")],
            "eclipse-temurin:17-jre-jammy": [
                eol.Release("eclipse-temurin", version="17"),
                eol.Release("ubuntu", codename="jammy"),
            ],
            "eclipse-temurin:21-jre-alpine-3.20": [
                eol.Release("eclipse-temurin", version="21"),
                eol.Release("alpine-linux", version="3.20"),
            ],
            "python:buster": [eol.Release("debian", codename="buster")],
            "redis:alpine3.18": [eol.Release("alpine-linux", version="3.18")],
            "nginx:alpine3.17-slim": [eol.Release("alpine-linux", version="3.17")],
            "eclipse-temurin:21-jre-alpine": [
                eol.Release("eclipse-temurin", version="21"),
            ],
        }
        for reference, expected in cases.items():
            with self.subTest(reference=reference):
                self.assertEqual(eol.releases_for(reference), (expected, None))

    def test_references_that_cannot_be_mapped(self):
        cases = {
            "python@sha256:0123abcd": eol.SKIP_DIGEST_ONLY,
            "ghcr.io/acme/base:1.0": eol.SKIP_REGISTRY,
            "localhost:5000/python:3.8": eol.SKIP_REGISTRY,
            "bitnami/python:3.8": eol.SKIP_REGISTRY,
            "public.ecr.aws/docker/python:3.8": eol.SKIP_REGISTRY,
            "public.ecr.aws/acme/library/python:3.8": eol.SKIP_REGISTRY,
            "public.ecr.aws/lambda/python:3.8": eol.SKIP_REGISTRY,
            "public.ecr.aws/docker/library/python@sha256:0123abcd": eol.SKIP_DIGEST_ONLY,
            "acme-internal:1.0": eol.SKIP_UNKNOWN_IMAGE,
            "python": eol.SKIP_NO_VERSION,
            "node:lts-alpine": eol.SKIP_NO_VERSION,
            "centos:latest": eol.SKIP_NO_VERSION,
        }
        for reference, reason in cases.items():
            with self.subTest(reference=reference):
                self.assertEqual(eol.releases_for(reference), ([], reason))

    def test_a_patch_version_matches_its_cycle(self):
        cycles = _releases("python")
        image = eol.BaseImage("python:3.9.18", 1, True)

        finding, matched = eol.evaluate(
            image, eol.Release("python", version="3.9.18"), cycles, "Dockerfile", TODAY
        )

        self.assertTrue(matched)
        self.assertIn("python 3.9", finding["Title"])


class TestDockerfileParsing(unittest.TestCase):
    def test_arg_defaults_platform_flags_and_continuations(self):
        images, unresolved = eol.parse_base_images(
            "# syntax=docker/dockerfile:1\n"
            "ARG PY_VERSION=3.8\n"
            "ARG VARIANT\n"
            "FROM --platform=$BUILDPLATFORM \\\n"
            "    python:${PY_VERSION}-slim AS build\n"
            "FROM ${BASE:-debian:bookworm}\n"
            "FROM python:${VARIANT}\n"
        )

        # The last stage's image is an unset ARG, so the shipped image is
        # unknown and neither resolved image is downgraded as a build stage.
        self.assertEqual(
            [(image.reference, image.line, image.final) for image in images],
            [("python:3.8-slim", 4, True), ("debian:bookworm", 6, True)],
        )
        self.assertEqual(unresolved, 1)

    def test_stage_references_and_scratch_pull_no_image(self):
        images, unresolved = eol.parse_base_images(
            "FROM golang:1.22 AS build\nFROM build AS test\nFROM scratch\n"
        )

        self.assertEqual([image.reference for image in images], ["golang:1.22"])
        self.assertFalse(images[0].final)
        self.assertEqual(unresolved, 0)

    def test_args_after_the_first_from_do_not_apply_to_from(self):
        images, unresolved = eol.parse_base_images(
            "FROM python:3.13\nARG TAG=3.8\nFROM python:$TAG\n"
        )

        self.assertEqual([image.reference for image in images], ["python:3.13"])
        self.assertEqual(unresolved, 1)

    def test_an_instruction_after_a_heredoc_keeps_its_line(self):
        images, _ = eol.parse_base_images(
            "FROM python:3.8 AS build\nRUN <<EOF\nfrom x\nEOF\nFROM debian:bookworm\n"
        )

        self.assertEqual(
            [(image.reference, image.line, image.final) for image in images],
            [("python:3.8", 1, False), ("debian:bookworm", 5, True)],
        )

    def test_an_arg_default_that_uses_an_unset_arg_is_unresolved(self):
        images, unresolved = eol.parse_base_images(
            "ARG PY\nARG TAG=${PY}-slim\nFROM python:${TAG}\n"
        )

        self.assertEqual(images, [])
        self.assertEqual(unresolved, 1)

    def test_bare_arg_redeclaration_preserves_previous_default(self):
        images, unresolved = eol.parse_base_images(
            "ARG PY_VER=3.9\nARG PY_VER\nFROM python:${PY_VER}\n"
        )

        self.assertEqual(
            [(image.reference, image.line, image.final) for image in images],
            [("python:3.9", 3, True)],
        )
        self.assertEqual(unresolved, 0)


class TestOfflineAndFailures(_DockerfileTestCase):
    def test_disabled_makes_no_request_and_no_finding(self):
        findings, summary = self.scan("FROM python:3.8\n", enabled=False)

        self.assertEqual(findings, [])
        self.assertFalse(summary["enabled"])
        self.fetch.assert_not_called()

    def test_a_failed_lookup_produces_no_finding_and_is_reported(self):
        self.fetch.side_effect = lambda product: None

        findings, summary = self.scan("FROM python:3.8\n")

        self.assertEqual(findings, [])
        self.assertEqual(summary["failed_products"], ["python"])

    def test_only_product_names_are_requested(self):
        self.scan("FROM python:3.8-slim\nFROM node:18-alpine3.20\n")

        requested = sorted(call.args[0] for call in self.fetch.call_args_list)
        self.assertEqual(requested, ["alpine-linux", "nodejs", "python"])

    def test_responses_are_cached(self):
        self.scan("FROM python:3.8\n")
        self.scan("FROM python:3.9\n")

        self.assertEqual(self.fetch.call_count, 1)

    def test_an_expired_cache_is_refetched(self):
        self.scan("FROM python:3.8\n")
        with patch(
            "docksec.eol.time.time",
            return_value=time.time() + eol.CACHE_TTL_SECONDS + 1,
        ):
            self.scan("FROM python:3.8\n")

        self.assertEqual(self.fetch.call_count, 2)

    def test_an_unknown_cycle_is_skipped(self):
        findings, summary = self.scan("FROM python:4.0\n")

        self.assertEqual(findings, [])
        self.assertEqual(summary["skipped"], {eol.SKIP_UNKNOWN_CYCLE: 1})


class TestMalformedData(_DockerfileTestCase):
    def test_a_malformed_release_is_a_failed_lookup_not_a_crash(self):
        def broken(product):
            if product == "python":
                return [{"name": None, "isEol": "yes", "eolFrom": {"not": "a date"}}]
            return _releases(product)

        self.fetch.side_effect = broken
        with patch("docksec.eol.evaluate", side_effect=TypeError("bad cycle")):
            findings, summary = self.scan("FROM python:3.8-slim\n")

        self.assertEqual(findings, [])
        self.assertEqual(summary["failed_products"], ["python"])
        self.assertEqual(summary["checked"], 0)

    def test_malformed_cycle_fields_do_not_raise(self):
        self.fetch.side_effect = lambda product: [
            {"name": None, "codename": 7, "isEol": True, "eolFrom": 20240101},
            {"name": 3.8, "isEol": False, "eolFrom": ["2030-01-01"]},
        ]

        findings, summary = self.scan("FROM python:3.8-slim\nFROM debian:buster\n")

        self.assertIsInstance(findings, list)
        self.assertEqual(summary["failed_products"], [])


class TestFetch(unittest.TestCase):
    def test_network_errors_and_bad_json_return_none(self):
        import urllib.error

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            self.assertIsNone(eol._fetch_releases("python"))

        for answer in (b"not json", b"[1]", b'{"result": [1]}', http.client.IncompleteRead(b"{", 100)):
            response = MagicMock()
            response.__enter__.return_value.read.side_effect = [answer]
            with self.subTest(answer=answer), \
                 patch("urllib.request.urlopen", return_value=response):
                self.assertIsNone(eol._fetch_releases("python"))

    def test_an_empty_release_list_is_a_failed_lookup_and_is_not_cached(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"result": {"name": "python", "releases": []}}
        ).encode()
        with tempfile.TemporaryDirectory() as cache_dir:
            with patch("urllib.request.urlopen", return_value=response):
                self.assertIsNone(eol._fetch_releases("python"))
                self.assertEqual(eol.fetch_products(["python"], cache_dir=cache_dir), {})

            self.assertFalse(os.path.exists(eol._cache_path(cache_dir)))

    def test_an_empty_release_list_in_an_old_cache_is_ignored(self):
        with tempfile.TemporaryDirectory() as cache_dir:
            with open(eol._cache_path(cache_dir), "w", encoding="utf-8") as handle:
                json.dump({"python": {"releases": [], "fetched_at": time.time()}}, handle)

            self.assertEqual(eol._load_cache(cache_dir), {})

    def test_a_damaged_cache_is_ignored(self):
        entry = {"releases": [{"name": "3.12"}], "fetched_at": "x"}
        for content in (b"\xff\xfe", json.dumps({"python": entry}).encode()):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as cache_dir:
                with open(eol._cache_path(cache_dir), "wb") as handle:
                    handle.write(content)
                self.assertEqual(eol._load_cache(cache_dir), {})

    def test_releases_are_read_from_the_v1_response(self):
        payload = (FIXTURES / "python.json").read_bytes()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = payload
        with patch("urllib.request.urlopen", return_value=response) as urlopen:
            releases = eol._fetch_releases("python")

        self.assertEqual(releases[0]["name"], "3.15")
        self.assertEqual(
            urlopen.call_args.args[0].full_url,
            "https://endoflife.date/api/v1/products/python/",
        )


class TestCliWiring(_DockerfileTestCase):
    """The check runs in the default Dockerfile scan, before waivers apply."""

    def _main(self, extra_argv=(), dockerfile="FROM python:3.8-slim\n"):
        from docksec.cli import main

        path = os.path.join(self._tmp.name, "Dockerfile")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(dockerfile)
        argv = ["docksec", path, "--scan-only", "--json", *extra_argv]
        with (
            patch("sys.argv", argv),
            patch("docksec.docker_scanner.DockerSecurityScanner") as cls,
            patch("docksec.eol.date") as fake_date,
            patch("docksec.ignore.find_default_ignore_file", return_value=None),
        ):
            fake_date.today.return_value = TODAY
            fake_date.fromisoformat = date.fromisoformat
            scanner = MagicMock()
            cls.return_value = scanner
            scanner.run_full_scan.return_value = {
                "json_data": [],
                "dockerfile_scan": {"skipped": False, "success": True, "output": ""},
                "image_scan": {"skipped": True},
                "scan_mode": "dockerfile_only",
            }
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            scanner.RESULTS_DIR = self.cache_dir
            # main() may finish with sys.exit; only the results passed on matter here.
            with patch("builtins.print"), contextlib.suppress(SystemExit):
                main()
        return scanner.generate_all_reports.call_args.args[0]

    def test_an_unexpected_eol_failure_does_not_abort_the_scan(self):
        with patch("docksec.eol.scan", side_effect=RuntimeError("boom")):
            results = self._main()

        self.assertEqual(results["json_data"], [])
        self.assertEqual(
            results["eol_check"]["failed_products"], ["the base images"]
        )

    def test_an_unclosed_heredoc_is_reported_as_not_checked(self):
        results = self._main(dockerfile="FROM python:3.8-slim\nRUN <<EOF\necho hi\n")

        self.assertEqual(results["json_data"], [])
        self.assertEqual(
            results["eol_check"]["failed_products"], ["the base images"]
        )

    def test_findings_reach_the_results(self):
        results = self._main()

        ids = [finding["VulnerabilityID"] for finding in results["json_data"]]
        self.assertEqual(ids, ["DOCKSEC-EOL-BASE"])
        self.assertEqual(results["eol_check"]["checked"], 1)

    def test_offline_and_no_eol_skip_the_lookup(self):
        for flag in ("--offline", "--no-eol"):
            with self.subTest(flag=flag):
                self.fetch.reset_mock()

                results = self._main([flag])

                self.fetch.assert_not_called()
                self.assertEqual(results["json_data"], [])

    def test_a_disabled_rule_drops_the_finding(self):
        config = os.path.join(self._tmp.name, ".docksec.yml")
        with open(config, "w", encoding="utf-8") as handle:
            handle.write("rules:\n  disabled:\n    - DOCKSEC-EOL-BASE\n")

        results = self._main(["--config", config])

        self.assertEqual(results["json_data"], [])


class TestComposeServices(_DockerfileTestCase):
    """The Dockerfile of a compose service is checked like a single one."""

    def _stack(self, dockerfiles, target=None):
        """One service per Dockerfile, named by its folder."""
        lines = ["services:"]
        for name, content in dockerfiles.items():
            folder = Path(self._tmp.name) / name
            folder.mkdir()
            (folder / "Dockerfile").write_text(content, encoding="utf-8")
            lines += [f"  {name}:", "    build:", f"      context: ./{name}"]
            lines += [f"      target: {target}"] if target else []
        lines += ["  db:", "    image: postgres:16", ""]
        path = Path(self._tmp.name) / "compose.yml"
        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)

    def _main(self, compose, *extra_argv):
        from docksec.cli import main

        scan = {
            "json_data": [],
            "dockerfile_scan": {"skipped": False, "success": True, "output": ""},
            "image_scan": {"skipped": True, "success": True, "output": ""},
        }
        argv = ["docksec", "-c", compose, "--scan-only", "--json", "--no-config"]
        with (
            patch("sys.argv", [*argv, *extra_argv]),
            patch("docksec.compose_scanner.DockerSecurityScanner") as service_scanner,
            patch("docksec.docker_scanner.DockerSecurityScanner") as cls,
            patch("docksec.eol.date") as fake_date,
            patch("docksec.ignore.find_default_ignore_file", return_value=None),
        ):
            fake_date.today.return_value = TODAY
            fake_date.fromisoformat = date.fromisoformat
            service_scanner.return_value.run_full_scan.side_effect = (
                lambda *_, **__: {**scan, "json_data": []}
            )
            service_scanner.return_value.run_image_only_scan.side_effect = (
                lambda *_, **__: {**scan, "json_data": []}
            )
            scanner = cls.return_value
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            scanner.RESULTS_DIR = self.cache_dir
            code = 0
            with patch("builtins.print"):
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code or 0
        results = scanner.generate_all_reports.call_args.args[0]
        found = [f for f in results["json_data"] if f["VulnerabilityID"] == eol.RULE_ID]
        return found, results, code

    def test_an_end_of_life_base_image_is_reported_and_gated(self):
        compose = self._stack({"web": "FROM python:3.8-slim\nUSER app\n"})

        (finding,), results, code = self._main(compose, "--fail-on", "high")

        self.assertEqual(finding["Severity"], "HIGH")
        self.assertEqual(finding["Line"], 1)
        service, _, path = finding["Target"].partition(" ")
        self.assertEqual(service, "web")
        self.assertTrue(path.endswith(os.path.join("web", "Dockerfile)")))
        self.assertEqual(results["eol_check"]["checked"], 1)
        self.assertEqual(code, 1)

    def test_offline_and_no_eol_skip_the_lookup(self):
        compose = self._stack({"web": "FROM python:3.8-slim\n"})
        for flag in ("--offline", "--no-eol"):
            with self.subTest(flag=flag):
                self.fetch.reset_mock()

                found, results, _ = self._main(compose, flag)

                self.fetch.assert_not_called()
                self.assertEqual(found, [])
                self.assertFalse(results["eol_check"]["enabled"])

    def test_the_build_target_decides_which_stage_ships(self):
        content = (
            "FROM python:3.8-slim AS dev\nUSER app\n"
            "FROM python:3.13-slim AS prod\nUSER app\n"
        )
        for target, severity in (("dev", "HIGH"), ("0", "HIGH"), ("prod", "MEDIUM"),
                                 (None, "MEDIUM"), ("missing", "MEDIUM")):
            with self.subTest(target=target):
                (finding,), _ = self.scan(content, build_target=target)
                self.assertEqual(finding["Severity"], severity)
        (finding,), _, _ = self._main(self._stack({"web": content}, target="dev"))
        self.assertEqual(finding["Severity"], "HIGH")

    def test_one_unreadable_dockerfile_does_not_hide_the_others(self):
        compose = self._stack({
            "broken": "FROM python:3.8-slim\nRUN <<EOF\necho hi\n",
            "web": "FROM python:3.8-slim\n",
        })

        (finding,), results, _ = self._main(compose)

        self.assertTrue(finding["Target"].startswith("web ("))
        self.assertEqual(
            results["eol_check"]["failed_products"], ["the base images of broken"]
        )

    def test_a_product_is_looked_up_once_also_when_it_fails(self):
        compose = self._stack({
            "a": "FROM python:3.8-slim\n", "b": "FROM python:3.13-slim\n",
        })
        self.fetch.side_effect = lambda product: None

        found, results, _ = self._main(compose)

        self.assertEqual(found, [])
        self.assertEqual(self.fetch.call_count, 1)
        self.assertEqual(results["eol_check"]["failed_products"], ["python"])


class TestCompleteness(unittest.TestCase):
    def _results(self, eol_check=None):
        results = {
            "image_scan": {"skipped": True},
            "json_data": [],
            "tool_versions": {},
        }
        if eol_check is not None:
            results["eol_check"] = eol_check
        return results

    def test_a_failed_lookup_is_a_detection_gap(self):
        summary = {
            "enabled": True,
            "checked": 0,
            "skipped": {},
            "failed_products": ["nodejs"],
        }

        record = completeness.build(self._results(summary), eol_summary=summary)

        self.assertEqual([gap["code"] for gap in record.gaps], ["EOL_LOOKUP_FAILED"])
        self.assertIn("nodejs", record.gaps[0]["message"])
        self.assertTrue(record.has_detection_gap)

    def test_skipped_images_are_a_coverage_note_not_a_gap(self):
        """A private base image is a limit of the check, and must not fail
        --incomplete-policy fail on every scan."""
        summary = {
            "enabled": True,
            "checked": 1,
            "skipped": {eol.SKIP_REGISTRY: 2, eol.SKIP_DIGEST_ONLY: 1},
            "failed_products": [],
        }

        record = completeness.build(self._results(summary), eol_summary=summary)
        notes = completeness.coverage_notes(self._results(summary), ai_ran=True)

        self.assertTrue(record.is_complete)
        self.assertIn(
            "3 base image reference(s) could not be checked for end of life: "
            "1 pinned by digest only, 2 not an official Docker Hub image.",
            notes,
        )

    def test_a_disabled_check_is_a_coverage_note_and_adds_no_gap(self):
        summary = {"enabled": False, "checked": 0, "skipped": {}, "failed_products": []}

        record = completeness.build(self._results(summary), eol_summary=summary)
        notes = completeness.coverage_notes(self._results(summary), ai_ran=True)

        self.assertTrue(record.is_complete)
        self.assertTrue(any("--no-eol" in note for note in notes))

    def test_no_note_without_a_dockerfile_check(self):
        notes = completeness.coverage_notes(self._results(), ai_ran=True)

        self.assertFalse(
            any("end-of-life" in note or "end of life" in note for note in notes)
        )


if __name__ == "__main__":
    unittest.main()


class TestScoreVersion(_DockerfileTestCase):
    """EOL findings are scored, which moves scores for unchanged scanner inputs."""

    def test_eol_findings_move_the_score_and_the_model_version(self):
        from docksec.score_calculator import SCORE_VERSION, SecurityScoreCalculator
        from tests.test_score_calculator import _results

        findings, _ = self.scan("FROM python:3.8-slim\n")
        dockerfile = os.path.join(self._tmp.name, "Dockerfile")
        calculator = SecurityScoreCalculator()

        def score(vulnerabilities):
            return calculator.calculate_score(
                _results(
                    vulnerabilities=vulnerabilities,
                    dockerfile_path=dockerfile,
                    dockerfile_skipped=False,
                )
            )

        self.assertLess(score(findings), score([]))
        self.assertGreaterEqual(SCORE_VERSION, 5)
