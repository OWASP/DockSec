"""Tests for the CISA KEV priority signal.

KEV is confirmed exploitation in the wild, so it outranks an EPSS
prediction. No test here makes a network call.
"""

import http.client
import json
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from docksec import kev

CATALOG = {
    "CVE-2021-44228": {
        "date_added": "2021-12-10",
        "due_date": "2021-12-24",
        "ransomware": True,
    }
}


class TestAnnotation(unittest.TestCase):
    def _findings(self):
        return [
            {
                "VulnerabilityID": "CVE-2021-44228",
                "Severity": "LOW",
                "Priority": "low_priority",
            },
            {"VulnerabilityID": "CVE-2020-0001", "Severity": "CRITICAL"},
            {"VulnerabilityID": "DS002", "Severity": "HIGH"},
        ]

    def test_kev_listed_cve_is_always_fix_now(self):
        findings = self._findings()
        with patch("docksec.kev.load_catalog", return_value=(CATALOG, True)):
            annotated, available = kev.annotate(findings, cache_dir=None)

        self.assertTrue(available)
        self.assertEqual(annotated, 1)
        self.assertEqual(findings[0]["Priority"], "fix_now")
        self.assertTrue(findings[0]["KEV"])
        self.assertEqual(findings[0]["KEVDateAdded"], "2021-12-10")
        self.assertEqual(findings[0]["KEVDueDate"], "2021-12-24")
        self.assertTrue(findings[0]["KEVRansomware"])
        self.assertFalse(findings[1]["KEV"])
        self.assertNotIn("KEV", findings[2])

    def test_unavailable_catalog_leaves_findings_untouched(self):
        findings = self._findings()
        with patch("docksec.kev.load_catalog", return_value=({}, False)):
            annotated, available = kev.annotate(findings, cache_dir=None)

        self.assertFalse(available)
        self.assertEqual(annotated, 0)
        for finding in findings:
            self.assertNotIn("KEV", finding)
        self.assertEqual(findings[0]["Priority"], "low_priority")

    def test_disabled_annotation_is_a_no_op(self):
        findings = self._findings()
        with patch("docksec.kev.load_catalog") as mock_load:
            self.assertEqual(kev.annotate(findings, enabled=False), (0, True))
        mock_load.assert_not_called()

    def test_no_cve_findings_skip_the_feed(self):
        findings = [{"VulnerabilityID": "DS002", "Severity": "HIGH"}]
        with patch("docksec.kev.load_catalog") as mock_load:
            self.assertEqual(kev.annotate(findings), (0, True))
        mock_load.assert_not_called()


class TestFetchAndCache(unittest.TestCase):
    def test_second_run_within_ttl_makes_no_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "docksec.kev._fetch_feed", return_value=CATALOG
            ) as mock_fetch:
                catalog, available = kev.load_catalog(cache_dir=tmp)
                self.assertTrue(available)
                self.assertEqual(catalog, CATALOG)
                kev.load_catalog(cache_dir=tmp)
                self.assertEqual(mock_fetch.call_count, 1)

    def test_expired_cache_is_refetched(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = {
                "fetched_at": time.time() - (kev.CACHE_TTL_SECONDS + 60),
                "catalog": {},
            }
            with open(kev._cache_path(tmp), "w") as handle:
                json.dump(stale, handle)
            with patch(
                "docksec.kev._fetch_feed", return_value=CATALOG
            ) as mock_fetch:
                catalog, available = kev.load_catalog(cache_dir=tmp)
            mock_fetch.assert_called_once()
            self.assertTrue(available)
            self.assertEqual(catalog, CATALOG)

    def test_network_failure_is_unavailable_not_an_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("docksec.kev._fetch_feed", return_value=None):
                catalog, available = kev.load_catalog(cache_dir=tmp)
        self.assertEqual(catalog, {})
        self.assertFalse(available)

    def test_offline_uses_cached_feed_without_a_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            cached = {
                "fetched_at": time.time() - (kev.CACHE_TTL_SECONDS + 60),
                "catalog": CATALOG,
            }
            with open(kev._cache_path(tmp), "w") as handle:
                json.dump(cached, handle)
            with patch("docksec.kev._fetch_feed") as mock_fetch:
                catalog, available = kev.load_catalog(
                    cache_dir=tmp, offline=True
                )
            mock_fetch.assert_not_called()
            self.assertTrue(available)
            self.assertEqual(catalog, CATALOG)

    def test_empty_fetch_keeps_stale_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = {
                "fetched_at": time.time() - (kev.CACHE_TTL_SECONDS + 60),
                "catalog": CATALOG,
            }
            with open(kev._cache_path(tmp), "w") as handle:
                json.dump(stale, handle)
            with patch("docksec.kev._fetch_feed", return_value={}):
                catalog, available = kev.load_catalog(cache_dir=tmp)
            self.assertTrue(available)
            self.assertEqual(catalog, CATALOG)
            with open(kev._cache_path(tmp)) as handle:
                self.assertEqual(json.load(handle)["catalog"], CATALOG)

    def test_non_dict_cache_entries_are_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            cached = {
                "fetched_at": time.time(),
                "catalog": {"CVE-2020-0001": "corrupt", **CATALOG},
            }
            with open(kev._cache_path(tmp), "w") as handle:
                json.dump(cached, handle)
            catalog, available = kev.load_catalog(
                cache_dir=tmp, offline=True
            )
            self.assertTrue(available)
            self.assertEqual(catalog, CATALOG)

    def test_a_cut_off_response_is_unavailable(self):
        response = MagicMock()
        response.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"{", 100)
        with patch("urllib.request.urlopen", return_value=response):
            self.assertEqual(kev.load_catalog(), ({}, False))

    def test_a_cache_that_is_not_text_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(kev._cache_path(tmp), "wb") as handle:
                handle.write(b"\xff\xfe")
            with patch("docksec.kev._fetch_feed", return_value=CATALOG):
                self.assertEqual(kev.load_catalog(cache_dir=tmp), (CATALOG, True))

    def test_offline_without_cache_is_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("docksec.kev._fetch_feed") as mock_fetch:
                catalog, available = kev.load_catalog(
                    cache_dir=tmp, offline=True
                )
            mock_fetch.assert_not_called()
            self.assertEqual(catalog, {})
            self.assertFalse(available)


class TestFeedParsing(unittest.TestCase):
    def test_parse_feed_maps_cve_ids(self):
        payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                },
                {
                    "cveID": "cve-2020-0001",
                    "dateAdded": "2020-01-01",
                    "dueDate": "2020-02-01",
                    "knownRansomwareCampaignUse": "Unknown",
                },
                {"cveID": ""},
            ]
        }
        catalog = kev._parse_feed(payload)
        self.assertTrue(catalog["CVE-2021-44228"]["ransomware"])
        self.assertFalse(catalog["CVE-2020-0001"]["ransomware"])
        self.assertEqual(len(catalog), 2)


class TestCliFlag(unittest.TestCase):
    def test_no_kev_flag_parses(self):
        from docksec.cli import build_parser

        args = build_parser().parse_args(["Dockerfile", "--no-kev"])
        self.assertTrue(args.no_kev)


class TestReportMarkers(unittest.TestCase):
    def _results(self):
        return {
            "json_data": [
                {
                    "VulnerabilityID": "CVE-2021-44228",
                    "Target": "java",
                    "PkgName": "log4j",
                    "InstalledVersion": "2.14.1",
                    "FixedVersion": "2.17.1",
                    "Severity": "CRITICAL",
                    "Title": "Log4Shell",
                    "Description": "d",
                    "Status": "fixed",
                    "CVSS": 10.0,
                    "PrimaryURL": "https://example.test",
                    "Priority": "fix_now",
                    "KEV": True,
                    "KEVDateAdded": "2021-12-10",
                    "KEVDueDate": "2021-12-24",
                    "KEVRansomware": True,
                }
            ],
            "timestamp": "2026-01-01 00:00:00",
            "dockerfile_path": "Dockerfile",
            "scan_mode": "full",
            "dockerfile_scan": {"skipped": True},
        }

    def test_markdown_and_html_show_kev_due_date(self):
        from docksec.report_generator import ReportGenerator

        with tempfile.TemporaryDirectory() as tmp:
            generator = ReportGenerator("test:latest", tmp)
            markdown_path = generator.generate_markdown_report(self._results())
            with open(markdown_path) as handle:
                self.assertIn("KEV (due 2021-12-24)", handle.read())
            html_path = generator.generate_html_report(self._results())
            with open(html_path) as handle:
                self.assertIn("CISA due 2021-12-24", handle.read())


if __name__ == "__main__":
    unittest.main()
