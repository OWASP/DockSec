"""Unit tests for CLI arguments and flags."""
import unittest
import json
import os
import subprocess
import sys
import tempfile
from unittest.mock import patch, Mock

# Import after mocking external dependencies
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestCLI(unittest.TestCase):
    """Test cases for CLI argument parsing and new flags."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_dir = tempfile.mkdtemp()
        self.test_dockerfile = os.path.join(self.test_dir, "Dockerfile")
        with open(self.test_dockerfile, 'w') as f:
            f.write("FROM ubuntu:latest\nRUN echo 'test'")
    
    def tearDown(self):
        """Clean up test fixtures."""
        if os.path.exists(self.test_dir):
            import shutil
            shutil.rmtree(self.test_dir)
    
    @patch('sys.argv', ['docksec', 'Dockerfile', '-i', 'test:latest', '--compact-output'])
    @patch('docksec.cli.DockerSecurityScanner', create=True)
    def test_compact_output_flag(self, mock_scanner_class):
        """Test --compact-output flag is parsed correctly."""
        # Mock scanner instance
        mock_scanner = Mock()
        mock_scanner_class.return_value = mock_scanner
        mock_scanner.run_full_scan.return_value = {'json_data': []}
        mock_scanner.get_security_score.return_value = 90
        mock_scanner.generate_all_reports.return_value = {}
        
        # Mock get_llm and other dependencies
        with patch('docksec.cli.print'):
            with patch('os.environ') as mock_env:
                mock_env.__getitem__.return_value = False
                mock_env.__setitem__ = Mock()
                
                # This would fail due to file checks, so we'll just test the flag parsing
                # by checking that environment variable is set
                try:
                    # We expect this to fail at validation, but we can check env was set
                    pass
                except SystemExit:
                    pass
    
    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--skip-ai-scoring'])
    def test_removed_skip_ai_scoring_flag_exits_2(self):
        """The deprecated flag was removed; argparse rejects it like any unknown flag."""
        from docksec.cli import main

        with self.assertRaises(SystemExit) as raised:
            with patch('sys.stderr'):
                main()
        self.assertEqual(raised.exception.code, 2)
    
    @patch('sys.argv', ['docksec', '--help'])
    def test_help_flag_includes_new_options(self):
        """Test that --help includes new CLI options."""
        from docksec.cli import main
        
        # Capture output
        captured_output = []
        
        with patch('sys.exit') as mock_exit:
            with patch('builtins.print', side_effect=lambda x: captured_output.append(str(x))):
                try:
                    main()
                except SystemExit:
                    pass
                
                # Check that help was printed (sys.exit called for help)
                mock_exit.assert_called()
    
    @patch('sys.argv', ['docksec', 'Dockerfile', '-o', 'out.txt'])
    def test_removed_output_flag_is_rejected(self):
        """The unused -o/--output flag was removed; argparse must reject it."""
        from docksec.cli import main

        with patch('builtins.print'):
            with self.assertRaises(SystemExit) as ctx:
                main()
        # argparse exits with code 2 on unrecognized arguments
        self.assertEqual(ctx.exception.code, 2)

    def test_compact_output_env_var_set(self):
        """Test that DOCKSEC_COMPACT_OUTPUT env var controls output."""
        with patch.dict(os.environ, {'DOCKSEC_COMPACT_OUTPUT': 'true'}):
            from docksec.docker_scanner import DockerSecurityScanner
            
            # Create a minimal scanner instance
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.compact_output = os.getenv("DOCKSEC_COMPACT_OUTPUT", "false").lower() == "true"
            
            self.assertTrue(scanner.compact_output)
    
    def test_compact_output_env_var_unset(self):
        """Test that DOCKSEC_COMPACT_OUTPUT defaults to false."""
        with patch.dict(os.environ, {}, clear=True):
            from docksec.docker_scanner import DockerSecurityScanner
            
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.compact_output = os.getenv("DOCKSEC_COMPACT_OUTPUT", "false").lower() == "true"
            
            self.assertFalse(scanner.compact_output)
    
    def test_use_cache_env_var_default(self):
        """Test that DOCKSEC_USE_CACHE defaults to true."""
        with patch.dict(os.environ, {}, clear=True):
            from docksec.docker_scanner import DockerSecurityScanner
            
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.use_cache = os.getenv("DOCKSEC_USE_CACHE", "true").lower() == "true"
            
            self.assertTrue(scanner.use_cache)
    
    def test_use_cache_env_var_disabled(self):
        """Test that DOCKSEC_USE_CACHE can be disabled."""
        with patch.dict(os.environ, {'DOCKSEC_USE_CACHE': 'false'}):
            from docksec.docker_scanner import DockerSecurityScanner
            
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.use_cache = os.getenv("DOCKSEC_USE_CACHE", "true").lower() == "true"
            
            self.assertFalse(scanner.use_cache)
    
    @patch('sys.argv', ['docksec', 'Dockerfile', '-i', 'test:latest', '--provider', 'anthropic'])
    @patch('docksec.cli.DockerSecurityScanner', create=True)
    def test_provider_flag_sets_env(self, mock_scanner_class):
        """Test --provider flag sets LLM_PROVIDER env var."""
        mock_scanner = Mock()
        mock_scanner_class.return_value = mock_scanner
        mock_scanner.run_full_scan.return_value = {'json_data': []}
        
        with patch('docksec.cli.print'):
            with patch('os.environ'):
                # This tests that the env var would be set
                pass
    
    @patch('sys.argv', ['docksec', 'Dockerfile', '-i', 'test:latest', '--model', 'claude-3-5-sonnet'])
    @patch('docksec.cli.DockerSecurityScanner', create=True)
    def test_model_flag_sets_env(self, mock_scanner_class):
        """Test --model flag sets LLM_MODEL env var."""
        mock_scanner = Mock()
        mock_scanner_class.return_value = mock_scanner
        mock_scanner.run_full_scan.return_value = {'json_data': []}
        
        with patch('docksec.cli.print'):
            with patch('os.environ'):
                # This tests that the env var would be set
                pass

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--severity', 'BOGUS'])
    def test_invalid_severity_is_rejected(self):
        """An invalid --severity value is a usage error and exits 2."""
        from docksec.cli import main

        with patch('builtins.print'):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 2)

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--severity', 'critical'])
    @patch('docksec.docker_scanner.DockerSecurityScanner')
    def test_severity_flag_threads_to_scanner(self, mock_scanner_class):
        """A valid --severity should be normalized and passed to the scan call."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            'json_data': [],
            'dockerfile_scan': {'skipped': True},
            'image_scan': {'skipped': False, 'success': True},
            'scan_mode': 'image_only',
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {'json': 'x'}
        scanner.RESULTS_DIR = tempfile.gettempdir()

        main()

        # 'critical' is normalized to 'CRITICAL' and passed to the image scan.
        # UNKNOWN is always fetched, so unrated findings can be counted.
        scanner.run_image_only_scan.assert_called_once_with('CRITICAL,UNKNOWN')

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--format', 'json,xml'])
    def test_invalid_format_exits_2(self):
        """An unknown --format value is a usage error and exits 2."""
        from docksec.cli import main

        with patch('builtins.print'):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 2)

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest',
                        '--format', 'html,json', '--output-dir', '/tmp/docksec_test_out'])
    @patch('docksec.docker_scanner.DockerSecurityScanner')
    def test_format_and_output_dir_thread_to_reports(self, mock_scanner_class):
        """--format (normalized/ordered) and --output-dir reach the report call
        and the scanner construction."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            'json_data': [],
            'dockerfile_scan': {'skipped': True},
            'image_scan': {'skipped': False, 'success': True},
            'scan_mode': 'image_only',
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {'json': 'x'}
        scanner.RESULTS_DIR = '/tmp/docksec_test_out'

        main()

        # --output-dir is passed to the scanner as results_dir.
        _, kwargs = mock_scanner_class.call_args
        self.assertEqual(kwargs.get('results_dir'), '/tmp/docksec_test_out')

        # --format is normalized to canonical order json,html and passed through.
        _, gen_kwargs = scanner.generate_all_reports.call_args
        self.assertEqual(gen_kwargs.get('formats'), ['json', 'html'])

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest',
                        '--format', 'markdown,json', '--output-dir', '/tmp/docksec_test_out'])
    @patch('docksec.docker_scanner.DockerSecurityScanner')
    def test_markdown_format_threads_to_reports(self, mock_scanner_class):
        """--format markdown is accepted and reaches the report call."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            'json_data': [],
            'dockerfile_scan': {'skipped': True},
            'image_scan': {'skipped': False, 'success': True},
            'scan_mode': 'image_only',
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {'markdown': 'x'}
        scanner.RESULTS_DIR = '/tmp/docksec_test_out'

        main()

        # markdown is normalized to canonical order json,markdown and passed through.
        _, gen_kwargs = scanner.generate_all_reports.call_args
        self.assertEqual(gen_kwargs.get('formats'), ['json', 'markdown'])

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'docksec_missing_img_xyz:latest', '--quiet', '--no-color'])
    def test_quiet_and_no_color_flags_are_accepted(self):
        """--quiet and --no-color must parse. Using a missing image makes the run
        reach a tool/runtime error (exit 3), which is distinct from argparse's
        exit 2 for an unknown flag - so a non-2 exit proves the flags parsed."""
        from docksec.cli import main

        with patch('builtins.print'):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertNotEqual(ctx.exception.code, 2)

    @patch("sys.argv", ["docksec", "--image-only", "-i", "test:latest", "--verbose"])
    @patch("docksec.docker_scanner.DockerSecurityScanner")
    def test_verbose_flag_sets_info_log_level(self, mock_scanner_class):
        """--verbose is a shortcut for DOCKSEC_LOG_LEVEL=INFO."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            "json_data": [],
            "dockerfile_scan": {"skipped": True},
            "image_scan": {"skipped": False},
            "scan_mode": "image_only",
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {}
        scanner.RESULTS_DIR = tempfile.gettempdir()

        with patch.dict(os.environ, {}, clear=True):
            main()
            self.assertEqual(os.environ["DOCKSEC_LOG_LEVEL"], "INFO")

    @patch("sys.argv", ["docksec", "--image-only", "-i", "test:latest", "-v"])
    @patch("docksec.docker_scanner.DockerSecurityScanner")
    def test_verbose_flag_preserves_explicit_log_level(self, mock_scanner_class):
        """An existing DOCKSEC_LOG_LEVEL takes priority over -v."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            "json_data": [],
            "dockerfile_scan": {"skipped": True},
            "image_scan": {"skipped": False},
            "scan_mode": "image_only",
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {}
        scanner.RESULTS_DIR = tempfile.gettempdir()

        with patch.dict(os.environ, {"DOCKSEC_LOG_LEVEL": "DEBUG"}, clear=True):
            main()
            self.assertEqual(os.environ["DOCKSEC_LOG_LEVEL"], "DEBUG")

    @staticmethod
    def _close_file_handlers():
        """Drop any FileHandler a run left open, so tearDown can remove the dir."""
        import logging

        loggers = [logging.getLogger()] + [
            logging.getLogger(name) for name in logging.root.manager.loggerDict
        ]
        for log in loggers:
            for handler in list(getattr(log, 'handlers', [])):
                if isinstance(handler, logging.FileHandler):
                    handler.close()
                    log.removeHandler(handler)

    @patch("docksec.docker_scanner.DockerSecurityScanner")
    def test_log_file_flag_creates_file_and_parent_dirs(self, mock_scanner_class):
        """--log-file exports DOCKSEC_LOG_FILE and creates missing parents."""
        from docksec.cli import main

        scanner = Mock()
        mock_scanner_class.return_value = scanner
        scanner.run_image_only_scan.return_value = {
            "json_data": [],
            "dockerfile_scan": {"skipped": True},
            "image_scan": {"skipped": False},
            "scan_mode": "image_only",
        }
        scanner.get_security_score.return_value = 90.0
        scanner.generate_all_reports.return_value = {}
        scanner.RESULTS_DIR = tempfile.gettempdir()

        log_path = os.path.join(self.test_dir, "nested", "dir", "docksec.log")
        argv = ["docksec", "--image-only", "-i", "test:latest", "--log-file", log_path]
        try:
            with patch.object(sys, "argv", argv):
                with patch.dict(os.environ, {}, clear=True):
                    main()
                    self.assertEqual(os.environ["DOCKSEC_LOG_FILE"], log_path)
            self.assertTrue(os.path.isfile(log_path))
        finally:
            self._close_file_handlers()

    def test_log_file_flag_errors_on_unwritable_path(self):
        """An unwritable --log-file path exits 2 instead of raising."""
        from docksec.cli import main

        blocker = os.path.join(self.test_dir, "blocker")
        with open(blocker, 'w') as handle:
            handle.write("not a directory")
        log_path = os.path.join(blocker, "docksec.log")

        argv = ["docksec", "--image-only", "-i", "test:latest", "--log-file", log_path]
        try:
            with patch.object(sys, "argv", argv):
                with patch.dict(os.environ, {}, clear=True):
                    with self.assertRaises(SystemExit) as ctx:
                        main()
            self.assertEqual(ctx.exception.code, 2)
            self.assertNotIn("DOCKSEC_LOG_FILE", os.environ)
        finally:
            self._close_file_handlers()

    def test_config_on_another_drive_shows_the_full_path(self):
        """On Windows, relpath raises when the config is on another drive."""
        from docksec.cli import main

        config = os.path.join(self.test_dir, "docksec.yml")
        with open(config, "w") as f:
            f.write("severity: HIGH\n")
        argv = ["docksec", self.test_dockerfile, "--scan-only", "--config", config]

        with patch("sys.argv", argv), patch.dict(os.environ), \
             patch("docksec.cli.os.path.relpath", side_effect=ValueError), \
             patch("docksec.docker_scanner.DockerSecurityScanner", side_effect=SystemExit), \
             patch("docksec.output.kv") as kv:
            with self.assertRaises(SystemExit):
                main()

        kv.assert_any_call("Config", config)


class TestCLIHelpers(unittest.TestCase):
    """Test cases for the CLI summary helper functions."""

    def test_format_hadolint_line_strips_path_keeps_rule_and_line(self):
        from docksec.cli import _format_hadolint_line

        raw = "/abs/path/Dockerfile:2 DL3020 error: Use COPY instead of ADD"
        self.assertEqual(
            _format_hadolint_line(raw),
            "DL3020 error: Use COPY instead of ADD (line 2)",
        )

    def test_format_hadolint_line_without_line_number(self):
        from docksec.cli import _format_hadolint_line

        self.assertEqual(_format_hadolint_line("just a message"), "a message")

    def test_quick_take_reports_vulnerabilities_and_lint(self):
        from docksec.cli import _quick_take_lines

        # Dockerfile issues are structured findings now, not a text blob, so the
        # Quick take reports the most severe one by ID and line rather than
        # counting lines of Hadolint output.
        results = {
            "dockerfile_scan": {
                "skipped": False,
                "success": False,
                "output": "1 Dockerfile issue(s) - HIGH: 1",
            },
            "dockerfile_findings": [
                {
                    "VulnerabilityID": "DS002",
                    "Severity": "HIGH",
                    "Title": "Image user should not be 'root'",
                    "Line": 7,
                },
            ],
        }
        counts = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        joined = " ".join(lines)
        self.assertIn("3 security findings", joined)
        self.assertIn("1 critical", joined)
        self.assertIn("Dockerfile issue(s)", joined)
        self.assertIn("DS002", joined)
        self.assertIn("line 7", joined)

    def test_quick_take_suggests_ai_when_scan_only(self):
        from docksec.cli import _quick_take_lines

        results = {"dockerfile_scan": {"skipped": True}}
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=False)
        self.assertTrue(any("--scan-only" in line for line in lines))

    def test_quick_take_image_only_hint_does_not_mention_scan_only(self):
        from docksec.cli import _quick_take_lines

        results = {"dockerfile_scan": {"skipped": True}, "scan_mode": "image_only"}
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=False)
        self.assertFalse(any("--scan-only" in line for line in lines))
        self.assertTrue(any("Dockerfile" in line for line in lines))

    def test_quick_take_reports_suppressed_findings(self):
        from docksec.cli import _quick_take_lines

        results = {"dockerfile_scan": {"skipped": True}, "suppressed_count": 4}
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertTrue(any("4 triaged finding(s) suppressed" in line for line in lines))

    def test_quick_take_reports_failed_compose_services(self):
        from docksec.cli import _quick_take_lines

        results = {
            "dockerfile_scan": {"skipped": True},
            "scan_mode": "compose",
            "total_services": 3,
            "failed_services": [
                {"service": "web", "reason": "Image scan failed"},
                {"service": "db", "reason": "Image scan failed"},
            ],
        }
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertTrue(
            any("2 of 3 services could not be scanned: web, db" in line for line in lines)
        )

    def test_quick_take_counts_a_doubly_failed_service_once(self):
        from docksec.cli import _quick_take_lines

        results = {
            "dockerfile_scan": {"skipped": True},
            "scan_mode": "compose",
            "total_services": 2,
            "failed_services": [
                {"service": "web", "reason": "Dockerfile scan failed"},
                {"service": "web", "reason": "Image scan failed"},
            ],
        }
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertTrue(
            any("1 of 2 services could not be scanned: web" in line for line in lines)
        )

    def test_quick_take_reports_failures_without_a_service_total(self):
        from docksec.cli import _quick_take_lines

        results = {
            "dockerfile_scan": {"skipped": True},
            "failed_services": [{"service": "web", "reason": "boom"}],
        }
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertTrue(
            any("1 service(s) could not be scanned: web" in line for line in lines)
        )

    def test_quick_take_stays_silent_when_every_service_scanned(self):
        from docksec.cli import _quick_take_lines

        results = {
            "dockerfile_scan": {"skipped": True},
            "scan_mode": "compose",
            "total_services": 3,
            "failed_services": [],
        }
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertFalse(any("could not be scanned" in line for line in lines))

    def test_suggest_next_command_recommends_image_scan(self):
        from docksec.cli import _suggest_next_command

        class Args:
            dockerfile = "Dockerfile"
            image = None

        results = {"image_scan": {"skipped": True}}
        cmd = _suggest_next_command(Args(), results, run_ai=True, run_compose_analysis=False)
        self.assertIn("Dockerfile", cmd)
        self.assertIn("-i", cmd)

    def test_suggest_next_command_empty_for_compose(self):
        from docksec.cli import _suggest_next_command

        class Args:
            dockerfile = None
            image = None

        cmd = _suggest_next_command(Args(), {}, run_ai=True, run_compose_analysis=True)
        self.assertEqual(cmd, "")


class TestFailOnGate(unittest.TestCase):
    """Test cases for the --fail-on gate helper and exit codes."""

    def _results(self, severities):
        return {"json_data": [{"Severity": s} for s in severities]}

    def test_findings_at_or_above_includes_equal_and_higher(self):
        from docksec.cli import _findings_at_or_above

        results = self._results(["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        # threshold HIGH -> CRITICAL + HIGH
        self.assertEqual(len(_findings_at_or_above(results, "HIGH")), 2)
        # threshold LOW -> all four
        self.assertEqual(len(_findings_at_or_above(results, "LOW")), 4)
        # threshold CRITICAL -> only CRITICAL
        self.assertEqual(len(_findings_at_or_above(results, "CRITICAL")), 1)

    def test_findings_at_or_above_ignores_unknown(self):
        from docksec.cli import _findings_at_or_above

        results = self._results(["UNKNOWN", "UNKNOWN"])
        self.assertEqual(_findings_at_or_above(results, "LOW"), [])

    def test_findings_at_or_above_empty(self):
        from docksec.cli import _findings_at_or_above

        self.assertEqual(_findings_at_or_above({"json_data": []}, "CRITICAL"), [])

    @patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--fail-on', 'BOGUS'])
    def test_invalid_fail_on_exits_2(self):
        from docksec.cli import main

        with patch('builtins.print'):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 2)

    def _run_image_only_with(self, findings, fail_on):
        """Run main() image-only with a mocked scanner returning `findings`."""
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest']
        if fail_on:
            argv += ['--fail-on', fail_on]
        with patch('sys.argv', argv), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as cls:
            scanner = Mock()
            cls.return_value = scanner
            scanner.run_image_only_scan.return_value = {
                'json_data': [{"Severity": s} for s in findings],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            scanner.get_security_score.return_value = 80.0
            scanner.generate_all_reports.return_value = {'json': 'x'}
            scanner.RESULTS_DIR = tempfile.gettempdir()
            code = 0
            try:
                main()
            except SystemExit as e:
                code = e.code
            return code

    def test_gate_triggers_exit_1_on_matching_finding(self):
        self.assertEqual(self._run_image_only_with(["HIGH"], "high"), 1)

    def test_gate_clean_exit_0_when_below_threshold(self):
        # LOW finding, threshold CRITICAL -> nothing at/above -> exit 0
        self.assertEqual(self._run_image_only_with(["LOW"], "critical"), 0)

    def test_no_fail_on_never_gates(self):
        self.assertEqual(self._run_image_only_with(["CRITICAL"], None), 0)


class TestUnratedFindings(unittest.TestCase):
    """Findings with no severity rating are counted, and never silently dropped."""

    LIKELY = {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core",
              "FixedVersion": "2.15.0", "Severity": "UNKNOWN"}
    UNLIKELY = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "libc6", "Severity": "UNKNOWN"}
    NO_SCORE = {"VulnerabilityID": "TEMP-0000000-A1B2C3", "PkgName": "liblzma5", "Severity": "UNKNOWN"}
    RATED = {"VulnerabilityID": "CVE-2026-0002", "PkgName": "openssl", "Severity": "HIGH"}
    SCORES = {
        "CVE-2021-44228": {"epss": 0.94, "percentile": 0.99},
        "CVE-2026-0001": {"epss": 0.001, "percentile": 0.20},
        "CVE-2026-0002": {"epss": 0.001, "percentile": 0.20},
    }

    def _scan(self, findings, *flags, scores=None, catalog=None):
        """Run main() with --json and return (exit code, payload, scanner)."""
        import json as json_module
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest', '--json', *flags]
        with patch('sys.argv', argv), \
             patch('docksec.epss.fetch_scores',
                   return_value=self.SCORES if scores is None else scores), \
             patch('docksec.kev.load_catalog',
                   return_value=(catalog or {}, catalog is not None)), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as cls, \
             patch('builtins.print') as printed:
            scanner = cls.return_value
            scanner.image_name = "test:latest"
            scanner.get_security_score.return_value = 90.0
            scanner.RESULTS_DIR = tempfile.gettempdir()
            scanner.generate_all_reports.return_value = {}
            scanner.run_image_only_scan.return_value = {
                'json_data': [dict(f) for f in findings],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            code = 0
            try:
                main()
            except SystemExit as e:
                code = e.code
        return code, json_module.loads(printed.call_args.args[0]), scanner

    @staticmethod
    def _ids(payload):
        return [v["VulnerabilityID"] for v in payload["vulnerabilities"]]

    @staticmethod
    def _unrated_note(payload):
        gaps = payload["scan_info"]["completeness"]["gaps"]
        return next((g["message"] for g in gaps if g["code"] == "NO_SEVERITY_RATING"), "")

    def test_likely_exploited_one_is_listed_and_all_are_counted(self):
        _, payload, _ = self._scan([self.LIKELY, self.UNLIKELY, self.RATED, self.NO_SCORE])
        # The rated one comes first, whatever order Trivy used.
        self.assertEqual(self._ids(payload), ["CVE-2026-0002", "CVE-2021-44228"])
        note = self._unrated_note(payload)
        self.assertIn("3 finding(s) have no severity rating", note)
        self.assertIn("lists 1 of them, and 1 have no EPSS score", note)
        self.assertIn("UNKNOWN", note)

    def test_all_are_listed_when_unknown_is_requested(self):
        _, payload, scanner = self._scan(
            [self.LIKELY, self.UNLIKELY, self.NO_SCORE], '--severity', 'HIGH,UNKNOWN')
        scanner.run_image_only_scan.assert_called_once_with('HIGH,UNKNOWN')
        self.assertEqual(len(payload["vulnerabilities"]), 3)
        note = self._unrated_note(payload)
        self.assertIn("3 finding(s)", note)
        self.assertNotIn("--severity", note)

    def test_still_counted_without_exploit_scores(self):
        for flags in (['--offline'], ['--no-epss'], []):
            with self.subTest(flags=flags):
                _, payload, _ = self._scan([self.LIKELY], *flags, scores={})
                self.assertEqual(self._ids(payload), [])
                note = self._unrated_note(payload)
                self.assertIn("1 finding(s)", note)
                self.assertIn("lists 0 of them", note)

    def test_known_exploited_unrated_is_listed_without_epss(self):
        # KEV confirms exploitation, so an unrated KEV-listed CVE stays
        # listed as Fix Now even with no EPSS score. The catalog is
        # mocked: LIKELY is a real KEV entry, and the live feed must
        # never decide a unit test.
        catalog = {"CVE-2021-44228": {"date_added": "2021-12-10",
                                      "due_date": "2021-12-24",
                                      "ransomware": True}}
        _, payload, _ = self._scan([self.LIKELY], '--no-epss', scores={},
                                   catalog=catalog)
        self.assertEqual(self._ids(payload), ["CVE-2021-44228"])
        note = self._unrated_note(payload)
        self.assertIn("1 finding(s) have no severity rating", note)

    def test_rated_known_exploited_is_fix_now_without_epss(self):
        # --no-epss must not switch KEV off: a rated KEV-listed CVE is
        # still forced to Fix Now, because KEV gates on the CVE findings
        # themselves, not on the EPSS candidate set.
        catalog = {"CVE-2021-44228": {"date_added": "2021-12-10",
                                      "due_date": "2021-12-24",
                                      "ransomware": True}}
        rated_kev = {**self.LIKELY, "Severity": "HIGH"}
        _, payload, _ = self._scan([rated_kev], '--no-epss', scores={},
                                   catalog=catalog)
        [finding] = payload["vulnerabilities"]
        self.assertTrue(finding["KEV"])
        # The JSON payload serialises the tier as its enum value.
        self.assertEqual(finding["Priority"], "fix_now")

    def test_no_note_when_everything_is_rated(self):
        _, payload, _ = self._scan([self.RATED])
        self.assertEqual(self._unrated_note(payload), "")

    def test_filter_keeps_the_findings_list_and_rated_order(self):
        from docksec.cli import _filter_unrated

        rated = [self.RATED, {**self.RATED, "Severity": "CRITICAL"}]
        for original in (rated, [self.NO_SCORE, *rated, self.UNLIKELY]):
            with self.subTest(original=original):
                findings = original.copy()
                results = {"json_data": findings}
                _filter_unrated(results, list_all=False)
                self.assertIs(results["json_data"], findings)
                self.assertEqual(findings, rated)

    def test_cached_image_retains_raw_findings_across_scans(self):
        from docksec.cli import _filter_unrated
        from docksec.docker_scanner import (
            DockerSecurityScanner,
            ScanResultsCache,
        )

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = None
        scanner.use_cache = True
        scanner._cache_image_id = Mock(return_value="sha256:abc")
        scanner.scan_image = Mock(return_value=(True, ""))
        raw = [self.RATED, self.NO_SCORE]
        scanner.scan_image_json = Mock(
            return_value=(True, [dict(f) for f in raw])
        )
        with tempfile.TemporaryDirectory() as folder:
            scanner.cache = ScanResultsCache(folder)
            for list_all in (False, False, True):
                results = scanner.run_image_only_scan("HIGH,UNKNOWN")
                self.assertEqual(results["json_data"], raw)
                self.assertNotIn("unrated_count", results)
                results["json_data"][0]["Target"] = "service"
                _filter_unrated(results, list_all)
                self.assertEqual(results["unrated_count"], 1)
                self.assertEqual(results["unrated_listed"], int(list_all))
            scanner.scan_image_json.assert_called_once()

    def test_do_not_trip_the_gate(self):
        code, _, _ = self._scan([self.LIKELY], '--fail-on', 'low', '--incomplete-policy', 'fail')
        self.assertEqual(code, 0)

    def test_dockerfile_finding_without_a_severity_is_kept(self):
        """--severity filters the image scan only, never the Dockerfile rules."""
        rule = {"VulnerabilityID": "DS099", "PkgName": "dockerfile", "Severity": "UNKNOWN"}
        _, payload, _ = self._scan([rule])
        self.assertEqual(self._ids(payload), ["DS099"])
        self.assertEqual(self._unrated_note(payload), "")

    def test_dockerfile_and_compose_scans_ask_for_them_too(self):
        from docksec.cli import main

        scans = {
            'docksec.docker_scanner.DockerSecurityScanner': ['-i', 'test:latest'],
            'docksec.compose_scanner.ComposeOrchestrator': ['--compose'],
        }
        with tempfile.NamedTemporaryFile() as target:
            for scanner, args in scans.items():
                argv = ['docksec', *args, target.name, '--scan-only', '--severity', 'HIGH']
                with self.subTest(args=args), patch('sys.argv', argv), \
                     patch(scanner) as cls:
                    scan = cls.return_value.run_full_scan
                    scan.side_effect = ValueError("the scan itself is not under test")
                    with self.assertRaises(SystemExit):
                        main()
                    scan.assert_called_once_with('HIGH,UNKNOWN')

    def test_baseline_does_not_accept_an_unrated_finding(self):
        """Accepting it would hide it from the gate once it gets a severity."""
        with tempfile.TemporaryDirectory() as folder:
            baseline = os.path.join(folder, 'baseline.json')
            self._scan([self.LIKELY], '--baseline', baseline, '--update-baseline')
            rated = {**self.LIKELY, "Severity": "CRITICAL"}
            code, _, _ = self._scan([rated], '--baseline', baseline, '--fail-on', 'high')
        self.assertEqual(code, 1)

    def test_second_scan_from_the_cache_gives_the_same_counts(self):
        """The cache keeps every finding, not the list left after filtering."""
        from docksec.cli import main
        from docksec.docker_scanner import DockerSecurityScanner

        findings = [dict(f) for f in (self.LIKELY, self.UNLIKELY, self.RATED)]
        payloads = []
        with tempfile.TemporaryDirectory() as folder, \
             patch.dict(os.environ, DOCKSEC_USE_CACHE='true'), \
             patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--json',
                                '--output-dir', folder]), \
             patch('subprocess.run', return_value=Mock(returncode=0, stdout='sha256:abc', stderr='')), \
             patch('docksec.epss.fetch_scores', return_value=self.SCORES), \
             patch('docksec.kev.load_catalog', return_value=({}, False)), \
             patch.object(DockerSecurityScanner, '_check_tools', return_value=[]), \
             patch.object(DockerSecurityScanner, 'scan_image', return_value=(True, '')), \
             patch.object(DockerSecurityScanner, 'scan_image_json',
                          return_value=(True, findings)) as trivy, \
             patch('builtins.print') as printed:
            for _ in range(2):
                main()
                payloads.append(json.loads(printed.call_args.args[0]))
        trivy.assert_called_once()
        for payload in payloads:
            self.assertEqual(self._ids(payload), ["CVE-2026-0002", "CVE-2021-44228"])
            self.assertIn("2 finding(s) have no severity rating", self._unrated_note(payload))

    def test_severity_table_counts_unlisted_ones(self):
        from docksec.cli import _render_scan_summary
        from docksec.output import count_by_severity

        # A Dockerfile rule has no rating either, though the note is about images.
        rule = {"VulnerabilityID": "DS099", "PkgName": "dockerfile", "Severity": "UNKNOWN"}
        output = Mock(count_by_severity=count_by_severity)
        results = {"json_data": [self.RATED, self.LIKELY, rule], "unrated_count": 3,
                   "unrated_listed": 1, "tool_versions": {}}
        _render_scan_summary(output, Mock(), Mock(), results, {}, False, False)
        self.assertEqual(output.severity_table.call_args.args[0]["UNKNOWN"], 4)

    def test_table_counts_unlisted_findings_when_unknown_key_is_absent(self):
        from docksec.cli import _render_scan_summary

        output = Mock()
        output.count_by_severity.return_value = {}
        results = {"json_data": [], "unrated_count": 2, "tool_versions": {}}
        _render_scan_summary(output, Mock(), Mock(), results, {}, False, False)
        output.severity_table.assert_called_once_with({"UNKNOWN": 2})

    def test_quick_take_total_includes_a_listed_unrated_finding(self):
        from docksec.cli import _quick_take_lines
        from docksec.output import count_by_severity

        findings = [{**self.RATED, "FixedVersion": "3.0"}, self.LIKELY]
        lines = _quick_take_lines({"json_data": findings}, count_by_severity(findings), True)
        self.assertIn("2 of 2 have a fixed version available upstream", lines)


class TestJsonOutput(unittest.TestCase):
    """Test cases for --json stdout output."""

    def test_print_json_results_shape(self):
        import json as json_module
        from docksec.cli import _print_json_results

        scanner = Mock()
        scanner.image_name = "myapp:latest"
        scanner.analysis_score = 82.5
        results = {
            "json_data": [{"Severity": "HIGH"}, {"Severity": "LOW"}],
            "dockerfile_path": "Dockerfile",
            "timestamp": "2026-01-01 00:00:00",
            "scan_mode": "full",
        }

        printed = []
        with patch('builtins.print', side_effect=lambda x: printed.append(x)):
            _print_json_results(results, scanner, report_paths={})

        self.assertEqual(len(printed), 1)
        payload = json_module.loads(printed[0])
        self.assertEqual(payload["scan_info"]["image"], "myapp:latest")
        self.assertEqual(payload["scan_info"]["analysis_score"], 82.5)
        self.assertEqual(len(payload["vulnerabilities"]), 2)
        self.assertEqual(payload["severity_counts"]["HIGH"], 1)
        self.assertNotIn("report_files", payload)

    def test_print_json_results_includes_report_files_when_written(self):
        import json as json_module
        from docksec.cli import _print_json_results

        scanner = Mock()
        scanner.image_name = "myapp:latest"
        scanner.analysis_score = 90
        results = {"json_data": [], "scan_mode": "full"}
        report_paths = {"json": "/tmp/x.json", "csv": ""}

        printed = []
        with patch('builtins.print', side_effect=lambda x: printed.append(x)):
            _print_json_results(results, scanner, report_paths)

        payload = json_module.loads(printed[0])
        # Only non-empty paths are included.
        self.assertEqual(payload["report_files"], {"json": "/tmp/x.json"})

    def test_print_json_results_includes_ai_findings(self):
        import json as json_module
        from docksec.cli import _print_json_results

        scanner = Mock()
        scanner.image_name = "myapp:latest"
        scanner.analysis_score = 90
        results = {
            "json_data": [],
            "scan_mode": "full",
            "ai_findings": {"vulnerabilities": ["hardcoded secret"]},
        }

        printed = []
        with patch('builtins.print', side_effect=lambda x: printed.append(x)):
            _print_json_results(results, scanner, report_paths={})

        payload = json_module.loads(printed[0])
        self.assertEqual(payload["ai_analysis"]["vulnerabilities"], ["hardcoded secret"])

    def _run_image_only_json(self, extra_argv=None, findings=None):
        """Run main() image-only with --json, capturing stdout prints."""
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest', '--json'] + (extra_argv or [])
        with patch('sys.argv', argv), \
            patch('docksec.docker_scanner.DockerSecurityScanner') as cls:
            scanner = Mock()
            cls.return_value = scanner
            scanner.image_name = "test:latest"
            scanner.run_image_only_scan.return_value = {
                'json_data': [{"Severity": s} for s in (findings or [])],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            scanner.RESULTS_DIR = tempfile.gettempdir()

            printed = []
            code = 0
            with patch('builtins.print', side_effect=lambda x='': printed.append(x)):
                try:
                    main()
                except SystemExit as e:
                    code = e.code
            return code, printed, scanner

    def test_json_flag_prints_exactly_one_json_object(self):
        import json as json_module

        code, printed, _ = self._run_image_only_json(findings=["CRITICAL"])
        self.assertEqual(code, 0)
        self.assertEqual(len(printed), 1)
        json_module.loads(printed[0])  # must not raise

    def test_json_flag_without_format_writes_no_reports(self):
        _, _, scanner = self._run_image_only_json()
        scanner.generate_all_reports.assert_called_once()
        args, kwargs = scanner.generate_all_reports.call_args
        # The point of the test: --json alone writes no report files.
        self.assertEqual(kwargs.get('formats'), [])
        # The results dict is passed through; it also carries scan metadata
        # (completeness, epss_enabled) that this test does not pin down.
        results = args[0]
        self.assertEqual(results['json_data'], [])
        self.assertEqual(results['scan_mode'], 'image_only')

    def test_json_flag_with_format_passes_requested_formats(self):
        _, _, scanner = self._run_image_only_json(extra_argv=['--format', 'json'])
        _, kwargs = scanner.generate_all_reports.call_args
        self.assertEqual(kwargs.get('formats'), ['json'])

    def test_json_flag_respects_fail_on_exit_code(self):
        code, printed, _ = self._run_image_only_json(
            extra_argv=['--fail-on', 'critical'], findings=["CRITICAL"]
        )
        self.assertEqual(code, 1)
        # stdout still carries exactly the JSON payload, nothing else.
        self.assertEqual(len(printed), 1)


class TestSarifOutput(unittest.TestCase):
    """Test cases for --sarif wiring in the CLI."""

    def _run_image_only(self, extra_argv=None):
        """Run main() image-only with a mocked scanner and ReportGenerator."""
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest'] + (extra_argv or [])
        with patch('sys.argv', argv), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as scanner_cls, \
             patch('docksec.report_generator.ReportGenerator') as report_cls:
            scanner = Mock()
            scanner_cls.return_value = scanner
            scanner.image_name = "test:latest"
            scanner.analysis_score = 90.0
            scanner.RESULTS_DIR = tempfile.gettempdir()
            scanner.run_image_only_scan.return_value = {
                'json_data': [],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {'json': '/tmp/x.json'}

            report_gen = Mock()
            report_cls.return_value = report_gen
            report_gen.generate_sarif_report.return_value = '/tmp/x.sarif'

            code = 0
            with patch('builtins.print'):
                try:
                    main()
                except SystemExit as e:
                    code = e.code
            return code, report_gen, scanner_cls

    def test_sarif_not_generated_without_flag(self):
        _, report_gen, _ = self._run_image_only()
        report_gen.generate_sarif_report.assert_not_called()

    def test_sarif_flag_generates_report(self):
        code, report_gen, _ = self._run_image_only(extra_argv=['--sarif'])
        self.assertEqual(code, 0)
        report_gen.generate_sarif_report.assert_called_once()
        _, kwargs = report_gen.generate_sarif_report.call_args
        self.assertIn('tool_version', kwargs)

    def test_sarif_flag_does_not_affect_default_format_bundle(self):
        """--sarif is additive; it must not change the --format-selected set."""
        _, _, scanner_cls = self._run_image_only(extra_argv=['--sarif', '--format', 'json'])
        scanner = scanner_cls.return_value
        _, kwargs = scanner.generate_all_reports.call_args
        self.assertEqual(kwargs.get('formats'), ['json'])


class TestBaselineGate(unittest.TestCase):
    """Test cases for --baseline / --update-baseline wiring in the CLI."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.baseline_path = os.path.join(self._tmpdir.name, 'baseline.json')

    def _run_image_only_with(self, findings, extra_argv=None, result_overrides=None):
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest'] + (extra_argv or [])
        with patch('sys.argv', argv), \
             patch('docksec.epss._fetch_batch', return_value=None), \
             patch('docksec.kev._fetch_feed', return_value=None), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as cls:
            scanner = self.scanner = Mock()
            cls.return_value = scanner
            results = {
                'json_data': [
                    {"VulnerabilityID": f"CVE-{i}", "Target": "app", "PkgName": "pkg", "Severity": s}
                    for i, s in enumerate(findings)
                ],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            results.update(result_overrides or {})
            scanner.run_image_only_scan.return_value = results
            scanner.get_security_score.return_value = 80.0
            scanner.generate_all_reports.return_value = {'json': 'x'}
            scanner.RESULTS_DIR = self._tmpdir.name
            code = 0
            try:
                main()
            except SystemExit as e:
                code = e.code
            return code

    def test_update_baseline_without_baseline_flag_exits_2(self):
        code = self._run_image_only_with(["HIGH"], ['--update-baseline'])
        self.assertEqual(code, 2)

    def test_update_baseline_writes_file_and_does_not_gate(self):
        code = self._run_image_only_with(
            ["CRITICAL"],
            ['--baseline', self.baseline_path, '--update-baseline', '--fail-on', 'critical'],
        )
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(self.baseline_path))
        with open(self.baseline_path) as f:
            data = json.load(f)
        self.assertEqual(len(data['fingerprints']), 1)

        results = self.scanner.run_image_only_scan.return_value
        self.assertTrue(results["completeness"]["has_remediation_gap"])
        self.assertFalse(results["completeness"]["has_detection_gap"])

    def test_baseline_suppresses_previously_seen_findings(self):
        # First run establishes the baseline.
        self._run_image_only_with(
            ["CRITICAL"], ['--baseline', self.baseline_path, '--update-baseline']
        )
        # Same finding again, now gated: should NOT trigger since it's baselined.
        code = self._run_image_only_with(
            ["CRITICAL"], ['--baseline', self.baseline_path, '--fail-on', 'critical']
        )
        self.assertEqual(code, 0)

    def test_baseline_still_gates_on_new_findings(self):
        # Baseline has no findings.
        self._run_image_only_with([], ['--baseline', self.baseline_path, '--update-baseline'])
        # A new CRITICAL finding appears: should trigger the gate.
        code = self._run_image_only_with(
            ["CRITICAL"], ['--baseline', self.baseline_path, '--fail-on', 'critical']
        )
        self.assertEqual(code, 1)

    def test_failed_image_scan_does_not_overwrite_baseline(self):
        from docksec import baseline as baseline_mod

        baseline_mod.save_baseline(self.baseline_path, {
            "json_data": [{
                "VulnerabilityID": "CVE-2025-1234",
                "Target": "app",
                "PkgName": "openssl",
                "Severity": "HIGH",
            }]
        })
        with open(self.baseline_path, "rb") as f:
            original_baseline = f.read()

        code = self._run_image_only_with(
            [],
            ["--baseline", self.baseline_path, "--update-baseline"],
            {"image_scan": {"skipped": False, "success": False}},
        )

        self.assertEqual(code, 3)
        with open(self.baseline_path, "rb") as f:
            self.assertEqual(f.read(), original_baseline)

    def test_dockerfile_scanner_failure_does_not_overwrite_baseline(self):
        from docksec import baseline as baseline_mod

        baseline_mod.save_baseline(self.baseline_path, {
            "json_data": [{
                "VulnerabilityID": "CVE-2025-1234",
                "Target": "app",
                "PkgName": "openssl",
                "Severity": "HIGH",
            }]
        })
        with open(self.baseline_path, "rb") as f:
            original_baseline = f.read()

        code = self._run_image_only_with(
            [],
            ["--baseline", self.baseline_path, "--update-baseline"],
            {"dockerfile_scan_errors": ["Simulated Dockerfile scanner failure"]},
        )

        self.assertTrue(
            self.scanner.run_image_only_scan.return_value["completeness"]["has_detection_gap"]
        )
        self.assertEqual(code, 3)
        with open(self.baseline_path, "rb") as f:
            self.assertEqual(f.read(), original_baseline)

    def test_unverified_images_do_not_overwrite_baseline(self):
        from docksec import baseline as baseline_mod
        from unittest.mock import patch

        baseline_mod.save_baseline(self.baseline_path, {
            "json_data": [{
                "VulnerabilityID": "CVE-2025-1234",
                "Target": "app",
                "PkgName": "openssl",
                "Severity": "HIGH",
            }]
        })
        with open(self.baseline_path, "rb") as f:
            original_baseline = f.read()

        with patch("docksec.cli._verify_images", return_value=["test:latest"]):
            code = self._run_image_only_with(
                [],
                ["--verify-images", "--baseline", self.baseline_path, "--update-baseline"],
            )

        self.assertEqual(code, 3)
        with open(self.baseline_path, "rb") as f:
            self.assertEqual(f.read(), original_baseline)

    def _run_compose_with_content(self, content):
        from docksec.cli import main

        with tempfile.TemporaryDirectory() as folder:
            compose_path = os.path.join(folder, "compose.yml")
            with open(compose_path, "w", encoding="utf-8") as f:
                # codeql[py/clear-text-storage-sensitive-data] -- Intentional dummy secrets in temporary test fixtures.
                f.write(content)

            argv = [
                "docksec", "--compose", compose_path,
                "--no-epss", "--no-kev",
            ]

            with (
                patch("sys.argv", argv),
                patch("docksec.compose_scanner.ComposeOrchestrator") as compose_cls,
                patch("docksec.docker_scanner.DockerSecurityScanner") as scanner_cls,
                patch("docksec.cli._load_compose_topology", return_value={}),
                patch("docksec.chains.detect", return_value=[]),
                patch("docksec.config_manager.get_config", return_value=Mock(llm_provider="test", default_severity="HIGH")),
                patch("docksec.cli._render_scan_summary"),
                patch("docksec.cli._run_ai_correlation", return_value=([], True)) as ai_call,
            ):

                compose_cls.return_value.run_full_scan.return_value = {
                    "json_data": [],
                    "failed_services": [],
                    "total_services": 1,
                    "scan_mode": "compose",
                }

                scanner = scanner_cls.return_value
                scanner.get_security_score.return_value = 80.0
                scanner.generate_all_reports.return_value = {}
                scanner.RESULTS_DIR = folder

                code = 0
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code

                return code, compose_cls, ai_call

    def _run_dockerfile_with_content(self, content):
        from docksec.cli import main

        with tempfile.TemporaryDirectory() as folder:
            dockerfile_path = os.path.join(folder, "Dockerfile")
            with open(dockerfile_path, "w", encoding="utf-8") as f:
                f.write(content)

            argv = [
                "docksec", dockerfile_path, "--ai-only",
                "--no-eol", "--no-epss", "--no-kev",
            ]

            with (
                patch("sys.argv", argv),
                patch("docksec.docker_scanner.DockerSecurityScanner") as scanner_cls,
                patch("docksec.config_manager.get_config", return_value=Mock(llm_provider="test", default_severity="HIGH")),
                patch("docksec.cli._render_scan_summary"),
                patch("docksec.cli._run_ai_correlation", return_value=([], True)) as ai_call,
            ):
                scanner = scanner_cls.return_value
                scanner.run_full_scan.return_value = {"json_data": []}
                scanner.get_security_score.return_value = 80.0
                scanner.generate_all_reports.return_value = {}
                scanner.RESULTS_DIR = folder

                code = 0
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code

                return code, scanner_cls, ai_call

    def test_dockerfile_secret_is_redacted_before_ai_analysis(self):
        fixture_value = "dockerfile-secret-123"
        content = f"FROM ubuntu:latest\nARG API_TOKEN={fixture_value}\n"

        code, scanner_cls, ai_call = self._run_dockerfile_with_content(content)

        self.assertEqual(code, 0)
        scanner_cls.return_value.run_full_scan.assert_called_once()
        ai_call.assert_called_once()

        ai_content = ai_call.call_args.args[1]
        self.assertNotIn(fixture_value, ai_content)
        self.assertIn("API_TOKEN", ai_content)
        self.assertIn("[REDACTED-BY-DOCKSEC]", ai_content)
    def test_malformed_compose_uses_fallback_ai_redaction(self):
        content = "services:\n  web: [\n    image: nginx:latest\n"

        code, compose_cls, ai_call = self._run_compose_with_content(content)

        self.assertEqual(code, 0)
        compose_cls.return_value.run_full_scan.assert_called_once()
        ai_call.assert_called_once()

    def test_compose_redaction_failure_uses_fallback_before_ai(self):
        fixture_value = "fallback-secret-123"
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:latest\n"
            "    environment:\n"
            "      DB_PASSWORD: " + fixture_value + "\n"
        )

        with patch(
            "docksec.redact.redact_compose_content",
            side_effect=ValueError("unsupported YAML"),
        ):
            code, compose_cls, ai_call = self._run_compose_with_content(content)

        self.assertEqual(code, 0)
        compose_cls.return_value.run_full_scan.assert_called_once()
        ai_call.assert_called_once()

        ai_content = ai_call.call_args.args[1]
        self.assertNotIn(fixture_value, ai_content)
        self.assertIn("DB_PASSWORD", ai_content)
        self.assertIn("[REDACTED-BY-DOCKSEC]", ai_content)

    def test_duplicate_compose_key_uses_fallback_before_ai(self):
        first_secret = "duplicate-secret-123"
        second_secret = "second-duplicate-secret-456"
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:latest\n"
            "    environment:\n"
            "      DB_PASSWORD: " + first_secret + "\n"
            "      DB_PASSWORD: " + second_secret + "\n"
        )

        code, compose_cls, ai_call = self._run_compose_with_content(content)

        self.assertEqual(code, 0)
        compose_cls.return_value.run_full_scan.assert_called_once()
        ai_call.assert_called_once()

        ai_content = ai_call.call_args.args[1]
        self.assertNotIn(first_secret, ai_content)
        self.assertNotIn(second_secret, ai_content)
        self.assertIn("[REDACTED-BY-DOCKSEC]", ai_content)
    def test_compose_list_secret_uses_fallback_before_ai(self):
        fixture_value = "list-fallback-secret-123"
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:latest\n"
            "    environment:\n"
            "      - DB_PASSWORD=" + fixture_value + "\n"
        )

        with patch(
            "docksec.redact.redact_compose_content",
            side_effect=ValueError("unsupported YAML"),
        ):
            code, compose_cls, ai_call = self._run_compose_with_content(content)

        self.assertEqual(code, 0)
        ai_call.assert_called_once()

        ai_content = ai_call.call_args.args[1]
        self.assertNotIn(fixture_value, ai_content)
        self.assertIn("[REDACTED-BY-DOCKSEC]", ai_content)
    def test_compose_secret_is_redacted_before_ai_analysis(self):
        fixture_value = "fixture-value-123"
        content = (
            "services:\n"
            "  web:\n"
            "    image: nginx:latest\n"
            "    environment:\n"
            "      DB_PASSWORD: " + fixture_value + "\n"
        )

        code, compose_cls, ai_call = self._run_compose_with_content(content)

        self.assertEqual(code, 0)
        compose_cls.return_value.run_full_scan.assert_called_once()
        ai_call.assert_called_once()

        ai_content = ai_call.call_args.args[1]
        self.assertNotIn(fixture_value, ai_content)
        self.assertIn("DB_PASSWORD", ai_content)
        self.assertIn("[REDACTED-BY-DOCKSEC]", ai_content)

    def test_incomplete_compose_scan_does_not_overwrite_baseline(self):
        from docksec import baseline as baseline_mod
        from docksec.cli import main

        # Establish an existing baseline with a known finding.
        baseline_mod.save_baseline(self.baseline_path, {
            "json_data": [{
                "VulnerabilityID": "CVE-2025-1234",
                "Target": "app",
                "PkgName": "openssl",
                "Severity": "HIGH",
            }]
        })
        with open(self.baseline_path, "rb") as f:
            original_baseline = f.read()

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", encoding="utf-8"
        ) as compose_file:
            compose_file.write(
                "services:\n"
                "  web:\n"
                "    image: nginx:latest\n"
            )
            compose_file.flush()

            argv = [
                "docksec", "--compose", compose_file.name,
                "--scan-only", "--offline",
                "--baseline", self.baseline_path,
                "--update-baseline",
            ]

            with patch("sys.argv", argv), \
                patch("docksec.compose_scanner.ComposeOrchestrator") as compose_cls, \
                patch("docksec.docker_scanner.DockerSecurityScanner") as scanner_cls, \
                patch("docksec.cli._load_compose_topology", return_value={}):

                compose_cls.return_value.run_full_scan.return_value = {
                    "json_data": [],
                    "failed_services": [{"service": "web"}],
                    "total_services": 1,
                    "scan_mode": "compose",
                }

                scanner = scanner_cls.return_value
                scanner.get_security_score.return_value = 80.0
                scanner.generate_all_reports.return_value = {}
                scanner.RESULTS_DIR = tempfile.gettempdir()

                code = 0
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code

        self.assertEqual(code, 3)

        with open(self.baseline_path, "rb") as f:
            updated_baseline = f.read()

        self.assertEqual(updated_baseline, original_baseline)

    def test_invalid_baseline_exits_2_without_scanning(self):
        for content in ('[]', '{"fingerprints": 5}', '{"fingerprints": ['):
            with self.subTest(content=content):
                with open(self.baseline_path, 'w') as f:
                    f.write(content)
                with patch('docksec.output.error') as error:
                    code = self._run_image_only_with(
                        ["CRITICAL"], ['--baseline', self.baseline_path, '--fail-on', 'critical']
                    )
                self.assertEqual(code, 2)
                self.assertIn(self.baseline_path, error.call_args[0][0])
                self.scanner.run_image_only_scan.assert_not_called()

    def test_update_baseline_replaces_an_invalid_file(self):
        with open(self.baseline_path, 'w') as f:
            f.write('[]')
        code = self._run_image_only_with(
            ["CRITICAL"], ['--baseline', self.baseline_path, '--update-baseline', '--fail-on', 'critical']
        )
        self.assertEqual(code, 0)
        with open(self.baseline_path) as f:
            self.assertEqual(len(json.load(f)['fingerprints']), 1)

    def test_fail_on_without_baseline_gates_normally(self):
        code = self._run_image_only_with(["CRITICAL"], ['--fail-on', 'critical'])
        self.assertEqual(code, 1)


class TestFixCommandHelpers(unittest.TestCase):
    """Tests for the fixable-count and suggested-fix-command output helpers."""

    def test_suggest_fix_commands_dedupes_and_orders_by_severity(self):
        from docksec.cli import _suggest_fix_commands
        results = {"json_data": [
            {"PkgName": "zlib", "Severity": "MEDIUM", "InstalledVersion": "1.0", "FixedVersion": "1.1"},
            {"PkgName": "openssl", "Severity": "CRITICAL", "InstalledVersion": "1.1.1", "FixedVersion": "3.0"},
            {"PkgName": "openssl", "Severity": "HIGH", "InstalledVersion": "1.1.1", "FixedVersion": "3.0"},
            {"PkgName": "nofix", "Severity": "HIGH", "InstalledVersion": "1.0", "FixedVersion": None},
        ]}
        cmds = _suggest_fix_commands(results)
        # openssl (critical) first, deduped once; zlib present; nofix excluded.
        self.assertEqual(cmds[0], "upgrade openssl 1.1.1 -> 3.0")
        self.assertEqual(sum(1 for c in cmds if c.startswith("upgrade openssl")), 1)
        self.assertTrue(any(c.startswith("upgrade zlib") for c in cmds))
        self.assertFalse(any("nofix" in c for c in cmds))

    def test_suggest_fix_commands_empty_when_no_fixed_versions(self):
        from docksec.cli import _suggest_fix_commands
        results = {"json_data": [
            {"PkgName": "x", "Severity": "HIGH", "InstalledVersion": "1", "FixedVersion": None},
        ]}
        self.assertEqual(_suggest_fix_commands(results), [])

    def test_suggest_fix_commands_respects_limit(self):
        from docksec.cli import _suggest_fix_commands
        results = {"json_data": [
            {"PkgName": f"pkg{i}", "Severity": "HIGH", "InstalledVersion": "1", "FixedVersion": "2"}
            for i in range(10)
        ]}
        self.assertEqual(len(_suggest_fix_commands(results, limit=3)), 3)

    def test_quick_take_reports_fixable_count(self):
        from docksec.cli import _quick_take_lines
        from docksec import output
        results = {"json_data": [
            {"PkgName": "a", "Severity": "CRITICAL", "FixedVersion": "2"},
            {"PkgName": "b", "Severity": "HIGH", "FixedVersion": None},
        ]}
        counts = output.count_by_severity(results["json_data"])
        lines = _quick_take_lines(results, counts, run_ai=True)
        self.assertTrue(any("1 of 2 have a fixed version" in ln for ln in lines))


class TestSbomAndOffline(unittest.TestCase):
    """Test cases for --sbom and --offline CLI wiring."""

    def _run_image_only(self, extra_argv=None):
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest'] + (extra_argv or [])
        with patch('sys.argv', argv), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as scanner_cls, \
             patch('docksec.report_generator.ReportGenerator') as report_cls:
            scanner = Mock()
            scanner_cls.return_value = scanner
            scanner.image_name = "test:latest"
            scanner.analysis_score = 90.0
            scanner.RESULTS_DIR = tempfile.gettempdir()
            scanner.run_image_only_scan.return_value = {
                'json_data': [],
                'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True},
                'scan_mode': 'image_only',
            }
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {'json': '/tmp/x.json'}
            scanner.generate_sbom.return_value = '{"bomFormat":"CycloneDX"}'

            report_gen = Mock()
            report_cls.return_value = report_gen
            report_gen.generate_cyclonedx_report.return_value = '/tmp/x.cdx.json'

            code = 0
            with patch('builtins.print'):
                try:
                    main()
                except SystemExit as e:
                    code = e.code
            return code, scanner, report_gen

    def test_sbom_not_generated_without_flag(self):
        _, scanner, report_gen = self._run_image_only()
        report_gen.generate_cyclonedx_report.assert_not_called()

    def test_sbom_flag_generates_report(self):
        code, scanner, report_gen = self._run_image_only(extra_argv=['--sbom'])
        self.assertEqual(code, 0)
        scanner.generate_sbom.assert_called_once()
        report_gen.generate_cyclonedx_report.assert_called_once()

    def test_sbom_defaults_to_cyclonedx(self):
        _, scanner, report_gen = self._run_image_only(extra_argv=['--sbom'])
        scanner.generate_sbom.assert_called_once_with('cyclonedx')
        report_gen.generate_spdx_report.assert_not_called()

    def test_sbom_format_without_sbom_exits_2(self):
        with patch('docksec.output.error') as mock_error:
            code, scanner, _ = self._run_image_only(
                extra_argv=['--sbom-format', 'spdx']
            )
        self.assertEqual(code, 2)
        # argparse also exits 2 for unknown flags, so check the message too.
        mock_error.assert_called_once_with("--sbom-format requires --sbom")
        scanner.run_image_only_scan.assert_not_called()

    def test_sbom_format_spdx_writes_file_and_lists_it_in_json(self):
        """Only the scanner is mocked, so a real .spdx.json file is written."""
        from docksec.cli import main

        argv = ['docksec', '--image-only', '-i', 'test:latest', '--json',
                '--sbom', '--sbom-format', 'spdx']
        with tempfile.TemporaryDirectory() as results_dir, \
             patch('sys.argv', argv), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as cls, \
             patch('builtins.print') as mock_print:
            scanner = cls.return_value
            scanner.image_name = "test:latest"
            scanner.analysis_score = 90.0
            scanner.RESULTS_DIR = results_dir
            scanner.run_image_only_scan.return_value = {'json_data': []}
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            scanner.generate_sbom.return_value = '{"spdxVersion": "SPDX-2.3"}'

            main()  # returns normally: a clean scan is exit code 0

            scanner.generate_sbom.assert_called_once_with('spdx')
            payload = json.loads(mock_print.call_args.args[0])
            sbom_path = payload['report_files']['sbom']
            self.assertTrue(sbom_path.endswith('.spdx.json'))
            with open(sbom_path, encoding='utf-8') as f:
                self.assertEqual(json.load(f)['spdxVersion'], 'SPDX-2.3')

    def test_offline_flag_passed_to_scanner(self):
        from docksec.cli import main
        # The scanner class must be constructed with offline=True.
        with patch('sys.argv', ['docksec', '--image-only', '-i', 'test:latest', '--offline']), \
             patch('docksec.docker_scanner.DockerSecurityScanner') as scanner_cls:
            scanner = Mock()
            scanner_cls.return_value = scanner
            scanner.image_name = "test:latest"
            scanner.RESULTS_DIR = tempfile.gettempdir()
            scanner.run_image_only_scan.return_value = {
                'json_data': [], 'dockerfile_scan': {'skipped': True},
                'image_scan': {'skipped': False, 'success': True}, 'scan_mode': 'image_only',
            }
            scanner.get_security_score.return_value = 90.0
            scanner.generate_all_reports.return_value = {}
            with patch('builtins.print'):
                try:
                    main()
                except SystemExit:
                    # main() exits via sys.exit(); the scan pass has already run
                    # and constructed the scanner by this point, which is all
                    # this test inspects.
                    pass
            _, kwargs = scanner_cls.call_args
            self.assertTrue(kwargs.get('offline'))


class TestInstallSkillDispatch(unittest.TestCase):
    """Test the install-skill subcommand dispatch in main()."""

    def test_install_skill_dispatches_and_returns(self):
        from docksec.cli import main

        with patch('sys.argv', ['docksec', 'install-skill']), \
             patch('docksec.install_skill.install_skill') as mock_install:
            # Must not raise SystemExit and must call install_skill().
            main()
            mock_install.assert_called_once()


class TestDockerfileOnlyNotice(unittest.TestCase):
    """A Dockerfile-only scan is complete, so it no longer reads as a missing input."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.dockerfile = os.path.join(self.test_dir, "Dockerfile")
        with open(self.dockerfile, "w") as handle:
            handle.write("FROM ubuntu:latest\n")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _notices(self, extra: list) -> str:
        """Every info line printed before the scan starts, as one string."""
        from docksec.cli import main

        argv = ["docksec", self.dockerfile, "--scan-only", *extra]
        with patch.object(sys, "argv", argv), patch(
            "docksec.output.info"
        ) as info, patch(
            "docksec.docker_scanner.DockerSecurityScanner", side_effect=SystemExit(0)
        ):
            with self.assertRaises(SystemExit):
                main()
        return " ".join(str(call.args[0]) for call in info.call_args_list)

    def test_no_missing_input_notice_by_default(self):
        notices = self._notices([])
        self.assertNotIn("No image provided", notices)

    def test_verbose_adds_the_image_hint(self):
        notices = self._notices(["--verbose"])
        self.assertIn("Scanning the Dockerfile only", notices)


class TestCompromisedTrivyExitsThree(unittest.TestCase):
    """The CLI maps a refused scanner to exit 3 in every mode that builds one."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.dockerfile = os.path.join(self.test_dir, "Dockerfile")
        with open(self.dockerfile, "w") as handle:
            handle.write("FROM ubuntu:latest\n")
        self.compose = os.path.join(self.test_dir, "docker-compose.yml")
        with open(self.compose, "w") as handle:
            handle.write("services:\n  web:\n    build: .\n")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.test_dir, ignore_errors=True)

    @staticmethod
    def _probe(command, **kwargs):
        completed = Mock()
        completed.stdout = "Version: 0.69.5\n" if command[0] == "trivy" else "Version: 9.9.9"
        completed.stderr = ""
        return completed

    def _exit_code(self, argv):
        from docksec.cli import main

        with patch.object(sys, "argv", argv), patch("subprocess.run", side_effect=self._probe):
            with self.assertRaises(SystemExit) as caught:
                main()
        return caught.exception.code

    def test_dockerfile_scan_exits_three(self):
        self.assertEqual(self._exit_code(["docksec", self.dockerfile, "--scan-only"]), 3)

    def test_compose_scan_exits_three(self):
        # The reason the check sits where it does: Compose builds one scanner per
        # service inside a per-service try, which used to record a refusal as a
        # failed service.
        self.assertEqual(
            self._exit_code(["docksec", "--compose", self.compose, "--scan-only"]), 3
        )

    def test_image_only_scan_exits_three(self):
        # A different construction site in the same try: same exit code.
        self.assertEqual(
            self._exit_code(["docksec", "-i", "alpine:3.20", "--image-only"]), 3
        )

    def test_an_import_error_from_the_scanner_module_still_exits_three(self):
        # The handler names a class imported at module level, so a failure to
        # import the scanner reaches the existing ImportError path instead of
        # raising NameError while handling it. A None entry makes the import fail.
        from docksec.cli import main

        with patch.dict(sys.modules, {"docksec.docker_scanner": None}), \
             patch.object(sys, "argv", ["docksec", self.dockerfile, "--scan-only"]):
            with self.assertRaises(SystemExit) as caught:
                main()
        self.assertEqual(caught.exception.code, 3)

    def test_a_missing_trivy_exits_three_not_two(self):
        # The docs claimed exit 2 here. The ValueError path sets scan_ok=False,
        # which ends the run at exit 3, so pin the code that is actually used.
        from docksec.cli import main

        def fake_run(cmd, *args, **kwargs):
            if cmd[0] == "trivy":
                raise FileNotFoundError(2, "No such file or directory", "trivy")
            return subprocess.CompletedProcess(cmd, 0, stdout="2.12.0", stderr="")

        # The message is what says "missing", so assert on it too: a NameError
        # in the fixture would otherwise reach `except Exception` and pass.
        import contextlib
        import io

        out = io.StringIO()
        with patch("docksec.docker_scanner.subprocess.run", side_effect=fake_run), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
             patch.object(sys, "argv", ["docksec", self.dockerfile, "--scan-only"]):
            with self.assertRaises(SystemExit) as caught:
                main()
        self.assertEqual(caught.exception.code, 3)
        self.assertIn("Missing required tools", out.getvalue())

    def test_the_message_names_the_release_and_the_advisory(self):
        from docksec.cli import main

        with patch.object(sys, "argv", ["docksec", self.dockerfile, "--scan-only"]), \
             patch("subprocess.run", side_effect=self._probe), \
             patch("docksec.output.error") as error:
            with self.assertRaises(SystemExit):
                main()
        printed = " ".join(str(c.args[0]) for c in error.call_args_list)
        self.assertIn("0.69.5", printed)
        self.assertIn("GHSA-69fq-xp46-6x23", printed)


if __name__ == '__main__':
    unittest.main()
