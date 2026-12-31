"""Unit tests for DockerSecurityScanner class."""
import importlib.util
import unittest
import os
import subprocess
import tempfile
import json
from unittest.mock import Mock, patch
from pathlib import Path

# Import after mocking external dependencies
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from docksec.docker_scanner import (  # noqa: E402 - after the sys.path insert
    DockerSecurityScanner,
    refuse_compromised_release,
    trivy_version,
)
from docksec.errors import CompromisedScannerError  # noqa: E402


class TestDockerSecurityScanner(unittest.TestCase):
    """Test cases for DockerSecurityScanner."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_dockerfile = None
        self.test_dir = None
    
    def tearDown(self):
        """Clean up test fixtures."""
        if self.test_dir and os.path.exists(self.test_dir):
            import shutil
            shutil.rmtree(self.test_dir)
    
    def create_test_dockerfile(self, content="FROM ubuntu:latest"):
        """Create a temporary Dockerfile for testing."""
        self.test_dir = tempfile.mkdtemp()
        self.test_dockerfile = os.path.join(self.test_dir, "Dockerfile")
        with open(self.test_dockerfile, 'w') as f:
            f.write(content)
        return self.test_dockerfile
    
    @patch('docksec.docker_scanner.subprocess.run')
    def test_init_with_valid_inputs(self, mock_subprocess):
        """Test initialization with valid inputs."""
        # Mock subprocess calls for tool checking and docker image inspect
        mock_subprocess.return_value = Mock(returncode=0, stdout="Version: 0.60.0", stderr="")
        
        dockerfile = self.create_test_dockerfile()
        
        from docksec.docker_scanner import DockerSecurityScanner
        
        scanner = DockerSecurityScanner(dockerfile, "test:latest")
        # Compare resolved paths — on macOS tempfile returns /var/... but
        # _validate_file_path resolves it to /private/var/... via symlink.
        self.assertEqual(scanner.dockerfile_path, str(Path(dockerfile).resolve()))
        self.assertEqual(scanner.image_name, "test:latest")
        self.assertIsNone(scanner.analysis_score)
        # Should require docker, trivy, and hadolint
        self.assertIn('docker', scanner.required_tools)
        self.assertIn('trivy', scanner.required_tools)
        self.assertIn('hadolint', scanner.required_tools)

    @patch('docksec.docker_scanner.subprocess.run')
    def test_init_dockerfile_only(self, mock_subprocess):
        """Test initialization with only a Dockerfile (no image)."""
        mock_subprocess.return_value = Mock(returncode=0, stdout="Version: 0.60.0", stderr="")
        
        dockerfile = self.create_test_dockerfile()
        from docksec.docker_scanner import DockerSecurityScanner
        
        scanner = DockerSecurityScanner(dockerfile, None, scan_only=True)
        self.assertEqual(scanner.image_name, None)
        self.assertIn('hadolint', scanner.required_tools)
        self.assertIn('trivy', scanner.required_tools)
        self.assertNotIn('docker', scanner.required_tools)
    
    def test_validate_image_name(self):
        """Test image name validation."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        # Valid image names
        valid_names = ["nginx:latest", "myimage:v1.0", "registry/image:tag"]
        for name in valid_names:
            result = DockerSecurityScanner._validate_image_name(name)
            self.assertEqual(result, name)
        
        # Invalid image names
        invalid_names = ["", "../../etc/passwd", "image with spaces", "image\nnewline"]
        for name in invalid_names:
            with self.assertRaises(ValueError):
                DockerSecurityScanner._validate_image_name(name)
    
    def test_validate_file_path(self):
        """Test file path validation.

        Paths containing '..' are no longer rejected outright: the check blocked
        the legitimate monorepo invocation `docksec ../service/Dockerfile` while
        protecting nothing, since the path comes from the user's own command
        line and is read with their own permissions. Validation now resolves the
        path and rejects what cannot be scanned.
        """
        from docksec.docker_scanner import DockerSecurityScanner

        # Empty paths are rejected
        with self.assertRaises(ValueError):
            DockerSecurityScanner._validate_file_path("")

        # A directory is not a Dockerfile
        with self.assertRaises(ValueError):
            DockerSecurityScanner._validate_file_path(self.test_dir)

        # Valid path should work
        dockerfile = self.create_test_dockerfile()
        result = DockerSecurityScanner._validate_file_path(dockerfile)
        self.assertTrue(result.exists())

        # A relative path that traverses upward is valid input
        parent_relative = os.path.join(
            "..", os.path.basename(self.test_dir), "Dockerfile"
        )
        original_cwd = os.getcwd()
        try:
            os.chdir(self.test_dir)
            resolved = DockerSecurityScanner._validate_file_path(parent_relative)
            self.assertEqual(resolved, Path(dockerfile).resolve())
        finally:
            os.chdir(original_cwd)
    
    def test_validate_severity(self):
        """Test severity validation."""
        from docksec.docker_scanner import DockerSecurityScanner
        from docksec.enums import Severity

        # Valid severities
        for sev in Severity.values():
            result = DockerSecurityScanner._validate_severity(sev)
            self.assertIn(sev.upper(), result)
        
        # Invalid severity
        with self.assertRaises(ValueError):
            DockerSecurityScanner._validate_severity("INVALID")
        
        # Multiple valid severities
        result = DockerSecurityScanner._validate_severity("CRITICAL,HIGH")
        self.assertIn("CRITICAL", result)
        self.assertIn("HIGH", result)
    
    @patch('docksec.docker_scanner.subprocess.run')
    def test_check_tools_missing(self, mock_subprocess):
        """Test tool checking with missing tools."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        # Mock FileNotFoundError for missing tool
        mock_subprocess.side_effect = FileNotFoundError()
        
        self.create_test_dockerfile()
        
        if True:  # get_llm is no longer imported in docker_scanner (scoring is deterministic)
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.required_tools = ['docker', 'trivy']
            missing = scanner._check_tools()
            self.assertEqual(missing, ['docker', 'trivy'])
    
    @patch('docksec.docker_scanner.subprocess.run')
    def test_check_tools_present(self, mock_subprocess):
        """Test tool checking with all tools present."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        # Mock successful tool check
        mock_subprocess.return_value = Mock(returncode=0, stdout="Version: 0.60.0", stderr="")
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.required_tools = ['docker', 'trivy']
        missing = scanner._check_tools()
        self.assertEqual(missing, [])
    
    def test_get_tool_installation_instructions(self):
        """Test installation instructions for tools."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        
        # Test known tools
        docker_instructions = scanner._get_tool_installation_instructions('docker')
        self.assertIn('Docker', docker_instructions)
        
        trivy_instructions = scanner._get_tool_installation_instructions('trivy')
        self.assertIn('Trivy', trivy_instructions)
        
        hadolint_instructions = scanner._get_tool_installation_instructions('hadolint')
        self.assertIn('Hadolint', hadolint_instructions)
        
        # The hint names the asset for an arm64 host too, not just x86_64.
        self.assertIn("hadolint-Linux-arm64", hadolint_instructions)
        
        # Both hints name the installer path that exists: the module, not a
        # script at the repository root.
        for instructions in (trivy_instructions, hadolint_instructions):
            self.assertIn("python -m docksec.setup_external_tools", instructions)
            self.assertNotIn("python setup_external_tools.py", instructions)
        self.assertIsNotNone(importlib.util.find_spec("docksec.setup_external_tools"))
        
        # Test unknown tool
        unknown_instructions = scanner._get_tool_installation_instructions('unknown')
        self.assertIn('unknown', unknown_instructions)
    
    @patch('docksec.docker_scanner.defaultdict')
    @patch('docksec.docker_scanner.ui')
    def test_print_compact_vulnerability_summary_no_vulns(self, mock_ui, mock_defaultdict):
        """Test compact summary printing with no vulnerabilities."""
        from docksec.docker_scanner import DockerSecurityScanner

        # Mock defaultdict to return a plain dict
        mock_defaultdict.side_effect = lambda: {}

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner._print_compact_vulnerability_summary([])

        # Should report the no-vulnerabilities success message via the output layer
        mock_ui.success.assert_called()

    @patch('docksec.docker_scanner.ui')
    def test_print_compact_vulnerability_summary_with_vulns(self, mock_ui):
        """Test compact summary printing with vulnerabilities."""
        from docksec.docker_scanner import DockerSecurityScanner

        vulnerabilities = [
            {'Severity': 'CRITICAL'},
            {'Severity': 'CRITICAL'},
            {'Severity': 'HIGH'},
            {'Severity': 'MEDIUM'},
        ]

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner._print_compact_vulnerability_summary(vulnerabilities)

        # Should render the summary via the output layer
        mock_ui.detail.assert_called()
        combined_output = ' '.join(str(call) for call in mock_ui.detail.call_args_list)
        self.assertIn('CRITICAL', combined_output)

    @patch('docksec.docker_scanner.ui')
    def test_compact_summary_names_unrated_findings(self, mock_ui):
        from docksec.docker_scanner import DockerSecurityScanner

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner._print_compact_vulnerability_summary([{'Severity': 'HIGH'}, {'Severity': 'UNKNOWN'}])
        mock_ui.detail.assert_any_call("  Vulnerabilities: HIGH: 1 | UNKNOWN: 1 | Total: 2")

    def test_scan_results_cache_initialization(self):
        """Test ScanResultsCache initialization."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            self.assertIsNotNone(cache)
            self.assertEqual(cache.cache, {})
        finally:
            shutil.rmtree(temp_dir)
    
    def test_scan_results_cache_set_and_get(self):
        """Test ScanResultsCache set and get operations."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            
            # Set a value
            image_name = "test:latest"
            results = {"image": "test:latest", "vulnerabilities": []}
            cache.set(image_name, results)
            
            # Get the value
            retrieved = cache.get(image_name)
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved["image"], image_name)
        finally:
            shutil.rmtree(temp_dir)
    
    def test_scan_results_cache_get_key(self):
        """Test cache key generation."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            
            # Same image should produce same key
            key1 = cache.get_key("test:latest")
            key2 = cache.get_key("test:latest")
            self.assertEqual(key1, key2)
            
            # Different images should produce different keys
            key3 = cache.get_key("other:v1.0")
            self.assertNotEqual(key1, key3)
        finally:
            shutil.rmtree(temp_dir)
    
    def test_scan_results_cache_extra_identity(self):
        """Different extra identity (e.g. Dockerfile hash) means a cache miss."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil

        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            cache.set("sha256:abc", {"image": "test"}, extra="dockerfile-hash-1")

            self.assertIsNotNone(cache.get("sha256:abc", extra="dockerfile-hash-1"))
            self.assertIsNone(cache.get("sha256:abc", extra="dockerfile-hash-2"))
            self.assertIsNone(cache.get("sha256:abc"))
        finally:
            shutil.rmtree(temp_dir)

    def test_scan_results_cache_ttl_expiry(self):
        """Entries older than the TTL are treated as a miss and evicted."""
        from docksec.docker_scanner import ScanResultsCache
        from datetime import datetime, timedelta
        import tempfile
        import shutil

        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            cache.set("sha256:abc", {"image": "test"})

            # Age the entry beyond the TTL
            key = cache.get_key("sha256:abc")
            old = datetime.now() - timedelta(hours=cache.ttl_hours + 1)
            cache.cache[key]["timestamp"] = old.isoformat()
            cache._save_cache()

            self.assertIsNone(cache.get("sha256:abc"))
            self.assertNotIn(key, cache.cache)
        finally:
            shutil.rmtree(temp_dir)

    def test_scan_results_cache_non_finite_ttl_uses_default(self):
        """Non-finite TTL values must not crash cache lookups."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import os

        original = os.environ.get("DOCKSEC_CACHE_TTL_HOURS")
        try:
            for value in ("nan", "inf", "-inf"):
                with self.subTest(ttl=value), tempfile.TemporaryDirectory() as folder:
                    os.environ["DOCKSEC_CACHE_TTL_HOURS"] = value
                    cache = ScanResultsCache(folder)

                    self.assertEqual(cache.ttl_hours, cache.DEFAULT_TTL_HOURS)

                    cache.set("sha256:test", {"json_data": []})
                    self.assertIsNotNone(cache.get("sha256:test"))
        finally:
            if original is None:
                os.environ.pop("DOCKSEC_CACHE_TTL_HOURS", None)
            else:
                os.environ["DOCKSEC_CACHE_TTL_HOURS"] = original

    def test_scan_results_cache_persistence(self):
        """Test ScanResultsCache persistence to disk."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp()
        try:
            # Create cache and set value
            cache1 = ScanResultsCache(temp_dir)
            results = {"image": "test:latest", "score": 85}
            cache1.set("test:latest", results)
            
            # Create new cache instance from same directory
            cache2 = ScanResultsCache(temp_dir)
            retrieved = cache2.get("test:latest")
            
            # Should have persisted data
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved["image"], "test:latest")
        finally:
            shutil.rmtree(temp_dir)
    
    def test_scan_results_cache_invalid_json(self):
        """Test ScanResultsCache handles invalid JSON gracefully."""
        from docksec.docker_scanner import ScanResultsCache
        import tempfile
        import shutil
        import os
        
        temp_dir = tempfile.mkdtemp()
        try:
            cache_file = os.path.join(temp_dir, ".docksec_cache.json")
            
            # Write invalid JSON
            with open(cache_file, 'w') as f:
                f.write("{ invalid json }")
            
            # Should handle gracefully
            cache = ScanResultsCache(temp_dir)
            self.assertEqual(cache.cache, {})
        finally:
            shutil.rmtree(temp_dir)

    def test_scan_results_cache_ignores_valid_json_that_is_not_an_object(self):
        """A cache file holding non-object JSON is treated as empty."""
        from docksec.docker_scanner import ScanResultsCache

        for content in ("[]", "null", "123", '"text"'):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temp_dir:
                cache_file = os.path.join(temp_dir, ".docksec_cache.json")
                with open(cache_file, 'w', encoding='utf-8') as f:
                    f.write(content)

                cache = ScanResultsCache(temp_dir)
                self.assertEqual(cache.cache, {})
                self.assertIsNone(cache.get("test:latest"))
                cache.set("test:latest", {"ok": True})

                reloaded = ScanResultsCache(temp_dir)
                self.assertEqual(reloaded.get("test:latest")["results"], {"ok": True})

    def test_scan_results_cache_drops_non_object_entries(self):
        """Only dict cache entries are kept when loading a cache file."""
        from docksec.docker_scanner import ScanResultsCache
        from datetime import datetime

        with tempfile.TemporaryDirectory() as temp_dir:
            key = ScanResultsCache(temp_dir).get_key("img:1", "HIGH")
            payload = {
                key: {
                    "image": "img:1",
                    "severity": "HIGH",
                    "timestamp": datetime.now().isoformat(),
                    "results": {"ok": True},
                },
                "list-entry": [],
                "string-entry": "not a cache record",
            }
            with open(os.path.join(temp_dir, ".docksec_cache.json"), "w", encoding="utf-8") as f:
                json.dump(payload, f)

            cache = ScanResultsCache(temp_dir)
            self.assertEqual(list(cache.cache), [key])
            self.assertEqual(cache.get("img:1", "HIGH")["results"], {"ok": True})
            cache.clear_old(days=-1)
            self.assertEqual(cache.cache, {})

    def test_scan_results_cache_get_ignores_non_object_entry(self):
        """A malformed in-memory cache entry is treated as a miss and cleared."""
        from docksec.docker_scanner import ScanResultsCache

        with tempfile.TemporaryDirectory() as temp_dir:
            cache = ScanResultsCache(temp_dir)
            key = cache.get_key("img:1", "HIGH")
            cache.cache[key] = ["not", "a", "dict"]
            self.assertIsNone(cache.get("img:1", "HIGH"))
            cache.clear_old()
            self.assertEqual(cache.cache, {})
    
    def test_scan_results_cache_clear_old(self):
        """Test clearing old cache entries."""
        from docksec.docker_scanner import ScanResultsCache
        from datetime import datetime, timedelta
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp()
        try:
            cache = ScanResultsCache(temp_dir)
            
            # Add entry with old timestamp
            old_date = (datetime.now() - timedelta(days=10)).isoformat()
            cache.cache["old_key"] = {"timestamp": old_date, "image": "old"}
            
            # Add recent entry
            recent_date = datetime.now().isoformat()
            cache.cache["new_key"] = {"timestamp": recent_date, "image": "new"}
            
            # Clear old entries (default 7 days)
            cache.clear_old(days=7)
            
            # Old entry should be removed, new should remain
            self.assertNotIn("old_key", cache.cache)
            self.assertIn("new_key", cache.cache)
        finally:
            shutil.rmtree(temp_dir)
    
    @patch('docksec.docker_scanner.subprocess.run')
    def test_scoring_is_always_deterministic(self, mock_subprocess):
        """Scoring never calls a model.

        Asking a model to "Score Docker security 1-100" meant two runs over
        identical inputs could disagree, which is indefensible for a number a CI
        gate and a compliance report both depend on.
        """
        mock_subprocess.return_value = Mock(returncode=0, stdout="Version: 0.60.0", stderr="")
        dockerfile = self.create_test_dockerfile()

        from docksec.docker_scanner import DockerSecurityScanner

        scanner = DockerSecurityScanner(dockerfile, "test:latest")
        self.assertIsNone(scanner.score_chain)

    @patch('docksec.docker_scanner.subprocess.run')
    def test_identical_inputs_produce_identical_scores(self, mock_subprocess):
        mock_subprocess.return_value = Mock(returncode=0, stdout="Version: 0.60.0", stderr="")
        dockerfile = self.create_test_dockerfile()

        from docksec.docker_scanner import DockerSecurityScanner

        results = {
            "dockerfile_scan": {"success": False, "output": "x", "skipped": False},
            "image_scan": {"success": True, "output": "", "skipped": False},
            "json_data": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH"}],
            "dockerfile_path": dockerfile,
        }
        scanner = DockerSecurityScanner(dockerfile, "test:latest")
        scores = {scanner.get_security_score(results) for _ in range(5)}
        self.assertEqual(len(scores), 1, f"score varied across runs: {scores}")

    @patch('docksec.docker_scanner.subprocess.run')
    def test_scan_image_json_success(self, mock_run):
        """Test successful JSON image scan."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        mock_run.return_value = Mock(
            returncode=0, 
            stdout=json.dumps({"Results": [{"Target": "test", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH"}]}]}),
            stderr=""
        )
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        
        success, results = scanner.scan_image_json()
        self.assertTrue(success)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['VulnerabilityID'], "CVE-1")

    @patch('docksec.docker_scanner.subprocess.run')
    def test_generate_sbom_requests_the_chosen_trivy_format(self, mock_run):
        """The SBOM format decides the value after Trivy's --format flag."""
        from docksec.docker_scanner import DockerSecurityScanner

        mock_run.return_value = Mock(returncode=0, stdout="{}", stderr="")
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"

        for call_args, trivy_format in [
            ([], "cyclonedx"),  # no argument keeps the original behaviour
            (["cyclonedx"], "cyclonedx"),
            (["spdx"], "spdx-json"),
        ]:
            with self.subTest(call_args=call_args):
                self.assertEqual(scanner.generate_sbom(*call_args), "{}")
                self.assertEqual(
                    mock_run.call_args.args[0],
                    ["trivy", "image", "--format", trivy_format,
                     "--no-progress", "--skip-version-check", "--quiet",
                     "test:latest"],
                )

    @patch('docksec.docker_scanner.subprocess.run')
    def test_run_image_only_scan(self, mock_run):
        """Test image-only scan workflow."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        mock_run.side_effect = [
            Mock(returncode=0, stdout="Trivy output", stderr=""), # scan_image
            Mock(returncode=0, stdout=json.dumps({"Results": []}), stderr="") # scan_image_json
        ]
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = None
        scanner.use_cache = False
        
        results = scanner.run_image_only_scan()
        self.assertEqual(results['image_name'], "test:latest")
        self.assertTrue(results['image_scan']['success'])

    @patch('docksec.findings.scan_dockerfile_findings', return_value=([], []))
    @patch('docksec.docker_scanner.subprocess.run')
    def test_failed_json_run_fails_the_image_scan(self, mock_run, _findings):
        """The findings come from the JSON run, so its failure must not look clean."""
        from docksec import completeness
        from docksec.docker_scanner import DockerSecurityScanner, ScanResultsCache

        failures = {
            "exit code without output": Mock(returncode=1, stdout="", stderr=""),
            "unreadable output": Mock(returncode=0, stdout='{"Results', stderr=""),
            "timeout": subprocess.TimeoutExpired("trivy", 600),
        }
        for method in ("run_image_only_scan", "run_full_scan"):
            for reason, json_run in failures.items():
                with self.subTest(method=method, reason=reason), \
                     tempfile.TemporaryDirectory() as folder:
                    scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
                    scanner.image_name = "test:latest"
                    scanner.dockerfile_path = None
                    scanner.use_cache = True
                    scanner.cache = ScanResultsCache(folder)
                    scanner._cache_image_id = Mock(return_value="sha256:abc")
                    mock_run.side_effect = [Mock(returncode=0, stdout="ok", stderr=""), json_run]

                    results = getattr(scanner, method)()

                    gaps = completeness.build(results).to_dict()
                    self.assertTrue(gaps["has_detection_gap"])
                    self.assertEqual(scanner.cache.cache, {})

    @patch('docksec.findings.scan_dockerfile_findings')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image', return_value=(True, "ok"))
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image_json', return_value=(True, []))
    def test_failed_dockerfile_scanner_is_not_cached(self, _json, _image, mock_findings):
        """The next run has to try again, or its findings stay missing for a day."""
        from docksec.docker_scanner import DockerSecurityScanner, ScanResultsCache

        finding = {"VulnerabilityID": "DL3008", "Severity": "MEDIUM",
                   "Title": "Pin versions in apt get install", "PkgName": "dockerfile"}
        mock_findings.side_effect = [([], ["Hadolint timed out"]), ([finding], [])]
        with tempfile.TemporaryDirectory() as folder:
            scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
            scanner.image_name = "test:latest"
            scanner.dockerfile_path = "Dockerfile"
            scanner.use_cache = True
            scanner.cache = ScanResultsCache(folder)
            scanner._cache_image_id = Mock(return_value="sha256:abc")

            failed, complete, cached = (scanner.run_full_scan() for _ in range(3))

        self.assertEqual(failed["dockerfile_scan_errors"], ["Hadolint timed out"])
        self.assertEqual(complete["json_data"], [finding])
        # A complete result with findings is still cached: the third run scans nothing.
        self.assertEqual(cached["json_data"], [finding])
        self.assertEqual(mock_findings.call_count, 2)

    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image', return_value=(True, "ok"))
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image_json')
    def test_online_scan_does_not_reuse_an_offline_result(self, mock_json, _image):
        """An --offline scan can use an old Trivy database, so it can miss findings."""
        from docksec.docker_scanner import DockerSecurityScanner, ScanResultsCache

        finding = {"VulnerabilityID": "CVE-2026-0001", "Severity": "CRITICAL"}
        for method in ("run_image_only_scan", "run_full_scan"):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as folder:
                scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
                scanner.image_name = "test:latest"
                scanner.dockerfile_path = None
                scanner.use_cache = True
                scanner.cache = ScanResultsCache(folder)
                scanner._cache_image_id = Mock(return_value="sha256:abc")
                mock_json.reset_mock()
                mock_json.side_effect = [(True, []), (True, [finding])]

                found = []
                for offline in (True, False, True, False):
                    scanner.offline = offline
                    found.append(getattr(scanner, method)()["json_data"])

                self.assertEqual(found, [[], [finding], [], [finding]])
                # Each mode still reuses its own result.
                self.assertEqual(mock_json.call_count, 2)

    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image', return_value=(True, "ok"))
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image_json')
    def test_result_cached_without_a_scan_mode_is_not_reused(self, mock_json, _image):
        """Such an entry may come from an --offline scan run before the upgrade."""
        from docksec.docker_scanner import DockerSecurityScanner, ScanResultsCache

        finding = {"VulnerabilityID": "CVE-2026-0001", "Severity": "CRITICAL"}
        mock_json.return_value = (True, [finding])
        old_keys = {"run_image_only_scan": "", "run_full_scan": "no-dockerfile"}
        for method, old_extra in old_keys.items():
            with self.subTest(method=method), tempfile.TemporaryDirectory() as folder:
                scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
                scanner.image_name = "test:latest"
                scanner.dockerfile_path = None
                scanner.use_cache = True
                scanner.cache = ScanResultsCache(folder)
                scanner._cache_image_id = Mock(return_value="sha256:abc")
                scanner.cache.set("sha256:abc", {"json_data": []}, "CRITICAL,HIGH", extra=old_extra)

                results = getattr(scanner, method)()

                self.assertEqual(results["json_data"], [finding])

    @patch('docksec.findings.scan_dockerfile_findings')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image_json')
    def test_run_full_scan(self, mock_json, mock_image, mock_findings):
        """Test full scan workflow.

        The Dockerfile pass now yields structured findings from Hadolint and
        Trivy's config scanner rather than a text blob, so it is mocked at
        docksec.findings.scan_dockerfile_findings.
        """
        from docksec.docker_scanner import DockerSecurityScanner

        mock_findings.return_value = ([], [])
        mock_image.return_value = (True, "output")
        mock_json.return_value = (True, [])

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = "Dockerfile"
        scanner.use_cache = False

        results = scanner.run_full_scan()
        self.assertEqual(results['image_name'], "test:latest")
        # No findings and no scanner errors: the Dockerfile pass succeeded.
        self.assertTrue(results['dockerfile_scan']['success'])

    @patch('docksec.findings.scan_dockerfile_findings')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image_json')
    def test_run_full_scan_merges_dockerfile_findings(self, mock_json, mock_image, mock_findings):
        """Dockerfile findings must land in json_data so they reach scoring,
        reports, SARIF, and the --fail-on gate."""
        from docksec.docker_scanner import DockerSecurityScanner

        mock_findings.return_value = ([
            {
                "VulnerabilityID": "DS002",
                "Severity": "HIGH",
                "Title": "Image user should not be 'root'",
                "PkgName": "dockerfile",
                "Line": 7,
            }
        ], [])
        mock_image.return_value = (True, "output")
        mock_json.return_value = (True, [])

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = "Dockerfile"
        scanner.use_cache = False

        results = scanner.run_full_scan()
        ids = [v["VulnerabilityID"] for v in results["json_data"]]
        self.assertIn("DS002", ids)
        self.assertFalse(results['dockerfile_scan']['success'])

    @patch('docksec.docker_scanner.subprocess.run')
    def test_run_image_only_scan_records_os_package_inventory(self, mock_run):
        """The inventory flag from the Trivy report must land in
        results['image_scan'] on the image-only path."""
        from docksec.docker_scanner import DockerSecurityScanner

        distroless = {
            "Metadata": {},
            "Results": [{"Target": "app/binary", "Class": "lang-pkgs"}],
        }
        mock_run.side_effect = [
            Mock(returncode=0, stdout="Trivy output", stderr=""),  # scan_image
            Mock(returncode=0, stdout=json.dumps(distroless), stderr=""),
        ]

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = None
        scanner.use_cache = False

        results = scanner.run_image_only_scan()
        self.assertIs(results['image_scan']['os_package_inventory'], False)

    @patch('docksec.findings.scan_dockerfile_findings')
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image')
    @patch('docksec.docker_scanner.subprocess.run')
    def test_run_full_scan_records_os_package_inventory(
        self, mock_run, mock_image, mock_findings
    ):
        """The inventory flag must land in results['image_scan'] on the
        full-scan path too (scan_image_json itself is not mocked here)."""
        from docksec.docker_scanner import DockerSecurityScanner

        mock_findings.return_value = ([], [])
        mock_image.return_value = (True, "output")
        slim = {
            "Metadata": {"OS": {"Family": "debian"}},
            "Results": [{"Target": "test (debian)", "Class": "os-pkgs"}],
        }
        mock_run.return_value = Mock(
            returncode=0, stdout=json.dumps(slim), stderr=""
        )

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = "Dockerfile"
        scanner.use_cache = False

        results = scanner.run_full_scan()
        self.assertIs(results['image_scan']['os_package_inventory'], True)

    @patch('docksec.docker_scanner.subprocess.run')
    def test_empty_stdout_is_unknown_and_never_leaks_stale_flag(self, mock_run):
        """Empty Trivy stdout is explicitly unknown (None), does not
        mark a clean scan incomplete, and must not inherit a previous
        scan's flag."""
        from docksec import completeness as completeness_mod
        from docksec.docker_scanner import DockerSecurityScanner

        mock_run.side_effect = [
            Mock(returncode=0, stdout="Trivy output", stderr=""),  # scan_image
            Mock(returncode=0, stdout="", stderr=""),  # scan_image_json
        ]

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = None
        scanner.use_cache = False
        scanner._os_package_inventory = True  # stale value from a prior scan

        results = scanner.run_image_only_scan()
        self.assertIn('os_package_inventory', results['image_scan'])
        self.assertIsNone(results['image_scan']['os_package_inventory'])

        record = completeness_mod.build(results)
        self.assertNotIn(
            "NO_OS_PACKAGE_INVENTORY",
            [gap["code"] for gap in record.gaps],
        )
        self.assertTrue(record.is_complete)

    @patch(
        'docksec.docker_scanner.DockerSecurityScanner.scan_image_json'
    )
    @patch('docksec.docker_scanner.DockerSecurityScanner.scan_image')
    def test_image_only_scan_keeps_flag_when_json_pass_fails(
        self, mock_image, mock_json
    ):
        """A confirmed inventory flag must survive a JSON pass that
        fails after parsing the report, on the image-only path."""
        from docksec.docker_scanner import DockerSecurityScanner

        mock_image.return_value = (True, "output")

        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.dockerfile_path = None
        scanner.use_cache = False

        def failing_json(severity="CRITICAL,HIGH"):
            scanner._os_package_inventory = False
            return False, None

        mock_json.side_effect = failing_json
        results = scanner.run_image_only_scan()
        self.assertIs(results['image_scan']['os_package_inventory'], False)

    @patch('docksec.docker_scanner.subprocess.run')
    def test_advanced_scan_success(self, mock_run):
        """Test successful advanced scan."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        mock_run.return_value = Mock(returncode=0, stdout="Target: test\nvulnerabilities: 10", stderr="")
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        
        results = scanner.advanced_scan()
        self.assertTrue(results['success'])
        self.assertIn("Target: test", results['output'])

    @patch('docksec.score_calculator.SecurityScoreCalculator')
    def test_get_security_score_local(self, mock_calc_class):
        """Test local security score calculation."""
        from docksec.docker_scanner import DockerSecurityScanner
        
        # Mock calculator instance and its method
        mock_calc = Mock()
        mock_calc.get_score_breakdown.return_value = {
            'dockerfile': 100.0,
            'vulnerabilities': 100.0,
            'configuration': 100.0,
            'overall': 100.0
        }
        mock_calc_class.return_value = mock_calc
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.score_chain = None
        
        results = {
            'dockerfile_scan': {'success': True},
            'json_data': []
        }
        
        score = scanner.get_security_score(results)
        self.assertEqual(score, 100.0)

    @patch('docksec.report_generator.ReportGenerator')
    def test_generate_all_reports(self, mock_report_gen_class):
        """Test generating all report formats."""
        from docksec.docker_scanner import DockerSecurityScanner
    
        # Mock the generator instance and its return value
        mock_gen = Mock()
        mock_gen.generate_all_reports.return_value = {
            'json': 'report.json',
            'csv': 'report.csv',
            'pdf': 'report.pdf',
            'html': 'report.html'
        }
        mock_report_gen_class.return_value = mock_gen
    
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        scanner.image_name = "test:latest"
        scanner.analysis_score = 90
        scanner.RESULTS_DIR = "/tmp"
    
        results = {'json_data': []}
        # Mock get_security_score to avoid LLM call
        with patch.object(DockerSecurityScanner, 'get_security_score', return_value=90.0):
            report_paths = scanner.generate_all_reports(results)
        
        self.assertEqual(report_paths['json'], "report.json")
        self.assertEqual(report_paths['html'], "report.html")
        # Default run delegates with formats=None (all formats).
        mock_gen.generate_all_reports.assert_called_once_with(results, formats=None)

    def test_calculate_local_score(self):
        """Test the local scoring logic."""
        from docksec.docker_scanner import DockerSecurityScanner
        from docksec.enums import Severity
        
        scanner = DockerSecurityScanner.__new__(DockerSecurityScanner)
        
        results = {
            'dockerfile_scan': {'success': False, 'output': 'DL3000\nDL3001'},
            'json_data': [
                {'Severity': Severity.CRITICAL},
                {'Severity': Severity.HIGH}
            ],
            'dockerfile_path': None
        }
        
        # We need to mock SecurityScoreCalculator because it's used inside
        with patch('docksec.score_calculator.SecurityScoreCalculator') as mock_calc_class:
            mock_calc = Mock()
            mock_calc.get_score_breakdown.return_value = {
                'dockerfile': 90.0,
                'vulnerabilities': 85.0,
                'configuration': 80.0,
                'overall': 85.5
            }
            mock_calc_class.return_value = mock_calc
            
            score = scanner._calculate_local_score(results)
            self.assertEqual(score, 85.5)


class TestCompromisedScannerRelease(unittest.TestCase):
    """A compromised Trivy is refused, and only an exact version is refused."""

    def test_the_version_line_is_parsed(self):
        output = "Version: 0.69.5\nVulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-03-01\n"
        self.assertEqual(trivy_version(output), "0.69.5")

    def test_a_release_that_merely_starts_with_a_compromised_number_is_allowed(self):
        for output in ("Version: 0.69.40", "Version: 0.69.50", "Version: 0.69.41"):
            self.assertEqual(trivy_version(output), output.split()[-1])
            refuse_compromised_release("trivy", output)  # does not raise

    def test_a_number_off_the_version_line_does_not_match(self):
        # Neither number sits on an anchored Version: line, so neither is read
        # as the release; with no release to read, the check fails closed.
        for output in ("Vulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-03-01",
                       "Java DB: 0.69.4-bundled"):
            self.assertIsNone(trivy_version(output))
            with self.assertRaises(CompromisedScannerError):
                refuse_compromised_release("trivy", output)
    def test_indented_prefixed_and_bare_versions_are_read(self):
        for output in ("  Version: 0.69.5\n", "trivy 0.69.5\n",
                       "Version: 0.69.5\r\nVulnerability DB:\n  Version: 2\n",
                       "WARN a warning line came first\nVersion: 0.69.5\n"):
            self.assertEqual(trivy_version(output), "0.69.5")
            with self.assertRaises(CompromisedScannerError):
                refuse_compromised_release("trivy", output)

    def test_a_bare_number_without_the_tool_name_fails_closed(self):
        # A release token alone could be another component's version.
        self.assertIsNone(trivy_version("0.69.5\n"))
        with self.assertRaises(CompromisedScannerError):
            refuse_compromised_release("trivy", "0.69.5\n")

    def test_an_unindented_version_wins_over_a_database_section(self):
        output = ("Checks Bundle: 2026-03-01\n  Version: 1.2.3\n"
                  "Vulnerability DB:\n  Version: 2\nVersion: 0.69.5\n")
        self.assertEqual(trivy_version(output), "0.69.5")
        with self.assertRaises(CompromisedScannerError):
            refuse_compromised_release("trivy", output)

    def test_the_real_version_output_of_the_shipped_image_is_read(self):
        # Verbatim, captured twice from the image DockSec publishes:
        #   docker run --rm --entrypoint trivy ghcr.io/owasp/docksec:latest --version
        #   → "Version: 0.74.0" (the same after `trivy fs --download-db-only`, so
        #   --version prints no database section: this fixture is the whole answer).
        fixtures = Path(__file__).parent / "fixtures"
        output = (fixtures / "trivy_version_shipped_image.txt").read_text(encoding="utf-8")
        self.assertEqual(output.splitlines()[0], "Version: 0.74.0")
        self.assertEqual(trivy_version(output), "0.74.0")
        refuse_compromised_release("trivy", output)  # does not raise

    def test_a_database_section_does_not_supply_the_release(self):
        # Not captured output: a tolerance case, because other Trivy subcommands
        # and versions do print a database block, and its indented `Version: 2`
        # must not be read as the scanner's release.
        fixture = (Path(__file__).parent / "fixtures" /
                   "trivy_version_db_section_synthetic.txt")
        output = fixture.read_text(encoding="utf-8")
        self.assertEqual(trivy_version(output), "0.74.0")
        refuse_compromised_release("trivy", output)  # does not raise

    def test_a_suffixed_compromised_release_is_still_refused(self):
        # It came from the compromised release line, whatever the suffix says.
        for output in ("Version: 0.69.5+build1\n", "Version: 0.69.5-rc1\n",
                       "Version: 0.69.4+build.9\n"):
            with self.assertRaises(CompromisedScannerError) as caught:
                refuse_compromised_release("trivy", output)
            self.assertIn(output.split()[-1], str(caught.exception))

    def test_a_suffix_on_a_clean_release_is_allowed(self):
        for output in ("Version: 0.70.0-rc.1\n", "Version: 0.70.0+build5\n"):
            refuse_compromised_release("trivy", output)  # does not raise

    def test_only_trivy_is_checked(self):
        refuse_compromised_release("hadolint", "Haskell Dockerfile Linter 2.15.1")
        self.assertIsNone(trivy_version("Haskell Dockerfile Linter 2.15.1"))

    def test_a_compromised_trivy_is_refused_and_named(self):
        with self.assertRaises(CompromisedScannerError) as caught:
            refuse_compromised_release("trivy", "Version: 0.69.5\n")
        message = str(caught.exception)
        self.assertIn("0.69.5", message)
        self.assertIn("GHSA-69fq-xp46-6x23", message)

    def test_a_trivy_whose_version_cannot_be_read_fails_closed(self):
        with self.assertRaises(CompromisedScannerError) as caught:
            refuse_compromised_release("trivy", "trivy: something unexpected\n")
        self.assertIn("Could not determine", str(caught.exception))

    def test_a_newer_trivy_passes_the_refusal(self):
        refuse_compromised_release("trivy", "Version: 0.69.40\n")

    def test_a_missing_trivy_is_reported_as_missing_not_refused(self):
        def run(command, **kwargs):
            if command[0] == "trivy":
                raise FileNotFoundError("trivy")
            completed = Mock()
            completed.stdout = "Version: 9.9.9"
            completed.stderr = ""
            return completed

        with patch("docksec.docker_scanner.subprocess.run", side_effect=run):
            with self.assertRaises(ValueError) as caught:
                DockerSecurityScanner(None, "alpine:3.20")
        self.assertIn("trivy", str(caught.exception))
        self.assertNotIsInstance(caught.exception, CompromisedScannerError)

    def test_the_probe_that_decides_is_the_one_check_tools_already_ran(self):
        calls = []

        def run(command, **kwargs):
            calls.append(command[0])
            completed = Mock()
            completed.stdout = "Version: 0.69.5" if command[0] == "trivy" else "Version: 9.9.9"
            completed.stderr = ""
            return completed

        with patch("docksec.docker_scanner.subprocess.run", side_effect=run):
            with self.assertRaises(CompromisedScannerError):
                DockerSecurityScanner(None, "alpine:3.20")
        self.assertEqual(calls.count("trivy"), 1, "one probe per tool, not two")


class TestFilterScanResultsNullFields(unittest.TestCase):
    """JSON null fields in Trivy output must not crash result filtering."""

    def _scanner(self):
        return object.__new__(DockerSecurityScanner)

    def test_null_results_and_vulnerabilities(self):
        scanner = self._scanner()
        self.assertEqual(scanner._filter_scan_results({"Results": None}), [])
        self.assertEqual(
            scanner._filter_scan_results(
                {"Results": [{"Target": "img", "Vulnerabilities": None}]}
            ),
            [],
        )

    def test_null_cvss_and_nvd(self):
        scanner = self._scanner()
        for cvss in (None, {"nvd": None}):
            filtered = scanner._filter_scan_results(
                {
                    "Results": [
                        {
                            "Target": "img",
                            "Vulnerabilities": [
                                {"VulnerabilityID": "CVE-2024-0001", "CVSS": cvss}
                            ],
                        }
                    ]
                }
            )
            self.assertEqual(len(filtered), 1)
            self.assertIsNone(filtered[0]["CVSS"])


if __name__ == '__main__':
    unittest.main()
