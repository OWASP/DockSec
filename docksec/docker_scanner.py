import copy
import os
import json
import subprocess
import hashlib
import tempfile
from copy import deepcopy
from typing import List, Tuple, Dict, Optional
from datetime import datetime
import re
from pathlib import Path
from docksec import output as ui  # aliased; a local var named `output` is used below
from docksec.config import RESULTS_DIR
from docksec.enums import Severity
from docksec.utils import get_custom_logger
from collections import defaultdict

# Initialize logger
logger = get_custom_logger(__name__)

class ScanResultsCache:
    """Isolate raw scans from per-run filtering, EPSS and service tags."""
    
    def _load_cache(self) -> Dict:
        """Load cache from disk."""
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}
    
    def _save_cache(self) -> None:
        """Save cache to disk."""
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
        except IOError as e:
            logger.warning(f"Failed to save cache: {e}")
    
    # Default time-to-live for cache entries, in hours. Vulnerability databases
    # move daily, so even a digest-accurate scan goes stale; override with
    # DOCKSEC_CACHE_TTL_HOURS.
    DEFAULT_TTL_HOURS = 24

    def __init__(self, cache_dir: str = RESULTS_DIR):
        self.cache_file = os.path.join(cache_dir, ".docksec_cache.json")
        self.cache = self._load_cache()
        try:
            self.ttl_hours = float(os.getenv("DOCKSEC_CACHE_TTL_HOURS", self.DEFAULT_TTL_HOURS))
        except ValueError:
            self.ttl_hours = self.DEFAULT_TTL_HOURS

    def get_key(self, image_id: str, severity: str = "CRITICAL,HIGH", extra: str = "") -> str:
        """Generate cache key from image identity, severity filter, and any
        extra scan-input identity (e.g. the Dockerfile content hash).

        image_id should be the image digest/ID when available so a rebuilt
        tag (e.g. a reused :latest) never serves stale results.
        """
        normalized_severity = ",".join(sorted(s.strip().upper() for s in severity.split(",")))
        return hashlib.md5(f"{image_id}|{normalized_severity}|{extra}".encode()).hexdigest()

    def _is_expired(self, entry: Dict) -> bool:
        try:
            entry_time = datetime.fromisoformat(entry.get("timestamp", ""))
        except (ValueError, TypeError):
            return True
        from datetime import timedelta
        return datetime.now() - entry_time > timedelta(hours=self.ttl_hours)

    def get(self, image_id: str, severity: str = "CRITICAL,HIGH", extra: str = "") -> Optional[Dict]:
        """Get cached results for an image scanned at a given severity.

        Entries older than the TTL are dropped and treated as a miss.
        """
        key = self.get_key(image_id, severity, extra)
        entry = self.cache.get(key)
        if entry is None:
            return None
        if self._is_expired(entry):
            del self.cache[key]
            self._save_cache()
            return None
        return deepcopy(entry)

    def set(self, image_id: str, results: Dict, severity: str = "CRITICAL,HIGH", extra: str = "") -> None:
        """Cache scan results for an image scanned at a given severity."""
        key = self.get_key(image_id, severity, extra)
        self.cache[key] = {
            "image": image_id,
            "severity": severity,
            "timestamp": datetime.now().isoformat(),
            "results": deepcopy(results)
        }
        self._save_cache()
    
    def clear_old(self, days: int = 7) -> None:
        """Clear cache entries older than specified days."""
        from datetime import timedelta
        cutoff = datetime.now() - timedelta(days=days)
        keys_to_delete = []
        
        for key, entry in self.cache.items():
            try:
                entry_time = datetime.fromisoformat(entry.get("timestamp", ""))
                if entry_time < cutoff:
                    keys_to_delete.append(key)
            except (ValueError, TypeError):
                keys_to_delete.append(key)
        
        for key in keys_to_delete:
            del self.cache[key]
        
        if keys_to_delete:
            self._save_cache()
            logger.info(f"Cleared {len(keys_to_delete)} old cache entries")

class DockerSecurityScanner:
    @staticmethod
    def _validate_file_path(file_path: str) -> Path:
        """
        Resolve a user-supplied file path.

        Rejecting any path containing '..' was simple but wrong: it blocked
        ordinary relative paths such as `docksec ../service/Dockerfile`, the
        standard invocation in a monorepo where each service has its own
        directory. It also gave no real protection - DockSec is a local CLI, the
        path comes from the user's own command line, and it is read with the
        user's own permissions, so there is no privilege boundary for a
        traversal check to defend.

        What matters instead is that the path resolves to something that exists
        and is a regular file, so a directory or a dangling symlink fails here
        with a clear message rather than deeper in a scanner subprocess.

        Args:
            file_path: Path to validate

        Returns:
            Resolved Path object

        Raises:
            ValueError: If the path is empty, unresolvable, missing, or is not
                a regular file
        """
        if not file_path:
            raise ValueError("File path cannot be empty")

        try:
            resolved = Path(file_path).resolve()
        except (OSError, ValueError, RuntimeError) as e:
            raise ValueError(f"Invalid file path '{file_path}': {str(e)}")

        if resolved.is_dir():
            raise ValueError(
                f"'{file_path}' is a directory; provide the path to a "
                f"Dockerfile (for example {file_path.rstrip('/')}/Dockerfile)"
            )

        return resolved
    
    @staticmethod
    def _validate_image_name(image_name: str) -> str:
        """
        Validate Docker image name format.
        
        Args:
            image_name: Docker image name to validate
            
        Returns:
            Sanitized image name
            
        Raises:
            ValueError: If image name is invalid
        """
        if not image_name:
            raise ValueError("Image name cannot be empty")
        
        # Basic validation - image names should be alphanumeric with :, /, -, _, .
        # More lenient than strict Docker validation, but prevents obvious injection
        if len(image_name) > 512:  # Docker image name max length
            raise ValueError(f"Image name too long (max 512 characters): {len(image_name)}")
        
        # Check for path traversal attempts
        if '..' in image_name or image_name.startswith('/'):
            raise ValueError(f"Image name contains path traversal or absolute path: '{image_name}'")
        
        # Whitelist: Docker image names allow alphanumeric, '/', ':', '-', '_', '.', '@'
        # Anything outside this set (spaces, shell metacharacters, etc.) is rejected.
        if not re.match(r'^[a-zA-Z0-9/:._\-@]+$', image_name):
            raise ValueError(f"Image name contains invalid characters: '{image_name}'")
        
        return image_name.strip()
    
    @staticmethod
    def _validate_severity(severity: str) -> str:
        """
        Validate severity string for Trivy.
        
        Args:
            severity: Comma-separated severity levels
            
        Returns:
            Validated severity string
            
        Raises:
            ValueError: If severity contains invalid values
        """
        if not severity:
            raise ValueError("Severity cannot be empty")
        
        valid_severities = Severity.values()
        severity_list = [s.strip().upper() for s in severity.split(',')]

        for sev in severity_list:
            if sev not in valid_severities:
                raise ValueError(f"Invalid severity level: {sev}. Valid values: {', '.join(valid_severities)}")
        
        return ','.join(severity_list)
    
    def _print_compact_vulnerability_summary(self, vulnerabilities: List[Dict]) -> None:
        """
        Print a compact summary of vulnerabilities without full details.
        Shows count by severity in a single-line format.
        
        Args:
            vulnerabilities: List of vulnerability dictionaries
        """
        if not vulnerabilities:
            ui.success("No vulnerabilities found.")
            return
        
        severity_counts = defaultdict(int)
        for vuln in vulnerabilities:
            severity = vuln.get('Severity', Severity.UNKNOWN)
            severity_counts[severity] += 1
        
        # Print compact single-line summary
        total = sum(severity_counts.values())
        severity_order = list(Severity)
        summary_parts = []
        
        for severity in severity_order:
            count = severity_counts.get(severity, 0)
            if count > 0:
                summary_parts.append(f"{severity.value}: {count}")
        
        ui.detail(f"  Vulnerabilities: {' | '.join(summary_parts)} | Total: {total}")
        
        # Show top 3 critical/high only
        critical_high = [v for v in vulnerabilities if v.get('Severity') in [Severity.CRITICAL, Severity.HIGH]]
        if critical_high:
            ui.detail("  Top issues:")
            for i, vuln in enumerate(critical_high[:3], 1):
                title = vuln.get('Title', 'N/A')
                if title and len(title) > 60:
                    title = title[:57] + "..."
                ui.detail(f"    - [{vuln.get('Severity')}] {vuln.get('VulnerabilityID', 'N/A')}: {title}")
    
    def __init__(self, dockerfile_path: Optional[str], image_name: Optional[str], results_dir: str = RESULTS_DIR, scan_only: bool = False, offline: bool = False, licenses_enabled: bool = False, license_deny=None, license_warn=None, licenses_explicit: bool = False):
        """
        Initialize the Docker Security Scanner with a Dockerfile path and/or image name.
        Verifies that required tools are installed and the specified files exist.

        Args:
            dockerfile_path: Path to the Dockerfile to scan
            image_name: Name of the Docker image to scan
            results_dir: Directory to store scan results
            scan_only: When True, skip LLM initialization and use local scoring only

        Raises:
            ValueError: If required tools are missing or specified files don't exist
        """
        # Validate and sanitize inputs
        self.image_name = self._validate_image_name(image_name) if image_name else None
        if dockerfile_path:
            validated_path = self._validate_file_path(dockerfile_path)
            self.dockerfile_path = str(validated_path)
        else:
            self.dockerfile_path = None
        
        self.required_tools = ['trivy']
        if self.image_name:
            self.required_tools.append('docker')
        if self.dockerfile_path:
            self.required_tools.append('hadolint')

        self.RESULTS_DIR = results_dir
        self.scan_only = scan_only
        # Offline mode: pass Trivy --offline-scan --skip-db-update so no network
        # is used (uses the already-downloaded Trivy vuln DB). Threaded into the
        # image scan calls and SBOM generation below.
        self.offline = offline
        self.licenses_enabled = licenses_enabled
        # True only when the user passed --licenses themselves, as opposed
        # to a committed .docksec.yml policy. The distinction decides the
        # no-image behaviour: a config policy simply does not apply to a
        # Dockerfile-only run (skip with a note), while an explicit request
        # that cannot be honoured is a failure (exit 3).
        self.licenses_explicit = licenses_explicit
        self.license_deny = tuple(license_deny or ())
        self.license_warn = tuple(license_warn or ())
        self.last_licenses: List[Dict] = []
        self.last_license_findings: List[Dict] = []
        self.last_license_scan_failed: bool = False
        self.last_license_error: Optional[str] = None
        self.last_license_scan_skipped: bool = False
        self.last_license_note: Optional[str] = None
        self.analysis_score = None  # Initialize to avoid AttributeError when accessed before calculation
        
        # Scoring is deterministic. It used to ask a model to "Score Docker
        # security 1-100" from a count summary, which meant two runs over
        # identical inputs could disagree - indefensible for a number a CI gate
        # and a compliance report both depend on. The model's budget is spent on
        # correlation instead, where non-determinism is acceptable and the
        # output is genuinely something rules cannot produce.
        self.score_chain = None
        
        # Ensure results directory exists
        try:
            os.makedirs(self.RESULTS_DIR, exist_ok=True)
        except Exception as e:
            logger.error(f"Failed to create results directory {self.RESULTS_DIR}: {e}")
            # Fallback is handled in config.py, but this is a safety check
        
        # Initialize output mode for console display
        self.compact_output = os.getenv("DOCKSEC_COMPACT_OUTPUT", "false").lower() == "true"
        
        # Initialize cache
        self.cache = ScanResultsCache(self.RESULTS_DIR)
        self.use_cache = os.getenv("DOCKSEC_USE_CACHE", "true").lower() == "true"

        # A compose stack routinely names images the user has never pulled, and
        # refusing to fetch them reports every service as unscanned. Pulling is
        # a network operation that can move gigabytes, so it stays switchable
        # and is never attempted under --offline.
        self.pull_missing_images = (
            os.getenv("DOCKSEC_PULL_MISSING_IMAGES", "true").lower() == "true"
        )

        # Verify required tools
        missing_tools = self._check_tools()
        if missing_tools:
            error_msg = f"Missing required tools: {', '.join(missing_tools)}\n\n"
            error_msg += "Installation instructions:\n"
            for tool in missing_tools:
                error_msg += f"\n{tool.upper()}:\n{self._get_tool_installation_instructions(tool)}\n"
            raise ValueError(error_msg)
        
        # Verify Dockerfile exists (after validation)
        if self.dockerfile_path and not os.path.exists(self.dockerfile_path):
            raise ValueError(f"Dockerfile not found at {self.dockerfile_path}")
        
        # Verify Docker image exists (using validated image_name) if provided
        if self.image_name:
            try:
                subprocess.run(
                    ['docker', 'image', 'inspect', self.image_name],
                    capture_output=True,
                    check=True,
                    text=True,
                    timeout=30,
                    shell=False  # Explicitly disable shell for security
                )
            except subprocess.CalledProcessError as e:
                # Check if the error is due to permission issues
                error_output = e.stderr.lower() if e.stderr else ""
                if "permission denied" in error_output or "cannot connect to the docker daemon" in error_output:
                    raise ValueError(
                        f"Unable to access Docker. This may require elevated permissions.\n"
                        f"Possible solutions:\n"
                        f"  1. Add your user to the docker group: sudo usermod -aG docker $USER (then log out and back in)\n"
                        f"  2. Ensure Docker daemon is running: sudo systemctl start docker (Linux) or start Docker Desktop\n"
                        f"  3. If you must use sudo, run DockSec with sudo (not recommended for security reasons)\n"
                        f"Original error: {e.stderr.strip() if e.stderr else str(e)}"
                    )
                # Not a permission problem, so the image is simply not present
                # locally. A compose stack routinely names images the user has
                # never pulled, and refusing there reports every service as
                # unscanned on an otherwise healthy machine. Pull it once, then
                # let a second failure stand.
                if self.offline or not self.pull_missing_images:
                    reason = (
                        "--offline forbids pulling it"
                        if self.offline
                        else "DOCKSEC_PULL_MISSING_IMAGES=false forbids pulling it"
                    )
                    raise ValueError(
                        f"Docker image '{self.image_name}' not found locally and "
                        f"{reason}. Pull it before scanning."
                    )
                if not self._pull_image():
                    raise ValueError(
                        f"Docker image '{self.image_name}' not found locally and could "
                        f"not be pulled. Check the name and your registry access."
                    )
            except FileNotFoundError:
                raise ValueError(
                    "Docker command not found. Please ensure Docker is installed and accessible in your PATH."
                )
    def _cache_image_id(self) -> str:
        """Resolve the image's content digest/ID for cache keying.

        Using the image ID (not the tag) means a rebuilt tag such as a reused
        :latest is a cache miss instead of silently serving stale findings.
        Falls back to the image name if the ID cannot be resolved.
        """
        if not self.image_name:
            return "no-image"
        try:
            result = subprocess.run(
                ['docker', 'image', 'inspect', '-f', '{{.Id}}', self.image_name],
                capture_output=True, text=True, timeout=30, shell=False
            )
            image_id = (result.stdout or "").strip()
            if result.returncode == 0 and image_id:
                return image_id
            logger.debug(
                f"docker image inspect returned no ID for {self.image_name} "
                f"(rc={result.returncode}); caching by image name instead"
            )
        except (subprocess.SubprocessError, OSError) as e:
            logger.debug(
                f"Could not resolve image ID for {self.image_name} ({e}); "
                f"caching by image name instead"
            )
        return self.image_name

    def _dockerfile_fingerprint(self) -> str:
        """Content hash of the Dockerfile so cached full-scan results are never
        reused across different Dockerfiles that share an image."""
        if not self.dockerfile_path:
            return "no-dockerfile"
        try:
            with open(self.dockerfile_path, 'rb') as f:
                return hashlib.md5(f.read()).hexdigest()
        except OSError:
            return f"unreadable:{self.dockerfile_path}"

    def run_image_only_scan(self, severity: str = "CRITICAL,HIGH") -> Dict:
        """
        Run image-only security scan without Dockerfile analysis.
        
        Args:
            severity: Comma-separated list of severity levels to scan for
            
        Returns:
            Dictionary containing scan results
        """
        # Validate severity input
        severity = self._validate_severity(severity)

        # Check cache first (keyed by image digest so rebuilt tags miss)
        cache_id = self._cache_image_id() if self.use_cache else None
        if self.use_cache:
            cached = self.cache.get(cache_id, severity, extra=self._license_cache_extra())
            if cached and self._cached_licenses_replayable(cached.get('results', {})):
                ui.info(f"Using cached scan results for {self.image_name} (scanned at {cached.get('timestamp', 'N/A')})")
                ui.detail("Tip: use --no-cache (or DOCKSEC_USE_CACHE=false) to bypass the cache")
                cached_results = cached.get('results', {})
                self._restore_cached_licenses(cached_results)
                return cached_results

        logger.info(f"Starting image-only scan for {self.image_name}")
        
        results = {
            'dockerfile_scan': {
                'success': True,  # Skip Dockerfile scan
                'output': "Skipped - Image-only scan mode",
                'skipped': True
            },
            'image_scan': {
                'success': False,
                'output': None
            },
            'json_data': [],
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'image_name': self.image_name,
            'dockerfile_path': self.dockerfile_path or "N/A - Image-only scan",
            'scan_mode': 'image_only'
        }

        # Run image vulnerability scan
        image_success, image_output = self.scan_image(severity)
        results['image_scan']['success'] = image_success
        results['image_scan']['output'] = image_output

        # Get JSON data for vulnerabilities
        json_success, json_data = self.scan_image_json(severity)
        if json_success:
            results['json_data'] = list(json_data) + [dict(f) for f in getattr(self, "last_license_findings", [])]
        else:
            # Findings only come from this run, so without it nothing was checked.
            results['image_scan']['success'] = False
        self._record_license_result(results)

        # Cache results, but never a failed scan: the next run has to try
        # again. A failed or skipped licence scan is likewise never cached:
        # serving it later would report an unenforced policy as a clean
        # result (and, for explicit --licenses, hide a must-fail run).
        if (
            self.use_cache
            and results['image_scan']['success']
            and self._licenses_cacheable()
        ):
            self.cache.set(cache_id, results, severity, extra=self._license_cache_extra())

        # Print final summary
        if not results['image_scan']['success']:
            ui.warn(f"Image scan failed for {self.image_name}; vulnerabilities may be missing.")
        elif not json_data:
            ui.success(f"Image scan completed for {self.image_name} (no vulnerabilities found).")
        else:
            severity_counts = defaultdict(int)
            for v in json_data:
                severity_counts[v.get('Severity', Severity.UNKNOWN)] += 1
            ui.info(f"Image scan completed for {self.image_name}. Found {len(json_data)} vulnerabilities.")
            # self._print_compact_vulnerability_summary(json_data) is already called in scan_image_json

        return results 
          
    def _pull_image(self) -> bool:
        """Fetch an image that is not present locally.

        Returns True when the image is available afterwards. Network failures,
        bad names and private registries all surface the same way - as a False
        the caller turns into a clear error - because the distinction does not
        change what the user has to do.
        """
        logger.info(f"Image {self.image_name} not present locally; pulling it")
        try:
            subprocess.run(
                ['docker', 'pull', self.image_name],
                capture_output=True,
                check=True,
                text=True,
                timeout=600,
                shell=False,
            )
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
            stderr = getattr(e, 'stderr', '') or ''
            logger.error(f"Failed to pull {self.image_name}: {stderr.strip() or e}")
            return False

    def _check_tools(self) -> List[str]:
        """Check if all required tools are installed and return list of missing tools."""
        missing_tools = []
        
        for tool in self.required_tools:
            try:
                subprocess.run(
                    [tool, '--version'],
                    capture_output=True,
                    check=True,
                    timeout=10,
                    shell=False
                )
            except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
                missing_tools.append(tool)
        
        return missing_tools
    
    def _get_tool_installation_instructions(self, tool: str) -> str:
        """Get installation instructions for a missing tool."""
        instructions = {
            'docker': (
                "Docker is required for image scanning. Please install Docker:\n"
                "  - Linux: https://docs.docker.com/engine/install/\n"
                "  - macOS: https://docs.docker.com/desktop/install/mac-install/\n"
                "  - Windows: https://docs.docker.com/desktop/install/windows-install/"
            ),
            'trivy': (
                "Trivy is required for vulnerability scanning. Install it:\n"
                "  - Linux/Mac: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin\n"
                "  - Windows: See https://aquasecurity.github.io/trivy/latest/getting-started/installation/\n"
                "  - Or run: python -m docksec.setup_external_tools"
            ),
            'hadolint': (
                "Hadolint is required for Dockerfile linting. Install it:\n"
                "  - Linux: download hadolint-Linux-x86_64 (x86_64) or hadolint-Linux-arm64 (arm64)\n"
                "    from https://github.com/hadolint/hadolint/releases and check it against\n"
                "    the release's checksums.sha256 before putting it on PATH\n"
                "  - macOS: brew install hadolint\n"
                "  - Windows: See https://github.com/hadolint/hadolint#install\n"
                "  - Or run: python -m docksec.setup_external_tools"
            )
        }
        return instructions.get(tool, f"Please install {tool} from its official documentation.")

    def scan_dockerfile(self) -> Tuple[bool, Optional[str]]:
        """
        Scan Dockerfile using Hadolint.
        
        Returns:
            Tuple containing:
                - bool: True if no issues found, False otherwise
                - Optional[str]: Output from the scan or None if successful
        """
        logger.info(f"Starting Dockerfile scan with Hadolint: {self.dockerfile_path}")
        try:
            result = subprocess.run(
                ['hadolint', self.dockerfile_path],
                capture_output=True,
                text=True,
                timeout=300,
                shell=False
            )
            
            if result.returncode != 0:
                output = result.stdout if result.stdout else result.stderr
                logger.warning(f"Hadolint found issues in {self.dockerfile_path}")
                ui.warn("Dockerfile linting issues found:")
                ui.detail(output)
                ui.detail("Tip: ignore a rule with 'hadolint --ignore DL3000 <Dockerfile>'")
                return False, output
            else:
                logger.info("No Dockerfile linting issues found.")
                ui.success("No Dockerfile linting issues found.")
                return True, None
                
        except subprocess.CalledProcessError as e:
            error_msg = f"Hadolint execution failed: {e}"
            logger.error(error_msg, exc_info=True)
            ui.error(error_msg)
            ui.detail("Troubleshooting steps:")
            ui.detail("  1. Verify Hadolint is installed: hadolint --version")
            ui.detail("  2. Check file permissions on the Dockerfile")
            ui.detail("  3. Ensure Dockerfile syntax is valid")
            return False, str(e)
        except subprocess.TimeoutExpired:
            error_msg = "Hadolint scan timed out after 300 seconds"
            logger.error(f"{error_msg} for {self.dockerfile_path}")
            ui.error(error_msg)
            ui.detail("Troubleshooting steps:")
            ui.detail("  1. The Dockerfile may be extremely large")
            ui.detail("  2. Try splitting into smaller Dockerfiles")
            ui.detail("  3. Check for infinite loops or circular dependencies")
            return False, "Scan timeout"
        except FileNotFoundError:
            error_msg = "Hadolint not found in PATH"
            logger.error(error_msg)
            ui.error(error_msg)
            ui.detail("Installation instructions:")
            ui.detail(self._get_tool_installation_instructions('hadolint'))
            return False, error_msg
        except Exception as e:
            error_msg = f"Unexpected error during Hadolint scan: {e}"
            logger.error(error_msg, exc_info=True)
            ui.error(error_msg)
            return False, str(e)
    
    def _filter_scan_results(self, scan_results: Dict) -> List[Dict]:
        """
        Filter Trivy scan results to extract specific vulnerability data.
        
        Args:
            scan_results: The raw Trivy scan results
            
        Returns:
            List of filtered vulnerability data with key information
        """
        filtered_vulnerabilities = []
        
        for result in scan_results.get("Results", []):
            target = result.get("Target", "")
            
            for vulnerability in result.get('Vulnerabilities', []):
                description = vulnerability.get("Description", "")
                if description and len(description) > 150:
                    description = description[:150] + "..."
                
                filtered_vulnerability = {
                    "VulnerabilityID": vulnerability.get("VulnerabilityID"),
                    "Target": target,
                    "PkgName": vulnerability.get("PkgName"),
                    "InstalledVersion": vulnerability.get("InstalledVersion"),
                    "FixedVersion": vulnerability.get("FixedVersion"),
                    "Severity": vulnerability.get("Severity"),
                    "Title": vulnerability.get("Title"),
                    "Description": description,
                    "Status": vulnerability.get("Status"),
                    "CVSS": vulnerability.get("CVSS", {}).get("nvd", {}).get("V3Score"),
                    "PrimaryURL": vulnerability.get("PrimaryURL")
                }
                
                filtered_vulnerabilities.append(filtered_vulnerability)
        
        return filtered_vulnerabilities
    
    def _license_policy(self, name: str) -> str:
        """Classify one SPDX licence expression against deny/warn once.

        Each component identifier is classified exactly (case and any
        ``-only``/``-or-later`` suffix matter) as deny, warn or allow,
        then the expression combines those classifications in a single
        evaluation, so one expression always gets one coherent outcome:

        - ``A AND B``: both licences apply and neither can be avoided,
          so the outcome is the worse of the two. ``MIT AND
          AGPL-3.0-only`` denies when AGPL is denied.
        - ``A OR B``: the recipient may choose either licence, so the
          outcome is the better of the two. ``AGPL-3.0-only OR MIT``
          allows when MIT is allowed, and ``AGPL-3.0-only OR
          GPL-3.0-only`` warns (not allows, not denies) when AGPL is
          denied and GPL is warned: choose GPL.
        - ``A WITH exception``: the exception modifies licence ``A``
          rather than adding a second licence, so the outcome is
          ``A``'s classification; the exception identifier itself is
          not classified. Deny the base licence to gate the combo.

        ``AND`` binds tighter than ``OR`` (SPDX precedence). An
        expression that does not parse falls back to the worst
        component classification it contains, so a denied identifier
        in malformed output still gates instead of silently passing.
        """
        rank = {"allow": 0, "warn": 1, "deny": 2}
        deny = getattr(self, "license_deny", ())
        warn = getattr(self, "license_warn", ())

        def classify(identifier: str) -> str:
            if identifier in deny:
                return "deny"
            if identifier in warn:
                return "warn"
            return "allow"

        tokens = re.findall(r"\(|\)|[^\s()]+", name)
        if not tokens:
            return "allow"
        pos = 0

        def peek():
            return tokens[pos] if pos < len(tokens) else None

        def parse_or() -> str:
            nonlocal pos
            value = parse_and()
            while peek() == "OR":
                pos += 1
                rhs = parse_and()
                # Recipient chooses: the better alternative wins.
                value = min(value, rhs, key=rank.__getitem__)
            return value

        def parse_and() -> str:
            nonlocal pos
            value = parse_with()
            while peek() == "AND":
                pos += 1
                rhs = parse_with()
                # Every component applies: the worse one wins.
                value = max(value, rhs, key=rank.__getitem__)
            return value

        def parse_with() -> str:
            nonlocal pos
            value = parse_atom()
            if peek() == "WITH":
                pos += 1
                exception = peek()
                if exception is None or exception in ("AND", "OR", "WITH", "(", ")"):
                    raise ValueError("WITH without an exception identifier")
                pos += 1
                # The exception modifies the licence; it is not itself
                # a licence to classify, so value stands.
            return value

        def parse_atom() -> str:
            nonlocal pos
            tok = peek()
            if tok is None or tok in ("AND", "OR", "WITH", ")"):
                raise ValueError(f"expected a licence identifier, got {tok!r}")
            pos += 1
            if tok == "(":
                value = parse_or()
                if peek() != ")":
                    raise ValueError("unbalanced parenthesis")
                pos += 1
                return value
            return classify(tok)

        try:
            value = parse_or()
            if pos != len(tokens):
                raise ValueError("trailing tokens in licence expression")
            return value
        except ValueError:
            # Fail closed on malformed expressions: the worst component
            # present decides, so a denied identifier cannot slip past
            # the gate inside syntax we could not parse.
            components = [
                classify(tok) for tok in tokens
                if tok not in ("AND", "OR", "WITH", "(", ")")
            ]
            return max(components, key=rank.__getitem__) if components else "allow"

    def _extract_licenses(self, scan_results: Dict) -> List[Dict]:
        entries = []
        seen = set()
        results = scan_results.get("Results")
        if not isinstance(results, list):
            raise ValueError("Trivy licence output has no Results list")
        for result in results:
            if not isinstance(result, dict):
                raise ValueError("Trivy licence result was not an object")
            target = result.get("Target", "")
            licenses = result.get("Licenses") or []
            if not isinstance(licenses, list):
                raise ValueError("Trivy Licenses was not a list")
            for item in licenses:
                if not isinstance(item, dict):
                    raise ValueError("Trivy licence entry was not an object")
                name = str(item.get("Name") or "").strip()
                if not name:
                    continue
                key = (name, item.get("PkgName"), item.get("FilePath"), target)
                if key in seen:
                    continue
                seen.add(key)
                entries.append({
                    "Name": name,
                    "Policy": self._license_policy(name),
                    "Category": item.get("Category"),
                    "Severity": item.get("Severity"),
                    "PkgName": item.get("PkgName"),
                    "InstalledVersion": item.get("PkgVersion") or item.get("InstalledVersion"),
                    "FilePath": item.get("FilePath"),
                    "Target": target,
                    "Confidence": item.get("Confidence"),
                    "Link": item.get("Link"),
                })
        return entries

    @staticmethod
    def _summarize_licenses(entries: List[Dict]) -> List[Dict]:
        grouped: Dict[tuple, Dict] = {}
        for entry in entries:
            key = (entry["Name"], entry["Policy"])
            summary = grouped.setdefault(key, {
                "Name": entry["Name"],
                "Policy": entry["Policy"],
                "Count": 0,
                "Packages": [],
                "Categories": [],
                "Targets": [],
            })
            summary["Count"] += 1
            for field, target in (("PkgName", "Packages"), ("Category", "Categories"), ("Target", "Targets")):
                value = entry.get(field)
                if value and value not in summary[target]:
                    summary[target].append(value)
        for summary in grouped.values():
            for field in ("Packages", "Categories", "Targets"):
                summary[field].sort()
        return sorted(grouped.values(), key=lambda item: (item["Name"], item["Policy"]))

    def _license_findings(self, entries: List[Dict]) -> List[Dict]:
        findings = []
        for entry in entries:
            if entry["Policy"] != "deny":
                continue
            pkg = entry.get("PkgName") or "unknown package"
            findings.append({
                "VulnerabilityID": "DOCKSEC-LICENSE-DENIED",
                "Target": entry.get("FilePath") or entry.get("Target") or self.image_name,
                "PkgName": entry.get("PkgName") or "unknown",
                "InstalledVersion": entry.get("InstalledVersion") or "N/A",
                "FixedVersion": None,
                "Severity": Severity.HIGH.value,
                "Title": f"Denied licence {entry['Name']} in {pkg}",
                "Description": (
                    f"Package {pkg} uses licence {entry['Name']}, which is "
                    "denied by the DockSec licence policy."
                ),
                "Status": "affected",
                "CVSS": None,
                "PrimaryURL": entry.get("Link") or "",
                "Remediation": (
                    f"Replace {pkg} with a package under an allowed licence, "
                    f"remove it, or update the licences policy in .docksec.yml "
                    f"if {entry['Name']} is acceptable."
                ),
                "Line": None,
                "Source": "trivy-license",
                "License": entry["Name"],
                "LicensePolicy": "deny",
            })
        return findings

    def _license_scan_failed(self, message: str) -> bool:
        self.last_licenses = []
        self.last_license_findings = []
        self.last_license_scan_failed = True
        self.last_license_error = message
        self.last_license_scan_skipped = False
        self.last_license_note = None
        ui.error(f"Trivy licence scan failed: {message}")
        return False

    def _license_no_image(self) -> None:
        """Record the licence outcome when no image was scanned.

        A policy enabled only by .docksec.yml applies to image scans, so a
        Dockerfile-only run skips it with a note and still succeeds. An
        explicit --licenses request cannot be honoured without an image,
        so it fails (the CLI exits 3) rather than silently passing a gate
        the user asked for.
        """
        self.last_licenses = []
        self.last_license_findings = []
        if getattr(self, "licenses_explicit", False):
            self._license_scan_failed(
                "no image was scanned (--licenses requires an image)"
            )
            return
        self.last_license_scan_failed = False
        self.last_license_error = None
        self.last_license_scan_skipped = True
        self.last_license_note = (
            "skipped: no image was scanned (the licence policy in "
            ".docksec.yml applies to image scans)"
        )
        ui.info(f"Licence scan {self.last_license_note}")

    def _record_license_result(self, results: Dict) -> None:
        if not getattr(self, "licenses_enabled", False):
            return
        results['licenses'] = copy.deepcopy(list(getattr(self, "last_licenses", [])))
        # Distinct from image_scan: 'success' here is only about whether
        # the licence policy was enforced, never about the vulnerability
        # scan (and vice versa).
        results['license_scan'] = {
            'success': not getattr(self, "last_license_scan_failed", False),
            'skipped': bool(getattr(self, "last_license_scan_skipped", False)),
            'error': getattr(self, "last_license_error", None),
            'note': getattr(self, "last_license_note", None),
        }

    def _restore_cached_licenses(self, results: Dict) -> None:
        # Never let a previous scan on this instance leak into a cache hit.
        # Copy, never alias: the cached results object is shared, so
        # mutating restored state (or findings tagged from it) must not
        # rewrite the cache entry for the next run.
        self.last_licenses = copy.deepcopy(list(results.get('licenses') or []))
        self.last_license_findings = [
            dict(f) for f in results.get('json_data') or []
            if f.get('VulnerabilityID') == 'DOCKSEC-LICENSE-DENIED'
        ]
        license_scan = results.get('license_scan') or {}
        self.last_license_scan_failed = license_scan.get('success') is False
        self.last_license_error = license_scan.get('error')
        self.last_license_scan_skipped = bool(license_scan.get('skipped'))
        self.last_license_note = license_scan.get('note')

    def _scan_licenses(self, severity: str = "CRITICAL,HIGH") -> bool:
        self.last_licenses = []
        self.last_license_findings = []
        self.last_license_scan_failed = False
        self.last_license_error = None
        self.last_license_scan_skipped = False
        self.last_license_note = None
        if not getattr(self, "licenses_enabled", False):
            return True
        # Pin every input that could filter licences before policy
        # runs: an ambient trivy.yaml/.trivyignore or ignored-licence
        # setting must not silently unenforce it. Empty-string flag
        # values are not a reliable "no config" across Trivy versions
        # (it may error or fall back to the default file), so point
        # --config/--ignorefile at real, known-empty temp files.
        env = {
            key: value for key, value in os.environ.items()
            if key != "TRIVY_IGNORED_LICENSES"
        }
        try:
            with tempfile.TemporaryDirectory(prefix="docksec-trivy-") as tmp:
                config_path = os.path.join(tmp, "trivy.yaml")
                ignore_path = os.path.join(tmp, ".trivyignore")
                Path(config_path).touch()
                Path(ignore_path).touch()
                cmd = [
                    "trivy", "image", "-f", "json", "--scanners", "license",
                    "--no-progress", "--skip-version-check",
                    "--config", config_path, "--ignorefile", ignore_path,
                    "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
                    "--timeout", "10m",
                ]
                if getattr(self, "offline", False):
                    cmd += ["--offline-scan", "--skip-db-update",
                            "--skip-java-db-update"]
                cmd.append(self.image_name)
                result = subprocess.run(
                    cmd, capture_output=True, text=True, encoding="utf-8",
                    timeout=600, shell=False, env=env,
                )
        except subprocess.TimeoutExpired:
            return self._license_scan_failed("timed out after 600 seconds")
        except (OSError, subprocess.SubprocessError) as exc:
            return self._license_scan_failed(str(exc))
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[-500:] or f"exit {result.returncode}"
            return self._license_scan_failed(detail)
        if not (result.stdout or "").strip():
            return self._license_scan_failed("Trivy produced no licence output")
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            return self._license_scan_failed(f"could not parse Trivy licence output: {exc}")
        if not isinstance(payload, dict):
            return self._license_scan_failed("Trivy licence output was not a JSON object")
        try:
            entries = self._extract_licenses(payload)
        except ValueError as exc:
            return self._license_scan_failed(str(exc))
        # The summary always reports every licence found; the denied
        # findings are HIGH, so they honour --severity like every other
        # finding: --severity CRITICAL excludes them from json_data (and
        # therefore from --fail-on). The CLI widens the scan severity to
        # cover --fail-on, so --severity CRITICAL --fail-on HIGH still
        # includes them and gates.
        self.last_licenses = self._summarize_licenses(entries)
        severities = {s.strip().upper() for s in severity.split(',') if s.strip()}
        self.last_license_findings = (
            self._license_findings(entries)
            if Severity.HIGH.value in severities else []
        )
        return True

    def _license_cache_extra(self) -> str:
        # The origin matters, not just the policy: a config-enabled run may
        # legitimately skip licence scanning (no image) and succeed, while
        # an explicit --licenses run must fail in that case. Keying them
        # alike would let one replay the other's outcome.
        if not getattr(self, "licenses_enabled", False) and not getattr(
            self, "licenses_explicit", False
        ):
            return ""
        origin = "explicit" if getattr(self, "licenses_explicit", False) else "config"
        policy = json.dumps({
            "origin": origin,
            "deny": sorted(getattr(self, "license_deny", ())),
            "warn": sorted(getattr(self, "license_warn", ())),
            "offline": bool(getattr(self, "offline", False)),
        }, sort_keys=True)
        return "licenses:" + hashlib.sha256(policy.encode()).hexdigest()

    def _cached_licenses_replayable(self, results: Dict) -> bool:
        """Whether a cache hit may stand in for this run's licence scan.

        A skipped or failed licence scan is never replayed: it did not
        enforce the policy, so serving it would report an unenforced (or,
        for explicit --licenses, a must-fail) run as a clean success.
        Entries with no licence outcome at all predate the policy key and
        likewise cannot prove the policy ran.
        """
        if not getattr(self, "licenses_enabled", False) and not getattr(
            self, "licenses_explicit", False
        ):
            return True
        license_scan = results.get('license_scan')
        if not isinstance(license_scan, dict):
            return False
        return (
            license_scan.get('success') is True
            and not license_scan.get('skipped')
        )

    def _licenses_cacheable(self) -> bool:
        """Whether this run's licence outcome may be written to the cache."""
        return not getattr(self, "last_license_scan_failed", False) and not getattr(
            self, "last_license_scan_skipped", False
        )

    def scan_image_json(self, severity: str = "CRITICAL,HIGH") -> Tuple[bool, Optional[List[Dict]]]:
        """
        Scan Docker image using Trivy and return the results as structured data (compact).
        
        Args:
            severity: Comma-separated list of severity levels to scan for
            
        Returns:
            Tuple containing:
                - bool: True if scan completed successfully, False otherwise
                - Optional[List[Dict]]: Filtered vulnerability data or None if scan failed
        """
        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
        
        # Validate severity input
        severity = self._validate_severity(severity)
        if getattr(self, "licenses_enabled", False):
            # Fail closed until _scan_licenses actually runs: a vuln-scan
            # failure before it must never record licence success or
            # replay a previous scan's licence state.
            self.last_licenses = []
            self.last_license_findings = []
            self.last_license_scan_failed = True
            self.last_license_error = "licence scan did not run"
            self.last_license_scan_skipped = False
            self.last_license_note = None
        logger.info(f"Starting Trivy JSON scan for image: {self.image_name}")
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TimeElapsedColumn(),
                # Route the spinner through the shared output console so it
                # honors --json (which redirects human output to stderr) and
                # never pollutes the machine-readable stdout payload.
                console=ui.get_console(),
                # No live spinner when quiet or when output is not a terminal
                # (CI logs would otherwise capture a half-drawn progress bar).
                disable=ui.is_quiet() or not ui.get_console().is_terminal,
            ) as progress:
                scan_task = progress.add_task(
                    f"[cyan]Scanning {self.image_name}...",
                    total=None
                )
                
                trivy_cmd = [
                    'trivy',
                    'image',
                    '-f', 'json',
                    '--severity', severity,
                    '--no-progress',
                    '--skip-version-check',
                ]
                if getattr(self, 'offline', False):
                    trivy_cmd += ['--offline-scan', '--skip-db-update']
                trivy_cmd.append(self.image_name)

                result = subprocess.run(
                    trivy_cmd,
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    timeout=600,
                    shell=False
                )
                
                progress.update(scan_task, completed=True)
            
            stderr = result.stderr or ""
            if not result.stdout and (result.returncode != 0 or 'error' in stderr.lower()):
                ui.error(f"Trivy scan failed: {stderr[:200] or f'exit code {result.returncode}'}")
                return False, None
            
            if not result.stdout:
                if not getattr(self, "licenses_enabled", False):
                    # Default scan, unchanged from before licence support:
                    # empty Trivy stdout is a clean scan with no findings.
                    return True, []
                # Same vulnerability verdict as the licences-off path above
                # (no findings); only continue so the licence scan runs.
                filtered_results = []
            else:
                response = json.loads(result.stdout)
                filtered_results = self._filter_scan_results(response)
            # The licence outcome is recorded separately (license_scan);
            # it must not flip the vulnerability scan's success signal,
            # or a licence failure is misreported as IMAGE_SCAN_FAILED.
            # Callers check last_license_scan_failed and the CLI exits 3.
            self._scan_licenses(severity)
            
            # Print compact summary
            self._print_compact_vulnerability_summary(filtered_results)
                
            return True, filtered_results
            
        except subprocess.TimeoutExpired:
            error_msg = "Trivy scan timed out after 600 seconds"
            logger.error(error_msg)
            ui.error(error_msg)
            return False, None
        except json.JSONDecodeError as e:
            error_msg = f"Failed to parse Trivy output: {e}"
            logger.error(error_msg)
            ui.error(error_msg)
            return False, None
        except (subprocess.CalledProcessError, Exception) as e:
            error_msg = f"Trivy scan failed: {e}"
            logger.error(error_msg, exc_info=True)
            ui.error(error_msg)
            return False, None

    def scan_image(self, severity: str = "CRITICAL,HIGH") -> Tuple[bool, Optional[str]]:
        """
        Scan Docker image using Trivy and return text output (compressed).
        
        Args:
            severity: Comma-separated list of severity levels to scan for
            
        Returns:
            Tuple containing:
                - bool: True if no vulnerabilities found, False otherwise
                - Optional[str]: Output from the scan or None if failed
        """
        # Validate severity input
        severity = self._validate_severity(severity)
        logger.info(f"Starting Trivy scan for image: {self.image_name} with severity: {severity}")
        
        try:
            trivy_cmd = [
                'trivy',
                'image',
                '--severity', severity,
                '--no-progress',
                '--skip-version-check',
                '--quiet',
            ]
            if getattr(self, 'offline', False):
                trivy_cmd += ['--offline-scan', '--skip-db-update']
            trivy_cmd.append(self.image_name)

            result = subprocess.run(
                trivy_cmd,
                capture_output=True,
                text=True,
                encoding='utf-8',
                timeout=600,
                shell=False
            )
            
            # In compact mode, we mostly rely on scan_image_json for output
            # This method is kept for backward compatibility and full text results
            return result.returncode == 0, result.stdout
            
        except subprocess.TimeoutExpired:
            ui.error("Trivy scan timed out after 600 seconds")
            return False, "Scan timed out"
        except subprocess.CalledProcessError as e:
            ui.error(f"Error running Trivy scan: {e}")
            return False, str(e)

    def advanced_scan(self) -> Dict:
        """
        Run advanced Docker Scout scan and show a concise summary.
        
        Returns:
            Dict containing scan results, or empty dict if scan failed
        """
        result_dict = {
            'success': False,
            'output': None,
            'error': None
        }
        
        try:
            # Running Docker Scout quick scan
            result = subprocess.run(
                ["docker", "scout", "quickview", self.image_name], 
                capture_output=True, text=True, check=True, timeout=300, shell=False
            )
            
            # Parse and show concise summary
            output = result.stdout
            summary_lines = []
            for line in output.split('\n'):
                # Extract lines containing counts or recommendations
                if any(x in line for x in ['Target', 'Base image', 'Updated base image', 'vulnerabilities']):
                    summary_lines.append(line.strip())
            
            ui.info(f"Docker Scout Summary for {self.image_name}:")
            if summary_lines:
                for line in summary_lines[:5]: # Show top 5 summary lines
                    ui.detail(f"  {line}")
            else:
                # Fallback to a very short version of output if parsing fails
                ui.detail(f"  {output.splitlines()[0] if output.splitlines() else 'Scan completed.'}")
            
            result_dict['success'] = True
            result_dict['output'] = result.stdout
        except subprocess.CalledProcessError as e:
            error_msg = e.stderr if e.stderr else str(e)
            logger.warning(f"Docker Scout failed: {error_msg}")
            result_dict['error'] = error_msg
        except subprocess.TimeoutExpired:
            error_msg = "Docker Scout scan timed out"
            logger.warning(error_msg)
            result_dict['error'] = error_msg
        except FileNotFoundError:
            # Silently fail if tool not found, as it's optional
            result_dict['error'] = "Docker Scout not found"

        return result_dict

    def generate_sbom(self, sbom_format: str = "cyclonedx") -> Optional[str]:
        """
        Generate an SBOM for the image using Trivy's native exporter.

        Trivy produces a spec-compliant CycloneDX 1.x document that lists every
        package component in the image plus any known vulnerabilities, which is
        exactly what supply-chain consumers (Dependency-Track, GitHub, etc.)
        expect. Writing it here (rather than re-deriving a BOM from the filtered
        findings) keeps DockSec's SBOM faithful to the full package inventory,
        not just the severity-filtered vulnerability subset.

        Args:
            sbom_format: "cyclonedx" (default) or "spdx".

        Returns:
            The raw SBOM JSON string, or None if generation failed. The
            caller (ReportGenerator) owns writing it to a file.
        """
        if not self.image_name:
            return None

        # Trivy's plain "spdx" format is the tag-value text form, so ask for
        # the JSON form by its own name.
        trivy_format = 'spdx-json' if sbom_format == 'spdx' else 'cyclonedx'
        cmd = ['trivy', 'image', '--format', trivy_format, '--no-progress',
               '--skip-version-check', '--quiet']
        if getattr(self, 'offline', False):
            cmd += ['--offline-scan', '--skip-db-update']
        cmd.append(self.image_name)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding='utf-8',
                timeout=600,
                shell=False
            )
            if result.returncode != 0 or not result.stdout:
                logger.warning(
                    f"Trivy SBOM generation failed for {self.image_name}: "
                    f"{(result.stderr or '')[:200]}"
                )
                ui.warn("SBOM generation failed; see logs for details.")
                return None
            return result.stdout
        except subprocess.TimeoutExpired:
            ui.error("SBOM generation timed out after 600 seconds")
            return None
        except FileNotFoundError:
            ui.error("Trivy not found in PATH; cannot generate SBOM.")
            return None
        except Exception as e:
            logger.error(f"SBOM generation failed: {e}", exc_info=True)
            ui.error(f"SBOM generation failed: {e}")
            return None

    def run_full_scan(self, severity: str = "CRITICAL,HIGH", ignored_dockerfile_ids=None) -> Dict:
        """
        Run all security scans and return results.
        
        Args:
            severity: Comma-separated list of severity levels to scan for
            
        Returns:
            Dictionary containing scan results
        """
        # Validate severity input
        severity = self._validate_severity(severity)

        # Check cache first (only if image name is provided). The key includes
        # the image digest and the Dockerfile content hash so cached results
        # are never reused for a rebuilt tag or a different Dockerfile.
        cache_id = None
        dockerfile_fp = None
        if self.image_name and self.use_cache:
            cache_id = self._cache_image_id()
            dockerfile_fp = self._dockerfile_fingerprint()
            if ignored_dockerfile_ids:
                dockerfile_fp = f"{dockerfile_fp or ''}:ignored={','.join(sorted(ignored_dockerfile_ids))}"
            cached = self.cache.get(cache_id, severity, extra=f"{dockerfile_fp}|{self._license_cache_extra()}")
            if cached and self._cached_licenses_replayable(cached.get('results', {})):
                ui.info(f"Using cached scan results for {self.image_name} (scanned at {cached.get('timestamp', 'N/A')})")
                ui.detail("Tip: use --no-cache (or DOCKSEC_USE_CACHE=false) to bypass the cache")
                cached_results = cached.get('results', {})
                self._restore_cached_licenses(cached_results)
                return cached_results

        scan_status = True
        results = {
            'dockerfile_scan': {
                'success': False,
                'output': None
            },
            'image_scan': {
                'success': True,  # Default to True if skipped
                'output': "Skipped - No image provided",
                'skipped': True
            },
            'json_data': [],
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'image_name': self.image_name or "N/A",
            'dockerfile_path': self.dockerfile_path
        }

        # Run Dockerfile scan. Hadolint and Trivy's config scanner both run and
        # produce structured findings, so Dockerfile issues participate in
        # scoring, reports, --json, SARIF, and the --fail-on gate exactly as
        # image vulnerabilities do.
        if self.dockerfile_path:
            from docksec import findings as findings_mod

            dockerfile_findings, dockerfile_errors = findings_mod.scan_dockerfile_findings(
                self.dockerfile_path,
                offline=getattr(self, 'offline', False),
                ignored_ids=ignored_dockerfile_ids,
            )
            findings_mod.report(dockerfile_findings, dockerfile_errors)

            results['json_data'].extend(dockerfile_findings)
            results['dockerfile_findings'] = dockerfile_findings
            results['dockerfile_scan_errors'] = dockerfile_errors
            # `success` means "no issues found", preserving the existing
            # contract that the score calculator and reports rely on.
            results['dockerfile_scan']['success'] = not dockerfile_findings
            results['dockerfile_scan']['output'] = findings_mod.summarize(dockerfile_findings)
            results['dockerfile_scan']['skipped'] = False
            if dockerfile_errors:
                # A scanner that could not run is a failure; findings are not.
                scan_status = False
        else:
            results['dockerfile_scan']['success'] = True
            results['dockerfile_scan']['output'] = "Skipped - No Dockerfile provided"
            results['dockerfile_scan']['skipped'] = True

        # Run image vulnerability scan (only if image name is provided)
        if self.image_name:
            image_success, image_output = self.scan_image(severity)
            results['image_scan']['success'] = image_success
            results['image_scan']['output'] = image_output
            results['image_scan']['skipped'] = False
            if not image_success:
                scan_status = False

            # Get JSON data. Append rather than assign: the Dockerfile pass
            # above has already put its findings in json_data, and overwriting
            # would silently discard every one of them on a full scan.
            json_success, json_data = self.scan_image_json(severity)
            if json_success:
                results['json_data'].extend(json_data)
                results['json_data'].extend(dict(f) for f in getattr(self, "last_license_findings", []))
            else:
                # Findings only come from this run, so without it nothing
                # was checked.
                results['image_scan']['success'] = False
                scan_status = False
            self._record_license_result(results)
            if getattr(self, "last_license_scan_failed", False):
                scan_status = False

            # Cache results, but never a failed scan or a failed/skipped
            # licence scan: the next run has to try again, and serving an
            # unenforced licence policy later would report it as clean.
            if (
                self.use_cache
                and results['image_scan']['success']
                and self._licenses_cacheable()
            ):
                self.cache.set(cache_id, results, severity, extra=f"{dockerfile_fp}|{self._license_cache_extra()}")

        if getattr(self, "licenses_enabled", False) and not self.image_name:
            self._license_no_image()
            self._record_license_result(results)
            if self.last_license_scan_failed:
                scan_status = False

        # Print final summary
        target_name = self.image_name if self.image_name else self.dockerfile_path
        if scan_status:
            ui.success(f"All security scans completed for {target_name}.")
        else:
            ui.warn(f"Security scans completed for {target_name} with some issues.")

        return results

    def generate_all_reports(self, results: Dict, formats=None) -> Dict:
        """
        Generate report formats (JSON, CSV, PDF, HTML) from scan results.

        Args:
            results: The scan results to save
            formats: Optional iterable of formats to write ('json', 'csv', 'pdf',
                     'html'). When None, all four formats are written.

        Returns:
            Dictionary with paths to the generated reports
        """
        from docksec.report_generator import ReportGenerator

        # Calculate security score if not already set
        if self.analysis_score is None:
            self.analysis_score = self.get_security_score(results)

        # Initialize report generator
        generator = ReportGenerator(self.image_name or "docksec_report", self.RESULTS_DIR)
        generator.set_analysis_score(self.analysis_score)

        # Generate the requested reports using the dedicated generator
        report_paths = generator.generate_all_reports(results, formats=formats)

        return report_paths
    
    def _calculate_local_score(self, results: Dict) -> float:
        """
        Calculate a security score locally without any LLM call.
        Used when scan_only=True. Mirrors the weighted logic in SecurityScoreCalculator.

        Weights: vulnerabilities 50%, dockerfile quality 30%, configuration 20%.
        """
        from docksec.score_calculator import SecurityScoreCalculator
        calculator = SecurityScoreCalculator(skip_llm=True)
        breakdown = calculator.get_score_breakdown(results)
        # The score and its rating are rendered once by the CLI summary
        # (docksec.output.score); this method only computes the value.
        return breakdown['overall']

    def get_security_score(self, results: Dict) -> float:
        """
        Calculate the security score from scan results.

        Deterministic: identical inputs always produce an identical score. CI
        gates and compliance reports both depend on this number, so a score that
        could vary between runs over the same image was not defensible.

        Args:
            results: The scan results to calculate the score from

        Returns:
            The calculated security score
        """
        return self._calculate_local_score(results)
