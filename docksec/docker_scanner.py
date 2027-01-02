import os
import json
import subprocess
import hashlib
import math
from copy import deepcopy
from typing import List, Tuple, Dict, Optional
from datetime import datetime
import re
from pathlib import Path
from docksec import completeness as completeness_mod
from docksec import output as ui  # aliased; a local var named `output` is used below
from docksec import trivy_settings
from docksec.config import RESULTS_DIR
from docksec.errors import CompromisedScannerError  # re-exported for callers of this module
from docksec.enums import Severity
from docksec.utils import get_custom_logger
from collections import defaultdict

# Initialize logger
logger = get_custom_logger(__name__)

class ScanResultsCache:
    """Isolate raw scans from per-run filtering, EPSS and service tags."""
    
    def _load_cache(self) -> Dict:
        """Load cache from disk, discarding anything that is not a cache record."""
        if not os.path.exists(self.cache_file):
            return {}
        try:
            with open(self.cache_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            key: entry for key, entry in data.items()
            if isinstance(entry, dict)
        }
    
    def _save_cache(self) -> None:
        """Save cache to disk."""
        try:
            with open(self.cache_file, 'w', encoding='utf-8') as f:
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
            if not math.isfinite(self.ttl_hours):
                self.ttl_hours = self.DEFAULT_TTL_HOURS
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
        if not isinstance(entry, dict):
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
            if not isinstance(entry, dict):
                keys_to_delete.append(key)
                continue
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


# Trivy releases whose published artifacts were compromised in March 2026
# (GHSA-69fq-xp46-6x23, CVE-2026-33634). A security scanner must not be the way an
# attacker gets into a pipeline, so these are refused rather than run.
COMPROMISED_TRIVY_VERSIONS = frozenset({"0.69.4", "0.69.5", "0.69.6"})


# What the Docker CLI prints when it cannot reach the daemon. Docker 29 says
# "failed to connect to the docker API", earlier versions "Cannot connect to the
# Docker daemon". Compared in lower case.
_DOCKER_NOT_REACHABLE = (
    "permission denied",
    "cannot connect to the docker daemon",
    "failed to connect to the docker api",
)


# The version token, suffix included, so a release candidate is judged as the
# release candidate it is: 0.70.0-rc.1 must not be read as the stable 0.70.0.
_VERSION_TOKEN = r"(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)"
# An unindented Version: line is Trivy's own; an indented one can belong to a
# database or bundle section that prints a semver too, so it is only a fallback.
_VERSION_LINE = r"version:?\s*v?" + _VERSION_TOKEN
_TOP_VERSION = re.compile(r"^" + _VERSION_LINE, re.MULTILINE | re.IGNORECASE)
_INDENTED_VERSION = re.compile(r"^\s+" + _VERSION_LINE, re.MULTILINE | re.IGNORECASE)
# Some builds answer with their own name and the release, as "trivy 0.69.5".
_BARE_VERSION = re.compile(r"^\s*trivy\s+v?" + _VERSION_TOKEN + r"\s*$", re.MULTILINE)


def _numeric_core(version: str) -> str:
    """The ``X.Y.Z`` of a version token, without a prerelease or build suffix.

    The compromised releases are judged on the core: an artifact published as
    ``0.69.5+build1`` or ``0.69.5-rc1`` comes from the compromised 0.69.5 line,
    so matching the whole token would let it through.
    """
    return re.split(r"[-+]", version, maxsplit=1)[0]


def trivy_version(version_output: str) -> Optional[str]:
    """The full version token in Trivy's output, suffix included, if there is one.

    Tolerant on purpose: indentation, a ``v`` prefix, a wrapper line before it and
    CRLF all still read, because an unreadable version is refused and that blocks a
    build. Exact on purpose too: an unindented ``Version:`` line wins over an
    indented one, so a database or bundle section that prints its own semver cannot
    be mistaken for the scanner's, and the whole token is returned, so 0.69.40 is
    not read as 0.69.4.
    """
    text = version_output.replace("\r\n", "\n").replace("\r", "\n")
    for pattern in (_TOP_VERSION, _INDENTED_VERSION, _BARE_VERSION):
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def refuse_compromised_release(tool: str, version_output: str) -> None:
    """Raise unless ``tool``'s release is one this project will run.

    Only Trivy publishes compromised releases so far. A Trivy whose version
    cannot be read is treated as unsafe: this check exists to stop a bad binary
    from running, so an unknown one fails closed rather than open.
    """
    if tool != "trivy":
        return
    version = trivy_version(version_output)
    if version is None:
        raise CompromisedScannerError(
            "Could not determine the Trivy version from `trivy --version`, so "
            "DockSec will not run it. Install a released Trivy binary and scan "
            "again."
        )
    core = _numeric_core(version)
    if core in COMPROMISED_TRIVY_VERSIONS:
        raise CompromisedScannerError(
            f"trivy {version} (release {core}) is one of the releases that was compromised "
            f"(GHSA-69fq-xp46-6x23). DockSec refuses to run it: install a "
            f"release outside 0.69.4-0.69.6 and scan again."
        )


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
    
    def __init__(self, dockerfile_path: Optional[str], image_name: Optional[str], results_dir: str = RESULTS_DIR, scan_only: bool = False, offline: bool = False):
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
        self.analysis_score = None  # Initialize to avoid AttributeError when accessed before calculation
        # None = unknown until a Trivy JSON report is parsed; reset on
        # every scan_image_json call so scans never inherit stale state.
        self._os_package_inventory = None
        # What .trivyignore removed from the last Trivy JSON report.
        self._hidden_findings: List[Dict] = []
        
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
                # A daemon that cannot be reached says nothing about the image.
                error_output = e.stderr.lower() if e.stderr else ""
                if any(message in error_output for message in _DOCKER_NOT_REACHABLE):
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

    def _cache_extra(self, extra: str = "") -> str:
        """Add the scan mode and Trivy's own settings to a cache key. An
        --offline scan can use an old Trivy database, so an online scan must not
        reuse its results. A .trivyignore in one directory must not decide the
        result of a scan from another."""
        mode = "offline" if getattr(self, 'offline', False) else "online"
        return f"{extra}|{mode}|{trivy_settings.fingerprint()}"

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
        cache_extra = self._cache_extra()
        if self.use_cache:
            cached = self.cache.get(cache_id, severity, extra=cache_extra)
            if cached:
                ui.info(f"Using cached scan results for {self.image_name} (scanned at {cached.get('timestamp', 'N/A')})")
                ui.detail("Tip: use --no-cache (or DOCKSEC_USE_CACHE=false) to bypass the cache")
                return cached.get('results', {})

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
            results['json_data'] = json_data
        else:
            # Findings only come from this run, so without it nothing was checked.
            results['image_scan']['success'] = False
        results['hidden_findings'] = list(getattr(self, '_hidden_findings', []))
        # Recorded even when the JSON pass failed after parsing the
        # report, so a confirmed flag is never lost on this path.
        results['image_scan']['os_package_inventory'] = getattr(
            self, '_os_package_inventory', None
        )

        # Cache results, but never a failed scan: the next run has to try again.
        if self.use_cache and results['image_scan']['success']:
            self.cache.set(cache_id, results, severity, extra=cache_extra)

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
            # Trivy reads trivy.yaml even to print its version.
            run = trivy_settings.run if tool == 'trivy' else subprocess.run
            try:
                completed = run(
                    [tool, '--version'],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=10,
                    shell=False
                )
            except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
                # A binary that is absent, or that cannot answer for itself, is
                # the tool check's problem; refuse_compromised_release only
                # judges a version it can actually read.
                missing_tools.append(tool)
                continue

            refuse_compromised_release(
                tool, (completed.stdout or '') + (completed.stderr or '')
            )
        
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

    def _filter_scan_results(self, scan_results: Dict) -> List[Dict]:
        """
        Filter Trivy scan results to extract specific vulnerability data.
        
        Args:
            scan_results: The raw Trivy scan results
            
        Returns:
            List of filtered vulnerability data with key information
        """
        filtered_vulnerabilities = []
        
        for result in scan_results.get("Results") or []:
            target = result.get("Target", "")
            
            for vulnerability in result.get('Vulnerabilities') or []:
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
                    "CVSS": ((vulnerability.get("CVSS") or {}).get("nvd") or {}).get("V3Score"),
                    "PrimaryURL": vulnerability.get("PrimaryURL")
                }
                
                filtered_vulnerabilities.append(filtered_vulnerability)
        
        return filtered_vulnerabilities
    
    @staticmethod
    def _ignored_vulnerabilities(scan_results: Dict) -> List[Dict]:
        """List the vulnerabilities Trivy left out, and the file that names them."""
        ignored = {}
        for result in scan_results.get("Results") or []:
            for entry in result.get("ExperimentalModifiedFindings") or []:
                # DockSec does not report secrets or licenses of an image.
                if entry.get("Type") != "vulnerability":
                    continue
                finding = entry.get("Finding") or {}
                # Trivy can list the same finding more than once.
                key = tuple(finding.get(name) for name in (
                    "VulnerabilityID", "PkgName", "InstalledVersion", "PkgPath"))
                ignored[key] = {
                    "VulnerabilityID": finding.get("VulnerabilityID"),
                    "HiddenBy": entry.get("Source") or "Trivy settings",
                }
        return list(ignored.values())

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
        # Unknown until this scan's report is parsed. Resetting here keeps
        # an early return or failure from leaking a previous scan's value
        # into this scan's results.
        self._os_package_inventory = None
        self._hidden_findings = []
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
                    '--show-suppressed',
                ]
                if getattr(self, 'offline', False):
                    trivy_cmd += ['--offline-scan', '--skip-db-update']
                trivy_cmd.append(self.image_name)

                result = trivy_settings.run_scan(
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
                # The reason is at the end, after the progress messages.
                reason = stderr.strip()[-400:] or f'exit code {result.returncode}'
                ui.error(f"Trivy scan failed: {reason}")
                return False, None
            
            if not result.stdout:
                # No report to evaluate: inventory stays explicitly
                # unknown (None). Completeness only reports a
                # confirmed absence, so this alone does not mark an
                # otherwise clean scan incomplete.
                self._os_package_inventory = None
                return True, []

            response = json.loads(result.stdout)
            # Recorded for the completeness record: a distroless/scratch
            # image can scan "clean" simply because Trivy found no OS
            # package inventory to check.
            self._os_package_inventory = completeness_mod.has_os_package_inventory(
                response
            )
            self._hidden_findings = self._ignored_vulnerabilities(response)
            filtered_results = self._filter_scan_results(response)
            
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

            result = trivy_settings.run_scan(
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
            result = trivy_settings.run_scan(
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
            if self.dockerfile_path:
                from docksec.findings import hadolint_fingerprint
                dockerfile_fp = f"{dockerfile_fp}:{hadolint_fingerprint(self.dockerfile_path)}"
            dockerfile_fp = self._cache_extra(dockerfile_fp)
            cached = self.cache.get(cache_id, severity, extra=dockerfile_fp)
            if cached:
                ui.info(f"Using cached scan results for {self.image_name} (scanned at {cached.get('timestamp', 'N/A')})")
                ui.detail("Tip: use --no-cache (or DOCKSEC_USE_CACHE=false) to bypass the cache")
                return cached.get('results', {})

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
            'hidden_findings': [],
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
                hidden=results['hidden_findings'],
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
            else:
                results['image_scan']['success'] = False
                scan_status = False
            results['hidden_findings'].extend(getattr(self, '_hidden_findings', []))
            # Recorded even when the JSON pass failed after parsing
            # the report, so a confirmed flag is never lost.
            results['image_scan']['os_package_inventory'] = getattr(
                self, '_os_package_inventory', None
            )

            # Cache results, but never a failed scan: the next run has to try again.
            if (self.use_cache and results['image_scan']['success']
                    and not results.get('dockerfile_scan_errors')):
                self.cache.set(cache_id, results, severity, extra=dockerfile_fp)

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
    
    def _calculate_local_score(self, results: Dict) -> Optional[float]:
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

    def get_security_score(self, results: Dict) -> Optional[float]:
        """
        Calculate the security score from scan results.

        Deterministic: identical inputs always produce an identical score. CI
        gates and compliance reports both depend on this number, so a score that
        could vary between runs over the same image was not defensible.

        Args:
            results: The scan results to calculate the score from

        Returns:
            The calculated security score, or None when nothing was checked
        """
        return self._calculate_local_score(results)
