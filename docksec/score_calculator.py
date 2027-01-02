"""
Security Score Calculator Module

Computes the 0-100 security score from scan results. Deterministic by design:
identical inputs always produce an identical score, because a CI gate and a
compliance report both depend on that number.
"""

import re
from typing import Dict, Optional
from ruamel.yaml import YAML
from docksec.dockerfile import final_healthcheck, final_user
from docksec.enums import Severity
from docksec.provenance import DockerfileError, _instructions, find_base_images
from docksec.redact import is_secret_env_key
from docksec.utils import get_custom_logger

# Initialize logger
logger = get_custom_logger(__name__)

# Line-start Dockerfile instructions. Compose keys use a colon (`include:`),
# and dockerfile_inline bodies are indented, so those stay Compose.
_DOCKERFILE_INSTRUCTION = re.compile(
    r"^(FROM|RUN|CMD|LABEL|MAINTAINER|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|"
    r"VOLUME|USER|WORKDIR|ARG|ONBUILD|STOPSIGNAL|HEALTHCHECK|SHELL)"
    r"(?:\s|$)",
    re.IGNORECASE,
)
_UNKNOWN_COMPOSE_HEALTHCHECK = (
    "Config score: HEALTHCHECK deduction skipped because "
    "included/external files are not read"
)


# Version of the scoring model. Bumped whenever a change moves scores for
# unchanged inputs, so anything tracking the score over time can tell a model
# change from a real regression. Emitted as `score_version` in the JSON payload
# and the JSON report.
#
#   1: original additive model (through 2026.8.19)
#   2: severity-weighted with ceilings; unmeasured axes excluded; compose
#      misconfigurations scored on the configuration axis
#   3: compose-port-bound-all-interfaces also flags AI and notebook ports,
#      which lowers the configuration score for stacks that publish them
#   4: the root and base image checks read the build stages instead of matching
#      single lines
#   5: end-of-life base image findings (DOCKSEC-EOL-BASE) are scored, so a
#      Dockerfile on an end-of-life base scores lower than before
#   6: sensitive port exposure checks inspect every port on EXPOSE lines,
#      including line continuations and /tcp or /udp suffixes
#   7: empty/comment-only Dockerfiles receive a HIGH finding
#   8: every Dockerfile finding lowers the Dockerfile axis, instead of one
#      deduction for all of them together
#   9: privileged and read_only are read in every spelling Compose accepts, so
#      privileged: yes lowers the configuration score and read_only: "true"
#      no longer does
#  10: Dockerfile findings of compose services with only `build:` are counted
#      like all others, and a clean Dockerfile in a compose scan costs nothing
#  11: the Dockerfile of a compose service with `build:` and `image:` is scored
#      also when the image cannot be scanned
#  12: a failed scan is not a measured axis, and there is no score when nothing
#      was checked, so a failed image scan no longer scores 100
#  13: the ADD check reads whole instructions, so a continuation or heredoc
#      line that starts with "add" no longer costs 5 points
#  14: credential-looking ENV names match as segments (MAX_TOKENS is not a
#      secret); concatenated and plural credential names still match; every
#      key=value pair on a multi-key or continued ENV line is inspected,
#      including quoted keys and whitespace around '='
#  15: EXPOSE and ENV checks read whole instructions, so a heredoc line that
#      starts with EXPOSE or ENV no longer costs points, and a leading UTF-8
#      BOM no longer hides them
#  16: names that end in PASS, PASSPHRASE or PASSCODE, such as DB_PASS, are
#      credentials in ENV and in a compose environment
#  17: end-of-life base images in the Dockerfiles of compose services are
#      scored, as in a single-file scan
#  18: plaintext secrets in the build args of a compose service are scored like
#      those in its environment
#  19: the HEALTHCHECK check reads the final image's instruction, so
#      HEALTHCHECK NONE, a comment, or a check only in a build stage now
#      deducts. Compose YAML needs an active healthcheck on every local
#      service (same-file extends followed); disable: true or test: NONE
#      counts as missing. Unread include / extends.file is not deducted.
#      A line-start Dockerfile instruction is scored as a Dockerfile even
#      when the text also parses as Compose YAML.
#
# Priority tiers are not a scoring input: EPSS and CISA KEV annotation run
# before scoring in the CLI and set Priority (KEV forces Fix Now), but the
# calculator reads Severity and rule IDs only. Feed or cache state therefore
# changes the fix order, never the score, and adding those signals needed
# no version bump. Pinned by
# test_priority_and_exploitation_signals_do_not_move_the_score.
SCORE_VERSION = 19


class SecurityScoreCalculator:
    """
    Calculates a deterministic security score for Docker images and Dockerfiles.

    Scoring does not call a model. It previously asked an LLM to "Score Docker
    security 1-100" from a count summary, so two runs over identical inputs
    could disagree - indefensible for a number a CI gate and a compliance report
    both depend on. The weighted breakdown below is the only path.
    """

    def __init__(self, skip_llm: bool = True):
        """Initialize the calculator.

        ``skip_llm`` is retained for call-site compatibility and has no effect:
        scoring is always local. It is accepted rather than removed so an
        existing caller does not break on an unexpected keyword.
        """
        logger.debug("Initializing SecurityScoreCalculator (deterministic)")

    def calculate_score(self, results: Dict) -> Optional[float]:
        """Return the overall score, or None when nothing was checked."""
        return self.get_score_breakdown(results)['overall']

    
    def get_score_breakdown(self, results: Dict) -> Dict:
        """
        Get a detailed breakdown of the security score by category.
        
        Args:
            results: Scan results dictionary
            
        Returns:
            Dictionary with score breakdown by category:
                - 'dockerfile': Score for Dockerfile quality (0-100)
                - 'vulnerabilities': Score for vulnerability severity (0-100)
                - 'configuration': Score for security configuration (0-100)
                - 'overall': Overall security score (0-100), or None when a
                  scan failed and nothing else was checked
        """
        logger.info("Calculating detailed score breakdown")

        breakdown = {
            'dockerfile': 0.0,
            'vulnerabilities': 0.0,
            'configuration': 0.0,
            'overall': 0.0
        }

        dockerfile_content = self._read_dockerfile(results.get('dockerfile_path', ''))
        vulnerabilities = results.get('json_data', [])
        image_scan = results.get('image_scan', {})
        image_scan_failed = (
            not image_scan.get('skipped') and image_scan.get('success') is False
        )
        image_not_scanned = image_scan.get('skipped') or image_scan_failed
        dockerfile_measured = self._dockerfile_was_scanned(results)

        # Dockerfile lint axis. Only scored when a Dockerfile was actually
        # linted: an unmeasured axis must not contribute a near-perfect score,
        # which is what let a compose stack with no Dockerfile score 95 here.
        if dockerfile_measured:
            breakdown['dockerfile'] = self._calculate_dockerfile_score(results)
        else:
            breakdown['dockerfile'] = None

        # Vulnerability axis. Scored whenever findings exist, or when an image
        # scan ran and legitimately found nothing.
        if vulnerabilities:
            breakdown['vulnerabilities'] = self._calculate_vulnerability_score(vulnerabilities)
        elif image_not_scanned:
            breakdown['vulnerabilities'] = None
        else:
            breakdown['vulnerabilities'] = 100.0

        # Configuration axis: Dockerfile instructions plus compose
        # misconfiguration findings, so a compose-only scan is still scored on
        # its configuration rather than defaulting to a clean 100.
        breakdown['configuration'] = self._calculate_config_score(results, dockerfile_content)

        # A failed scan with no Dockerfile or compose file to read has checked
        # nothing at all. The configuration axis would still be a full 100.
        if (
            (image_scan_failed or results.get('dockerfile_scan_errors'))
            and breakdown['dockerfile'] is None
            and breakdown['vulnerabilities'] is None
            and not dockerfile_content
            and results.get('scan_mode') != 'compose'
        ):
            breakdown['configuration'] = None

        # Weighted average over the axes that were actually measured. Weights
        # are renormalized across the measured set so an unmeasured axis is
        # neither a free 100 nor a penalty.
        weights = {'dockerfile': 0.3, 'vulnerabilities': 0.5, 'configuration': 0.2}
        measured = {k: v for k, v in breakdown.items()
                    if k in weights and v is not None}
        total_weight = sum(weights[k] for k in measured)
        if total_weight > 0:
            breakdown['overall'] = sum(
                value * weights[key] for key, value in measured.items()
            ) / total_weight
        else:
            breakdown['overall'] = None

        # Severity ceilings. A weighted average can rate a stack "fair" while it
        # ships an unambiguous compromise - a mounted Docker socket, a
        # privileged container, a plaintext password. These cap the overall
        # score so the headline number cannot contradict the findings list.
        ceiling = self._severity_ceiling(vulnerabilities, dockerfile_content)
        if ceiling is not None and breakdown['overall'] is not None:
            breakdown['overall'] = min(breakdown['overall'], ceiling)

        # Unmeasured axes are reported as 0.0 rather than None so the payload
        # shape stays stable for existing consumers; `measured_axes` says which
        # numbers are real.
        breakdown['measured_axes'] = sorted(measured)
        for key in ('dockerfile', 'vulnerabilities', 'configuration'):
            if breakdown[key] is None:
                breakdown[key] = 0.0

        if breakdown['overall'] is not None:
            breakdown['overall'] = round(breakdown['overall'], 1)
        logger.info(f"Score breakdown: {breakdown}")
        return breakdown

    @staticmethod
    def _dockerfile_was_scanned(results: Dict) -> bool:
        """Whether a Dockerfile was actually linted in this run.

        The compose orchestrator sets `skipped` based on whether any lint output
        accumulated, so a compose run with no buildable services reports
        skipped=True. A missing dockerfile_path means there was nothing to lint.
        An empty/comment-only Dockerfile (DOCKERFILE_EMPTY) short-circuits
        before Hadolint/Trivy run, so it was not linted either. Nor was one
        whose scanner failed without any finding: its silence proves nothing.
        """
        scan = results.get('dockerfile_scan', {})
        if scan.get('skipped'):
            return False
        path = results.get('dockerfile_path') or ''
        if not path or path.startswith('N/A'):
            return False
        if 'linted' in scan:
            return bool(scan['linted'])
        if results.get('dockerfile_scan_errors') and not any(
            f.get('PkgName') == 'dockerfile' for f in results.get('json_data') or []
        ):
            return False
        return not any(
            f.get('VulnerabilityID') == 'DOCKERFILE_EMPTY'
            for key in ('dockerfile_findings', 'json_data')
            for f in (results.get(key) or [])
        )

    @staticmethod
    def _calculate_dockerfile_score(results: Dict) -> float:
        """Score the Dockerfile axis: 5 points off per Dockerfile finding.

        The findings are counted in `json_data`, where waived ones are already
        removed. The scan output is only a one-line summary of them.
        """
        issues = sum(
            finding.get('PkgName') == 'dockerfile'
            for finding in results.get('json_data', [])
        )
        return max(0.0, 100.0 - issues * 5)

    @staticmethod
    def _calculate_vulnerability_score(vulnerabilities: list) -> float:
        """Score the vulnerability axis so severity dominates volume.

        The previous purely additive model let fifteen LOW findings outweigh
        three CRITICALs. Two changes fix that ordering:

        - Deductions per severity are damped (square root of the count), so the
          first finding at a severity costs the most and the hundredth adds
          little. A long tail of LOW findings can no longer dominate.
        - Each severity present imposes a ceiling, so any CRITICAL caps this
          axis well below any number of LOW findings.
        """
        import math

        counts = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 0,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
        }
        for vuln in vulnerabilities:
            severity = str(vuln.get('Severity', '')).strip().upper()
            for level in counts:
                if severity == level.value:
                    counts[level] += 1
                    break

        # Per-finding cost at each severity, damped by count.
        scale = {
            Severity.CRITICAL: 30.0,
            Severity.HIGH: 15.0,
            Severity.MEDIUM: 6.0,
            Severity.LOW: 3.0,
        }
        deduction = sum(
            scale[level] * math.sqrt(count)
            for level, count in counts.items() if count
        )
        score = max(0.0, 100.0 - deduction)

        # Ceilings: the most severe finding present bounds this axis.
        if counts[Severity.CRITICAL]:
            score = min(score, 20.0)
        elif counts[Severity.HIGH]:
            score = min(score, 45.0)
        elif counts[Severity.MEDIUM]:
            score = min(score, 70.0)

        return score

    def _severity_ceiling(self, vulnerabilities: list, dockerfile_content: str):
        """Cap the overall score when a finding is severe on its own.

        Returns the ceiling, or None when nothing warrants one. Applies to both
        Dockerfile credentials and the compose rules that represent an
        unambiguous compromise of the container boundary.
        """
        ceiling = None

        def apply(value):
            nonlocal ceiling
            ceiling = value if ceiling is None else min(ceiling, value)

        if self._has_exposed_credentials(dockerfile_content):
            apply(20.0)

        rule_ids = {
            str(v.get('VulnerabilityID', '')).strip().lower()
            for v in vulnerabilities
        }

        # Container-escape-class misconfigurations: each grants host access or
        # removes the isolation boundary outright.
        if rule_ids & {
            'compose-docker-socket-mount',
            'compose-privileged',
            'compose-host-network',
            'compose-host-namespace',
            'compose-sensitive-host-mount',
            'compose-dangerous-capabilities',
        }:
            apply(15.0)

        # Plaintext credentials anywhere in the stack, not just a Dockerfile ENV.
        if 'compose-plaintext-secret-env' in rule_ids:
            apply(20.0)

        # Any CRITICAL finding keeps the headline number out of "fair" territory.
        if any(str(v.get('Severity', '')).strip().upper() == Severity.CRITICAL.value
               for v in vulnerabilities):
            apply(35.0)

        return ceiling

    @staticmethod
    def _read_dockerfile(dockerfile_path: str) -> str:
        """Read Dockerfile content for config scoring, or '' if unavailable."""
        if not dockerfile_path:
            return ''
        try:
            with open(dockerfile_path, 'r', encoding='utf-8', errors='replace') as fh:
                return fh.read()
        except (OSError, IOError) as e:
            logger.debug("Could not read Dockerfile for config scoring: %s", e)
            return ''

    _SENSITIVE_PORTS = frozenset({'22', '23', '3306', '5432', '27017', '6379', '9200'})
    _MAX_EXPANDED_PORT_RANGE = 1024
    _ENV_INSTRUCTION = re.compile(r"^\s*ENV\s+(.*)$", re.IGNORECASE)
    # Quoted or bare key, optional whitespace around '=', quoted or non-empty
    # unquoted value. Covers ENV "DB_PASSWORD"=x and ENV DB_PASSWORD =x.
    _ENV_ASSIGN = re.compile(
        r'["\']?([A-Za-z_][A-Za-z0-9_.-]*)["\']?\s*=\s*'
        r'("(?:\\.|[^"\\])*"|\'[^\']*\'|[^\s]+)'
    )
    # Old line-regex shape: an identifier, then '=' or space, then a value.
    # Used only when _ENV_ASSIGN and space-form parsing find no keys.
    _ENV_FALLBACK = re.compile(
        r'["\']?([A-Za-z_][A-Za-z0-9_.-]*)["\']?\s*[=\s]\s*\S+'
    )

    @classmethod
    def _exposed_ports(cls, dockerfile_content: str) -> set[str]:
        """Extract all port numbers from Dockerfile ``EXPOSE`` instructions.

        Handles multiple ports per line, port ranges (e.g. ``5400-5500``),
        ``/tcp`` and ``/udp`` suffixes, backslash line continuations, and
        full-line or trailing comments. Huge ranges are checked via interval
        overlap against ``_SENSITIVE_PORTS`` to avoid unbounded allocation.
        """
        ports: set[str] = set()
        for line in cls._dockerfile_logical_lines(dockerfile_content):
            match = re.match(r"^EXPOSE\s+(.*)$", line, re.IGNORECASE)
            if not match:
                continue
            tokens_part = re.split(r"\s+#", match.group(1), maxsplit=1)[0]
            for token in tokens_part.split():
                port_match = re.fullmatch(
                    r"(\d+)(?:-(\d+))?(?:/(?:tcp|udp))?", token, re.IGNORECASE
                )
                if not port_match:
                    continue
                start_num = int(port_match.group(1))
                end_raw = port_match.group(2)
                if end_raw is None:
                    if 1 <= start_num <= 65535:
                        ports.add(str(start_num))
                    continue
                end_num = int(end_raw)
                if start_num > end_num:
                    continue
                lo = max(1, start_num)
                hi = min(65535, end_num)
                if lo > hi:
                    continue
                if hi - lo <= cls._MAX_EXPANDED_PORT_RANGE:
                    ports.update(str(p) for p in range(lo, hi + 1))
                else:
                    for sensitive in cls._SENSITIVE_PORTS:
                        if lo <= int(sensitive) <= hi:
                            ports.add(sensitive)
        return ports

    @staticmethod
    def _dockerfile_logical_lines(dockerfile_content: str) -> list[str]:
        """Join continued Dockerfile lines into logical instructions.

        Delegates to :func:`docksec.provenance._instructions` so heredoc
        bodies are skipped and a leading UTF-8 BOM is stripped. An unclosed
        heredoc cannot be split that way; fall back to backslash joining so
        EXPOSE and ENV before the error are still scored.
        """
        try:
            return [text for _, text in _instructions(dockerfile_content)]
        except DockerfileError as e:
            logger.debug(
                "Could not split Dockerfile instructions, using line joining: %s",
                e,
            )
            logical_lines: list[str] = []
            current = ""
            for raw_line in dockerfile_content.lstrip("\ufeff").splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.endswith("\\"):
                    current += stripped[:-1].rstrip() + " "
                    continue
                logical_lines.append(current + stripped)
                current = ""
            if current:
                logical_lines.append(current.rstrip())
            return logical_lines

    @classmethod
    def _env_assigned_keys(cls, rest: str) -> list[str]:
        """Keys on one ENV remainder that have a value.

        Equals-form pairs are always collected, including quoted keys and
        whitespace around ``=``. Space-form ``KEY value`` is used when the
        first token is not already ``key=value``. If that still yields
        nothing, fall back to the previous line-regex shape so unusual
        quoting or spacing cannot skip the credential check.
        """
        keys: list[str] = []
        for assign in cls._ENV_ASSIGN.finditer(rest):
            if assign.group(2):
                keys.append(assign.group(1))
        first = rest.split(None, 1)[0]
        if "=" not in first.strip("\"'"):
            parts = rest.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                keys.append(parts[0].strip("\"'"))
        if keys:
            return keys
        return [match.group(1) for match in cls._ENV_FALLBACK.finditer(rest)]

    @classmethod
    def _has_exposed_credentials(cls, dockerfile_content: str) -> bool:
        """Check whether the Dockerfile sets a credential-looking ENV var.

        Every ``key=value`` pair on an ``ENV`` instruction is inspected,
        including multi-key lines (``ENV A=1 DB_PASSWORD=hunter2``),
        backslash-continued lines, quoted keys (``ENV "DB_PASSWORD"=x``),
        and whitespace around ``=`` (``ENV DB_PASSWORD =x``). Space-form
        ``ENV KEY value`` is also handled. Quantity knobs such as
        ``MAX_TOKENS`` are excluded by :func:`is_secret_env_key`.
        """
        if not dockerfile_content:
            return False
        for line in cls._dockerfile_logical_lines(dockerfile_content):
            match = cls._ENV_INSTRUCTION.match(line)
            if not match:
                continue
            rest = match.group(1).strip()
            if not rest:
                continue
            if any(is_secret_env_key(key) for key in cls._env_assigned_keys(rest)):
                return True
        return False

    @staticmethod
    def _runs_as_root(dockerfile_content: str) -> bool:
        """Whether the final image runs as root.

        Only the last USER counts. A USER before it, or in a stage that is only
        used to build, does not change what the container runs as.
        """
        try:
            user = final_user(dockerfile_content.splitlines(keepends=True))
        except DockerfileError as e:
            logger.debug("Could not read the final USER, assuming root: %s", e)
            return True
        return user is None or user[1].split(':')[0].lower() in ('root', '0')

    @staticmethod
    def _has_healthcheck(dockerfile_content: str) -> bool:
        """Whether the final image has an active HEALTHCHECK.

        HEALTHCHECK NONE, a comment, or a check only in a build stage does not
        count. A stage without its own HEALTHCHECK keeps the one it inherits.
        """
        try:
            return final_healthcheck(dockerfile_content.splitlines(keepends=True))
        except DockerfileError as e:
            logger.debug("Could not read the final HEALTHCHECK, assuming missing: %s", e)
            return False

    @staticmethod
    def _compose_yaml_data(content: str) -> Optional[dict]:
        """Parse Compose YAML once, or None when content is not Compose.

        Compose scans currently pass the Compose file as dockerfile_path
        (issue #550). Detect the YAML mapping explicitly: a FROM-less
        Dockerfile is still a Dockerfile and must still lose points for a
        missing HEALTHCHECK. A Dockerfile instruction at the start of a
        line wins over a YAML mapping that also has services or include.
        """
        if SecurityScoreCalculator._has_dockerfile_instruction(content):
            return None
        from docksec.compose_scanner import expand_compose_defaults

        try:
            # Load as ComposeScanner does, so both read the same values.
            yaml = YAML()
            yaml.allow_duplicate_keys = True
            data = yaml.load(expand_compose_defaults(content))
        except Exception:
            # Untrusted Dockerfile or Compose text can raise more than YAMLError.
            # Fall back to the Dockerfile HEALTHCHECK path rather than crash.
            return None
        if isinstance(data, dict) and ("services" in data or "include" in data):
            return data
        return None

    @staticmethod
    def _has_dockerfile_instruction(content: str) -> bool:
        """Whether a Dockerfile instruction starts at the beginning of a line."""
        for line in content.splitlines():
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if line[:1] in " \t":
                continue
            if _DOCKERFILE_INSTRUCTION.match(line):
                return True
        return False

    @classmethod
    def _compose_yaml_has_healthcheck(cls, data: dict) -> bool:
        """Whether no local Compose service is known to lack a healthcheck.

        Every service in this file needs an active one. Included files and
        ``extends.file`` are not read, so what only they could define is
        unknown and is not deducted.
        """
        services = data.get("services")
        # null, missing, empty, and non-mapping services are the same: local
        # healthchecks are unknown when include is present, otherwise missing.
        if not isinstance(services, dict) or not services:
            if "include" in data:
                logger.debug(_UNKNOWN_COMPOSE_HEALTHCHECK)
                return True
            return False
        return all(cls._compose_service_healthy(services, name) for name in services)

    @staticmethod
    def _compose_service_healthy(services: dict, name) -> bool:
        """Judge one service's healthcheck after following ``extends``."""
        from docksec.compose_scanner import _is_true, _service_defines_healthcheck

        chain = []
        seen = set()
        external = False
        while isinstance(name, (str, int)) and name not in seen:
            seen.add(name)
            service = services.get(name)
            if not isinstance(service, dict):
                break
            chain.append(service)
            extends = service.get("extends")
            if isinstance(extends, dict):
                if extends.get("file"):
                    external = True
                    break
                name = extends.get("service")
            else:
                name = extends
        if not chain:
            return False

        # Base first, so the extending service overrides key by key.
        merged: dict = {}
        for service in reversed(chain):
            healthcheck = service.get("healthcheck")
            if isinstance(healthcheck, dict):
                merged.update(healthcheck)
            elif healthcheck is not None:
                logger.debug(
                    "Config score: Compose healthcheck is not a mapping; "
                    "treating as disabled"
                )
                merged = {"disable": True}

        if _service_defines_healthcheck({"healthcheck": merged}):
            return True
        if external and "test" not in merged and not _is_true(merged.get("disable")):
            logger.debug(_UNKNOWN_COMPOSE_HEALTHCHECK)
            return True
        return False

    @staticmethod
    def _base_image_penalty(dockerfile_content: str) -> int:
        """Points for a base image that can change: 15 for :latest, 10 for no tag.

        A digest pins the image whatever its tag is. An image named by a build
        argument without a default is unknown, so it costs nothing.
        """
        try:
            images = find_base_images(dockerfile_content)
        except DockerfileError as e:
            logger.debug("Could not read the base images: %s", e)
            return 0
        penalty = 0
        for _, _, image in images:
            if not image or '@' in image:
                continue
            tag = image.rsplit('/', 1)[-1].partition(':')[2].lower()
            if tag in ('', 'latest'):
                penalty = max(penalty, 15 if tag else 10)
        return penalty

    @staticmethod
    def _uses_add(dockerfile_content: str) -> bool:
        """Whether the Dockerfile has an ADD instruction.

        A continuation or heredoc line that starts with "add" is part of another
        instruction. ONBUILD ADD runs in a later build, so it is not counted.
        """
        try:
            instructions = _instructions(dockerfile_content)
        except DockerfileError as e:
            logger.debug("Could not read the ADD instructions: %s", e)
            return False
        return any(text.upper().split()[:1] == ["ADD"] for _, text in instructions)

    # Compose misconfiguration rules that describe a configuration weakness, and
    # the points each deducts from the configuration axis. Keyed by rule ID so a
    # renamed rule fails loudly in tests rather than silently scoring zero.
    COMPOSE_CONFIG_PENALTIES = {
        'compose-docker-socket-mount': 40,
        'compose-privileged': 35,
        'compose-host-network': 30,
        'compose-host-namespace': 30,
        'compose-sensitive-host-mount': 30,
        'compose-dangerous-capabilities': 25,
        'compose-plaintext-secret-env': 30,
        'compose-disabled-security-opt': 20,
        'compose-port-bound-all-interfaces': 15,
        'compose-no-non-root-user': 15,
        'compose-env-file-secret-risk': 10,
        'compose-latest-or-untagged-image': 10,
        'compose-writable-root-fs': 5,
        'compose-no-new-privileges': 5,
        'compose-no-resource-limits': 5,
        'compose-missing-healthcheck': 5,
        'compose-no-network-segmentation': 5,
    }

    def _calculate_config_score(self, results: Dict, dockerfile_content: str = None) -> float:
        """
        Calculate a configuration security score from Dockerfile content,
        Hadolint output, and compose misconfiguration findings.

        Dockerfile checks (and points deducted):
            - Container running as root (no final USER, or it is root/0): -25
            - Exposed credentials via ENV (password/secret/token/key patterns): -30
            - Mutable base image tag (:latest or no tag): -15
            - Missing HEALTHCHECK directive: -10
            - Sensitive port exposure (22, 3306, 5432, 27017): -10
            - ADD used instead of COPY (DL3020): -5
            - Privileged flag present: -20

        For a compose scan there is no single Dockerfile to read, so the axis is
        derived from the compose rule findings instead (see
        COMPOSE_CONFIG_PENALTIES). Without this a compose stack mounting the
        Docker socket scored a clean 100 on configuration.

        Args:
            results: Scan results dictionary containing 'dockerfile_path',
                     'dockerfile_scan', and 'json_data' keys.

        Returns:
            float: Configuration score between 0 and 100 (higher is better).
        """
        score = 100.0
        hadolint_output = results.get('dockerfile_scan', {}).get('output', '')

        if dockerfile_content is None:
            dockerfile_content = self._read_dockerfile(results.get('dockerfile_path', ''))

        content_lower = dockerfile_content.lower()

        # Compose misconfigurations. Each distinct rule is counted once, however
        # many services trip it: the weakness is a property of the stack's
        # configuration, and charging per service would let a large stack score
        # arbitrarily badly for a single mistake.
        compose_rules = {
            str(v.get('VulnerabilityID', '')).strip().lower()
            for v in results.get('json_data', [])
        }
        compose_deduction = sum(
            penalty for rule, penalty in self.COMPOSE_CONFIG_PENALTIES.items()
            if rule in compose_rules
        )
        if compose_deduction:
            logger.debug("Config score: compose misconfigurations (-%s)", compose_deduction)
            score -= compose_deduction

        # ------------------------------------------------------------------
        # Check 1: Running as root (-25 points)
        # A final image with no USER directive, or with USER root / USER 0,
        # runs the container process as root — the highest-risk misconfiguration.
        # ------------------------------------------------------------------
        if dockerfile_content:
            if self._runs_as_root(dockerfile_content):
                logger.debug("Config score: running as root detected (-25)")
                score -= 25
        elif 'DL3002' in hadolint_output or 'last user should not be root' in hadolint_output.lower():
            score -= 25

        # ------------------------------------------------------------------
        # Check 2: Exposed credentials in ENV (-30 points)
        # ENV instructions that set variables with names matching common
        # credential patterns and assign a non-empty value are flagged.
        # ------------------------------------------------------------------
        if self._has_exposed_credentials(dockerfile_content):
            logger.debug("Config score: exposed credentials in ENV detected (-30)")
            score -= 30

        # ------------------------------------------------------------------
        # Check 3: Mutable base image tag (-15 points)
        # :latest or a completely untagged FROM means the build is not
        # reproducible and may pull a future image with unknown vulnerabilities.
        # ------------------------------------------------------------------
        if dockerfile_content:
            penalty = self._base_image_penalty(dockerfile_content)
            if penalty:
                logger.debug("Config score: mutable base image tag detected (-%s)", penalty)
                score -= penalty
        elif 'DL3007' in hadolint_output or 'using latest' in hadolint_output.lower():
            score -= 15

        # ------------------------------------------------------------------
        # Check 4: Missing HEALTHCHECK (-10 points)
        # Without a HEALTHCHECK, orchestrators cannot detect unhealthy
        # containers and restart them automatically.
        # ------------------------------------------------------------------
        if dockerfile_content:
            compose_data = self._compose_yaml_data(dockerfile_content)
            if compose_data is not None:
                missing_healthcheck = not self._compose_yaml_has_healthcheck(
                    compose_data
                )
            else:
                missing_healthcheck = not self._has_healthcheck(dockerfile_content)
            if missing_healthcheck:
                logger.debug("Config score: HEALTHCHECK missing (-10)")
                score -= 10

        # ------------------------------------------------------------------
        # Check 5: Sensitive port exposure (-10 points)
        # Exposing ports associated with remote access or databases increases
        # the attack surface significantly.
        # ------------------------------------------------------------------
        if dockerfile_content:
            exposed = self._exposed_ports(dockerfile_content)
            matched = exposed & self._SENSITIVE_PORTS
            if matched:
                logger.debug("Config score: sensitive ports exposed %s (-10)", matched)
                score -= 10

        # ------------------------------------------------------------------
        # Check 6: ADD instead of COPY (-5 points)
        # ADD has implicit tar-extraction and remote-URL fetch semantics that
        # make its behaviour harder to audit. COPY is always preferred for
        # local file copies (Hadolint DL3020).
        # ------------------------------------------------------------------
        if self._uses_add(dockerfile_content):
            logger.debug("Config score: ADD used instead of COPY (-5)")
            score -= 5

        # ------------------------------------------------------------------
        # Check 7: Privileged flag (-20 points)
        # --privileged in a docker run comment or label is a strong signal
        # that the container requires elevated host access.
        # ------------------------------------------------------------------
        if '--privileged' in content_lower:
            logger.debug("Config score: --privileged flag detected (-20)")
            score -= 20

        final_score = max(0.0, score)
        logger.info("Configuration score: %.1f", final_score)
        return final_score

