import copy
import os
import re
from typing import Dict, List, Any, Optional
from pathlib import Path

try:
    from ruamel.yaml import YAML
except ImportError:
    raise ImportError("ruamel.yaml is required for compose scanning. Install with: pip install ruamel.yaml")

from docksec.chains import (
    SENSITIVE_SERVICE_PORTS,
    _normalize_posix_path,
    _parse_volume,
)
from docksec.enums import Severity
from docksec.redact import has_url_password
from docksec.utils import get_custom_logger
from docksec.docker_scanner import DockerSecurityScanner

logger = get_custom_logger(__name__)

RULE_DOC_BASE_URL = "https://github.com/OWASP/DockSec/blob/main/docs/rules"


_VARIABLE_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')


def _closing_brace(text: str, start: int) -> Optional[int]:
    """Index of the ``}`` that closes a ``${`` opened just before ``start``.

    A nested ``${...}`` inside a default is counted, so the outer expression
    ends at its own closing brace.
    """
    depth = 1
    index = start
    while index < len(text):
        if text.startswith('${', index):
            depth += 1
            index += 2
            continue
        if text[index] == '}':
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _default_value(expression: str) -> Optional[str]:
    """The default of an expression like ``VAR:-default``, or None.

    Only the ``:-`` and ``-`` forms carry a default. A bare variable and the
    ``:?`` / ``:+`` forms need a value DockSec does not have, so they return
    None and the text is kept as written.
    """
    match = _VARIABLE_NAME.match(expression)
    if not match:
        return None
    rest = expression[match.end():]
    if rest.startswith(':-'):
        default = rest[2:]
    elif rest.startswith('-'):
        default = rest[1:]
    else:
        return None
    return _expand_defaults(default)


def _expand_defaults(text: str) -> str:
    """Use the defaults written in a Compose value.

    ``${VAR:-default}`` and ``${VAR-default}`` become the default, nested ones
    included. A variable without a default, and the ``:?`` / ``:+`` forms, are
    left as written. ``$$`` is a literal dollar sign in Compose, so it becomes
    one ``$``.
    """
    if '$' not in text:
        return text
    parts: List[str] = []
    index = 0
    while index < len(text):
        if text[index] == '$' and index + 1 < len(text):
            following = text[index + 1]
            if following == '$':
                parts.append('$')
                index += 2
                continue
            if following == '{':
                close = _closing_brace(text, index + 2)
                if close is not None:
                    default = _default_value(text[index + 2:close])
                    if default is None:
                        parts.append(text[index:close + 1])
                    else:
                        parts.append(default)
                    index = close + 1
                    continue
        parts.append(text[index])
        index += 1
    return ''.join(parts)


def expand_compose_defaults(text: str) -> str:
    """Expand Compose variable defaults in the text of a Compose file.

    Compose interpolates the file before parsing it as YAML, so expanding the
    defaults at that point keeps a value's type as written: ``${RO:-true}``
    becomes a boolean and ``${DB_PORT:-5432}`` a number, as a literal would.
    DockSec has no environment to read and does not read .env or the shell, so
    only a default written in the file is used: the same file gives the same
    result on every machine. A variable without a default and the ``:?`` /
    ``:+`` forms stay as written. ``$$`` is a literal dollar sign in Compose,
    so it becomes one ``$``.
    """
    return _expand_defaults(text)


class ComposeScanner:
    def __init__(self, compose_path: str):
        self.compose_path = Path(compose_path).resolve()
        self.yaml = YAML()
        self.yaml.preserve_quotes = True
        self.yaml.allow_duplicate_keys = True
        self.data = None
        self.findings = []
        
    def parse(self) -> bool:
        try:
            with open(self.compose_path, 'r', encoding='utf-8') as f:
                text = f.read()
            self.data = self.yaml.load(expand_compose_defaults(text))
            if not isinstance(self.data, dict):
                logger.error("Invalid compose file: not a dictionary")
                return False
            return True
        except Exception as e:
            logger.error(f"Failed to parse compose file: {e}")
            return False

    def _add_finding(self, rule_id: str, severity: Severity, title: str, description: str, remediation: str, service: str, line: int, subject: str = ""):
        self.findings.append({
            "VulnerabilityID": rule_id,
            "Severity": severity.value,
            "Title": title,
            "Description": description,
            "Remediation": remediation,
            "Target": f"{self.compose_path.name}:{service}:{line}",
            "PkgName": "docker-compose",
            "InstalledVersion": "N/A",
            # A misconfiguration is fixed by editing the file, not by upgrading
            # to a version, but the key must exist: every finding carries the
            # same shape so report writers and the fix planner need no special
            # cases. See tests/test_output_contract.py.
            "FixedVersion": None,
            "Status": "affected",
            "CVSS": "N/A",
            "PrimaryURL": f"{RULE_DOC_BASE_URL}/{rule_id}.md",
            # What the rule matched, when it can match several things in one
            # service. Baselines tell those findings apart by it. Optional, like
            # Line on Dockerfile findings: read it with .get().
            "Subject": subject,
        })

    def _get_line(self, node: Any, default: int = 0) -> int:
        if hasattr(node, 'lc') and node.lc.line is not None:
            return node.lc.line + 1
        return default

    def scan(self) -> List[Dict]:
        if not self.data or 'services' not in self.data:
            return self.findings

        services = self.data.get('services', {})
        if not isinstance(services, dict):
            return self.findings

        all_services_default_network = True

        for service_name, service_config in services.items():
            if not isinstance(service_config, dict):
                continue
                
            service_line = self._get_line(service_config)

            # CRITICAL checks
            self._check_socket_mount(service_name, service_config, service_line)
            self._check_privileged(service_name, service_config, service_line)
            self._check_host_network(service_name, service_config, service_line)
            self._check_host_namespace(service_name, service_config, service_line)
            self._check_dangerous_capabilities(service_name, service_config, service_line)
            self._check_sensitive_host_mount(service_name, service_config, service_line)

            # HIGH checks
            self._check_plaintext_secret_env(service_name, service_config, service_line)
            self._check_port_bound_all_interfaces(service_name, service_config, service_line)
            self._check_disabled_security_opt(service_name, service_config, service_line)
            self._check_no_non_root_user(service_name, service_config, service_line)

            # MEDIUM checks
            self._check_latest_or_untagged_image(service_name, service_config, service_line)
            self._check_no_resource_limits(service_name, service_config, service_line)
            self._check_env_file_secret_risk(service_name, service_config, service_line)
            self._check_writable_root_fs(service_name, service_config, service_line)

            # LOW checks
            self._check_no_new_privileges(service_name, service_config, service_line)
            self._check_missing_healthcheck(service_name, service_config, service_line)
            
            if 'networks' in service_config:
                all_services_default_network = False

        if all_services_default_network and services:
            self._add_finding(
                "compose-no-network-segmentation", Severity.LOW, "No Network Segmentation",
                "All services sit on the default network with no segmentation.",
                "Define separate networks and connect only services that must talk.",
                "global", self._get_line(services)
            )

        return self.findings

    def _check_socket_mount(self, service: str, config: dict, default_line: int):
        volumes = config.get('volumes', [])
        if not isinstance(volumes, list):
            return
        for i, vol in enumerate(volumes):
            vol_str = str(vol)
            # Also matches /var/run/docker.sock, which is the same socket.
            if '/run/docker.sock' in vol_str:
                line = self._get_line(volumes, default_line)
                if hasattr(volumes, 'lc') and hasattr(volumes.lc, 'data') and volumes.lc.data:
                    # Try to get specific item line
                    pass
                self._add_finding(
                    "compose-docker-socket-mount", Severity.CRITICAL, "Docker Socket Mount",
                    "A service bind-mounts /var/run/docker.sock.",
                    "Remove the mount; if socket access is genuinely required, front it with a scoped socket proxy.",
                    service, line
                )

    def _check_privileged(self, service: str, config: dict, default_line: int):
        if config.get('privileged') is True:
            self._add_finding(
                "compose-privileged", Severity.CRITICAL, "Privileged Container",
                "privileged: true on a service.",
                "Remove it and grant only the specific cap_add capabilities actually needed.",
                service, self._get_line(config.get('privileged', config), default_line)
            )

    def _check_host_network(self, service: str, config: dict, default_line: int):
        if config.get('network_mode') == 'host':
            self._add_finding(
                "compose-host-network", Severity.CRITICAL, "Host Network Mode",
                "network_mode: host.",
                "Use a defined network and publish only required ports.",
                service, self._get_line(config.get('network_mode', config), default_line)
            )

    def _check_host_namespace(self, service: str, config: dict, default_line: int):
        if config.get('pid') == 'host' or config.get('ipc') == 'host':
            self._add_finding(
                "compose-host-namespace", Severity.CRITICAL, "Host Namespace",
                "pid: host or ipc: host.",
                "Remove unless strictly required.",
                service, self._get_line(config, default_line)
            )

    def _check_dangerous_capabilities(self, service: str, config: dict, default_line: int):
        cap_add = config.get('cap_add', [])
        if not isinstance(cap_add, list):
            return
        dangerous = {'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'ALL'}
        for cap in cap_add:
            name = str(cap).upper().removeprefix('CAP_')
            if name in dangerous:
                self._add_finding(
                    "compose-dangerous-capabilities", Severity.CRITICAL, "Dangerous Capabilities",
                    f"cap_add includes {cap}.",
                    "Drop to least privilege.",
                    service, self._get_line(cap_add, default_line), name
                )

    def _check_sensitive_host_mount(self, service: str, config: dict, default_line: int):
        volumes = config.get('volumes', [])
        if not isinstance(volumes, list):
            return
        sensitive = {'/', '/etc', '/root', '/run', '/var/run', '/proc', '/sys'}
        for vol in volumes:
            source, _ = _parse_volume(vol) or ('', False)
            if not source.startswith('/'):
                continue
            path = _normalize_posix_path(source)
            if path in sensitive:
                self._add_finding(
                    "compose-sensitive-host-mount", Severity.CRITICAL, "Sensitive Host Mount",
                    f"Bind mount of sensitive host directory: {path}.",
                    "Scope to a specific subpath and mount read-only where possible.",
                    service, self._get_line(volumes, default_line), path
                )

    def _check_plaintext_secret_env(self, service: str, config: dict, default_line: int):
        env = config.get('environment', {})
        if isinstance(env, list):
            # Handle list format: - VAR=value
            for item in env:
                if isinstance(item, str) and '=' in item:
                    k, v = item.split('=', 1)
                    if (self._is_secret_key(k) and v and not v.startswith('${')) or has_url_password(v):
                        self._add_finding(
                            "compose-plaintext-secret-env", Severity.HIGH, "Plaintext Secret Environment Variable",
                            "A likely secret in an environment value.",
                            "Move to Docker secrets or an injected secret store; never commit.",
                            service, self._get_line(env, default_line), str(k)
                        )
        elif isinstance(env, dict):
            for k, v in env.items():
                val = "" if v is None else str(v)
                if (self._is_secret_key(k) and val and not val.startswith('${')) or has_url_password(val):
                    self._add_finding(
                        "compose-plaintext-secret-env", Severity.HIGH, "Plaintext Secret Environment Variable",
                        "A likely secret in an environment value.",
                        "Move to Docker secrets or an injected secret store; never commit.",
                        service, self._get_line(env, default_line), str(k)
                    )

    # Suffixes marking a variable that holds a *path to* a secret rather than
    # the secret itself. POSTGRES_PASSWORD_FILE=/run/secrets/db_password is the
    # Docker secrets pattern - the recommended alternative to a plaintext value -
    # so flagging it penalizes teams for doing the right thing.
    _SECRET_INDIRECTION_SUFFIXES = ('_file', '_path', '_filepath')

    def _is_secret_key(self, key: str) -> bool:
        key = str(key).lower()
        if key.endswith(self._SECRET_INDIRECTION_SUFFIXES):
            return False
        return any(s in key for s in ['password', 'secret', 'token', 'api_key', 'private_key', 'private-key'])

    # Ports whose exposure on all interfaces is a real risk signal: remote
    # admin, databases, caches, message brokers, the Docker API itself, and
    # unauthenticated AI and notebook services (Jupyter, Gradio, TensorBoard,
    # Ray dashboard, Ollama API). Ordinary web ports (80/443/8080/...) are
    # excluded on purpose - flagging every published port buries the findings
    # that matter.
    SENSITIVE_PORTS = {
        22, 23, 111, 445, 1433, 1521, 2181, 2375, 2376, 2379, 3306, 3389,
        5432, 5900, 5984, 6006, 6379, 7860, 8086, 8265, 8500, 8888, 9092,
        9200, 9300, 11211, 11434, 15672, 27017, 27018,
    }

    @staticmethod
    def _parse_port_entry(port) -> tuple:
        """Normalize a compose port entry to (host_ip, published_port).

        Handles short syntax ("8080", "8080:80", "127.0.0.1:8080:80", with
        optional /protocol suffix) and long syntax dicts. host_ip is None when
        the entry binds all interfaces; published_port is None when it cannot
        be determined (e.g. port ranges).
        """
        host_ip = None
        published = None
        if isinstance(port, dict):
            host_ip = port.get('host_ip')
            published = port.get('published') or port.get('target')
        else:
            port_str = str(port).split('/')[0]
            parts = port_str.rsplit(':', 2)
            if len(parts) == 3:
                host_ip, published = parts[0], parts[1]
            elif len(parts) == 2:
                published = parts[0]
            else:
                # Bare container port: published to a host port on 0.0.0.0.
                published = parts[0]
        try:
            published = int(str(published))
        except (TypeError, ValueError):
            published = None
        return host_ip, published

    def _check_port_bound_all_interfaces(self, service: str, config: dict, default_line: int):
        ports = config.get('ports', [])
        if not isinstance(ports, list):
            return
        local_ips = {'127.0.0.1', 'localhost', '::1'}
        for port in ports:
            host_ip, published = self._parse_port_entry(port)
            if host_ip and str(host_ip).strip('[]') in local_ips:
                continue
            if published in self.SENSITIVE_PORTS:
                service_type = SENSITIVE_SERVICE_PORTS.get(published, "sensitive service")
                self._add_finding(
                    "compose-port-bound-all-interfaces", Severity.HIGH, "Sensitive Port Bound to All Interfaces",
                    f"Port {published} ({service_type}) is published with no host IP, binding 0.0.0.0.",
                    "Bind to 127.0.0.1, or use expose for internal-only traffic.",
                    service, self._get_line(ports, default_line), str(published)
                )

    @staticmethod
    def _split_security_opt(opt) -> tuple:
        """Split a security option into (name, value).

        Docker accepts both ``seccomp:unconfined`` and ``seccomp=unconfined``.
        """
        name, _, value = str(opt).strip().lower().replace('=', ':', 1).partition(':')
        return name, value

    def _check_disabled_security_opt(self, service: str, config: dict, default_line: int):
        sec_opt = config.get('security_opt', [])
        if not isinstance(sec_opt, list):
            return
        for opt in sec_opt:
            name, value = self._split_security_opt(opt)
            if name in ('apparmor', 'seccomp') and value == 'unconfined':
                self._add_finding(
                    "compose-disabled-security-opt", Severity.HIGH, "Disabled Security Options",
                    "security_opt sets apparmor:unconfined or seccomp:unconfined.",
                    "Keep default profiles unless there is a tested reason.",
                    service, self._get_line(sec_opt, default_line), name
                )

    def _check_no_non_root_user(self, service: str, config: dict, default_line: int):
        if 'user' not in config:
            self._add_finding(
                "compose-no-non-root-user", Severity.MEDIUM, "No Non-Root User",
                "A service has no user directive and the image likely runs as root.",
                "Set a non-root user.",
                service, default_line
            )

    def _check_latest_or_untagged_image(self, service: str, config: dict, default_line: int):
        image = config.get('image', '')
        if image and _image_is_latest_or_untagged(image):
            self._add_finding(
                "compose-latest-or-untagged-image", Severity.MEDIUM, "Latest or Untagged Image",
                "image uses :latest or has no tag.",
                "Pin to a specific, ideally digest-addressed version.",
                service, self._get_line(config.get('image', config), default_line)
            )

    def _check_no_resource_limits(self, service: str, config: dict, default_line: int):
        has_limits = False
        if 'deploy' in config and isinstance(config['deploy'], dict):
            if 'resources' in config['deploy'] and isinstance(config['deploy']['resources'], dict):
                if 'limits' in config['deploy']['resources']:
                    has_limits = True
        if 'mem_limit' in config or 'cpu_limit' in config:
            has_limits = True
            
        if not has_limits:
            self._add_finding(
                "compose-no-resource-limits", Severity.LOW, "No Resource Limits",
                "No memory or CPU limits.",
                "Set limits to bound the DoS and blast-radius surface.",
                service, default_line
            )

    def _check_env_file_secret_risk(self, service: str, config: dict, default_line: int):
        if 'env_file' in config:
            self._add_finding(
                "compose-env-file-secret-risk", Severity.MEDIUM, "Environment File Secret Risk",
                "env_file points to a file that may carry secrets into the repo.",
                "Keep secret files out of version control and use a secret manager.",
                service, self._get_line(config.get('env_file', config), default_line)
            )

    def _check_writable_root_fs(self, service: str, config: dict, default_line: int):
        if config.get('read_only') is not True:
            self._add_finding(
                "compose-writable-root-fs", Severity.LOW, "Writable Root Filesystem",
                "no read_only: true on a service that does not need a writable root.",
                "Set read_only with explicit tmpfs where needed.",
                service, default_line
            )

    def _check_no_new_privileges(self, service: str, config: dict, default_line: int):
        sec_opt = config.get('security_opt', [])
        if isinstance(sec_opt, list):
            # Without a value the option is on.
            has_no_new_privs = any(
                self._split_security_opt(opt) in (('no-new-privileges', 'true'), ('no-new-privileges', ''))
                for opt in sec_opt
            )
            if not has_no_new_privs:
                self._add_finding(
                    "compose-no-new-privileges", Severity.LOW, "Missing No-New-Privileges",
                    "security_opt is missing no-new-privileges:true.",
                    "Add it.",
                    service, default_line
                )
        else:
            self._add_finding(
                "compose-no-new-privileges", Severity.LOW, "Missing No-New-Privileges",
                "security_opt is missing no-new-privileges:true.",
                "Add it.",
                service, default_line
            )

    def _check_missing_healthcheck(self, service: str, config: dict, default_line: int):
        if 'healthcheck' not in config:
            self._add_finding(
                "compose-missing-healthcheck", Severity.LOW, "Missing Healthcheck",
                "A long-running service has no healthcheck.",
                "Add one for safer restarts.",
                service, default_line
            )

    def get_services(self) -> Dict[str, Dict]:
        if not self.data or 'services' not in self.data:
            return {}
        return self.data.get('services', {})

    def get_included_files(self) -> List[str]:
        """Return the paths named by the top-level ``include:`` key.

        Each entry is a path, or a mapping whose ``path`` is one path or a list.
        """
        include = (self.data or {}).get('include') or []
        paths: List[Any] = []
        for entry in include if isinstance(include, list) else [include]:
            path = entry.get('path') if isinstance(entry, dict) else entry
            paths.extend(path if isinstance(path, list) else [path])
        return [str(path) for path in paths if path]


def _is_healthcheck_disabled(disable: object) -> bool:
    """Interpret Compose healthcheck.disable booleans and string literals."""
    if isinstance(disable, bool):
        return disable
    if isinstance(disable, str):
        return disable.strip().lower() in {"true", "yes", "1", "on"}
    return bool(disable)


def _service_defines_healthcheck(config: dict) -> bool:
    """Return True when a compose service configures an active healthcheck."""
    hc = config.get('healthcheck')
    if not isinstance(hc, dict) or not hc or _is_healthcheck_disabled(hc.get('disable')):
        return False
    test = hc.get('test')
    if isinstance(test, str):
        stripped = test.strip()
        return bool(stripped) and stripped.upper() != 'NONE'
    if isinstance(test, (list, tuple)):
        if not test:
            return False
        first = '' if test[0] is None else str(test[0]).strip().upper()
        if not first or first == 'NONE':
            return False
        if first in {'CMD', 'CMD-SHELL'}:
            return any(item is not None and str(item).strip() for item in test[1:])
        return True
    return False


def _expects_local_dockerfile(build: Any) -> bool:
    """Whether ``build:`` names a Dockerfile that has to be on this machine.

    A remote context has its own, and ``dockerfile_inline`` needs no file.
    """
    context = build
    if isinstance(build, dict):
        if build.get('dockerfile_inline'):
            return False
        context = build.get('context', '.')
    return not re.match(r'[a-z][a-z0-9+.-]*://|git@|github\.com/', str(context), re.IGNORECASE)


def _image_is_latest_or_untagged(image: str) -> bool:
    """Whether an image reference has no tag or uses ``:latest``.

    A registry port is also a colon, so only the last path component can carry
    a tag. A digest pins the image and is not treated as untagged.
    """

    if '@' in image:
        return False
    last = image.rsplit('/', 1)[-1]
    return ':' not in last or last.endswith(':latest')


class ComposeOrchestrator:
    def __init__(self, compose_path: str, scan_only: bool = False, offline: bool = False, licenses_enabled: bool = False, license_deny=None, license_warn=None, licenses_explicit: bool = False):
        self.compose_path = compose_path
        self.scan_only = scan_only
        self.offline = offline
        self.licenses_enabled = licenses_enabled
        self.licenses_explicit = licenses_explicit
        self.license_deny = license_deny
        self.license_warn = license_warn
        self.scanner = ComposeScanner(compose_path)
        
    def run_full_scan(self, severity: str = "CRITICAL,HIGH") -> Dict:
        if not self.scanner.parse():
            return {
                'dockerfile_scan': {'success': False, 'output': "Failed to parse compose file", 'skipped': False},
                'image_scan': {'success': False, 'output': None, 'skipped': True},
                'json_data': [],
                'timestamp': "",
                'image_name': "N/A",
                'dockerfile_path': self.compose_path,
                'scan_mode': 'compose',
                'failed_services': [],
                'total_services': 0,
                **({'licenses': [], 'license_scan': {
                    'success': False, 'skipped': False,
                    'skipped_services': [],
                    'error': 'compose file could not be parsed; licence policy was not enforced',
                    'note': None,
                }} if self.licenses_enabled else {}),
            }
            
        compose_findings = self.scanner.scan()
        all_findings = list(compose_findings)
        all_licenses = []
        license_failures = []
        license_notes = []
        license_skipped_services = []
        
        services = self.scanner.get_services()
        if self.licenses_enabled and not services:
            if self.licenses_explicit:
                license_failures.append("no services with an image were scanned (--licenses requires an image)")
            else:
                license_notes.append("skipped: no services with an image were scanned")
        
        dockerfile_outputs = []
        image_outputs = []
        all_success = True
        failed_services = []

        def add_failed(service, reason):
            # One entry per service, however many of its scans failed, so
            # counts and messages never double-count a service. Reasons
            # merge so no failure signal is lost.
            for entry in failed_services:
                if entry["service"] == service:
                    if reason not in entry["reason"]:
                        entry["reason"] = f"{entry['reason']}; {reason}"
                    return
            failed_services.append({"service": service, "reason": reason})
        missing_dockerfiles: List[Dict[str, str]] = []
        
        for service_name, config in services.items():
            if not isinstance(config, dict):
                if self.licenses_enabled:
                    if self.licenses_explicit:
                        license_failures.append(f"{service_name}: no image was scanned (--licenses requires an image)")
                        all_success = False
                        add_failed(service_name, "Licence scan failed")
                    else:
                        license_skipped_services.append(service_name)
                        license_notes.append(f"{service_name}: skipped, no image was scanned")
                continue
                
            dockerfile_path = None
            image_name = config.get('image')
            
            build = config.get('build')
            if build:
                if isinstance(build, str):
                    dockerfile_path = os.path.join(build, 'Dockerfile')
                elif isinstance(build, dict):
                    context = build.get('context', '.')
                    dockerfile = build.get('dockerfile', 'Dockerfile')
                    dockerfile_path = os.path.join(context, dockerfile)
                if dockerfile_path:
                    dockerfile_path = os.path.expanduser(dockerfile_path)
                    
            if dockerfile_path and not os.path.isfile(dockerfile_path):
                # Try relative to compose file
                compose_dir = os.path.dirname(self.compose_path)
                alt_path = os.path.join(compose_dir, dockerfile_path)
                if os.path.isfile(alt_path):
                    dockerfile_path = alt_path
                else:
                    # Recorded also when the service has an image: the image is
                    # scanned, but the build never was.
                    if _expects_local_dockerfile(build):
                        missing_dockerfiles.append({
                            "service": service_name,
                            "path": os.path.normpath(dockerfile_path)
                        })
                    dockerfile_path = None
                    
            if not dockerfile_path and not image_name:
                if self.licenses_enabled:
                    if self.licenses_explicit:
                        license_failures.append(f"{service_name}: no image was scanned (--licenses requires an image)")
                        all_success = False
                        add_failed(service_name, "Licence scan failed")
                    else:
                        license_skipped_services.append(service_name)
                        license_notes.append(f"{service_name}: skipped, no image was scanned")
                continue
                
            logger.info(f"Scanning service {service_name} (Dockerfile: {dockerfile_path}, Image: {image_name})")
            
            res = None
            try:
                service_scanner = DockerSecurityScanner(
                    dockerfile_path=dockerfile_path,
                    image_name=image_name,
                    scan_only=self.scan_only,
                    offline=self.offline,
                    licenses_enabled=self.licenses_enabled,
                    license_deny=self.license_deny,
                    license_warn=self.license_warn,
                    licenses_explicit=self.licenses_explicit,
                )
                
                # Disable cache for service scans to ensure fresh results?
                # service_scanner.use_cache = False
                
                if dockerfile_path and not image_name:
                    # Only dockerfile
                    df_success, df_output = service_scanner.scan_dockerfile()
                    if not df_success:
                        all_success = False
                        add_failed(service_name, "Dockerfile scan failed")
                    if df_output:
                        dockerfile_outputs.append(f"--- Service: {service_name} ---\n{df_output}")
                elif image_name and not dockerfile_path:
                    # Only image
                    res = service_scanner.run_image_only_scan(severity)
                    if not res['image_scan']['success']:
                        all_success = False
                        add_failed(service_name, "Image scan failed")
                    if res['image_scan']['output']:
                        image_outputs.append(f"--- Service: {service_name} ---\n{res['image_scan']['output']}")
                    if res.get('json_data'):
                        # Tag copies with the service name: res may be the
                        # cached results object, and mutating its findings
                        # would re-prefix Target on every repeat/cache hit.
                        # Image keeps each image's upgrades apart (#388)
                        for f in res['json_data']:
                            tagged = dict(f)
                            tagged['Target'] = f"{service_name} ({f.get('Target', '')})"
                            tagged['Image'] = image_name
                            all_findings.append(tagged)
                else:
                    # Both
                    ignored_df_ids = {"DS026"} if _service_defines_healthcheck(config) else None
                    if ignored_df_ids:
                        res = service_scanner.run_full_scan(severity, ignored_dockerfile_ids=ignored_df_ids)
                    else:
                        res = service_scanner.run_full_scan(severity)
                    if not res['dockerfile_scan']['success'] or not res['image_scan']['success']:
                        all_success = False

                        if not res['dockerfile_scan']['success']:
                            add_failed(service_name, "Dockerfile scan failed")

                        if not res['image_scan']['success']:
                            add_failed(service_name, "Image scan failed")

                    if res['dockerfile_scan'].get('output') and not res['dockerfile_scan'].get('skipped'):
                        dockerfile_outputs.append(f"--- Service: {service_name} ---\n{res['dockerfile_scan']['output']}") # type: ignore
                    if res['image_scan'].get('output') and not res['image_scan'].get('skipped'):
                        image_outputs.append(f"--- Service: {service_name} ---\n{res['image_scan']['output']}")
                    if res.get('json_data'):
                        for f in res['json_data']:
                            tagged = dict(f)
                            tagged['Target'] = f"{service_name} ({f.get('Target', '')})"
                            tagged['Image'] = image_name
                            all_findings.append(tagged)
                if self.licenses_enabled and res is None:
                    # Dockerfile-only service: same rule as a single scan.
                    # A config policy skips with a note; an explicit
                    # --licenses request fails for this service.
                    if self.licenses_explicit:
                        license_failures.append(
                            f"{service_name}: no image was scanned "
                            "(--licenses requires an image)"
                        )
                        all_success = False
                        add_failed(service_name, "Licence scan failed")
                    else:
                        license_skipped_services.append(service_name)
                        license_notes.append(
                            f"{service_name}: skipped, no image was scanned "
                            "(the licence policy in .docksec.yml applies "
                            "to image scans)"
                        )
                if self.licenses_enabled and res is not None:
                    for item in res.get('licenses', []):
                        tagged = copy.deepcopy(item)
                        tagged['Service'] = service_name
                        all_licenses.append(tagged)
                    if (res.get('license_scan') or {}).get('skipped'):
                        license_skipped_services.append(service_name)
                        note = (res.get('license_scan') or {}).get('note')
                        license_notes.append(
                            f"{service_name}: {note}" if note else service_name
                        )
                    if (res.get('license_scan') or {}).get('success') is False:
                        error = (res.get('license_scan') or {}).get('error')
                        license_failures.append(
                            f"{service_name}: {error}" if error else service_name
                        )
                        all_success = False
                        add_failed(service_name, "Licence scan failed")
            except Exception as e:
                logger.error(f"Failed to scan service {service_name}: {e}")
                all_success = False
                add_failed(service_name, str(e))
                if self.licenses_enabled:
                    license_failures.append(f"{service_name}: {e}")
                
        from datetime import datetime
        return {
            'dockerfile_scan': {
                'success': all_success,
                'output': "\n\n".join(dockerfile_outputs) if dockerfile_outputs else "No Dockerfile issues found or scanned.",
                'skipped': not bool(dockerfile_outputs)
            },
            'image_scan': {
                'success': all_success,
                'output': "\n\n".join(image_outputs) if image_outputs else "No image issues found or scanned.",
                'skipped': not bool(image_outputs)
            },
            'json_data': all_findings,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'image_name': "Multiple Services",
            'missing_dockerfiles': missing_dockerfiles,
            'dockerfile_path': self.compose_path,
            'scan_mode': 'compose',
            'failed_services': failed_services,
            'total_services': len(services),
            'included_files': self.scanner.get_included_files(),
            **({'licenses': all_licenses,
                'license_scan': {
                    'success': not license_failures,
                    'skipped': bool(license_skipped_services),
                    'skipped_services': license_skipped_services,
                    'error': "; ".join(license_failures) or None,
                    'note': "; ".join(license_notes) or None,
                }} if self.licenses_enabled else {}),
        }
