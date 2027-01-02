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
    _is_root_user,
    _is_sensitive_host_path,
    _is_true,
    _key_value_pairs,
    _mounts_docker_socket,
    _normalize_posix_path,
    _parse_volume,
)
from docksec.dockerfile import final_user
from docksec.enums import Severity
from docksec.provenance import DockerfileError
from docksec.redact import has_url_password, is_secret_env_key, starts_with_variable
from docksec.utils import get_custom_logger
from docksec.docker_scanner import DockerSecurityScanner
from docksec.errors import CompromisedScannerError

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
    left as written. So is ``$$``, a literal dollar sign in Compose: as a single
    ``$`` it would read as the start of a variable.
    """
    if '$' not in text:
        return text
    parts: List[str] = []
    index = 0
    while index < len(text):
        if text[index] == '$' and index + 1 < len(text):
            following = text[index + 1]
            if following == '$':
                parts.append('$$')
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
    """Expand Compose variable defaults in a single string value.

    DockSec has no environment to read and does not read .env or the shell, so
    only a default written in the file is used: the same file gives the same
    result on every machine. A variable without a default and the ``:?`` /
    ``:+`` forms stay as written, and so does ``$$``, a literal dollar sign.
    """
    return _expand_defaults(text)


_SCALAR_YAML = YAML()
_SCALAR_YAML.preserve_quotes = True

_NON_COLLECTION_INDICATORS = ('@', '#', '!', '&', '*', '|', '>', '%', '`', "'", '"')


def _resolve_plain_scalar(value: str):
    """Resolve YAML 1.2 scalar types and flow collections for an expanded plain value.

    Delegates to ``ruamel.yaml`` so hex (``0x10``), octal, ``.inf``, ``.nan``,
    timestamps, booleans, ints, floats, nulls, and flow lists/mappings like
    ``ports: ${P:-[80]}`` or ``cap_add: ${CAPS:-[SYS_ADMIN]}`` match YAML
    parsing. Strings starting with non-collection YAML indicator characters
    (e.g. ``@``, ``#``, ``!``, ``&``) or containing inline `` #`` stay literal
    strings instead of breaking parsing or being truncated as comments.
    """
    stripped = value.strip()
    if not stripped:
        return value
    if stripped[0] in _NON_COLLECTION_INDICATORS or ' #' in value:
        return value
    try:
        parsed = _SCALAR_YAML.load(value)
    except Exception:
        return value
    if isinstance(parsed, list):
        if stripped.startswith('[') and stripped.endswith(']'):
            return parsed
        return value
    if isinstance(parsed, dict):
        if stripped.startswith('{') and stripped.endswith('}'):
            return parsed
        return value
    return parsed


def _is_quoted_scalar(value: str) -> bool:
    """Return True when ``value`` is a quoted ``ruamel.yaml`` scalar string."""
    return type(value).__name__ in (
        "SingleQuotedScalarString",
        "DoubleQuotedScalarString",
        "LiteralScalarString",
        "FoldedScalarString",
    )


def expand_compose_defaults_in_data(value):
    """Expand Compose variable defaults in already-parsed YAML values.

    Parsing YAML first matches Docker Compose and ensures defaults that start
    with YAML indicator characters (such as ``@``, ``#``, ``!``, ``&``, ``*``,
    ``|``, ``>``, ``[``, ``%``, or a backtick) are preserved as literal strings
    instead of breaking YAML parsing or being dropped as comments.

    Plain (unquoted) scalars whose value changed after expansion are re-typed
    for ``bool``, ``int``, ``float``, and ``null`` so ``${RO:-true}`` becomes
    ``True`` and ``${DB_PORT:-5432}`` becomes ``5432``.

    Mutates mappings and sequences in place so ``ruamel.yaml`` round-trip line
    number metadata (``.lc``) is preserved.
    """
    if isinstance(value, str):
        expanded = _expand_defaults(value)
        if expanded != value and not _is_quoted_scalar(value):
            return _resolve_plain_scalar(expanded)
        return expanded
    if isinstance(value, dict):
        keys = list(value.keys())
        has_changed_key = any(
            isinstance(k, str) and _expand_defaults(k) != k for k in keys
        )
        if has_changed_key:
            old_lc_data = (
                value.lc.data
                if hasattr(value, "lc") and hasattr(value.lc, "data")
                else None
            )
            items = []
            seen_keys = set()
            for k in keys:
                new_key = _expand_defaults(k) if isinstance(k, str) else k
                new_val = expand_compose_defaults_in_data(value[k])
                lc_entry = old_lc_data.get(k) if old_lc_data is not None else None
                try:
                    if new_key in seen_keys:
                        logger.warning(
                            "Compose key expansion collision for %r (from %r); later value wins",
                            new_key,
                            k,
                        )
                    seen_keys.add(new_key)
                except TypeError:
                    pass
                items.append((new_key, new_val, lc_entry))
            value.clear()
            new_lc_data = (
                value.lc.data
                if hasattr(value, "lc") and hasattr(value.lc, "data")
                else None
            )
            for new_key, new_val, lc_entry in items:
                value[new_key] = new_val
                if new_lc_data is not None and lc_entry is not None:
                    new_lc_data[new_key] = lc_entry
        else:
            for key in keys:
                value[key] = expand_compose_defaults_in_data(value[key])
        return value
    if isinstance(value, list):
        for index, item in enumerate(value):
            value[index] = expand_compose_defaults_in_data(item)
        return value
    return value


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
            self.data = expand_compose_defaults_in_data(self.yaml.load(text))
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
            if _mounts_docker_socket(vol):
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
        if _is_true(config.get('privileged')):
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
        dangerous = {'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'SYS_RAWIO', 'DAC_READ_SEARCH', 'ALL'}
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
        for vol in volumes:
            # Docker socket mounts sit under /run and are reported by
            # compose-docker-socket-mount.
            if _mounts_docker_socket(vol):
                continue
            source, _ = _parse_volume(vol) or ('', False)
            if not source.startswith('/'):
                continue
            path = _normalize_posix_path(source)
            if _is_sensitive_host_path(path):
                self._add_finding(
                    "compose-sensitive-host-mount", Severity.CRITICAL, "Sensitive Host Mount",
                    f"Bind mount of sensitive host directory: {path}.",
                    "Scope to a specific subpath and mount read-only where possible.",
                    service, self._get_line(volumes, default_line), path
                )

    def _check_plaintext_secret_env(self, service: str, config: dict, default_line: int):
        env = config.get('environment')
        for key in self._plaintext_secret_keys(env):
            self._add_finding(
                "compose-plaintext-secret-env", Severity.HIGH, "Plaintext Secret Environment Variable",
                "A likely secret in an environment value.",
                "Move to Docker secrets or an injected secret store; never commit.",
                service, self._get_line(env, default_line), key
            )
        build = config.get('build')
        args = build.get('args') if isinstance(build, dict) else None
        for key in self._plaintext_secret_keys(args):
            self._add_finding(
                "compose-plaintext-secret-env", Severity.HIGH, "Plaintext Secret Build Argument",
                "A likely secret in a build argument, which can stay in the image history.",
                "Use a build secret (RUN --mount=type=secret) instead; never commit the value.",
                service, self._get_line(args, default_line), f"build.args.{key}"
            )

    def _plaintext_secret_keys(self, variables: Any) -> List[str]:
        """The names in a map or a list of KEY=value that hold a literal secret."""
        return [
            key for key, value in _key_value_pairs(variables)
            if (self._is_secret_key(key) and value and not starts_with_variable(value))
            or has_url_password(value)
        ]

    def _is_secret_key(self, key: str) -> bool:
        return is_secret_env_key(key)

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
        the entry binds all interfaces; published_port is an int, an inclusive
        (start, end) tuple for a port range ("5432-5433"), or None when it
        cannot be determined.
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
        text = str(published)
        port_range = re.fullmatch(r'([0-9]+)-([0-9]+)', text.strip())
        try:
            if port_range:
                start, end = int(port_range[1]), int(port_range[2])
                published = (start, end) if start <= end else None
            else:
                published = int(text)
        except (TypeError, ValueError):
            published = None
        return host_ip, published

    def _check_port_bound_all_interfaces(self, service: str, config: dict, default_line: int):
        ports = config.get('ports', [])
        if not isinstance(ports, list):
            return
        from docksec.chains import is_loopback_host

        for port in ports:
            host_ip, published = self._parse_port_entry(port)
            if is_loopback_host(host_ip):
                continue
            if isinstance(published, tuple):
                # Compare each sensitive port with the bounds instead of
                # expanding the range, so a huge range costs no more.
                start, end = published
                exposed = sorted(p for p in self.SENSITIVE_PORTS if start <= p <= end)
            else:
                exposed = [published] if published in self.SENSITIVE_PORTS else []
            for published in exposed:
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
        return name.strip(), value.strip()

    def _check_disabled_security_opt(self, service: str, config: dict, default_line: int):
        sec_opt = config.get('security_opt', [])
        if not isinstance(sec_opt, list):
            return
        for opt in sec_opt:
            name, value = self._split_security_opt(opt)
            if name in ('apparmor', 'seccomp', 'systempaths') and value == 'unconfined':
                self._add_finding(
                    "compose-disabled-security-opt", Severity.HIGH, "Disabled Security Options",
                    "security_opt sets apparmor, seccomp or systempaths to unconfined.",
                    "Keep default profiles unless there is a tested reason.",
                    service, self._get_line(sec_opt, default_line), name
                )

    def _check_no_non_root_user(self, service: str, config: dict, default_line: int):
        # An explicit root user is worse than a missing one: the missing case
        # may still run as the non-root user the image sets, the explicit one
        # cannot. _is_root_user reads both the same way the chains do, so
        # "0:1000" and "root:staff" count as root and "1000:0" does not.
        if not _is_root_user(config):
            return
        if 'user' not in config and self._dockerfile_sets_non_root_user(config):
            return
        if 'user' in config:
            description = "A service sets user to root, so it runs as root."
        else:
            description = (
                "A service has no user directive and the image likely "
                "runs as root."
            )
        self._add_finding(
            "compose-no-non-root-user", Severity.MEDIUM, "No Non-Root User",
            description,
            "Set a non-root user.",
            service, default_line
        )

    def _build_dockerfile_path(self, config: dict) -> Optional[str]:
        """Return the local Dockerfile for a service's ``build:``, if any."""

        build = config.get('build')
        if not build or not _expects_local_dockerfile(build):
            return None
        if isinstance(build, str):
            context, dockerfile = build, 'Dockerfile'
        elif isinstance(build, dict):
            context = build.get('context', '.')
            dockerfile = build.get('dockerfile', 'Dockerfile')
        else:
            return None

        path = os.path.expanduser(os.path.join(context, dockerfile))
        candidates = (
            os.path.join(os.path.dirname(self.compose_path), path),
            path,
        )
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
        return None

    def _dockerfile_sets_non_root_user(self, config: dict) -> bool:
        """Whether the image built from the local Dockerfile runs as a non-root USER."""

        dockerfile_path = self._build_dockerfile_path(config)
        if not dockerfile_path:
            return False
        build = config['build']
        target = build.get('target') if isinstance(build, dict) else None
        try:
            with open(dockerfile_path, 'r', encoding='utf-8', errors='replace') as f:
                user = final_user(f.readlines(), None if target is None else str(target))
        except (OSError, DockerfileError):
            return False

        if user is None:
            return False
        principal = user[1].split(':', 1)[0].strip().strip('"\'').lower()
        if not principal or principal in ('root', '0') or principal.startswith('$'):
            return False
        return True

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
        if 'mem_limit' in config or 'cpus' in config:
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
        if not _is_true(config.get('read_only')):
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
        if not _service_defines_healthcheck(config):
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


def _service_defines_healthcheck(config: dict) -> bool:
    """Return True when a compose service configures an active healthcheck."""
    hc = config.get('healthcheck')
    if not isinstance(hc, dict) or not hc or _is_true(hc.get('disable')):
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
    def __init__(self, compose_path: str, scan_only: bool = False, offline: bool = False):
        self.compose_path = compose_path
        self.scan_only = scan_only
        self.offline = offline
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
                'total_services': 0
            }
            
        compose_findings = self.scanner.scan()
        all_findings = list(compose_findings)
        
        services = self.scanner.get_services()
        
        dockerfile_outputs = []
        image_outputs = []
        # As in a single-file scan, 'success' means "no issues found" for the
        # Dockerfiles and "the scan ran" for the images.
        dockerfiles_ok = True
        images_ok = True
        any_dockerfile_linted = False
        failed_services = []
        missing_dockerfiles: List[Dict[str, str]] = []
        # Builds without a Dockerfile on this machine, which are never read.
        unscanned_builds: List[Dict[str, str]] = []
        # Images scanned without an OS package list, so a clean result proves
        # nothing about their OS packages.
        no_os_inventory: List[Dict[str, str]] = []
        # Read again by the end-of-life check, which runs after the scan.
        service_dockerfiles: List[Dict[str, Optional[str]]] = []
        
        for service_name, config in services.items():
            if not isinstance(config, dict):
                continue
                
            dockerfile_path = None
            image_name = config.get('image')
            
            build = config.get('build')
            # With dockerfile_inline, Compose does not read the Dockerfile that
            # may be in the build context.
            if build and _expects_local_dockerfile(build):
                if isinstance(build, str):
                    dockerfile_path = os.path.join(build, 'Dockerfile')
                elif isinstance(build, dict):
                    context = build.get('context', '.')
                    dockerfile = build.get('dockerfile', 'Dockerfile')
                    dockerfile_path = os.path.join(context, dockerfile)
                if dockerfile_path:
                    dockerfile_path = os.path.expanduser(dockerfile_path)
            elif build:
                # Without the URL of a remote context, which can hold a token.
                inline = isinstance(build, dict) and build.get('dockerfile_inline')
                unscanned_builds.append({
                    "service": service_name,
                    "reason": "dockerfile_inline" if inline else "remote build context"
                })
                    
            if dockerfile_path and not os.path.isfile(dockerfile_path):
                # Try relative to compose file
                compose_dir = os.path.dirname(self.compose_path)
                alt_path = os.path.join(compose_dir, dockerfile_path)
                if os.path.isfile(alt_path):
                    dockerfile_path = alt_path
                else:
                    # Recorded also when the service has an image: the image is
                    # scanned, but the build never was.
                    missing_dockerfiles.append({
                        "service": service_name,
                        "path": os.path.normpath(dockerfile_path)
                    })
                    dockerfile_path = None
                    
            if dockerfile_path:
                stage = build.get('target') if isinstance(build, dict) else None
                service_dockerfiles.append({
                    "service": service_name,
                    "path": dockerfile_path,
                    "target": None if stage is None else str(stage),
                })

            if not dockerfile_path and not image_name:
                continue
                
            logger.info(f"Scanning service {service_name} (Dockerfile: {dockerfile_path}, Image: {image_name})")
            
            image_error = None
            try:
                try:
                    service_scanner = DockerSecurityScanner(
                        dockerfile_path=dockerfile_path,
                        image_name=image_name,
                        scan_only=self.scan_only,
                        offline=self.offline
                    )
                except CompromisedScannerError:
                    raise
                except Exception as e:
                    if not (dockerfile_path and image_name):
                        raise
                    # The Dockerfile needs no image, so scan it alone.
                    logger.error(f"Failed to scan the image of service {service_name}: {e}")
                    image_error = str(e)
                    try:
                        service_scanner = DockerSecurityScanner(
                            dockerfile_path=dockerfile_path,
                            image_name=None,
                            scan_only=self.scan_only,
                            offline=self.offline
                        )
                    except CompromisedScannerError:
                        raise
                    except Exception:
                        # The first error names every missing tool.
                        raise e
                
                # Disable cache for service scans to ensure fresh results?
                # service_scanner.use_cache = False
                
                if not dockerfile_path:
                    # Only image
                    res = service_scanner.run_image_only_scan(severity)
                    if not res['image_scan']['success']:
                        images_ok = False
                        failed_services.append({
                            "service": service_name,
                            "reason": "Image scan failed"
                        })
                    if res['image_scan']['output']:
                        image_outputs.append(f"--- Service: {service_name} ---\n{res['image_scan']['output']}")
                    if res.get('json_data'):
                        # Tag findings with service name, and with the image so
                        # the fix plan keeps each image's upgrades apart (#388)
                        for f in res['json_data']:
                            f['Target'] = f"{service_name} ({f.get('Target', '')})"
                            f['Image'] = image_name
                        all_findings.extend(res['json_data'])
                else:
                    # A Dockerfile, with or without an image
                    ignored_df_ids = {"DS026"} if _service_defines_healthcheck(config) else None
                    if ignored_df_ids:
                        res = service_scanner.run_full_scan(severity, ignored_dockerfile_ids=ignored_df_ids)
                    else:
                        res = service_scanner.run_full_scan(severity)

                    # Findings are not a failed scan. Only a scanner that could
                    # not run is (#345).
                    df_errors = res.get('dockerfile_scan_errors') or []
                    if df_errors:
                        failed_services.append({
                            "service": service_name,
                            "reason": f"Dockerfile scan failed: {'; '.join(df_errors)}"
                        })
                    if df_errors or not res['dockerfile_scan']['success']:
                        dockerfiles_ok = False
                    # A scanner without an image reports its image scan as
                    # successful, so the image error has to count here.
                    if image_error or not res['image_scan']['success']:
                        images_ok = False
                        failed_services.append({
                            "service": service_name,
                            "reason": image_error or "Image scan failed"
                        })

                    df_findings = res.get('dockerfile_findings')
                    if df_findings is None:
                        df_findings = [
                            f for f in (res.get('json_data') or [])
                            if f.get('PkgName') == 'dockerfile'
                        ]
                    # With an error and no findings, the output would say that
                    # no issues were found in a Dockerfile nothing checked.
                    if res['dockerfile_scan'].get('output') and (df_findings or not df_errors):
                        dockerfile_outputs.append(f"--- Service: {service_name} ---\n{res['dockerfile_scan']['output']}")
                        if not any(
                            f.get('VulnerabilityID') == 'DOCKERFILE_EMPTY'
                            for f in df_findings
                        ):
                            any_dockerfile_linted = True
                    if res['image_scan'].get('output') and not res['image_scan'].get('skipped'):
                        image_outputs.append(f"--- Service: {service_name} ---\n{res['image_scan']['output']}")
                    if res.get('json_data'):
                        for f in res['json_data']:
                            f['Target'] = f"{service_name} ({f.get('Target', '')})"
                            if image_name:
                                f['Image'] = image_name
                        all_findings.extend(res['json_data'])

                scanned = res['image_scan']
                if scanned.get('success') and scanned.get('os_package_inventory') is False:
                    no_os_inventory.append({"service": service_name, "image": image_name})
            except CompromisedScannerError:
                # A refused binary is not a failed service: it stops the run, so
                # the CLI can exit 3 instead of reporting every service as failed.
                raise
            except Exception as e:
                logger.error(f"Failed to scan service {service_name}: {e}")
                dockerfiles_ok = False
                images_ok = False
                failed_services.append({
                    "service": service_name,
                    "reason": str(e)
                })
                
        from datetime import datetime
        return {
            'dockerfile_scan': {
                'success': dockerfiles_ok,
                'output': "\n\n".join(dockerfile_outputs) if dockerfile_outputs else "No Dockerfile issues found or scanned.",
                'skipped': not bool(dockerfile_outputs),
                'linted': any_dockerfile_linted,
            },
            'image_scan': {
                'success': images_ok,
                'output': "\n\n".join(image_outputs) if image_outputs else "No image issues found or scanned.",
                'skipped': not bool(image_outputs)
            },
            'json_data': all_findings,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'image_name': "Multiple Services",
            'missing_dockerfiles': missing_dockerfiles,
            'no_os_inventory': no_os_inventory,
            'service_dockerfiles': service_dockerfiles,
            'dockerfile_path': self.compose_path,
            'scan_mode': 'compose',
            'failed_services': failed_services,
            'total_services': len(services),
            'unscanned_builds': unscanned_builds,
            'included_files': self.scanner.get_included_files()
        }
