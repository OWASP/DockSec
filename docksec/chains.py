"""Cross-service exploit chains in a Compose stack.

A per-artifact scanner sees findings one at a time. A stack is not a list of
services, and the risk is often in the relationships: a database with a default
password is one finding, a database published on 0.0.0.0 is another, and a
database that is both *and* shares a network with an internet-facing service is
a single exploitable path that neither finding describes.

This is the capability a per-file scanner cannot copy, so it is built
deterministically here and only *explained* by the model. Chain detection is a
graph query over the topology - exposure, credentials, connectivity, privilege -
not an inference problem. Keeping it in rules means the flagship output survives
``--scan-only``, works offline, and returns the same answer twice.

The AI pass still adds value on top: ranking chains against each other, catching
the shapes these rules miss, and explaining impact in context. It is not load
bearing for the detection itself.
"""

import ipaddress
import posixpath
import re
from typing import Dict, List, Optional, Tuple

from docksec.enums import Severity
# PASSWORD_SWITCHES (MYSQL_RANDOM_ROOT_PASSWORD, ...) is re-exported so the
# compose scanner keeps the import path from #611. Detection lives in
# is_secret_env_key.
from docksec.redact import (
    PASSWORD_SWITCHES as PASSWORD_SWITCHES,
    is_secret_env_key,
    starts_with_variable,
    url_password_hosts,
)

# Sensitive host paths that expose host credentials, configuration, or kernel
# interfaces when bind-mounted into a container. "/" matches only the root mount
# itself; the others also match subpaths (except the Docker socket, which is
# handled separately by chain-exposed-escape-path).
SENSITIVE_HOST_PREFIXES = ("/etc", "/root", "/run", "/var/run", "/proc", "/sys")

# Capabilities that can allow a container escape. ALL comes first because it
# includes SYS_ADMIN.
ESCAPE_CAPABILITIES = ("ALL", "SYS_ADMIN")

# Ports whose exposure means the service speaks a protocol worth attacking
# directly: databases, caches, brokers, admin interfaces, and unauthenticated
# AI and notebook services (Jupyter, Gradio, TensorBoard, Ray dashboard,
# Ollama API).
SENSITIVE_SERVICE_PORTS = {
    22: "SSH", 1433: "MSSQL", 1521: "Oracle", 2375: "Docker API",
    2376: "Docker API (TLS)", 2379: "etcd", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5984: "CouchDB", 6006: "TensorBoard",
    6379: "Redis", 7860: "Gradio", 8086: "InfluxDB", 8265: "Ray dashboard",
    8500: "Consul", 8888: "Jupyter", 9092: "Kafka", 9200: "Elasticsearch",
    11211: "memcached", 11434: "Ollama API", 15672: "RabbitMQ admin",
    27017: "MongoDB",
}

# Ports of services that have no login of their own: anyone who can reach
# Jupyter, Gradio, TensorBoard, the Ray dashboard or Ollama can use it. A
# credential-named environment variable next to one of them is usually a
# third-party API key (OPENAI_API_KEY, HF_TOKEN), not a credential for the
# service, so these ports are left out of the credential-based chains.
UNAUTHENTICATED_SERVICE_PORTS = {6006, 7860, 8265, 8888, 11434}

LOCAL_ADDRESSES = {"127.0.0.1", "localhost", "::1"}


def is_loopback_host(host: object) -> bool:
    """Return True if *host* is localhost or any IPv4/IPv6 loopback address (e.g. 127.0.0.2)."""
    if not host:
        return False
    cleaned = str(host).strip().strip("[]").lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _parse_port(entry) -> tuple:
    """Return (host_ip, published_port) for a compose port entry.

    published_port is an int, an inclusive (start, end) tuple for a port range
    ("5432-5433"), or None when it cannot be determined.
    """
    if isinstance(entry, dict):
        host_ip = entry.get("host_ip")
        published = entry.get("published") or entry.get("target")
    else:
        text = str(entry).split("/")[0]
        parts = text.rsplit(":", 2)
        host_ip, published = None, None
        if len(parts) == 3:
            # An IPv6 host IP is written in brackets here: "[::1]:5432:5432".
            host_ip, published = parts[0].strip("[]"), parts[1]
        elif len(parts) == 2:
            published = parts[0]
        else:
            published = parts[0]
    text = str(published)
    port_range = re.fullmatch(r"([0-9]+)-([0-9]+)", text.strip())
    try:
        if port_range:
            start, end = int(port_range[1]), int(port_range[2])
            return host_ip, (start, end) if start <= end else None
        return host_ip, int(text)
    except (TypeError, ValueError):
        return host_ip, None


def _service_networks(config: Dict) -> List[str]:
    """Networks a service is attached to; the implicit default counts."""
    network_mode = config.get("network_mode")
    if isinstance(network_mode, str) and network_mode.strip():
        return []
    networks = config.get("networks")
    if not networks:
        return ["default"]
    if isinstance(networks, dict):
        return list(networks)
    if isinstance(networks, list):
        return [str(n) for n in networks]
    return [str(networks)]


def _key_value_pairs(variables) -> List[Tuple[str, str]]:
    """Compose variables as (key, value), from a map or a list of KEY=value."""
    if isinstance(variables, dict):
        # A key without a value is passed through from the shell.
        return [(str(k), "" if v is None else str(v)) for k, v in variables.items()]
    if isinstance(variables, list):
        pairs = []
        for item in variables:
            key, separator, value = str(item).partition("=")
            if separator:
                pairs.append((key, value))
        return pairs
    return []


def _environment_pairs(config: Dict) -> List[Tuple[str, str]]:
    """The environment of a service as (key, value), from either syntax."""
    return _key_value_pairs(config.get("environment"))


def _is_credential_key(key: str) -> bool:
    """A key that names a credential, and not the path to one."""
    return is_secret_env_key(key)


def _plaintext_credentials(config: Dict) -> List[str]:
    """Credential-named environment keys carrying a literal value.

    Interpolation (``$VAR``, ``${VAR}``) and ``*_FILE`` indirection are both
    excluded: the first defers the value, the second points at a Docker secret,
    and flagging either would penalize the recommended patterns. A URL with a
    password is left to ``_url_credentials``, because it can belong to another
    service.
    """
    found = []
    for key, value in _environment_pairs(config):
        if not _is_credential_key(key) or not value or starts_with_variable(value):
            continue
        if not url_password_hosts(value):
            found.append(key)
    return found


def _service_hosts(name: str, config: Dict) -> set:
    """The names other services can reach this one by."""
    hosts = [name, config.get("container_name")]
    networks = config.get("networks")
    if isinstance(networks, dict):
        for network in networks.values():
            aliases = network.get("aliases") if isinstance(network, dict) else None
            if isinstance(aliases, list):
                hosts.extend(aliases)
    return {str(host).lower() for host in hosts if host}


def _url_credentials(services: Dict) -> Dict[str, List[str]]:
    """Credentials in connection URLs, by the service they open.

    ``DATABASE_URL`` is set on the application but opens the database, so it
    counts for the service its host names, not for the one that sets it. When no
    service has that host, only a key that names a credential counts, for its owner.
    """
    services = {n: c for n, c in services.items() if isinstance(c, dict)}
    by_host: Dict[str, set] = {}
    for name, config in services.items():
        for host in _service_hosts(name, config):
            by_host.setdefault(host, set()).add(name)

    found: Dict[str, List[str]] = {name: [] for name in services}
    for owner, config in services.items():
        for key, value in _environment_pairs(config):
            hosts = url_password_hosts(value)
            opened = set().union(*(by_host.get(host, set()) for host in hosts))
            if hosts and not opened and _is_credential_key(key):
                opened = {owner}
            for name in opened:
                found[name].append(key if owner == name else f"{key} of '{owner}'")
    return found


def _is_internet_facing(config: Dict) -> bool:
    """A service is internet-facing when it publishes a port on all interfaces."""
    if config.get("network_mode") == "host":
        return True
    for entry in config.get("ports") or []:
        host_ip, _ = _parse_port(entry)
        if not is_loopback_host(host_ip):
            return True
    return False


def _is_root_user(config: Dict) -> bool:
    """Return True when a service has no non-root user configured."""
    user = config.get("user")
    if user is None:
        return True
    # "user:group": the group does not change which user the process runs as.
    name = str(user).split(":", 1)[0].strip().lower()
    return name in ("", "0", "root")


def _escape_capability(config: Dict) -> Optional[str]:
    """Return ``ALL`` or ``SYS_ADMIN`` when a root service adds it in ``cap_add``, else ``None``."""
    cap_add = config.get("cap_add")
    if not isinstance(cap_add, list) or not _is_root_user(config):
        return None
    names = {str(cap).upper().removeprefix("CAP_") for cap in cap_add}
    return next((cap for cap in ESCAPE_CAPABILITIES if cap in names), None)


def _is_true(value) -> bool:
    """Return True for the values Compose reads as true: true, yes, on and y, quoted or not."""
    return str(value).lower() in ("true", "yes", "on", "y")


def _split_short_volume(spec: str) -> List[str]:
    """Split a short-syntax volume at colons outside Compose interpolations."""
    parts = []
    current = []
    brace_depth = 0
    index = 0
    while index < len(spec):
        if spec[index:index + 2] == "${":
            brace_depth += 1
            current.extend(("$", "{"))
            index += 2
            continue
        char = spec[index]
        if char == "}" and brace_depth:
            brace_depth -= 1
            current.append(char)
            index += 1
            continue
        if char == ":" and brace_depth == 0:
            is_windows_drive = (
                index == 1
                and spec[0].isalpha()
                and index + 1 < len(spec)
                and spec[index + 1] in ("/", "\\")
            )
            if not is_windows_drive:
                parts.append("".join(current))
                current = []
                index += 1
                continue
        current.append(char)
        index += 1
    parts.append("".join(current))
    return parts


def _parse_volume(entry) -> Optional[Tuple[str, bool]]:
    """Return ``(source, read_only)`` for a named volume or host bind mount, else ``None``."""
    if isinstance(entry, dict):
        vol_type = str(entry.get("type") or "").strip().lower()
        if vol_type and vol_type not in ("bind", "volume"):
            return None
        source = str(entry.get("source") or "").strip()
        if not source:
            return None
        return source, _is_true(entry.get("read_only"))

    text = str(entry).strip()
    if ":" not in text:
        return None
    parts = _split_short_volume(text)
    source = parts[0].strip()
    if not source:
        return None
    read_only = False
    if len(parts) >= 3:
        modes = {m.strip().lower() for m in parts[2].split(",") if m.strip()}
        read_only = "ro" in modes
    return source, read_only


def _normalize_posix_path(path: str) -> str:
    """Normalize redundant slashes and dot segments while keeping POSIX roots."""
    collapsed = posixpath.normpath("/" + path.lstrip("/"))
    return "/" if collapsed == "//" else collapsed


def _mounts_docker_socket(entry) -> bool:
    """Return True if the host source is a Docker socket.

    Unresolvable bare variables (``$VAR`` / ``${VAR}``) cannot be expanded
    statically and are matched by variable-name heuristic (names ending in
    ``DOCKER_SOCK`` or ``DOCKER_SOCKET``). Interpolations with defaults
    (``${VAR:-default}``) are evaluated against their fallback value, and
    variable-prefixed paths (``${VAR}/...``) are normalized against known
    Docker socket locations (including ``XDG_RUNTIME_DIR`` and ``HOME``).
    """
    parsed = _parse_volume(entry)
    if not parsed:
        return False

    source, _ = parsed
    source = source.rstrip("/")

    def is_known_path(path: str) -> bool:
        normalized = _normalize_posix_path(path)
        return (
            normalized in ("/var/run/docker.sock", "/run/docker.sock")
            or re.fullmatch(
                r"/run/user/\d+/(?:[^/]+/)*docker\.sock", normalized
            ) is not None
        )

    def resolve_relative_to_root(rel_path: str) -> bool:
        rel_prefix = re.match(r"^(?:(?:\.\./)+|\./)", rel_path)
        if not rel_prefix:
            return False
        return is_known_path("/" + rel_path[rel_prefix.end():])

    # 1. Explicit home-directory tilde handling (~/.docker/run/docker.sock)
    if source.startswith("~/"):
        rel_home = posixpath.normpath(source[2:].lstrip("/"))
        return rel_home == ".docker/run/docker.sock"

    # 2. Generalize ${VAR:-default} / ${VAR-default} with optional /suffix
    var_default = re.fullmatch(
        r"\$\{[A-Za-z_][A-Za-z0-9_]*:-?([^}]+)\}(?:/(.*))?", source
    )
    if var_default:
        default_val = var_default.group(1).rstrip("/")
        suffix = (var_default.group(2) or "").lstrip("/")
        resolved = posixpath.join(default_val, suffix) if suffix else default_val
        if resolved.startswith("~/"):
            return posixpath.normpath(resolved[2:].lstrip("/")) == ".docker/run/docker.sock"
        if resolved.startswith("/"):
            return is_known_path(resolved)
        return resolve_relative_to_root(resolved)

    # 3. Unresolvable bare variable ($VAR or ${VAR}) or ${VAR}/... subpath
    var_prefix = re.fullmatch(
        r"(?:\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\})(?:/(.*))?",
        source,
    )
    if var_prefix:
        var_name = var_prefix.group(1) or var_prefix.group(2)
        suffix = var_prefix.group(3)
        if suffix is None:
            # Bare variable such as ${DOCKER_SOCK} or $DOCKER_HOST_SOCK
            upper = var_name.upper()
            return "DOCKER" in upper and upper.endswith(("SOCK", "SOCKET"))
        norm_suffix = posixpath.normpath(suffix.lstrip("/"))
        if norm_suffix.startswith(".."):
            return resolve_relative_to_root(norm_suffix)
        if var_name == "XDG_RUNTIME_DIR":
            return re.fullmatch(r"(?:[^/]+/)*docker\.sock", norm_suffix) is not None
        if var_name == "HOME" and norm_suffix == ".docker/run/docker.sock":
            return True
        return is_known_path("/" + norm_suffix)

    # 4. Absolute host paths
    if source.startswith("/"):
        return is_known_path(source)

    # 5. Relative traversal (../...) and explicit current-dir (./run/docker.sock)
    return resolve_relative_to_root(source)



def _is_sensitive_host_path(source: str) -> bool:
    """Return True for sensitive host paths, excluding the Docker socket."""
    normalized = _normalize_posix_path(source)
    # Docker socket mounts fall under /run or /var/run, but
    # chain-exposed-escape-path already covers them on internet-facing services.
    if (normalized.removeprefix("/var") + "/").startswith("/run/docker.sock/"):
        return False
    if normalized == "/":
        return True
    return any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in SENSITIVE_HOST_PREFIXES
    )


def _sensitive_host_mounts(config: Dict) -> List[Dict]:
    """Return sensitive host bind mounts for a service as ``{path, read_only}``."""
    volumes = config.get("volumes")
    if not isinstance(volumes, list):
        return []
    mounts = []
    for entry in volumes:
        parsed = _parse_volume(entry)
        if not parsed:
            continue
        source, read_only = parsed
        if source.startswith("/") and _is_sensitive_host_path(source):
            mounts.append({"path": _normalize_posix_path(source), "read_only": read_only})
    return mounts


def _service_mounts(config: Dict) -> Dict[str, bool]:
    """Named volumes and host paths a service mounts, mapped to writable."""
    volumes = config.get("volumes")
    mounts: Dict[str, bool] = {}
    for entry in volumes if isinstance(volumes, list) else []:
        parsed = _parse_volume(entry)
        if not parsed:
            continue
        source, read_only = parsed
        # './data/' and './data' are the same host path.
        key = _normalize_posix_path(source) if source.startswith("/") else source.rstrip("/")
        mounts[key] = mounts.get(key, False) or not read_only
    return mounts


def _chain(chain_id, title, severity, services, finding_ids, narrative, fix) -> Dict:
    return {
        "chain_id": chain_id,
        "title": title,
        "severity": severity,
        "services": services,
        "finding_ids": finding_ids,
        "narrative": narrative,
        "fix": fix,
        "source": "rules",
    }


def detect(compose_data: Optional[Dict], findings: Optional[List[Dict]] = None) -> List[Dict]:
    """Find exploit chains in a compose stack.

    Returns chains most severe first. Each names the services involved, the
    findings that combine, the path in order, and the single change that breaks
    it most effectively.
    """
    if not compose_data:
        return []

    services = compose_data.get("services") or {}
    if not isinstance(services, dict) or not services:
        return []

    # Build a view of each service once; the rules below are queries over it.
    url_credentials = _url_credentials(services)
    view: Dict[str, Dict] = {}
    for name, config in services.items():
        if not isinstance(config, dict):
            continue
        exposed_sensitive = []
        for entry in config.get("ports") or []:
            host_ip, published = _parse_port(entry)
            if isinstance(published, tuple):
                # Compare each sensitive port with the bounds instead of
                # expanding the range, so a huge range costs no more.
                start, end = published
                sensitive = sorted(p for p in SENSITIVE_SERVICE_PORTS if start <= p <= end)
            else:
                sensitive = [published] if published in SENSITIVE_SERVICE_PORTS else []
            for port in sensitive:
                bound_locally = is_loopback_host(host_ip)
                exposed_sensitive.append({
                    "port": port,
                    "service_type": SENSITIVE_SERVICE_PORTS[port],
                    "public": not bound_locally,
                })
        volumes = config.get("volumes")
        volume_list = volumes if isinstance(volumes, list) else []
        view[name] = {
            "config": config,
            "networks": set(_service_networks(config)),
            "credentials": _plaintext_credentials(config) + url_credentials[name],
            "sensitive_ports": exposed_sensitive,
            "internet_facing": _is_internet_facing(config),
            "privileged": _is_true(config.get("privileged")),
            "socket_mounted": any(_mounts_docker_socket(v) for v in volume_list),
            "escape_capability": _escape_capability(config),
            "sensitive_host_mounts": _sensitive_host_mounts(config),
            "root_user": _is_root_user(config),
            "mounts": _service_mounts(config),
        }

    # network_mode "container:<name>" is intentionally left unresolved because
    # external container namespaces aren't defined in the compose file.
    def _resolve_networks(service_name: str, seen: set) -> set:
        if service_name in seen or service_name not in view:
            return set()
        seen.add(service_name)
        mode = view[service_name]["config"].get("network_mode")
        if isinstance(mode, str):
            stripped = mode.strip()
            if stripped.startswith("service:"):
                target = stripped.split(":", 1)[1].strip()
                return _resolve_networks(target, seen)
        return view[service_name]["networks"]

    resolved_networks: Dict[str, set] = {}
    for name, data in view.items():
        mode = data["config"].get("network_mode")
        if isinstance(mode, str) and mode.strip().startswith("service:"):
            target = mode.strip().split(":", 1)[1].strip()
            resolved_networks[name] = set(_resolve_networks(target, {name}))
    for name, networks in resolved_networks.items():
        view[name]["networks"] = networks

    chains: List[Dict] = []

    for name, data in view.items():
        # Chain 1: a credentialed datastore reachable from outside the host.
        # An unauthenticated service (Jupyter, Gradio, ...) is skipped: a key
        # in its environment is a third-party API key, not a login for it.
        for port in data["sensitive_ports"]:
            if (
                port["public"]
                and data["credentials"]
                and port["port"] not in UNAUTHENTICATED_SERVICE_PORTS
            ):
                chains.append(_chain(
                    "chain-exposed-credentialed-datastore",
                    f"{port['service_type']} on '{name}' is reachable from any host "
                    f"and its credential is in the compose file",
                    Severity.CRITICAL.value,
                    [name],
                    ["compose-port-bound-all-interfaces", "compose-plaintext-secret-env"],
                    f"Port {port['port']} is published with no host IP, so it binds "
                    f"0.0.0.0 and accepts connections from outside the host. The "
                    f"credential in {', '.join(data['credentials'])} is committed "
                    f"alongside it, so anyone who can read the repository can "
                    f"authenticate to the datastore directly - no application "
                    f"vulnerability required.",
                    f"Bind the port to 127.0.0.1 (or drop it and use 'expose'), and "
                    f"move {data['credentials'][0]} to a Docker secret.",
                ))

        # Chain 2: container escape reachable through an exposed service.
        if data["internet_facing"] and (
            data["privileged"] or data["socket_mounted"] or data["escape_capability"]
        ):
            impact = (
                "Any remote code execution in this service is a host compromise rather "
                "than a container one: the escape path is already open, so the "
                "container boundary provides no containment."
            )
            fix = (
                f"Remove the {'socket mount' if data['socket_mounted'] else 'privileged flag'} "
                f"first - it is what turns a service compromise into a host compromise."
            )
            if data["socket_mounted"]:
                mechanism = "mounts the Docker socket"
                escape_finding = "compose-docker-socket-mount"
            elif data["privileged"]:
                mechanism, escape_finding = "runs privileged", "compose-privileged"
            else:
                mechanism = f"runs with cap_add {data['escape_capability']}"
                escape_finding = "compose-dangerous-capabilities"
                impact = (
                    "This can allow an escape from the container when it runs as root, "
                    "depending on the host's security profiles such as AppArmor, so remote "
                    "code execution in this service can become a host compromise."
                )
                fix = (
                    f"Remove {data['escape_capability']} from cap_add first - it is what "
                    f"can turn a service compromise into a host compromise."
                )
            chains.append(_chain(
                "chain-exposed-escape-path",
                f"'{name}' publishes a port and {mechanism}",
                Severity.CRITICAL.value,
                [name],
                [escape_finding, "compose-port-bound-all-interfaces"],
                f"'{name}' is reachable from outside the host and {mechanism}. {impact}",
                fix,
            ))

        # Chain 4: internet-facing service with a sensitive host bind mount.
        # Already covered by chain-exposed-escape-path when the service is
        # privileged or mounts the Docker socket; emitting both on the same
        # service would report two host-compromise chains for one exposure. A
        # capability does not hide this chain: it can allow an escape, not
        # guarantee one.
        if (
            data["internet_facing"]
            and data["sensitive_host_mounts"]
            and not (data["privileged"] or data["socket_mounted"])
        ):
            paths = list(dict.fromkeys(m["path"] for m in data["sensitive_host_mounts"]))
            path_list = ", ".join(paths)
            has_writable = any(not m["read_only"] for m in data["sensitive_host_mounts"])
            is_critical = has_writable and data["root_user"]
            severity = Severity.CRITICAL.value if is_critical else Severity.HIGH.value
            exposure_finding = (
                "compose-host-network"
                if (
                    data["config"].get("network_mode") == "host"
                    and not data["config"].get("ports")
                )
                else "compose-port-bound-all-interfaces"
            )
            if is_critical:
                access_detail = (
                    f"mounts {path_list} writable as root. Remote code execution in "
                    f"this service can read host secrets and write host files such as "
                    f"SSH keys, cron jobs, or systemd units directly."
                )
                fix = (
                    f"Remove the host mount ({paths[0]}), or mount only the specific "
                    f"path needed read-only (:ro) and set a non-root 'user:'."
                )
            elif has_writable:
                access_detail = (
                    f"mounts {path_list} writable as a non-root user. Remote code "
                    f"execution in this service can read or modify host files "
                    f"accessible to that UID."
                )
                fix = (
                    f"Remove the host mount ({paths[0]}), or mount only the specific "
                    f"path needed read-only (:ro)."
                )
            else:
                access_detail = (
                    f"mounts {path_list} read-only. While read-only blocks direct "
                    f"writes, remote code execution in this service can still read "
                    f"sensitive host files or credentials."
                )
                fix = (
                    f"Remove the host mount ({paths[0]}), or mount only the specific "
                    f"subpath needed and drop external port exposure."
                )
            chains.append(_chain(
                "chain-exposed-host-mount",
                f"'{name}' is internet-facing and bind-mounts sensitive host path {path_list}",
                severity,
                [name],
                ["compose-sensitive-host-mount", exposure_finding],
                f"'{name}' accepts connections from outside the host and {access_detail}",
                fix,
            ))

    # Chain 6: lateral movement to a container escape. An internet-facing service
    # shares a network with an unexposed service whose settings can allow control
    # of the host.
    for entry_name, entry in view.items():
        if not entry["internet_facing"]:
            continue
        # Already covered by chain-exposed-escape-path.
        if entry["privileged"] or entry["socket_mounted"]:
            continue
        for target_name, target in view.items():
            if target_name == entry_name or target["internet_facing"]:
                continue
            if not (
                target["privileged"] or target["socket_mounted"] or target["escape_capability"]
            ):
                continue
            # Published on localhost only: left out, as issue #293 asks.
            if target["config"].get("ports"):
                continue
            shared = entry["networks"] & target["networks"]
            if not shared:
                continue

            outcome = "leads to control of the host"
            if target["socket_mounted"]:
                mechanism = "mounts the Docker socket"
                escape_finding = "compose-docker-socket-mount"
            elif target["privileged"]:
                mechanism, escape_finding = "runs privileged", "compose-privileged"
            else:
                mechanism = f"runs with cap_add {target['escape_capability']}"
                escape_finding = "compose-dangerous-capabilities"
                outcome = f"can allow an escape to the host when '{target_name}' runs as root"
            finding_ids = [escape_finding]
            # That finding is only reported when no service sets networks.
            if not any("networks" in s["config"] for s in view.values()):
                finding_ids.append("compose-no-network-segmentation")
            chains.append(_chain(
                "chain-lateral-to-escape",
                f"'{entry_name}' is internet-facing and can reach '{target_name}', "
                f"which {mechanism}",
                Severity.CRITICAL.value,
                [entry_name, target_name],
                finding_ids,
                f"'{entry_name}' accepts connections from outside the host and shares "
                f"network '{sorted(shared)[0]}' with '{target_name}', which {mechanism}. "
                f"Compromising '{entry_name}' and then '{target_name}' {outcome}.",
                f"Put '{target_name}' on its own network that '{entry_name}' does not "
                f"join.",
            ))

    # Chain 3: lateral movement. An internet-facing service shares a network
    # with a credentialed datastore that is not itself exposed. Each service
    # looks acceptable alone; together they are a path.
    for entry_name, entry in view.items():
        if not entry["internet_facing"]:
            continue
        for target_name, target in view.items():
            if target_name == entry_name:
                continue
            if not target["credentials"]:
                continue
            shared = entry["networks"] & target["networks"]
            if not shared:
                continue
            # Already covered by chain 1 when the datastore is itself public.
            # An unauthenticated service is never covered by chain 1, so its
            # ports must not hide it as a lateral target either.
            if any(
                p["public"] and p["port"] not in UNAUTHENTICATED_SERVICE_PORTS
                for p in target["sensitive_ports"]
            ):
                continue
            network_note = (
                "the default network, which every service joins when none is "
                "specified" if shared == {"default"}
                else f"network '{sorted(shared)[0]}'"
            )
            finding_ids = ["compose-plaintext-secret-env"]
            # That finding is only reported when no service sets networks.
            if not any("networks" in s["config"] for s in view.values()):
                finding_ids.append("compose-no-network-segmentation")
            chains.append(_chain(
                "chain-lateral-to-datastore",
                f"'{entry_name}' is internet-facing and can reach '{target_name}' "
                f"with a committed credential",
                Severity.HIGH.value,
                [entry_name, target_name],
                finding_ids,
                f"'{entry_name}' accepts connections from outside the host and shares "
                f"{network_note} with '{target_name}'. '{target_name}' is not exposed "
                f"directly, but its credential ({', '.join(target['credentials'])}) is "
                f"in the compose file, so compromising '{entry_name}' yields "
                f"authenticated access to it. Neither service looks critical on its "
                f"own.",
                f"Put '{target_name}' on its own network that '{entry_name}' does not "
                f"join, or move {target['credentials'][0]} to a Docker secret so a "
                f"compromise of '{entry_name}' does not hand over the password.",
            ))

    # Chain 5: escalation through a shared volume. An internet-facing service
    # writes into a volume that a more privileged service, not itself exposed,
    # also mounts.
    for entry_name, entry in view.items():
        if not entry["internet_facing"]:
            continue
        # Already covered by chain 2 when the exposed service is privileged or mounts
        # the Docker socket: that is the shorter path to the host, so only it is reported.
        if entry["privileged"] or entry["socket_mounted"]:
            continue
        # A sensitive host path is already reported for the exposed service by
        # chain 4: it reaches the host through that mount without a second
        # service. Other volumes the pair shares are still reported here.
        reported = {m["path"] for m in entry["sensitive_host_mounts"]}
        exposure_finding = (
            "compose-host-network"
            if entry["config"].get("network_mode") == "host" and not entry["config"].get("ports")
            else "compose-port-bound-all-interfaces"
        )
        for target_name, target in view.items():
            if target_name == entry_name or target["internet_facing"]:
                continue
            shared = [
                volume for volume, writable in entry["mounts"].items()
                if writable and volume in target["mounts"] and volume not in reported
            ]
            escapes = (
                target["privileged"] or target["socket_mounted"] or target["escape_capability"]
            )
            if not escapes:
                # A root service is only a step up when it can change what is
                # in the volume; one that can escape is, even reading it.
                if not target["root_user"]:
                    continue
                shared = [v for v in shared if target["mounts"][v]]
            if not shared:
                continue
            volumes = ", ".join(f"'{v}'" for v in shared)
            outcome = "and from there the host is one step away"
            if target["socket_mounted"]:
                mechanism, finding = "mounts the Docker socket", "compose-docker-socket-mount"
            elif target["privileged"]:
                mechanism, finding = "runs privileged", "compose-privileged"
            elif target["escape_capability"]:
                mechanism = f"runs with cap_add {target['escape_capability']}"
                finding = "compose-dangerous-capabilities"
                outcome = (
                    f"and that can allow an escape to the host when '{target_name}' runs as root"
                )
            else:
                mechanism, finding = "runs as root", "compose-no-non-root-user"
                outcome = "as root in a second container"
            # Chain 3 can fire on the same pair. It is a different path (a
            # credential over the network, not a file in a volume) with a
            # different fix, so both are reported.
            chains.append(_chain(
                "chain-shared-volume-escalation",
                f"'{entry_name}' is internet-facing and writes to {volumes}, "
                f"which '{target_name}' also mounts",
                Severity.CRITICAL.value if escapes else Severity.HIGH.value,
                [entry_name, target_name],
                [exposure_finding, finding],
                f"'{entry_name}' accepts connections from outside the host and "
                f"mounts {volumes} writable. '{target_name}' is not exposed, but it "
                f"mounts the same volume and {mechanism}. A file that a compromised "
                f"'{entry_name}' writes there is read or executed by "
                f"'{target_name}' with more privilege, {outcome}.",
                f"Stop sharing {volumes} between '{entry_name}' and '{target_name}'."
                if escapes else
                f"Mount {volumes} read-only in '{target_name}' (':ro'), or stop "
                f"sharing it with '{entry_name}'.",
            ))

    chains.sort(key=lambda c: -Severity.rank(c["severity"]))
    return chains


def to_ai_shape(chains: List[Dict]) -> List[Dict]:
    """Render rule-detected chains in the same shape the model returns them.

    Lets the renderer and the reports treat both sources uniformly.
    """
    return [
        {
            "title": chain["title"],
            "severity": chain["severity"],
            "finding_ids": chain["finding_ids"],
            "services": chain["services"],
            "narrative": chain["narrative"],
            "fix": chain["fix"],
            "source": "rules",
        }
        for chain in chains
    ]
