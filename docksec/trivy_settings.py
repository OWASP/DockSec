"""Keep ambient Trivy settings from hiding findings.

Trivy takes settings from ``trivy.yaml`` in the working directory and from
``TRIVY_*`` environment variables. Many of them decide what is found: one line
can turn a failing ``--fail-on`` gate into an empty result with a score of 100,
and nothing in the output says why.

Command-line flags cannot undo that. Trivy reads the old names of some settings
(``vulnerability.type``, ``scan.security-checks``) before it looks at the flags,
and a list of flags would miss the settings that later releases add. So DockSec
decides what Trivy gets:

- Settings that are not in the table below are never passed on.
- Settings that choose what an image is checked against, such as the database or
  a Trivy server, must come from the person who runs the scan: from the
  environment, or from a file they name in ``TRIVY_CONFIG``. A ``trivy.yaml``
  that lies in the working directory can belong to the project being scanned.

A warning names whatever is left out.
"""

import contextlib
import hashlib
import json
import os
import subprocess
from typing import Any, Dict, Iterator, List, NamedTuple, Optional

from docksec import output as ui
from docksec.utils import get_custom_logger, temporary_file

logger = get_custom_logger(__name__)

DEFAULT_CONFIG_FILE = "trivy.yaml"
DEFAULT_IGNORE_FILE = ".trivyignore"

# The settings Trivy may have: the name in trivy.yaml and the environment
# variable without its TRIVY_ prefix, or None when there is none. Names are
# listed one by one, because a section mixes both kinds: db.repository is a
# mirror, but db.download-only makes Trivy exit 0 without scanning. Do not add a
# setting that filters findings, skips part of an image or changes the report.
_KEPT: Dict[str, Optional[str]] = {
    "cacert": "CACERT",
    "cache.backend": "CACHE_BACKEND",
    "cache.dir": "CACHE_DIR",
    "cache.redis.ca": "REDIS_CA",
    "cache.redis.cert": "REDIS_CERT",
    "cache.redis.key": "REDIS_KEY",
    "cache.redis.tls": "REDIS_TLS",
    "cache.ttl": "CACHE_TTL",
    "db.java-repository": "JAVA_DB_REPOSITORY",
    "db.java-skip-update": "SKIP_JAVA_DB_UPDATE",
    "db.no-progress": "NO_PROGRESS",
    "db.repository": "DB_REPOSITORY",
    "db.skip-update": "SKIP_DB_UPDATE",
    "debug": "DEBUG",
    # DockSec passes this one on itself, see ignore_file().
    "ignorefile": "IGNOREFILE",
    "image.docker.host": "DOCKER_HOST",
    "image.platform": "PLATFORM",
    "image.podman.host": "PODMAN_HOST",
    "image.source": "IMAGE_SRC",
    "insecure": "INSECURE",
    "misconfiguration.checks-bundle-repository": "CHECKS_BUNDLE_REPOSITORY",
    "misconfiguration.policy-bundle-repository": "POLICY_BUNDLE_REPOSITORY",
    "quiet": "QUIET",
    "registry.mirrors": None,
    "registry.password": "PASSWORD",
    "registry.token": "REGISTRY_TOKEN",
    "registry.username": "USERNAME",
    "rego.skip-check-update": "SKIP_CHECK_UPDATE",
    "rego.skip-policy-update": "SKIP_POLICY_UPDATE",
    "scan.disable-telemetry": "DISABLE_TELEMETRY",
    "scan.maven.mirrors": None,
    "scan.offline": "OFFLINE_SCAN",
    "scan.parallel": "PARALLEL",
    "scan.skip-version-check": "SKIP_VERSION_CHECK",
    "scan.slow": "SLOW",
    "server.addr": "SERVER",
    "server.custom-headers": "CUSTOM_HEADERS",
    "server.path-prefix": "PATH_PREFIX",
    "server.token": "TOKEN",
    "server.token-header": "TOKEN_HEADER",
    "timeout": "TIMEOUT",
}
_KEPT_ENV = frozenset(f"TRIVY_{name}" for name in _KEPT.values() if name) | {
    # Not settings of trivy.yaml.
    "TRIVY_CONFIG",
    "TRIVY_DISABLE_VEX_NOTICE",
    "TRIVY_NON_SSL",
    "TRIVY_SKIP_UPDATE",  # Old name of TRIVY_SKIP_DB_UPDATE.
}
_SECTIONS = frozenset(
    name[:i] for name in _KEPT for i, char in enumerate(name) if char == "."
)

# Settings that a trivy.yaml in the working directory may set too, and that are
# not part of the cache key: they cannot change a result, only whether and how
# fast there is one. The exception is the ignore file. What it removes is counted
# and reported, and the key has its content.
_HARMLESS = frozenset({
    "db.no-progress",
    "debug",
    "ignorefile",
    "quiet",
    "registry.password",
    "registry.token",
    "registry.username",
    "scan.disable-telemetry",
    "scan.parallel",
    "scan.skip-version-check",
    "scan.slow",
    "timeout",
})

# Warnings already printed. One run starts Trivy several times.
_warned = set()


class _Config(NamedTuple):
    """A config file: the settings to use by full name, and the other names."""

    kept: Dict[str, Any]
    unsupported: List[str]
    untrusted: List[str]


def _config_path() -> str:
    return os.environ.get("TRIVY_CONFIG") or DEFAULT_CONFIG_FILE


def _flatten(settings: Dict, section: str = "") -> Dict[str, Any]:
    """Return the settings by full name, such as ``db.repository``."""
    flat: Dict[str, Any] = {}
    for key, value in settings.items():
        # Trivy does not distinguish upper and lower case in names.
        name = f"{section}{key}".lower()
        # Look into unknown sections too, to name their settings in the warning.
        # One level is enough for that, and a file that contains itself ends.
        if name not in _KEPT and isinstance(value, dict) and value and (
            not section or name in _SECTIONS
        ):
            flat.update(_flatten(value, f"{name}."))
        else:
            flat[name] = value
    return flat


def _nested(settings: Dict[str, Any]) -> Dict:
    """Turn full names back into the sections of a config file."""
    result: Dict = {}
    for name, value in settings.items():
        *sections, key = name.split(".")
        target = result
        for section in sections:
            target = target.setdefault(section, {})
        target[key] = value
    return result


def _to_yaml(settings: Dict[str, Any]) -> str:
    """Write settings by full name as a config file."""
    # JSON is valid YAML, except that Trivy rejects escaped surrogate pairs.
    text = json.dumps(_nested(settings), default=str, ensure_ascii=False)
    text.encode()  # Fails on half of a surrogate pair.
    return text


def _load_config() -> Optional[_Config]:
    """Read and sort the settings of the config file, or None if there is none."""
    from ruamel.yaml import YAML

    path = _config_path()
    try:
        with open(path, encoding="utf-8") as f:
            # Like Trivy, use the first document of a file with several.
            settings = next(iter(YAML(typ="safe").load_all(f)), None)
        if settings is None:
            return _Config({}, [], [])
        if not isinstance(settings, dict):
            raise ValueError("not a mapping")
        config = _Config({}, [], [])
        in_project = not os.environ.get("TRIVY_CONFIG")
        for name, value in _flatten(settings).items():
            if value is None or value == {}:
                continue  # Without a value it sets nothing.
            if name not in _KEPT:
                config.unsupported.append(name)
            elif in_project and name not in _HARMLESS:
                config.untrusted.append(name)
            elif name == "ignorefile" and not isinstance(value, str):
                # Trivy would turn it into a file name that DockSec does not expect.
                _warn_once(f"Not applied from {path}: ignorefile, because its value is not text.")
            else:
                config.kept[name] = value
        _to_yaml(config.kept)  # Fails on a value that cannot be written.
        return config
    except FileNotFoundError:
        if os.environ.get("TRIVY_CONFIG"):
            _warn_once(f"{path}, named in TRIVY_CONFIG, does not exist, so Trivy runs without it")
        return None
    except Exception as exc:
        logger.debug(f"Could not read {path}: {exc}")
        _warn_once(f"{path} could not be read, so Trivy runs without it")
        return _Config({}, [], [])


def _effective() -> Dict[str, Any]:
    """The settings in use. An environment variable overrides the config file."""
    config = _load_config()
    settings = dict(config.kept) if config else {}
    for name, variable in _KEPT.items():
        value = os.environ.get(f"TRIVY_{variable}") if variable else None
        if value:
            settings[name] = value
    if os.environ.get("TRIVY_SKIP_UPDATE"):
        settings.setdefault("db.skip-update", os.environ["TRIVY_SKIP_UPDATE"])
    return settings


def _warn_once(message: str) -> None:
    if message not in _warned:
        _warned.add(message)
        ui.warn(message)


def _warn_unsupported(origin: str, names: List[str]) -> None:
    if names:
        _warn_once(
            f"Not applied from {origin}: {', '.join(names)}. DockSec gives Trivy only "
            f"settings for connecting and running, so that no other setting can hide "
            f"findings. Use .docksec-ignore.yml to waive findings."
        )


def _environment() -> Dict[str, str]:
    """The environment for Trivy, without the variables it may not have."""
    dropped = {
        name for name in os.environ if name.startswith("TRIVY_") and name not in _KEPT_ENV
    }
    # Trivy does not use an empty variable, so leaving it out changes nothing. CI
    # jobs often use TRIVY_VERSION to choose the release they install.
    _warn_unsupported("the environment", sorted(
        name for name in dropped if os.environ[name] and name != "TRIVY_VERSION"
    ))
    dropped.add("TRIVY_IGNOREFILE")
    return {name: value for name, value in os.environ.items() if name not in dropped}


@contextlib.contextmanager
def _config_args() -> Iterator[List[str]]:
    """Yield the arguments that replace the config file with a filtered copy."""
    config = _load_config()
    if config is None:
        yield []
        return
    path = _config_path()
    _warn_unsupported(path, config.unsupported)
    if config.untrusted:
        _warn_once(
            f"Not applied from {path}: {', '.join(config.untrusted)}. A file in the "
            f"scanned directory must not choose what the scan is checked against. If "
            f"you trust it, set TRIVY_CONFIG={path} in the environment."
        )
    settings = {name: value for name, value in config.kept.items() if name != "ignorefile"}
    with temporary_file(_to_yaml(settings), ".yaml") as copy:
        yield ["--config", copy]


def run(cmd: List[str], **kwargs) -> subprocess.CompletedProcess:
    """``subprocess.run`` for a ``trivy <command> ...``, with safe settings."""
    env = _environment()
    with _config_args() as config_args:
        return subprocess.run([*cmd[:2], *config_args, *cmd[2:]], env=env, **kwargs)


def run_scan(
    cmd: List[str], use_ignore_file: bool = True, **kwargs
) -> subprocess.CompletedProcess:
    """``run`` for a command that scans, which also applies the ignore file."""
    path = ignore_file()
    if path is None and not os.path.exists(DEFAULT_IGNORE_FILE):
        return run(cmd, **kwargs)
    # Named explicitly, so Trivy cannot use another file than DockSec reports. To
    # use none, it needs an empty file: Trivy 0.74 reads .trivyignore when the
    # value is empty.
    with (
        contextlib.nullcontext(path) if path and use_ignore_file else temporary_file("", ".txt")
    ) as used:
        return run([*cmd[:2], "--ignorefile", used, *cmd[2:]], **kwargs)


def ignore_file() -> Optional[str]:
    """The path of the ignore file to apply, or None if there is none."""
    path = _effective().get("ignorefile")
    if path and not os.path.exists(path):
        # Trivy refuses to run. Another file could hide findings nobody meant to waive.
        _warn_once(f"The Trivy ignore file {path} does not exist, so no ignore file is used")
        return None
    path = path or DEFAULT_IGNORE_FILE
    return path if os.path.exists(path) else None


def fingerprint() -> str:
    """Identify the settings that can affect a result, for the cache key.

    Empty when there are none, so a scan can reuse results from any directory
    without Trivy files of its own.
    """
    parts = {name: value for name, value in _effective().items() if name not in _HARMLESS}
    if "cache.dir" in parts:
        # A relative path is another directory from another place.
        parts["cache.dir"] = os.path.abspath(str(parts["cache.dir"]))
    path = ignore_file()
    if path:
        try:
            with open(path, "rb") as f:
                parts["ignorefile"] = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            parts["ignorefile"] = f"unreadable:{os.path.abspath(path)}"
    if not parts:
        return ""
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()
