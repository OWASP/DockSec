"""Repo-level configuration file (.docksec.yml).

DockSec has three configuration layers, split by lifetime and ownership:

- ``config.py``          - static paths, prompt templates, and helpers.
- ``config_manager.py``  - the process/environment layer (env vars, API keys,
                           timeouts), exposed via ``get_config()``.
- ``project_config.py``  - this module: the committed, repo-level policy file a
                           team checks into source control.

The file exists so a team's scan policy (severity threshold, CI gate, disabled
rules, report formats) lives in the repository next to the Dockerfiles it
governs, instead of being re-typed as flags by every developer and every CI job.

Resolution order, highest priority first:

    CLI flag  >  environment variable  >  .docksec.yml  >  built-in default

Discovery walks up from the working directory to the repository root (a
directory containing ``.git``) so that a monorepo subdirectory inherits the
policy committed at the top level. ``--config`` names a file explicitly and
``--no-config`` disables discovery entirely.

File format::

    # yaml-language-server: $schema=https://raw.githubusercontent.com/OWASP/DockSec/main/docs/docksec-config-schema.json
    severity: CRITICAL,HIGH
    fail_on: HIGH
    formats: [json, html]
    output_dir: ./security-reports
    provider: anthropic
    model: claude-haiku-4-5
    offline: false
    ignore_file: .docksec-ignore.yml
    baseline: .docksec-baseline.json
    rules:
      disabled:
        - compose-missing-healthcheck
        - compose-no-resource-limits
    trust_policy:
      - image: ghcr.io/acme/*
        issuer: https://token.actions.githubusercontent.com
        subject: https://github.com/acme/images/.github/workflows/release.yml@refs/heads/main

Unlike the ignore file - whose malformed entries are skipped with a warning
because suppression is advisory - a malformed config file is a hard error that
exits 2. Silently ignoring a broken policy file would mean scanning with the
wrong severity while the team believes their committed policy is in force.
"""

import os

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from docksec.enums import LLMProvider, Severity

CONFIG_FILENAMES = (".docksec.yml", ".docksec.yaml")

SCHEMA_URL = "https://raw.githubusercontent.com/OWASP/DockSec/main/docs/docksec-config-schema.json"

# Must stay in step with the --format choices in cli.py; a test asserts they
# match. Omitting "markdown" here made a documented config value a hard error.
VALID_FORMATS = ("json", "csv", "pdf", "html", "markdown")


def _validate_subject_regexp(pattern: str) -> None:
    """Pre-check ``subject_regexp`` for structural errors and Perl-only groups.

    cosign evaluates ``subject_regexp`` with Go's RE2 engine (wrapped in
    ``^(?:...)$``). Using a structural pre-check instead of Python's
    ``re.compile`` avoids rejecting valid Go RE2 constructs such as ``\\z``,
    ``\\pL``, ``\\p{L}``, ``[[:alpha:]]``, or ``(?U:...)``, while still failing
    fast (exit 2) on unbalanced delimiters, trailing escapes, invalid
    quantifiers, and Perl-only group syntax that RE2 rejects. This is a
    structural pre-check rather than a full RE2 parser.
    """
    i = 0
    n = len(pattern)
    depth = 0
    in_class = False
    class_start = -1
    can_quantify = False

    while i < n:
        ch = pattern[i]

        if in_class:
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError(
                        f"invalid regular expression {pattern!r}: trailing backslash"
                    )
                i += 2
                continue
            # POSIX character class inside [...], e.g. [[:alpha:]].
            if ch == "[" and i + 1 < n and pattern[i + 1] == ":":
                close = pattern.find(":]", i + 2)
                if close != -1:
                    i = close + 2
                    continue
            # A ']' right after '[' or '[^' is a literal character in RE2.
            if ch == "]" and i > class_start:
                in_class = False
                can_quantify = True
            i += 1
            continue

        if ch == "\\":
            if i + 1 >= n:
                raise ValueError(
                    f"invalid regular expression {pattern!r}: trailing backslash"
                )
            # Go RE2 literal quoting: \Q...\E (unclosed \Q runs to end).
            if pattern[i + 1] == "Q":
                end_quote = pattern.find("\\E", i + 2)
                i = n if end_quote == -1 else end_quote + 2
                can_quantify = True
                continue
            i += 2
            can_quantify = True
            continue

        if ch == "[":
            in_class = True
            class_start = i + 2 if i + 1 < n and pattern[i + 1] == "^" else i + 1
            i += 1
            continue

        if ch == "(":
            depth += 1
            can_quantify = False
            if i + 1 < n and pattern[i + 1] == "?":
                rest = pattern[i + 2 :]
                for unsupported in ("=", "!", "<=", "<!", ">", "P="):
                    if rest.startswith(unsupported):
                        raise ValueError(
                            f"invalid regular expression {pattern!r}: "
                            f"unsupported RE2 group syntax '(?{unsupported}'"
                        )
                i += 2
                if i < n and pattern[i] == ":":
                    i += 1
                elif pattern[i : i + 2] == "P<":
                    close = pattern.find(">", i + 2)
                    if close == -1:
                        raise ValueError(
                            f"invalid regular expression {pattern!r}: "
                            "unclosed named group"
                        )
                    i = close + 1
                else:
                    # Inline flags such as (?i) or (?U:...).
                    while i < n and pattern[i] in "imsU-":
                        i += 1
                    if i < n and pattern[i] == ":":
                        i += 1
                continue
            i += 1
            continue

        if ch == ")":
            if depth == 0:
                raise ValueError(
                    f"invalid regular expression {pattern!r}: unmatched ')'"
                )
            depth -= 1
            can_quantify = True
            i += 1
            continue

        if ch == "|":
            can_quantify = False
            i += 1
            continue

        if ch in "*+?":
            if not can_quantify:
                raise ValueError(
                    f"invalid regular expression {pattern!r}: "
                    f"nothing to repeat before {ch!r}"
                )
            # Allow lazy modifier (*?, +?, ??) after a quantifier, then disallow
            # chained or possessive quantifiers (e.g. a**, a*+).
            if i + 1 < n and pattern[i + 1] == "?":
                i += 2
            else:
                i += 1
            can_quantify = False
            continue

        can_quantify = True
        i += 1

    if in_class:
        raise ValueError(
            f"invalid regular expression {pattern!r}: unclosed '['"
        )
    if depth > 0:
        raise ValueError(
            f"invalid regular expression {pattern!r}: unclosed '('"
        )


class RulesConfig(BaseModel):
    """Per-rule controls.

    ``disabled`` lists rule IDs (compose rule IDs such as
    ``compose-missing-healthcheck``, or vulnerability IDs) that should be
    dropped from the results before scoring, reporting, and the --fail-on gate.
    This is the blunt, permanent instrument; ``.docksec-ignore.yml`` remains the
    right tool for auditable, per-finding waivers with a reason and an expiry.
    """

    model_config = ConfigDict(extra="forbid")

    disabled: list[str] = Field(
        default_factory=list,
        description="Rule IDs to disable entirely (compose rule IDs or vulnerability IDs).",
    )


class TrustPolicyEntry(BaseModel):
    """Who is expected to sign the images that match a pattern.

    The identity is the one in the signing certificate, as cosign reports it:
    the OIDC issuer that vouched for the signer, and the subject it vouched for
    (a workflow URL for GitHub Actions, an email address for a person or a
    service account).
    """

    model_config = ConfigDict(extra="forbid")

    image: str = Field(
        min_length=1,
        description=(
            "Repository pattern without a tag, e.g. 'ghcr.io/acme/*'. "
            "'*' also matches '/'."
        ),
    )
    issuer: str = Field(
        min_length=1,
        description="OIDC issuer URL of the signing certificate.",
    )
    subject: str | None = Field(
        default=None,
        min_length=1,
        description="Exact identity of the signer. Set this or subject_regexp.",
    )
    subject_regexp: str | None = Field(
        default=None,
        min_length=1,
        description=(
            "Regular expression that must match the whole signer identity. "
            "Set this or subject."
        ),
    )

    @field_validator("image", "issuer", "subject", "subject_regexp")
    @classmethod
    def _check_non_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be empty or whitespace")
        return stripped

    @field_validator("image")
    @classmethod
    def _check_image(cls, value: str) -> str:
        # A pattern with a tag would never match, so the images it was meant
        # for would silently lose their expected signer.
        if "@" in value or ":" in value.rpartition("/")[2]:
            raise ValueError(
                f"invalid image pattern {value!r}; leave out the tag and digest"
            )
        return value

    @field_validator("subject_regexp")
    @classmethod
    def _check_subject_regexp(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _validate_subject_regexp(value)
        return value

    @model_validator(mode="after")
    def _check_subject(self) -> "TrustPolicyEntry":
        if (self.subject is None) == (self.subject_regexp is None):
            raise ValueError("set exactly one of subject and subject_regexp")
        return self


class DocksecFileConfig(BaseModel):
    """Schema for .docksec.yml.

    Every field is optional. An unset field means "do not override" - it falls
    through to the environment variable, then to the built-in default. This is
    why booleans are ``Optional[bool]`` rather than defaulting to False: a
    missing key and an explicit ``false`` must remain distinguishable.
    """

    model_config = ConfigDict(extra="forbid")

    severity: str | None = Field(
        default=None,
        description="Comma-separated severity levels to scan for, e.g. 'CRITICAL,HIGH'.",
    )
    fail_on: str | None = Field(
        default=None,
        description="Exit 1 if any finding is at or above this severity.",
    )
    formats: list[str] | None = Field(
        default=None,
        description="Report formats to write. Any of: json, csv, pdf, html, markdown.",
    )
    output_dir: str | None = Field(
        default=None,
        description="Directory to write reports to.",
    )
    provider: str | None = Field(
        default=None,
        description="LLM provider for the AI analysis pass.",
    )
    model: str | None = Field(
        default=None,
        description="Model name for the configured provider.",
    )
    offline: bool | None = Field(
        default=None,
        description="Run without network access; skips the AI pass and Docker Scout.",
    )
    no_redact: bool | None = Field(
        default=None,
        description="Do not mask secret-looking values before the AI call.",
    )
    no_cache: bool | None = Field(
        default=None,
        description="Bypass the scan results cache.",
    )
    ignore_file: str | None = Field(
        default=None,
        description="Path to a waiver file listing findings to suppress.",
    )
    baseline: str | None = Field(
        default=None,
        description="Path to a baseline file for ratchet mode.",
    )
    verify_images: bool | None = Field(
        default=None,
        description=(
            "Verify the signatures and build provenance of base images with "
            "cosign. On by default when trust_policy has entries."
        ),
    )
    trust_policy: list[TrustPolicyEntry] = Field(
        default_factory=list,
        description="The identities expected to sign your base images.",
    )
    rules: RulesConfig = Field(
        default_factory=RulesConfig,
        description="Per-rule controls.",
    )

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, value: str | None) -> str | None:
        if value is None:
            return None
        levels = [item.strip().upper() for item in value.split(",") if item.strip()]
        invalid = [item for item in levels if item not in Severity.values()]
        if not levels or invalid:
            raise ValueError(
                f"invalid severity {value!r}; valid levels are "
                f"{', '.join(Severity.values())}"
            )
        return ",".join(levels)

    @field_validator("fail_on")
    @classmethod
    def _check_fail_on(cls, value: str | None) -> str | None:
        if value is None:
            return None
        level = value.strip().upper()
        if level not in Severity.gate_levels():
            raise ValueError(
                f"invalid fail_on {value!r}; choose one of "
                f"{', '.join(Severity.gate_levels())}"
            )
        return level

    @field_validator("formats")
    @classmethod
    def _check_formats(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        requested = [item.strip().lower() for item in value if str(item).strip()]
        invalid = [item for item in requested if item not in VALID_FORMATS]
        if not requested or invalid:
            raise ValueError(
                f"invalid formats {value!r}; valid formats are "
                f"{', '.join(VALID_FORMATS)}"
            )
        # Normalize to the canonical order the CLI uses, dropping duplicates.
        return [fmt for fmt in VALID_FORMATS if fmt in requested]

    @field_validator("provider")
    @classmethod
    def _check_provider(cls, value: str | None) -> str | None:
        if value is None:
            return None
        provider = value.strip().lower()
        if provider not in LLMProvider.values():
            raise ValueError(
                f"invalid provider {value!r}; valid providers are "
                f"{', '.join(LLMProvider.values())}"
            )
        return provider


class ConfigFileError(Exception):
    """Raised when a config file exists but cannot be used as written."""


def find_config_file(start_dir: str | None = None) -> str | None:
    """Find the nearest .docksec.yml, walking up toward the repository root.

    Searching upward means a monorepo subdirectory inherits the policy committed
    at the repository root. The walk stops at the directory containing ``.git``
    (inclusive) so discovery never escapes the repository and picks up an
    unrelated file from a parent checkout or the user's home directory.
    """
    current = os.path.abspath(start_dir or os.getcwd())

    while True:
        for filename in CONFIG_FILENAMES:
            candidate = os.path.join(current, filename)
            if os.path.isfile(candidate):
                return candidate

        # Stop after checking the repository root itself (.git may be a directory
        # or a file in Git worktrees and submodules).
        if os.path.exists(os.path.join(current, ".git")):
            return None

        parent = os.path.dirname(current)
        if parent == current:  # filesystem root
            return None
        current = parent


def load_config_file(path: str) -> tuple[DocksecFileConfig, list[str]]:
    """Load and validate a config file.

    Returns ``(config, warnings)``. Raises :class:`ConfigFileError` when the
    file cannot be read, is not valid YAML, is not a mapping, or fails schema
    validation - a broken policy file must stop the run rather than silently
    scan under different rules than the team committed.
    """
    from ruamel.yaml import YAML

    warnings: list[str] = []

    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = YAML(typ="safe").load(handle)
    except FileNotFoundError:
        raise ConfigFileError(f"Config file not found: {path}") from None
    except OSError as exc:
        raise ConfigFileError(f"Could not read config file {path}: {exc}") from exc
    except Exception as exc:
        # ruamel raises several unrelated parser/scanner/composer error types for
        # malformed YAML; all mean the same thing to the user, so they collapse
        # into one message.
        raise ConfigFileError(f"Could not parse config file {path}: {exc}") from exc

    # An empty file is valid and means "no overrides".
    if data is None:
        return DocksecFileConfig(), warnings

    if not isinstance(data, dict):
        raise ConfigFileError(
            f"Config file {path} must contain a mapping of settings at the top level"
        )

    try:
        config = DocksecFileConfig(**data)
    except ValidationError as exc:
        raise ConfigFileError(_format_validation_error(path, exc))

    # A relative path in the file is relative to the file, not to the folder
    # DockSec is run from. Flags stay relative to the working directory.
    config_dir = os.path.dirname(os.path.abspath(path))
    for name in ("ignore_file", "baseline"):
        value = getattr(config, name)
        if value:
            # join() leaves an absolute value as it is; "~" has to be expanded
            # first, or it would be taken as a folder name.
            setattr(config, name, os.path.join(config_dir, os.path.expanduser(value)))

    return config, warnings


def _format_validation_error(path: str, exc: ValidationError) -> str:
    """Render a Pydantic error as an actionable, key-by-key CLI message."""
    lines = [f"Invalid config file {path}:"]
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "(top level)"
        message = error.get("msg", "invalid value")
        # Pydantic prefixes custom ValueError messages; keep the message clean.
        message = message.removeprefix("Value error, ")
        if error.get("type") == "extra_forbidden":
            message = "unknown setting"
        lines.append(f"  {location}: {message}")
    return "\n".join(lines)


def config_json_schema() -> dict:
    """Return the JSON Schema for .docksec.yml.

    Exported by ``docksec --print-config-schema`` and committed to
    ``docs/docksec-config-schema.json`` so editors can offer completion and
    inline validation via the yaml-language-server schema comment.
    """
    schema = DocksecFileConfig.model_json_schema()
    schema["$schema"] = "http://json-schema.org/draft-07/schema#"
    schema["$id"] = SCHEMA_URL
    schema["title"] = "DockSec configuration"
    schema["description"] = (
        "Repo-level configuration for DockSec (.docksec.yml). "
        "CLI flags and environment variables override these settings."
    )
    return schema
