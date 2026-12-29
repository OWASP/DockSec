"""Redact secret-looking values from file content before it is sent to an LLM.

DockSec's AI pass sends Dockerfile / compose file content to the configured
LLM provider. Files under analysis frequently contain the very credentials
DockSec is meant to flag, so by default the values (never the keys) of
secret-looking assignments are masked before the content leaves the machine.
The key names stay visible, which is all the model needs to flag an exposed
credential; the secret material itself is replaced with a marker.

Disable with --no-redact (e.g. when scanning files known to hold only dummy
values and full-fidelity analysis is preferred).
"""

import re
from typing import List, Tuple

REDACTED = "[REDACTED-BY-DOCKSEC]"

# Key names that suggest the assigned value is a secret.
_SECRET_KEY = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|auth)",
    re.IGNORECASE,
)

# Values that look like secret material regardless of the key name.
_SECRET_VALUE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"ghp_[A-Za-z0-9]{36,}"),  # GitHub personal access token
    re.compile(r"gho_[A-Za-z0-9]{36,}"),  # GitHub OAuth token
    re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),  # GitHub fine-grained PAT
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),  # Slack token
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),  # OpenAI-style API key
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),  # JWT
]

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)

# Credentials embedded in a URL userinfo: scheme://user:password@host. Common in
# DB and broker URLs (DATABASE_URL, REDIS_URL, AMQP_URL, MONGO_URI, ...) whose
# key names do not look secret, so the password would otherwise slip through
# both the key-based and the value-shaped checks. Only the password is masked;
# the scheme, user, and host stay visible so the model can still flag it.
_URL_CREDENTIALS = re.compile(
    r"(?P<prefix>[a-zA-Z][a-zA-Z0-9+.-]*://[^:@/\s]*:)(?P<pw>[^@/\s]+)(?P<at>@)"
)

# KEY=value pairs (Dockerfile ENV/ARG, compose list-style environment, .env
# lines). Values may be quoted; interpolations like ${VAR} are left alone.
_ASSIGN_EQ = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)=(?P<val>\"[^\"]*\"|'[^']*'|[^\s]+)"
)

# A complete YAML quoted string, with \" or '' for a quote inside it.
_QUOTED = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')"""

# YAML mapping style: KEY: value (compose dict-style environment). The key may
# be quoted. In YAML, a "#" starts a comment only after whitespace and outside
# quotes. If the quotes do not add up, the rest of the line is the value.
_ASSIGN_COLON = re.compile(
    r"^(?P<lead>\s*-?\s*)(?P<quote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)(?P=quote)\s*:\s+"
    rf"(?:(?P<val>{_QUOTED}|[^\s\"'#].*?)(?P<comment>\s+#.*)?\s*|(?P<rest>[\"'].*))$"
)

# Compose list item: - "KEY=value with spaces", also without the quotes. The
# whole item is one assignment, so a space does not end the value.
_ASSIGN_LIST_ITEM = re.compile(
    rf"^(?P<lead>\s*-\s+)(?=(?P<item>{_QUOTED}|[\w.-]+={_QUOTED}|[^\s\"'].*?)(?P<comment>\s+#.*)?\s*$)"
    r"(?P<quote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)="
)

# Dockerfile space form: ENV KEY value
_ENV_SPACE = re.compile(
    r"^(?P<lead>\s*(?:ENV|ARG)\s+)(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)\s+(?P<val>[^=\s].*)$",
    re.IGNORECASE,
)


# A pure variable reference such as ${NAME} carries no secret; a default
# (${NAME:-hunter2}), a literal suffix or a command substitution can.
_PURE_REFERENCE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")

# A Compose variable: $NAME, ${NAME}, ${NAME:-default}, ${NAME:?error}, ... but
# not the escaped $$.
_INTERPOLATION = re.compile(
    r"(?<!\$)\$(?:[A-Za-z_]\w*|\{\w+(?::?-(?P<default>[^{}]*)|[^{}]*)\})"
)


def _is_placeholder(value: str) -> bool:
    """Interpolations and empty values carry no secret material."""
    stripped = value.strip().strip("\"'")
    return not stripped or _PURE_REFERENCE.fullmatch(stripped) is not None


def starts_with_variable(value: str) -> bool:
    """Whether value starts with a Compose variable, $NAME or ${NAME}.

    The escaped $$ is a literal dollar sign, so it does not count.
    """
    return re.match(r"\$[A-Za-z_{]", value) is not None


def url_password_hosts(value: str) -> List[str]:
    """The hosts of every URL in value that embeds a literal (non-placeholder) password.

    Variables are resolved first the way Compose does when none is set: to their
    default (${NAME:-hunter2}), or to nothing.
    """
    found = 1
    while found:  # A default can hold another variable: ${A:-${B}}
        value, found = _INTERPOLATION.subn(lambda m: m.group("default") or "", value)
    return [
        re.sub(r":\d*$", "", host).lower()
        for match in _URL_CREDENTIALS.finditer(value)
        # A MongoDB or Kafka URL can list several hosts.
        for host in re.match(r"[^/?#\s]*", value[match.end():]).group().split(",")
    ]


def has_url_password(value: str) -> bool:
    """Return True if value embeds a literal (non-placeholder) password in a URL."""
    return bool(url_password_hosts(value))


def redact_content(content: str) -> Tuple[str, int]:
    """Mask secret-looking values in content. Returns (redacted_text, count)."""
    count = 0

    def _sub_private_key(match: re.Match) -> str:
        nonlocal count
        count += 1
        return REDACTED

    content = _PRIVATE_KEY_BLOCK.sub(_sub_private_key, content)

    def _sub_eq(match: re.Match) -> str:
        nonlocal count
        key, val = match.group("key"), match.group("val")
        if _SECRET_KEY.search(key) and not _is_placeholder(val):
            count += 1
            return f"{key}={REDACTED}"
        return match.group(0)

    lines = []
    for line in content.split("\n"):
        original = line
        m = _ASSIGN_LIST_ITEM.match(line)
        if (
            m
            and _SECRET_KEY.search(m.group("key"))
            and not _is_placeholder(m.group("item").split("=", 1)[1])
        ):
            count += 1
            quote = m.group("quote")
            line = (
                f"{m.group('lead')}{quote}{m.group('key')}={REDACTED}{quote}"
                f"{m.group('comment') or ''}"
            )
        else:
            line = _ASSIGN_EQ.sub(_sub_eq, line)

        if line == original:
            m = _ASSIGN_COLON.match(line)
            if (
                m
                and _SECRET_KEY.search(m.group("key"))
                and not _is_placeholder(m.group("val") or m.group("rest"))
            ):
                count += 1
                quote = m.group("quote")
                line = (
                    f"{m.group('lead')}{quote}{m.group('key')}{quote}: {REDACTED}"
                    f"{m.group('comment') or ''}"
                )

        if line == original:
            m = _ENV_SPACE.match(line)
            if (
                m
                and _SECRET_KEY.search(m.group("key"))
                and not _is_placeholder(m.group("val"))
            ):
                count += 1
                line = f"{m.group('lead')}{m.group('key')} {REDACTED}"

        # Passwords embedded in URL userinfo (scheme://user:password@host).
        def _sub_url(match: re.Match) -> str:
            nonlocal count
            count += 1
            return f"{match.group('prefix')}{REDACTED}{match.group('at')}"

        line = _URL_CREDENTIALS.sub(_sub_url, line)

        # Value-shaped secrets (AWS keys, PATs, JWTs, ...) regardless of key name.
        for pattern in _SECRET_VALUE_PATTERNS:
            line, n = pattern.subn(REDACTED, line)
            count += n

        lines.append(line)

    return "\n".join(lines), count
