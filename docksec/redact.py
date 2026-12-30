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
from bisect import bisect_left, bisect_right
from typing import List, Tuple

from ruamel.yaml import YAML
from ruamel.yaml.scanner import RoundTripScanner
from ruamel.yaml.nodes import MappingNode, ScalarNode, SequenceNode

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
    rf"^(?P<lead>\s*-?\s*)(?P<quote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)"
    r"(?P=quote)(?P<sep>\s*:\s+)"
    rf"(?:(?P<val>{_QUOTED}|[^\s\"'#].*?)(?P<comment>\s+#.*)?\s*|(?P<rest>[\"'].*))$"
)

# A quoted Compose environment list item is one complete assignment.
_ASSIGN_QUOTED_LIST = re.compile(
    r"""^(?P<lead>\s*-\s*)(?P<quote>["'])(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)(?P<sep>\s*=\s*)(?P<val>(?:\\.|''|(?!(?P=quote)).)*?)(?P=quote)(?P<trail>\s*(?:#.*)?)$"""
)

# Compose list item: quoted or unquoted KEY=value.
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




class _TrackingRoundTripScanner(RoundTripScanner):
    """Capture exact source spans for YAML comments."""

    def __init__(self, loader=None):
        super().__init__(loader)
        self.comment_spans = []

    def fetch_comment(self, comment):
        if comment is not None:
            _, start, end = comment
            self.comment_spans.append((start.index, end.index))
        return super().fetch_comment(comment)


def _scan_compose_comments(content: str) -> List[Tuple[int, int]]:
    """Return exact source spans of comments in a YAML document."""
    yaml = YAML(typ="rt")
    yaml.Scanner = _TrackingRoundTripScanner
    list(yaml.scan(content))
    return yaml.scanner.comment_spans


def _compose_scalar_tokens(content: str):
    """Return scalar tokens with exact source positions."""
    yaml = YAML(typ="rt")
    return list(yaml.scan(content))


def _compose_yaml_nodes(content: str):
    """Parse and validate Compose YAML, rejecting duplicate keys."""
    validator = YAML(typ="rt")
    validator.allow_duplicate_keys = False
    validator.load(content)

    parser = YAML(typ="rt")
    return parser.compose(content)


def redact_compose_content(content: str) -> Tuple[str, int]:
    """Redact Compose secrets using YAML source positions.

    Raises ValueError when YAML is malformed or source positions are
    ambiguous. Original formatting is preserved.
    """
    try:
        root = _compose_yaml_nodes(content)
        tokens = _compose_scalar_tokens(content)
        comments = _scan_compose_comments(content)
    except Exception as exc:
        raise ValueError("Cannot safely parse Compose YAML for redaction") from exc

    if not isinstance(root, MappingNode):
        raise ValueError("Compose YAML root must be a mapping")

    replacements = []
    known_secrets = set()
    secret_lines = set()

    scalar_tokens = {
        token.start_mark.index: token
        for token in tokens
        if token.__class__.__name__ == "ScalarToken"
    }
    scalar_starts = sorted(scalar_tokens)

    def scalar_span(node):
        first = bisect_left(scalar_starts, node.start_mark.index)
        last = bisect_right(scalar_starts, node.end_mark.index)
        candidates = [
            scalar_tokens[position]
            for position in scalar_starts[first:last]
            if scalar_tokens[position].value == node.value
            and scalar_tokens[position].style == node.style
            and scalar_tokens[position].end_mark.index <= node.end_mark.index
        ]

        if len(candidates) != 1:
            raise ValueError("Ambiguous YAML scalar source position")

        token = candidates[0]
        return token.start_mark.index, token.end_mark.index

    def add_replacement(start, end, secret, yaml_scalar=False):
        if start >= end:
            return
        replacement = REDACTED
        if yaml_scalar:
            raw = content[start:end]
            quote = raw[0] if raw.startswith(("'", '"')) and raw.endswith(raw[0]) else '"'
            replacement = f"{quote}{REDACTED}{quote}"
        replacements.append((start, end, replacement))
        secret_lines.add(content.count("\n", 0, start))
        if secret:
            known_secrets.add(secret)

    def inspect_scalar(node, secret_key=False, assignment=False):
        start, end = scalar_span(node)
        raw = content[start:end]
        value = node.value

        if secret_key:
            if _is_placeholder(value):
                return
            add_replacement(start, end, value, yaml_scalar=True)
            return

        if assignment:
            match = re.match(
                r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$",
                value,
                re.DOTALL,
            )
            if match and _SECRET_KEY.search(match.group(1)):
                secret = match.group(2)
                if not _is_placeholder(secret):
                    value_start = start + len(raw) - len(raw.lstrip())
                    quote_offset = 1 if node.style in ("'", '"') else 0
                    value_start += quote_offset + len(match.group(1)) + 1
                    value_end = end - quote_offset
                    add_replacement(value_start, value_end, secret)
                    return

        if _PRIVATE_KEY_BLOCK.search(value):
            add_replacement(start, end, value, yaml_scalar=True)
            return

        updated = value
        for pattern in _SECRET_VALUE_PATTERNS:
            updated = pattern.sub(REDACTED, updated)

        updated = _URL_CREDENTIALS.sub(
            lambda m: f"{m.group('prefix')}{REDACTED}{m.group('at')}",
            updated,
        )

        if updated != value:
            add_replacement(start, end, value, yaml_scalar=True)


    def walk(node, secret_context=False):
        if isinstance(node, MappingNode):
            for key, value in node.value:
                key_is_secret = secret_context or (
                    isinstance(key, ScalarNode)
                    and bool(_SECRET_KEY.search(str(key.value)))
                )

                if isinstance(value, ScalarNode):
                    inspect_scalar(value, secret_key=key_is_secret)
                elif isinstance(value, (MappingNode, SequenceNode)):
                    walk(value, secret_context=key_is_secret)

        elif isinstance(node, SequenceNode):
            for child in node.value:
                if isinstance(child, ScalarNode):
                    inspect_scalar(
                        child,
                        secret_key=secret_context,
                        assignment=not secret_context,
                    )
                else:
                    walk(child, secret_context=secret_context)


    try:
        walk(root)

        for start, end in comments:
            comment = content[start:end]
            comment_line = content.count("\n", 0, start)

            if comment_line in secret_lines:
                replacements.append((start, end, "# " + REDACTED))
                continue

            redacted_comment, _ = redact_content(comment)

            for secret in known_secrets:
                if secret and secret in redacted_comment:
                    redacted_comment = redacted_comment.replace(secret, REDACTED)

            if redacted_comment != comment:
                replacements.append((start, end, redacted_comment))

        replacements = list(dict.fromkeys(replacements))
        replacements.sort(key=lambda item: item[0])

        for previous, current in zip(replacements, replacements[1:]):
            if previous[1] > current[0]:
                raise ValueError("Overlapping YAML redaction spans")

        result = content
        for start, end, replacement in reversed(replacements):
            result = result[:start] + replacement + result[end:]

    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Cannot safely redact Compose YAML") from exc

    return result, len(replacements)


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

    source_lines = content.split("\n")
    index = 0
    while index < len(source_lines):
        header = _ASSIGN_COLON.match(source_lines[index])
        if header and _SECRET_KEY.search(header.group("key")):
            indicator = (header.group("val") or "").strip()
            if re.fullmatch(r"[|>](?:[1-9][+-]?|[+-][1-9]?)?", indicator):
                parent_indent = len(source_lines[index]) - len(
                    source_lines[index].lstrip()
                )
                cursor = index + 1
                while cursor < len(source_lines):
                    candidate = source_lines[cursor]
                    if not candidate.strip():
                        cursor += 1
                        continue
                    indent = len(candidate) - len(candidate.lstrip())
                    if indent <= parent_indent:
                        break
                    source_lines[cursor] = candidate[:indent] + REDACTED
                    cursor += 1
                index = cursor
                continue
        index += 1

    lines = []
    for line in source_lines:
        original = line
        quoted_list = _ASSIGN_QUOTED_LIST.match(line)
        if (
            quoted_list
            and _SECRET_KEY.search(quoted_list.group("key"))
            and not _is_placeholder(quoted_list.group("val"))
        ):
            count += 1
            line = (
                f"{quoted_list.group('lead')}{quoted_list.group('quote')}"
                f"{quoted_list.group('key')}{quoted_list.group('sep')}"
                f"{REDACTED}{quoted_list.group('quote')}"
                f"{quoted_list.group('trail')}"
            )
        else:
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
                    f"{m.group('lead')}{quote}{m.group('key')}{quote}"
                    f"{m.group('sep')}{REDACTED}{m.group('comment') or ''}"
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
