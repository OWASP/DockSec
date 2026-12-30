import pytest

from docksec.redact import REDACTED, has_url_password, redact_content


def test_redacts_dockerfile_env_equals():
    content = "FROM python:3.12\nENV DB_PASSWORD=hunter2\nENV APP_NAME=myapp\n"
    redacted, count = redact_content(content)
    assert count == 1
    assert "hunter2" not in redacted
    assert f"DB_PASSWORD={REDACTED}" in redacted
    assert "APP_NAME=myapp" in redacted


def test_redacts_dockerfile_env_space_form():
    content = "ENV API_KEY abc123secretvalue\n"
    redacted, count = redact_content(content)
    assert count == 1
    assert "abc123secretvalue" not in redacted
    assert "API_KEY" in redacted


def test_redacts_arg_and_multiple_pairs():
    content = "ARG GITHUB_TOKEN=ghx123\nENV A=1 SECRET_KEY=s3cr3t B=2\n"
    redacted, count = redact_content(content)
    assert count == 2
    assert "ghx123" not in redacted
    assert "s3cr3t" not in redacted
    assert "A=1" in redacted and "B=2" in redacted


def test_redacts_compose_environment_styles():
    content = (
        "services:\n"
        "  db:\n"
        "    environment:\n"
        "      - MYSQL_ROOT_PASSWORD=secret\n"
        "      POSTGRES_PASSWORD: alsosecret\n"
    )
    redacted, count = redact_content(content)
    assert count == 2
    assert "secret" not in redacted.replace(REDACTED, "")


def test_leaves_interpolations_alone():
    content = "ENV DB_PASSWORD=${DB_PASSWORD}\n"
    redacted, count = redact_content(content)
    assert count == 0
    assert redacted == content


def test_redacts_value_shaped_secrets_regardless_of_key():
    content = "RUN aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE\n"
    redacted, count = redact_content(content)
    assert count >= 1
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted


def test_redacts_private_key_block():
    content = (
        "COPY key.pem /app\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    redacted, count = redact_content(content)
    assert count == 1
    assert "MIIEpAIBAAKCAQEA" not in redacted


def test_redacts_password_in_url_credentials():
    content = (
        "ENV DATABASE_URL=postgres://admin:s3cr3tPass@db:5432/app\n"
        "ENV REDIS_URL=redis://:mypassword@cache:6379/0\n"
        '      - "AMQP_URL=amqp://user:rabbitpw@broker:5672/"\n'
        "ENV MONGO_URI mongodb://root:supersecret@mongo:27017\n"
    )
    redacted, count = redact_content(content)
    assert count == 4
    for secret in ("s3cr3tPass", "mypassword", "rabbitpw", "supersecret"):
        assert secret not in redacted
    # Scheme, user, and host stay visible so the model can still flag it.
    assert f"postgres://admin:{REDACTED}@db:5432/app" in redacted
    assert f"redis://:{REDACTED}@cache:6379/0" in redacted


def test_leaves_url_without_password_alone():
    content = (
        "ENV APP_URL=https://example.com/health\n" "ENV HOST=postgres://db:5432/app\n"
    )
    redacted, count = redact_content(content)
    assert count == 0
    assert redacted == content


def test_no_secrets_no_change():
    content = "FROM alpine:3.19\nRUN apk add --no-cache curl\nUSER nobody\n"
    redacted, count = redact_content(content)
    assert count == 0
    assert redacted == content


def test_redacts_literal_hidden_in_interpolation_default():
    for content in (
        "ENV DB_PASSWORD=${DB_PASSWORD:-hunter2}\n",
        "ENV DB_PASSWORD=${USER}:hunter2\n",
        "ENV DB_PASSWORD=$(hunter2)\n",
    ):
        redacted, count = redact_content(content)
        assert count == 1, content
        assert "hunter2" not in redacted, content


def test_leaves_quoted_pure_reference_alone():
    content = 'ENV DB_PASSWORD="${DB_PASSWORD}"\n'
    redacted, count = redact_content(content)
    assert count == 0
    assert redacted == content


@pytest.mark.parametrize(
    "value, expected",
    [
        ("postgres://user:hunter2@db/app", True),
        ("postgres://${DB_USER:-app}:hunter2@db/app", True),
        ("postgres://user:${DB_PASSWORD:-hunter2}@db/app", True),
        ("postgres://user:${DB_PASSWORD:-${OTHER:-hunter2}}@db/app", True),
        ("postgres://user:pa$$word@db/app", True),
        ("postgres://user:${DB_PASSWORD}@db/app", False),
        ("postgres://user:$DB_PASSWORD@db/app", False),
        ("postgres://${DB_USER:-app}:${DB_PASSWORD}@db/app", False),
        ("postgres://user:${DB_PASSWORD:?required}@db/app", False),
        ("postgres://user:${DB_PASSWORD:-${OTHER}}@db/app", False),
    ],
)
def test_has_url_password_reads_variables_like_compose(value, expected):
    """A variable with no literal default was reported as a password."""
    assert has_url_password(value) is expected


@pytest.mark.parametrize(
    "line, expected",
    [
        # A comment after the value
        ("POSTGRES_PASSWORD: hunter2 # dev only", f"POSTGRES_PASSWORD: {REDACTED} # dev only"),
        ('POSTGRES_PASSWORD: "hunter2"  # dev only', f"POSTGRES_PASSWORD: {REDACTED}  # dev only"),
        # A quoted key
        ('"POSTGRES_PASSWORD": hunter2', f'"POSTGRES_PASSWORD": {REDACTED}'),
        ("'POSTGRES_PASSWORD': hunter2", f"'POSTGRES_PASSWORD': {REDACTED}"),
        # A list item with spaces in the value
        ('- "DB_PASSWORD=correct horse battery"', f'- "DB_PASSWORD={REDACTED}"'),
        ("- 'DB_PASSWORD=correct horse battery' # dev", f"- 'DB_PASSWORD={REDACTED}' # dev"),
        ("- DB_PASSWORD=correct horse battery", f"- DB_PASSWORD={REDACTED}"),
    ],
)
def test_redacts_whole_compose_value(line, expected):
    """Part of the value, or all of it, was sent to the LLM provider."""
    assert redact_content(f"      {line}\n") == (f"      {expected}\n", 1)


@pytest.mark.parametrize(
    "line, expected",
    [
        ("POSTGRES_PASSWORD: hunter#2", f"POSTGRES_PASSWORD: {REDACTED}"),
        ("POSTGRES_PASSWORD: '#hunter2'", f"POSTGRES_PASSWORD: {REDACTED}"),
        ('POSTGRES_PASSWORD: "hunter # 2"', f"POSTGRES_PASSWORD: {REDACTED}"),
        ('- "DB_PASSWORD=hunter # 2"', f'- "DB_PASSWORD={REDACTED}"'),
        ("- DB_PASSWORD=hunter#2", f"- DB_PASSWORD={REDACTED}"),
        ('- DB_PASSWORD="hunter # 2"', f"- DB_PASSWORD={REDACTED}"),
        # A quote inside the quotes does not end the value
        ("DB_PASSWORD: 'it''s # 2'", f"DB_PASSWORD: {REDACTED}"),
        ('DB_PASSWORD: "a \\" # 2" # dev', f"DB_PASSWORD: {REDACTED} # dev"),
        ("- 'DB_PASSWORD=it'' # 2'", f"- 'DB_PASSWORD={REDACTED}'"),
        ('- "DB_PASSWORD=a \\" # 2"', f'- "DB_PASSWORD={REDACTED}"'),
        # A quote that is not closed on the line
        ('DB_PASSWORD: "hunter # 2', f"DB_PASSWORD: {REDACTED}"),
    ],
)
def test_redacts_hash_that_does_not_start_a_comment(line, expected):
    """YAML starts a comment only at a "#" after whitespace, outside quotes."""
    assert redact_content(f"      {line}\n") == (f"      {expected}\n", 1)


@pytest.mark.parametrize(
    "line",
    [
        "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD} # from .env",
        '"POSTGRES_PASSWORD": "${POSTGRES_PASSWORD}"',
        '- "API_TOKEN=${API_TOKEN}"',
        "secrets: # defined below",
    ],
)
def test_leaves_compose_lines_without_a_literal_secret_alone(line):
    assert redact_content(f"{line}\n") == (f"{line}\n", 0)


@pytest.mark.parametrize(
    "line, expected",
    [
        ("RUN tool --password hunter2 --verbose", f"RUN tool --password {REDACTED} --verbose"),
        ('RUN tool --db-password "hunter 2" x', f"RUN tool --db-password {REDACTED} x"),
        ("RUN tool --token pre'hunter 2'post x", f"RUN tool --token {REDACTED} x"),
        ("RUN keytool -storepass hunter2 -noprompt", f"RUN keytool -storepass {REDACTED} -noprompt"),
        ("RUN tool --password $(echo hunter2) x", f"RUN tool --password {REDACTED} x"),
        # Single quotes stop the shell from expanding a variable
        ("RUN tool --password '$hunter2'", f"RUN tool --password {REDACTED}"),
        # A quote that is not closed
        ('RUN tool --password "hunter 2', f"RUN tool --password {REDACTED}"),
        # Exec form, and a shell command inside it
        ('CMD ["app", "--password", "hunter2", "-v"]', f'CMD ["app", "--password", "{REDACTED}", "-v"]'),
        ("command: ['app', '--password', 'hunter2']", f"command: ['app', '--password', '{REDACTED}']"),
        ('CMD ["sh", "-c", "app --password hunter2"]', f'CMD ["sh", "-c", "app --password {REDACTED}"]'),
        (r'CMD ["sh", "-c", "app --password \"hunter 2\" x"]', f'CMD ["sh", "-c", "app --password {REDACTED} x"]'),
        # docker login
        ("RUN docker login -u ci -p hunter2 reg.io", f"RUN docker login -u ci -p {REDACTED} reg.io"),
        # curl -u and --user: the user name stays visible
        ("RUN curl -u ci:hunter2 https://a.io", f"RUN curl -u ci:{REDACTED} https://a.io"),
        ("RUN curl -fsSLu 'ci:hunter 2' https://a.io", f"RUN curl -fsSLu 'ci:{REDACTED}' https://a.io"),
        ('RUN curl -H "A: b;c" --user "ci:hunter2" https://a.io', f'RUN curl -H "A: b;c" --user "ci:{REDACTED}" https://a.io'),
        # Headers: the name and the scheme stay visible
        ('RUN curl -H "Authorization: Bearer hunter2" https://a.io', f'RUN curl -H "Authorization: Bearer {REDACTED}" https://a.io'),
        ("RUN curl -H 'PRIVATE-TOKEN: hunter2' https://a.io", f"RUN curl -H 'PRIVATE-TOKEN: {REDACTED}' https://a.io"),
        ('RUN wget --header="X-Api-Key: hunter2" https://a.io', f'RUN wget --header="X-Api-Key: {REDACTED}" https://a.io'),
        # Continued on the next line
        ("ENV DB_PASSWORD \\\n    hunter2", f"ENV DB_PASSWORD \\\n    {REDACTED}"),
        ("RUN tool --password \\\n    hunter2", f"RUN tool --password \\\n    {REDACTED}"),
        ("RUN docker login -u ci \\\n    -p hunter2 reg.io", f"RUN docker login -u ci \\\n    -p {REDACTED} reg.io"),
        ("RUN curl -fsSL \\\n    -u ci:hunter2 https://a.io", f"RUN curl -fsSL \\\n    -u ci:{REDACTED} https://a.io"),
        # A known token shape is counted once
        (f"RUN tool --token ghp_{'a' * 36}", f"RUN tool --token {REDACTED}"),
    ],
)
def test_redacts_secrets_in_command_arguments(line, expected):
    """These were sent to the LLM provider unmasked."""
    assert redact_content(f"{line}\nUSER app\n") == (f"{expected}\nUSER app\n", 1)


@pytest.mark.parametrize(
    "line",
    [
        # References, not literals
        "RUN tool --password $DB_PASSWORD",
        'RUN tool --password "${DB_PASSWORD}"',
        'RUN --mount=type=secret,id=pw tool --password "$(cat /run/secrets/pw)"',
        'RUN curl -u "$USER:$PASSWORD" https://a.io',
        'RUN curl -H "Authorization: Bearer $TOKEN" https://a.io',
        # Flags that take no secret
        "RUN docker login -u ci --password-stdin reg.io < /run/secrets/pw",
        "RUN adduser --disabled-password appuser",
        "RUN wget --ask-password https://a.io",
        "RUN tool --token-file /run/secrets/token",
        "# docker build --secret id=pip_index,src=./pip-index.txt .",
        "RUN mongod --auth --bind_ip_all && echo done",
        "RUN mongod --auth && echo done",
        'CMD ["mongod", "--auth", "--bind_ip_all"]',
        # -p and -u mean something else in other commands
        "RUN mkdir -p /app/data",
        "RUN docker run -u 1000:1000 -p 8080:80 app",
        "RUN docker login reg.io && mkdir -p /app",
        "RUN curl -fsSL https://a.io | install -u app:app",
        'RUN curl -H "Accept: application/json" https://a.io',
    ],
)
def test_leaves_command_arguments_without_a_literal_secret_alone(line):
    assert redact_content(f"{line}\nUSER app\n") == (f"{line}\nUSER app\n", 0)


@pytest.mark.parametrize(
    "line, expected",
    [
        (
            'api_key: "REAL_SECRET_VALUE token=v2"',
            f"api_key: {REDACTED}",
        ),
        (
            'password: "s3cr3t;pwd=dummy"',
            f"password: {REDACTED}",
        ),
        (
            'token: "https://example.com/?auth=1&sig=REAL_SECRET"',
            f"token: {REDACTED}",
        ),
        (
            'api_key: "REAL_SECRET_VALUE token=v2" # dev',
            f"api_key: {REDACTED} # dev",
        ),
    ],
)
def test_redacts_whole_yaml_value_containing_equals(line, expected):
    """An inner key=val match must not skip redacting the full YAML mapping value."""
    assert redact_content(f"      {line}\n") == (f"      {expected}\n", 1)


def test_still_redacts_secret_flag_on_non_secret_yaml_key():
    line = "      command: app --password=hunter2\n"
    assert redact_content(line) == (f"      command: app --password={REDACTED}\n", 1)


@pytest.mark.parametrize(
    "line, expected",
    [
        (
            r'ENV API_KEY="foo \"REAL_SECRET_TAIL\""',
            f"ENV API_KEY={REDACTED}",
        ),
        (
            "ENV API_KEY='it''s REAL_SECRET_TAIL'",
            f"ENV API_KEY={REDACTED}",
        ),
    ],
)
def test_redacts_escaped_quotes_in_eq_assignment(line, expected):
    """Escaped quotes inside a quoted KEY=value must not truncate redaction."""
    assert redact_content(f"{line}\n") == (f"{expected}\n", 1)


@pytest.mark.parametrize(
    "line, expected, expected_count",
    [
        (
            '      password: "s3cr3t" # old_password=old_s3cr3t',
            f"      password: {REDACTED} # old_password={REDACTED}",
            2,
        ),
        (
            "      - DB_PASSWORD=first # backup_password=second",
            f"      - DB_PASSWORD={REDACTED} # backup_password={REDACTED}",
            2,
        ),
        (
            "      password: ${X} # old_password=hunter2",
            f"      password: ${{X}} # old_password={REDACTED}",
            1,
        ),
        (
            "      - API_TOKEN=${API_TOKEN} # old_password=hunter2",
            f"      - API_TOKEN=${{API_TOKEN}} # old_password={REDACTED}",
            1,
        ),
    ],
)
def test_redacts_secret_eq_in_trailing_comment(line, expected, expected_count):
    """A second KEY=value secret in a trailing YAML comment must still be masked."""
    assert redact_content(f"{line}\n") == (f"{expected}\n", expected_count)


@pytest.mark.parametrize(
    "line, expected, expected_count",
    [
        (
            'ENV APP_DIR="C:\\app\\" API_KEY="REAL_SECRET"',
            f'ENV APP_DIR="C:\\app\\" API_KEY={REDACTED}',
            1,
        ),
        (
            'ENV API_KEY="foo\\" TOKEN="bar"',
            f"ENV API_KEY={REDACTED} TOKEN={REDACTED}",
            2,
        ),
        (
            'ENV APP_DIR="C:\\app\\" API_KEY=REAL_SECRET FOO="bar"',
            f'ENV APP_DIR="C:\\app\\" API_KEY={REDACTED} FOO="bar"',
            1,
        ),
        (
            "ENV WIN=\"C:\\dir\\\" API_KEY='REAL_SECRET' LABEL=\"v1\"",
            f'ENV WIN="C:\\dir\\" API_KEY={REDACTED} LABEL="v1"',
            1,
        ),
        (
            '      password: "s3cr3t" # old_dir="C:\\a\\" api_key=REAL_SECRET note="ok"',
            f'      password: {REDACTED} # old_dir="C:\\a\\" api_key={REDACTED} note="ok"',
            2,
        ),
        (
            'ENV API_KEY="part1 \\"REAL_SECRET\\"" APP_DIR="C:\\app\\" TOKEN="bar"',
            f'ENV API_KEY={REDACTED} APP_DIR="C:\\app\\" TOKEN={REDACTED}',
            2,
        ),
        (
            'ENV APP_DIR="C:\\app\\" FOO=1 API_KEY=REAL_SECRET BAR="baz"',
            f'ENV APP_DIR="C:\\app\\" FOO=1 API_KEY={REDACTED} BAR="baz"',
            1,
        ),
        (
            'ENV APP_DIR="C:\\app\\";API_KEY="REAL_SECRET"',
            f'ENV APP_DIR="C:\\app\\";API_KEY={REDACTED}',
            1,
        ),
        (
            r'ENV API_KEY="a \"b TOKEN=x\" c"',
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            'ENV API_KEY="a\\" b TOKEN=x"',
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            'ENV API_KEY="secret \\" header password=x tail"',
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            'ENV APP_DIR="C:\\app\\\\" API_KEY="REAL_SECRET"',
            f'ENV APP_DIR="C:\\app\\\\" API_KEY={REDACTED}',
            1,
        ),
        (
            'ENV API_KEY="foo\\" TOKEN="bar',
            f"ENV API_KEY={REDACTED} TOKEN={REDACTED}",
            2,
        ),
    ],
)
def test_redacts_secret_after_trailing_backslash_in_quotes(
    line, expected, expected_count
):
    """A literal trailing backslash before a closing quote must not hide the next secret."""
    assert redact_content(f"{line}\n") == (f"{expected}\n", expected_count)


@pytest.mark.parametrize(
    "line, expected, expected_count",
    [
        (
            'ENV API_KEY="hunter2 rest',
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            "ENV API_KEY='hunter2 rest",
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            'ENV NOTE="oops API_KEY=hunter2',
            f'ENV NOTE="oops API_KEY={REDACTED}',
            1,
        ),
        (
            'ENV API_KEY="foo \\"REAL_SECRET',
            f"ENV API_KEY={REDACTED}",
            1,
        ),
        (
            'ENV TOKEN="${TOKEN}',
            'ENV TOKEN="${TOKEN}',
            0,
        ),
        (
            'ENV API_KEY="abc"x FOO=bar',
            f"ENV API_KEY={REDACTED}x FOO=bar",
            1,
        ),
        (
            'ENV NOTE="a \\" API_KEY="x"',
            f'ENV NOTE="a \\" API_KEY={REDACTED}',
            1,
        ),
        (
            'ENV NOTE="a \\" API_KEY="x',
            f'ENV NOTE="a \\" API_KEY={REDACTED}',
            1,
        ),
        (
            'ENV NOTE="a \\" API_KEY=hunter2',
            f'ENV NOTE="a \\" API_KEY={REDACTED}',
            1,
        ),
        (
            "      password: ${X} TOKEN=literal",
            f"      password: {REDACTED}",
            1,
        ),
        (
            "      password: ${X} KEY=val",
            f"      password: {REDACTED}",
            1,
        ),
    ],
)
def test_redacts_unclosed_quote_eq_assignment(line, expected, expected_count):
    """An unclosed quote on a secret KEY=value masks through end of line."""
    assert redact_content(f"{line}\n") == (f"{expected}\n", expected_count)
