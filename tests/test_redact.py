import pytest

from ruamel.yaml import YAML

from docksec.redact import REDACTED, has_url_password, redact_content, redact_compose_content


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
