import pytest

from docksec.redact import (
    REDACTED,
    has_url_password,
    is_redactable_env_key,
    is_secret_env_key,
    redact_compose_volume_content,
    redact_compose_volume_entry,
    redact_content,
)


def test_redacts_dockerfile_env_equals():
    content = "FROM python:3.12\nENV DB_PASSWORD=hunter2\nENV APP_NAME=myapp\n"
    redacted, count = redact_content(content)
    assert count == 1
    assert "hunter2" not in redacted
    assert f"DB_PASSWORD={REDACTED}" in redacted
    assert "APP_NAME=myapp" in redacted


@pytest.mark.parametrize(
    "content",
    [
        "ENV DB_PASS=hunter2\n",
        "ENV PASS hunter2\n",
        "ARG SSH_KEY_PASSPHRASE=hunter2\n",
        "    environment:\n      SMTP_PASS: hunter2\n",
        "    environment:\n      - MYSQL_PASS=hunter2\n",
        "    environment:\n      db.passcode: hunter2\n",
    ],
)
def test_redacts_keys_named_pass(content):
    redacted, count = redact_content(content)
    assert count == 1
    assert "hunter2" not in redacted


def test_keeps_keys_that_only_contain_pass():
    content = "ENV BYPASS=1 COMPASS=2 PASSENGER_APP_ENV=production PASSIVE_PORTS=30000\n"
    assert redact_content(content) == (content, 0)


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
    "line, expected, expected_count",
    [
        # YAML mapping values containing inner key=val must redact the whole value.
        ('      api_key: "REAL_SECRET_VALUE token=v2"', f"      api_key: {REDACTED}", 1),
        ('      password: "s3cr3t;pwd=dummy"', f"      password: {REDACTED}", 1),
        (
            '      token: "https://example.com/?auth=1&sig=REAL_SECRET"',
            f"      token: {REDACTED}",
            1,
        ),
        ("      password: ${X} TOKEN=literal", f"      password: {REDACTED}", 1),
        ("      password: ${X} KEY=val", f"      password: {REDACTED}", 1),
        ("      password: 'it''s secret token=v2'", f"      password: {REDACTED}", 1),
        # Escaped quotes and trailing backslashes inside quoted KEY=value pairs.
        (r'ENV API_KEY="foo \"REAL_SECRET_TAIL\""', f"ENV API_KEY={REDACTED}", 1),
        (
            r'ENV API_KEY="a \\" OTHER_SECRET=hunter2',
            f"ENV API_KEY={REDACTED} OTHER_SECRET={REDACTED}",
            2,
        ),
        # Secrets inside trailing YAML comments on redacted list/mapping lines.
        (
            "      - DB_PASSWORD=first # backup_password=second",
            f"      - DB_PASSWORD={REDACTED} # backup_password={REDACTED}",
            2,
        ),
        (
            '      - "DB_PASSWORD=first" # backup_password=second',
            f'      - "DB_PASSWORD={REDACTED}" # backup_password={REDACTED}',
            2,
        ),
        (
            '      api_key: "secret token=v2" # backup_token=other',
            f"      api_key: {REDACTED} # backup_token={REDACTED}",
            2,
        ),
        (
            r'      password: "foo" # backup_password="bar \"baz\""',
            f"      password: {REDACTED} # backup_password={REDACTED}",
            2,
        ),
        # Placeholder values followed by a secret in a trailing comment.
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
        (
            "      - API_TOKEN=${X} other_password=hunter2",
            f"      - API_TOKEN={REDACTED}",
            1,
        ),
        (
            '      - "API_TOKEN=${X}" # other_password=hunter2',
            f'      - "API_TOKEN=${{X}}" # other_password={REDACTED}',
            1,
        ),
        (
            '      - "API_TOKEN=${X}" other_password=hunter2',
            f'      - "API_TOKEN=${{X}}" other_password={REDACTED}',
            1,
        ),
        (
            "      - DB_HOST=x # backup_password=hunter2",
            f"      - DB_HOST=x # backup_password={REDACTED}",
            1,
        ),
        # Quoted value followed by a plain comment stays count=1.
        (
            '      api_key: "secret token=v2" # dev only',
            f"      api_key: {REDACTED} # dev only",
            1,
        ),
    ],
)
def test_redacts_yaml_key_val_escaped_quotes_and_comment_secrets(
    line, expected, expected_count
):
    assert redact_content(f"{line}\n") == (f"{expected}\n", expected_count)


@pytest.mark.parametrize(
    "block, expected",
    [
        (
            "command:\n  - redis-server\n  - --requirepass\n  - hunter2\n",
            f"command:\n  - redis-server\n  - --requirepass\n  - {REDACTED}\n",
        ),
        (
            'command:\n  - app\n  - "--password"\n  - "hunter 2" # dev\n',
            f'command:\n  - app\n  - "--password"\n  - {REDACTED} # dev\n',
        ),
        (
            "command:\n  - app\n  - '--api-key'\n  - 'secret-value'\n",
            f"command:\n  - app\n  - '--api-key'\n  - {REDACTED}\n",
        ),
        (
            "command:\n  - app\n  - --token # auth flag\n  - s3cr3t\n",
            f"command:\n  - app\n  - --token # auth flag\n  - {REDACTED}\n",
        ),
        (
            'command:\n  - app\n  - --password\n  - "hunter 2\n',
            f"command:\n  - app\n  - --password\n  - {REDACTED}\n",
        ),
        (
            "command:\n  - app\n  - --password\n  - 'a' b\n",
            f"command:\n  - app\n  - --password\n  - {REDACTED}\n",
        ),
        (
            "command:\n  - app\n  - --requirepass\n  - -hunter2\n",
            f"command:\n  - app\n  - --requirepass\n  - {REDACTED}\n",
        ),
        (
            'command:\n  - app\n  - --requirepass\n  - "-hunter2"\n',
            f"command:\n  - app\n  - --requirepass\n  - {REDACTED}\n",
        ),
        (
            "command:\n  - redis-server\n  - --requirepass hunter2\n",
            f"command:\n  - redis-server\n  - --requirepass {REDACTED}\n",
        ),
    ],
)
def test_redacts_yaml_command_list_split_option_and_value(block, expected):
    assert redact_content(block) == (expected, 1)


@pytest.mark.parametrize(
    "block",
    [
        "command:\n  - redis-server\n  - --requirepass\n  - ${DB_PASSWORD}\n",
        'command:\n  - redis-server\n  - --requirepass\n  - "${DB_PASSWORD}"\n',
        "command:\n  - redis-server\n  - --requirepass\n  - $DB_PASSWORD\n",
        "command:\n  - app\n  - --token-file\n  - /run/secrets/token\n",
        "command:\n  - mongod\n  - --auth\n  - --bind_ip_all\n",
        'command:\n  - mongod\n  - --auth\n  - "--bind_ip_all"\n',
        "command:\n  - app\n  - --password\n- unrelated_item\n",
    ],
)
def test_leaves_yaml_command_list_non_secret_next_item_alone(block):
    assert redact_content(block) == (block, 0)


def test_redacts_allowlisted_knob_on_compose_and_yaml_paths():
    """MAX_TOKENS is not a finding, but every assignment path still masks it."""
    assert is_redactable_env_key("MAX_TOKENS")
    assert not is_secret_env_key("MAX_TOKENS")
    cases = (
        ("ENV MAX_TOKENS=4096\n", f"ENV MAX_TOKENS={REDACTED}\n"),
        ("ENV MAX_TOKENS 4096\n", f"ENV MAX_TOKENS {REDACTED}\n"),
        ("      - MAX_TOKENS=4096\n", f"      - MAX_TOKENS={REDACTED}\n"),
        ('      - "MAX_TOKENS=4096"\n', f'      - "MAX_TOKENS={REDACTED}"\n'),
        ("      MAX_TOKENS: 4096\n", f"      MAX_TOKENS: {REDACTED}\n"),
        ('      "MAX_TOKENS": "4096"\n', f'      "MAX_TOKENS": {REDACTED}\n'),
        ("      MAX_TOKENS: 4096 # cap\n", f"      MAX_TOKENS: {REDACTED} # cap\n"),
    )
    for content, expected in cases:
        redacted, count = redact_content(content)
        assert count == 1, content
        assert "4096" not in redacted, content
        assert redacted == expected, content


def test_redacts_token_quantity_knobs_fail_closed():
    """Redaction keeps the original substring regex; knobs are still masked."""
    content = (
        "ENV MAX_TOKENS=4096\n"
        "ENV TOKENIZERS_PARALLELISM=false\n"
        "      - TOKEN_LIMIT=8192\n"
        "ENV TOKEN_COUNT=tokcount\n"
        "ENV TOKENS_PER_MINUTE=tokrate\n"
        "ENV SOME_TOKENS=sometoks\n"
        "ENV SLACK_TOKENS=slack-secret-value\n"
        "ENV TOKENIZER_KEY=tokkey\n"
        "ENV TOKENIZER_CACHE=/tmp/tok-cache\n"
        "ENV GITHUB_TOKENS=ghtoks\n"
        "ENV OAUTH_CLIENT=oauth-secret\n"
    )
    redacted, count = redact_content(content)
    assert count == 11
    for secret in (
        "4096",
        "false",
        "8192",
        "tokcount",
        "tokrate",
        "sometoks",
        "slack-secret-value",
        "tokkey",
        "/tmp/tok-cache",
        "ghtoks",
        "oauth-secret",
    ):
        assert secret not in redacted
    assert f"MAX_TOKENS={REDACTED}" in redacted
    assert f"SLACK_TOKENS={REDACTED}" in redacted
    assert f"TOKENIZER_KEY={REDACTED}" in redacted
    assert f"GITHUB_TOKENS={REDACTED}" in redacted
    assert f"OAUTH_CLIENT={REDACTED}" in redacted


def test_redacts_real_token_secrets():
    content = (
        "ENV API_TOKEN=abc\n"
        "ENV AUTH_TOKEN=def\n"
        "ENV ACCESS_TOKEN=ghi\n"
        "ENV GITHUB_TOKEN=jkl\n"
        "ENV SECRET_KEY=mno\n"
        "ENV INPUT_TOKEN=pqr\n"
        "ENV OUTPUT_TOKEN=stu\n"
        "ENV CONTEXT_TOKEN=vwx\n"
        "ENV N_TOKEN=yz1\n"
        "ENV SESSION_TOKEN_SIZE=234\n"
        "ENV TOKENIZER_API_SECRET=s3cr3t\n"
        "ENV PROMPT_TOKENS=prompttok\n"
        "ENV FOO_TOKENS_PER_BAR=foosecret\n"
    )
    redacted, count = redact_content(content)
    assert count == 13
    for secret in (
        "abc", "def", "ghi", "jkl", "mno",
        "pqr", "stu", "vwx", "yz1", "234", "s3cr3t",
        "prompttok", "foosecret",
    ):
        assert secret not in redacted


def test_redacts_concatenated_and_plural_secret_names():
    """Whole-segment matching must not drop concatenated or plural names."""
    content = (
        "ENV DBPASSWORD=dbpw\n"
        "ENV MYSQL_ROOTPASSWORD=rootpw\n"
        "ENV GITHUBTOKEN=ght\n"
        "ENV APITOKEN=atk\n"
        "ENV CREDENTIALS=creds\n"
        "ENV PASSWORDS=pwds\n"
        "ENV SECRETS=secs\n"
        "ENV AUTHORIZATION=authz\n"
        "ENV ACCESS_KEYS=acks\n"
        "ENV JWT_SECRETKEY=jwtk\n"
    )
    redacted, count = redact_content(content)
    assert count == 10
    for secret in (
        "dbpw", "rootpw", "ght", "atk", "creds",
        "pwds", "secs", "authz", "acks", "jwtk",
    ):
        assert secret not in redacted


def test_redacts_file_indirection_values():
    """Redaction stays fail-closed: *_FILE / *_PATH values are still masked."""
    content = (
        "ENV POSTGRES_PASSWORD_FILE=/run/secrets/db_password\n"
        "ENV API_KEY_PATH=/run/secrets/api_key\n"
    )
    redacted, count = redact_content(content)
    assert count == 2
    assert "/run/secrets/db_password" not in redacted
    assert "/run/secrets/api_key" not in redacted
    assert not is_secret_env_key("POSTGRES_PASSWORD_FILE")
    assert not is_secret_env_key("API_KEY_PATH")
    assert is_redactable_env_key("POSTGRES_PASSWORD_FILE")
    assert is_redactable_env_key("API_KEY_PATH")


def test_detection_flags_concatenated_and_plural_names():
    for key in (
        "GITHUBTOKEN",
        "DBPASSWORD",
        "MYSQL_ROOTPASSWORD",
        "SECRETS",
        "PASSWORDS",
        "CREDENTIALS",
        "APITOKEN",
        "AUTHORIZATION",
        "ACCESS_KEYS",
        "JWT_SECRETKEY",
        "INPUT_TOKEN",
        "OUTPUT_TOKEN",
        "CONTEXT_TOKEN",
        "N_TOKEN",
        "SESSION_TOKEN_SIZE",
        "TOKENIZER_API_SECRET",
        "PROMPT_TOKENS",
        "FOO_TOKENS_PER_BAR",
        "FOO_MAX_TOKENS",
    ):
        assert is_secret_env_key(key), key


def test_detection_skips_quantity_token_knobs():
    for key in (
        "MAX_TOKENS",
        "MIN_TOKENS",
        "NUM_TOKENS",
        "TOKEN_LIMIT",
        "TOKEN_COUNT",
        "TOKEN_BUDGET",
        "TOKENIZERS_PARALLELISM",
        "MAX_OUTPUT_TOKENS",
        "MAX_INPUT_TOKENS",
        "MAX_COMPLETION_TOKENS",
        "MAX_NEW_TOKENS",
        "MAX_TOTAL_TOKENS",
        "MAX_BATCH_PREFILL_TOKENS",
        "MAX_BATCH_TOTAL_TOKENS",
        "CONTEXT_TOKENS",
        "TOKENS_PER_SECOND",
        "TOKENS_PER_MINUTE",
        "MAX_TOKENS_PER_REQUEST",
        "OPENAI_MAX_TOKENS",
    ):
        assert not is_secret_env_key(key), key
        assert is_redactable_env_key(key), key


def test_detection_flags_generic_prefixed_token_names():
    """app/model/llm prefixes must not hide a real credential (#430 review)."""
    for key in (
        "APP_TOKENS_PER_MINUTE",
        "MODEL_MAX_TOKENS",
        "LLM_API_TOKEN",
        "LLM_MAX_TOKENS",
        "APP_MAX_TOKENS",
        "MODEL_TOKENS_PER_MINUTE",
    ):
        assert is_secret_env_key(key), key
        assert is_redactable_env_key(key), key


def test_detection_flags_plural_token_and_tokenizer_credentials():
    """Plural-token and tokenizer names are real credentials, not knobs."""
    for key in (
        "SLACK_TOKENS",
        "SOME_TOKENS",
        "GITHUB_TOKENS",
        "API_TOKENS",
        "TOKENIZER_KEY",
        "SECRET_TOKENS_PER_MINUTE",
        "SECRET_MAX_TOKENS",
    ):
        assert is_secret_env_key(key), key
        assert is_redactable_env_key(key), key


def test_detection_flags_auth_substring_keys():
    """OAUTH / BASICAUTH / AUTHORIZATION stay secrets; AUTHOR does not."""
    for key in (
        "OAUTH_CLIENT",
        "OAUTH",
        "BASICAUTH",
        "BASIC_AUTH",
        "BEARER_AUTH",
        "CUSTOM_AUTH",
        "AUTHORIZATION",
        "OAUTH2_CLIENT",
        "AUTH",
        "access-key",
        "private-key",
        "API_KEY1",
        "ACCESS_KEY1",
        "PRIVATE_KEY2",
        "API_KEY_1",
        "TOKEN1",
    ):
        assert is_secret_env_key(key), key
        assert is_redactable_env_key(key), key


def test_detection_skips_nonsecret_auth_and_ttl_names():
    for key in (
        "AUTHOR",
        "AUTHORS",
        "TOKENIZER_CACHE",
        "POSTGRES_HOST_AUTH_METHOD",
        "TOKEN_TTL",
        "ACCESS_TOKEN_EXPIRE_MINUTES",
    ):
        assert not is_secret_env_key(key), key
        assert is_redactable_env_key(key), key


def test_detection_skips_official_image_password_switches():
    """MYSQL_RANDOM_ROOT_PASSWORD and siblings are switches, not passwords."""
    for key in (
        "MYSQL_RANDOM_ROOT_PASSWORD",
        "MARIADB_RANDOM_ROOT_PASSWORD",
        "MYSQL_ONETIME_PASSWORD",
    ):
        assert not is_secret_env_key(key), key
        assert is_redactable_env_key(key), key
    assert is_secret_env_key("MYSQL_ROOT_PASSWORD")
    assert is_secret_env_key("MYSQL_ALLOW_EMPTY_PASSWORD")


def test_underscore_only_name_is_not_a_secret():
    assert not is_secret_env_key("___")
    assert not is_redactable_env_key("___")


def test_redacts_sensitive_compose_volume_path():
    content = (
        "services:\n"
        "  web:\n"
        "    volumes:\n"
        "      - /home/alice/prod-keys:/run/keys:ro\n"
    )

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert "/home/alice/prod-keys" not in redacted
    assert "/run/keys:ro" in redacted


def test_preserves_ordinary_compose_volume_sources():
    content = (
        "services:\n"
        "  web:\n"
        "    volumes:\n"
        "      - ./data:/app/data\n"
        "      - postgres_data:/var/lib/postgresql/data\n"
    )

    redacted, count = redact_compose_volume_content(content)

    assert count == 0
    assert redacted == content


def test_redacts_windows_compose_volume_path():
    content = (
        "services:\n"
        "  web:\n"
        "    volumes:\n"
        "      - 'C:\\\\data:/app:ro'\n"
    )

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert f"{REDACTED}:/app:ro" in redacted


def test_redacts_non_string_volume_source_and_preserves_metadata():
    entry = {
        "type": "bind",
        "source": 123,
        "target": "/data",
        "read_only": True,
    }

    sanitized = redact_compose_volume_entry(entry)

    assert sanitized["source"] == REDACTED
    assert sanitized["target"] == "/data"
    assert sanitized["type"] == "bind"
    assert sanitized["read_only"] is True


def test_preserves_named_volume_in_topology_entry():
    entry = {
        "type": "volume",
        "source": "postgres_data",
        "target": "/var/lib/postgresql/data",
        "read_only": False,
    }

    sanitized = redact_compose_volume_entry(entry)

    assert sanitized == entry


def test_redacts_long_syntax_source_without_losing_metadata():
    content = (
        "services:\n"
        "  web:\n"
        "    volumes:\n"
        "      - type: bind\n"
        "        source: /home/alice/prod-keys\n"
        "        target: /keys\n"
        "        read_only: true\n"
    )

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert "/home/alice/prod-keys" not in redacted
    assert "target: /keys" in redacted
    assert "read_only: true" in redacted


@pytest.mark.parametrize(
    "source",
    [
        "/home/alice/.ssh",
        "/home/alice/.aws",
        "/home/alice/.kube",
        "/home/alice/.gnupg",
        "/home/alice/.ssh/id_rsa",
        "/home/alice/.ssh/id_ed25519",
        "/home/alice/secretkeys",
        "/home/alice/tls",
        "/home/alice/prod",
        "/srv/vault",
        "/var/lib/postgresql/data",
        r"C:\\Users\\alice\\.ssh\\id_rsa",
        "C:/Users/alice/.aws",
        "C:/data",
    ],
)
def test_redacts_sensitive_compose_volume_paths(source):
    from docksec.redact import redact_volume_source

    redacted, count = redact_volume_source(source)

    assert redacted == REDACTED
    assert count == 1


@pytest.mark.parametrize(
    "source",
    [
        "./data",
        "../data",
        "postgres_data",
    ],
)
def test_preserves_ordinary_compose_volume_paths(source):
    from docksec.redact import redact_volume_source

    assert redact_volume_source(source) == (source, 0)


@pytest.mark.parametrize(
    "entry",
    [
        r"C:\Users\alice\.ssh\id_rsa:/run/keys:ro",
        "C:/Users/alice/.aws:/root/.aws:ro",
        r"D:\secrets\production:/run/secrets:rw",
    ],
)
def test_redacts_sensitive_windows_compose_volume_entries(entry):
    from docksec.redact import redact_compose_volume_entry

    result = redact_compose_volume_entry(entry)

    assert result.startswith(f"{REDACTED}:/")
    assert result.endswith(":ro") or result.endswith(":rw")


@pytest.mark.parametrize(
    "entry",
    [
        r"C:\data:/app:ro",
        "C:/data:/app:ro",
    ],
)
def test_redacts_absolute_windows_compose_volume_entries(entry):
    from docksec.redact import redact_compose_volume_entry

    assert redact_compose_volume_entry(entry) == f"{REDACTED}:/app:ro"


def test_redacts_flow_style_service_volumes():
    content = """services:
  app:
    volumes: ["/home/alice/.ssh/id_rsa:/run/keys:ro", "./data:/app/data"]
"""

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert REDACTED in redacted
    assert "/home/alice/.ssh/id_rsa" not in redacted
    assert "./data:/app/data" in redacted


def test_does_not_redact_top_level_named_volume_metadata():
    content = """services:
  app:
    volumes:
      - ./data:/app/data
volumes:
  app-data:
    labels:
      source: /home/alice/.ssh/metadata
"""

    redacted, count = redact_compose_volume_content(content)

    assert count == 0
    assert redacted == content
    assert "/home/alice/.ssh/metadata" in redacted


def test_compose_volume_redaction_preserves_comments_and_formatting():
    content = """# compose header
services:
  app:
    volumes:
      # private key mount
      - "/home/alice/.ssh/id_rsa:/run/keys:ro" # keep this comment
      - ./data:/app/data
"""

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert "/home/alice/.ssh/id_rsa" not in redacted
    assert f'"{REDACTED}:/run/keys:ro"' in redacted
    assert "# compose header" in redacted
    assert "# private key mount" in redacted
    assert "# keep this comment" in redacted
    assert "./data:/app/data" in redacted


def test_compose_volume_redaction_fails_closed_on_invalid_yaml():
    content = """services:
  app:
    volumes:
      - "/home/alice/.ssh/id_rsa:/run/keys:ro
"""

    from docksec.redact import ComposeVolumeRedactionError

    with pytest.raises(ComposeVolumeRedactionError):
        redact_compose_volume_content(content)


def test_compose_volume_redaction_rejects_multiple_documents():
    from docksec.redact import ComposeVolumeRedactionError

    content = """services:
  app:
    volumes:
      - /srv/vault:/data
---
services:
  db:
    image: postgres
"""

    with pytest.raises(ComposeVolumeRedactionError):
        redact_compose_volume_content(content)


@pytest.mark.parametrize(
    "source",
    [
        "${HOME}/.ssh",
        "${HOME}/.aws/credentials",
        "${X:-/home/alice/.ssh}",
        "${X-/srv/vault}",
        "${X:-relative/secrets}",
    ],
)
def test_redacts_interpolated_compose_volume_sources(source):
    from docksec.redact import redact_volume_source

    assert redact_volume_source(source) == (REDACTED, 1)


def test_redacts_anchored_compose_volume_mapping():
    content = """services:
  app:
    volumes:
      - &private_mount
        type: bind
        source: /srv/vault
        target: /data
      - *private_mount
"""

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert "/srv/vault" not in redacted
    assert f'source: "{REDACTED}"' in redacted
    assert "target: /data" in redacted


def test_redacts_compose_volume_in_merged_service_mapping():
    content = """x-service: &service
  volumes:
    - /srv/vault:/data
services:
  app:
    <<: *service
"""

    redacted, count = redact_compose_volume_content(content)

    assert count == 1
    assert "/srv/vault" not in redacted
    assert f"{REDACTED}:/data" in redacted
