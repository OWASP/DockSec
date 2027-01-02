"""Fixed table of secret-name detection cases for is_secret_env_key.

Scoring, Compose findings and chains share this matcher. Redaction stays on
the original substring regex (is_redactable_env_key) and is fail-closed.
"""

import unittest

from docksec.redact import is_redactable_env_key, is_secret_env_key
from docksec.score_calculator import SecurityScoreCalculator


# Real credentials: concatenated, plural, hyphenated, and names that must not
# be swallowed by a loose token-knob allowlist.
SECRET_KEYS = (
    "API_TOKEN",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "GITHUB_TOKEN",
    "SECRET_KEY",
    "DB_PASSWORD",
    "POSTGRES_PASSWORD",
    "API_KEY",
    "API_KEY1",
    "ACCESS_KEY1",
    "PRIVATE_KEY2",
    "API_KEY_1",
    "TOKEN1",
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
    "SLACK_TOKENS",
    "SOME_TOKENS",
    "GITHUB_TOKENS",
    "API_TOKENS",
    "TOKENIZER_KEY",
    "SECRET_TOKENS_PER_MINUTE",
    "SECRET_MAX_TOKENS",
    "OAUTH_CLIENT",
    "OAUTH",
    "BASICAUTH",
    "BASIC_AUTH",
    "BEARER_AUTH",
    "CUSTOM_AUTH",
    "AUTH",
    "access-key",
    "private-key",
    "DB_PASSWD",
    "SERVICE_APIKEY",
    "AWS_ACCESS_KEY_ID",
    "service-api-key",
    "PROMPT_TOKENS",
    "FOO_TOKENS_PER_BAR",
    "FOO_MAX_TOKENS",
    "APP_TOKENS_PER_MINUTE",
    "MODEL_MAX_TOKENS",
    "LLM_API_TOKEN",
    "LLM_MAX_TOKENS",
    "TOKEN",
    "MYSQL_ROOT_PASSWORD",
    "MYSQL_ALLOW_EMPTY_PASSWORD",
    "DB_PASS",
    "SMTP_PASS",
    "HTTP_PROXY_PASS",
    "db-pass",
    "DB_PASS2",
    "DB_PASS_1",
    "PASS",
    "SSH_KEY_PASSPHRASE",
    "GPG_PASSCODE",
)

# Quantity knobs, TTL settings, official image config, and path-to-secret names.
NONSECRET_KEYS = (
    "MAX_TOKENS",
    "MIN_TOKENS",
    "NUM_TOKENS",
    "N_TOKENS",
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
    "AUTHOR",
    "AUTHORS",
    "TOKENIZER_CACHE",
    "POSTGRES_HOST_AUTH_METHOD",
    "TOKEN_TTL",
    "ACCESS_TOKEN_EXPIRE_MINUTES",
    "POSTGRES_PASSWORD_FILE",
    "DB_PASSWORD_FILE",
    "API_KEY_PATH",
    "DB_PASSWD_FILE",
    "APP_NAME",
    "PORT",
    "MYSQL_RANDOM_ROOT_PASSWORD",
    "MARIADB_RANDOM_ROOT_PASSWORD",
    "MYSQL_ONETIME_PASSWORD",
    "DB_PASS_FILE",
    "COMPASS",
    "BYPASS",
    "AUTO_BYPASS",
    "PASS_THROUGH",
    "PASS_MAX_DAYS",
    "PASSENGER_APP_ENV",
    "PROXY_PASS",
    "FASTCGI_PASS",
)


class TestSecretMatcherTable(unittest.TestCase):
    def test_secret_keys_are_flagged(self):
        for key in SECRET_KEYS:
            with self.subTest(key=key):
                self.assertTrue(is_secret_env_key(key), key)

    def test_nonsecret_keys_are_not_flagged(self):
        for key in NONSECRET_KEYS:
            with self.subTest(key=key):
                self.assertFalse(is_secret_env_key(key), key)

    def test_redaction_stays_fail_closed_on_token_and_auth_names(self):
        """Values of token/auth-looking keys are still masked for the LLM."""
        for key in (
            "MAX_TOKENS",
            "TOKENIZERS_PARALLELISM",
            "SLACK_TOKENS",
            "TOKENIZER_KEY",
            "TOKENIZER_CACHE",
            "PROMPT_TOKENS",
            "FOO_TOKENS_PER_BAR",
            "APP_TOKENS_PER_MINUTE",
            "MODEL_MAX_TOKENS",
            "LLM_API_TOKEN",
            "AUTHOR",
            "AUTHORIZATION",
            "POSTGRES_HOST_AUTH_METHOD",
            "TOKEN_TTL",
            "ACCESS_TOKEN_EXPIRE_MINUTES",
            "POSTGRES_PASSWORD_FILE",
            "DB_PASSWORD",
        ):
            with self.subTest(key=key):
                self.assertTrue(is_redactable_env_key(key), key)


class TestExposedCredentialsEnvParsing(unittest.TestCase):
    def test_multi_key_and_continued_env_lines_are_detected(self):
        calc = SecurityScoreCalculator(skip_llm=True)
        detected = (
            "ENV A=1 DB_PASSWORD=z\n",
            "ENV A=1 \\\n    DB_PASSWORD=z\n",
            "ENV A=1 DB_PASSWORD=hunter2 B=2\n",
            'ENV A="x y" DB_PASSWORD=z\n',
            "ENV DB_PASSWORD_FILE=/run/secrets/x DB_PASSWORD=z\n",
        )
        for block in detected:
            with self.subTest(block=block):
                self.assertTrue(
                    calc._has_exposed_credentials(f"FROM alpine\n{block}"),
                    block,
                )

    def test_short_password_names_are_detected(self):
        calc = SecurityScoreCalculator(skip_llm=True)
        self.assertTrue(
            calc._has_exposed_credentials("FROM alpine\nENV DB_PASS=hunter2\n")
        )
        self.assertFalse(
            calc._has_exposed_credentials(
                "FROM alpine\nENV PROXY_PASS=http://app:8000\n"
            )
        )

    def test_file_indirection_alone_is_not_detected(self):
        calc = SecurityScoreCalculator(skip_llm=True)
        self.assertFalse(
            calc._has_exposed_credentials(
                "FROM alpine\nENV DB_PASSWORD_FILE=/run/secrets/x\n"
            )
        )
        self.assertFalse(
            calc._has_exposed_credentials(
                "FROM alpine\nENV POSTGRES_PASSWORD_FILE=/run/secrets/db\n"
            )
        )

    def test_quoted_keys_and_spaced_equals_are_detected(self):
        calc = SecurityScoreCalculator(skip_llm=True)
        detected = (
            'ENV "DB_PASSWORD"=z\n',
            "ENV 'DB_PASSWORD'=z\n",
            "ENV DB_PASSWORD =z\n",
            "ENV DB_PASSWORD= z\n",
            "ENV DB_PASSWORD = z\n",
            'ENV "DB_PASSWORD" z\n',
            "ENV A=1 DB_PASSWORD =z\n",
            'ENV A=1 "DB_PASSWORD"=z\n',
        )
        for block in detected:
            with self.subTest(block=block):
                self.assertTrue(
                    calc._has_exposed_credentials(f"FROM alpine\n{block}"),
                    block,
                )

    def test_quoted_and_spaced_max_tokens_is_not_detected(self):
        calc = SecurityScoreCalculator(skip_llm=True)
        skipped = (
            'ENV "MAX_TOKENS"=4096\n',
            "ENV MAX_TOKENS =4096\n",
            "ENV MAX_TOKENS= 4096\n",
            "ENV MAX_TOKENS = 4096\n",
            'ENV "MAX_TOKENS" 4096\n',
        )
        for block in skipped:
            with self.subTest(block=block):
                self.assertFalse(
                    calc._has_exposed_credentials(f"FROM alpine\n{block}"),
                    block,
                )


if __name__ == "__main__":
    unittest.main()
