---
title: "compose-plaintext-secret-env: Plaintext secret in environment"
---

# compose-plaintext-secret-env: Plaintext secret in environment

**Severity:** HIGH &nbsp;·&nbsp; **Rule ID:** `compose-plaintext-secret-env`

## What it catches

An `environment` entry whose key names a credential carries a literal value, or an
`environment` value embeds a literal password in a connection URL (such as
`DATABASE_URL: postgres://user:hunter2@db/app` or `REDIS_URL: redis://:hunter2@cache:6379`).

The same is checked for `build.args`. Build arguments can be read from the image with
`docker history`.

Credential names match as whole segments after splitting on `_` and `-`, including
concatenated and plural forms (`GITHUBTOKEN`, `DBPASSWORD`, `CREDENTIALS`, `access-key`).
`PASS`, `PASSPHRASE` and `PASSCODE` count as the last word of a name (`DB_PASS`,
`SSH_KEY_PASSPHRASE`), except in nginx directives such as `PROXY_PASS`.
Quantity knobs on an explicit allowlist are not flagged: `MAX_TOKENS`,
`TOKENIZERS_PARALLELISM`, `TOKEN_BUDGET`, `MAX_NEW_TOKENS`, and similar names, plus
documented vendor-prefixed knobs such as `OPENAI_MAX_TOKENS`. Generic prefixes such
as `APP_`, `MODEL_` and `LLM_` do not exempt a name: `APP_TOKENS_PER_MINUTE`,
`MODEL_MAX_TOKENS` and `LLM_API_TOKEN` still match, as do `SLACK_TOKENS`,
`GITHUB_TOKENS`, `TOKENIZER_KEY`, and `PROMPT_TOKENS`. Names that hold a path to a
secret (`POSTGRES_PASSWORD_FILE`, `API_KEY_PATH`) are not reported. Values of
allowlisted knobs are still redacted before they reach a model.

## Example

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: hunter2   # <- committed to version control
```

## Why it matters

A value here is committed to the repository, so it is in every clone, every fork, and the
full git history - rotating it later does not remove it from the past. It is also visible to anyone
who can run `docker inspect`, and it appears in the process environment where any process in the
container can read it.

Combined with an exposed port, this becomes an [exploit chain](../exploit-chains.md): the service
is reachable and the password to it is public.

## How to fix it

Use a Docker secret and the `_FILE` convention most official images support:

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password
secrets:
  db_password:
    file: ./db_password.txt   # gitignored, or an external secret
```

For a build argument, use a
[build secret](https://docs.docker.com/build/building/secrets/) instead: a `secrets` entry under
`build`, read with `RUN --mount=type=secret`.

Interpolation (`POSTGRES_PASSWORD: ${DB_PASSWORD}` or `$DB_PASSWORD`) also satisfies this rule, since the value then
comes from the environment rather than the file. A default written in the file
(`POSTGRES_PASSWORD: ${DB_PASSWORD:-hunter2}`) does not: the default is committed, so it is
reported.

`MYSQL_RANDOM_ROOT_PASSWORD`, `MARIADB_RANDOM_ROOT_PASSWORD` and `MYSQL_ONETIME_PASSWORD` are not
reported. They are switches of the official images, and their value (`yes` or `1`) is not a password.

## When you might keep it

A throwaway value in a local development stack that is never deployed and never reachable
from outside the machine. Even then, prefer interpolation - it costs nothing and removes the risk of
the file being copied into a real deployment.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - compose-plaintext-secret-env
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: compose-plaintext-secret-env
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/compose_scanner.py`](https://github.com/OWASP/DockSec/blob/main/docksec/compose_scanner.py)
- [All compose rules](index.md) · [Exploit chains](../exploit-chains.md)
