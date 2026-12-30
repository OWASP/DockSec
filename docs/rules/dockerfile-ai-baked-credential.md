# dockerfile-ai-baked-credential: AI model credential baked into image

**Severity:** HIGH &nbsp;·&nbsp; **Rule ID:** `dockerfile-ai-baked-credential`

## What it catches

An `ENV` or `ARG` instruction that sets `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` to a literal value.

When Trivy (`DS031`) already reports a secret finding on the same line, DockSec suppresses this rule for that line so the finding is not duplicated.

## Example

```dockerfile
FROM python:3.12-slim
ENV OPENAI_API_KEY=sk-live-example-token   # <- persisted in image layers and history
ARG HF_TOKEN=hf_example_token              # <- visible in image build history
```

## Why it matters

Values assigned in `ENV` or as `ARG` defaults are recorded in image metadata and build history (`docker history` / `docker inspect`). Anyone who can pull or inspect the image can extract the API key or Hugging Face token and incur unauthorized billing or access private model repositories.

## How to fix it

Pass build-time tokens with BuildKit secret mounts (`RUN --mount=type=secret`), and inject runtime API keys through the orchestrator or secret manager rather than `ENV`/`ARG` defaults:

```dockerfile
FROM python:3.12-slim
RUN --mount=type=secret,id=hf_token \
    HF_TOKEN="$(cat /run/secrets/hf_token)" \
    huggingface-cli download org/private-model \
        --revision 0123456789abcdef0123456789abcdef01234567 \
        --local-dir /models/private-model
```

Declaring `ARG HF_TOKEN` without a default value, or passing an empty placeholder, does not trigger this rule.

## When you might keep it

Only in an offline test fixture with a clearly fake token that is never built into a shared image. Even for local development, prefer passing credentials at runtime via `--env-file` or BuildKit secrets.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-ai-baked-credential
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-ai-baked-credential
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
