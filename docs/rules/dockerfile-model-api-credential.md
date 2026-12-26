# dockerfile-model-api-credential: AI model API credential baked into image

**Severity:** HIGH &nbsp;·&nbsp; **Rule ID:** `dockerfile-model-api-credential`

## What it catches

An `ENV` or `ARG` instruction that sets `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` to a literal value.

Empty declarations (`ARG HF_TOKEN`), empty strings (`ENV HF_TOKEN=""`), and variable references (`ENV HF_TOKEN=$HF_TOKEN`) are not flagged.

When Trivy already reports a secret finding (such as `DS031`) on the same line, DockSec keeps Trivy's finding and drops this rule to avoid duplicate alerts.

## Example

```dockerfile
ARG HF_TOKEN=hf_exampletokenvalue123456
ENV OPENAI_API_KEY=sk-examplekeyvalue123456
```

## Why it matters

Values assigned via `ENV` remain in the final image environment and are visible through `docker inspect` and at runtime to every process in the container. Values assigned via `ARG` remain in image build history and metadata layers. Anyone who can pull the image or read the Dockerfile in source control can recover the credential.

## How to fix it

For build-time downloads from private model registries, use a BuildKit secret mount so the token never enters a layer:

```dockerfile
# syntax=docker/dockerfile:1.7
RUN --mount=type=secret,id=hf_token \
    HF_TOKEN="$(cat /run/secrets/hf_token)" \
    huggingface-cli download org/private-repo \
      --revision 0123456789abcdef0123456789abcdef01234567 \
      --local-dir /app/models
```

For runtime inference APIs (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), inject the credential at runtime through your orchestrator's secret store or environment configuration instead of baking it into the image.

## When you might keep it

Do not keep real model API credentials in a Dockerfile. If a local test requires a dummy value, pass it at runtime or use a non-literal variable reference.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-model-api-credential
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-model-api-credential
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
