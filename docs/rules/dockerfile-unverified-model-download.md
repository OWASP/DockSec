# dockerfile-unverified-model-download: Unverified AI model download at build time

**Severity:** MEDIUM &nbsp;·&nbsp; **Rule ID:** `dockerfile-unverified-model-download`

## What it catches

A `RUN` instruction that downloads model files from `huggingface.co`, `*.hf.co`, or a model URL using `curl`, `wget`, or `huggingface-cli`, without either a pinned commit revision or checksum verification in the same `RUN` layer.

## Example

```dockerfile
RUN curl -fsSL -o /app/models/model.safetensors \
    https://huggingface.co/org/repo/resolve/main/model.safetensors

RUN huggingface-cli download org/repo --local-dir /app/models
```

## Why it matters

Branch names such as `main` and unpinned repository downloads are mutable. If the upstream repository is updated, compromised, or replaced after you review it, subsequent builds silently pull different model weights into your image. Without a pinned commit SHA or checksum check, builds are neither reproducible nor tamper-evident.

## How to fix it

Pin downloads to an immutable commit hash and verify the SHA-256 checksum in the same `RUN` instruction:

```dockerfile
RUN curl -fsSL -o /app/models/model.safetensors \
      https://huggingface.co/org/repo/resolve/0123456789abcdef0123456789abcdef01234567/model.safetensors \
    && echo "EXPECTED_SHA256  /app/models/model.safetensors" | sha256sum -c -
```

Or with `huggingface-cli`:

```dockerfile
RUN huggingface-cli download org/repo \
      --revision 0123456789abcdef0123456789abcdef01234567 \
      --local-dir /app/models
```

## When you might keep it

Quick local experiments or throwaway development images that are never deployed to shared or production environments.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-unverified-model-download
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-unverified-model-download
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
