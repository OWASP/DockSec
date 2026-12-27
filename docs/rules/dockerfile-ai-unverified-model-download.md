# dockerfile-ai-unverified-model-download: Unverified model download at build time

**Severity:** MEDIUM &nbsp;·&nbsp; **Rule ID:** `dockerfile-ai-unverified-model-download`

## What it catches

A `RUN` instruction that downloads model files from `huggingface.co`, `*.hf.co`, or a model artifact URL using `curl`, `wget`, or `huggingface-cli`/`hf download` without pinning an immutable commit revision or verifying a checksum.

## Example

```dockerfile
FROM python:3.12-slim
RUN huggingface-cli download org/my-model --local-dir /models/my-model
RUN curl -fsSL https://huggingface.co/org/my-model/resolve/main/model.safetensors -o /models/model.safetensors
```

## Why it matters

Downloading from a mutable branch such as `main` without a commit SHA or checksum means a compromised upstream repository, hijacked account, or man-in-the-middle change can silently swap model weights between builds. Builds also stop being reproducible.

## How to fix it

Pin Hugging Face downloads to an immutable 40-character commit SHA, or verify a SHA-256 checksum in the same `RUN` instruction:

```dockerfile
FROM python:3.12-slim
RUN huggingface-cli download org/my-model \
    --revision 0123456789abcdef0123456789abcdef01234567 \
    --local-dir /models/my-model
```

Or with `curl` and `sha256sum`:

```dockerfile
RUN curl -fsSL https://example.com/models/model.safetensors -o /models/model.safetensors \
    && echo "<expected-sha256>  /models/model.safetensors" | sha256sum -c -
```

## Verification scope

This rule performs static shell analysis on each `RUN` instruction. A download is treated as verified only when:

- A Hugging Face URL or `huggingface-cli`/`hf download` pins an immutable 40-character commit SHA (`--revision <sha>` or `/resolve/<sha>/`), or
- A checksum verification command (`sha256sum`, `sha512sum`, `sha1sum`, `md5sum`, `b2sum`, or `shasum` with `-c`/`--check`) runs after the download in the same `RUN` instruction and targets the downloaded file path or directory (or `--local-dir` for `huggingface-cli`/`hf download`).

Because DockSec inspects Dockerfiles statically without executing commands or reading external manifest files, a manifest check such as `sha256sum -c SHA256SUMS` is assumed to cover artifacts downloaded into the same directory. Complex shell control flow, custom verification scripts, or checksum checks run in a later `RUN` instruction are not tracked across layers.

## When you might keep it

A throwaway local experimentation image that is never promoted to CI or production. For any shared or deployed image, pin the commit SHA or verify the digest.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-ai-unverified-model-download
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-ai-unverified-model-download
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
