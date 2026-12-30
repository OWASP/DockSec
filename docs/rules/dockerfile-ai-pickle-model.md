# dockerfile-ai-pickle-model: Pickle-based model file copied into image

**Severity:** MEDIUM &nbsp;·&nbsp; **Rule ID:** `dockerfile-ai-pickle-model`

## What it catches

A `COPY` or `ADD` instruction that puts a pickle-based model artifact (`*.pt`, `*.pth`, `*.pkl`, `*.pickle`, `*.joblib`, or `*.bin` under a model directory) into the image.

## Example

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY models/classifier.pt /app/models/classifier.pt   # <- pickle-backed PyTorch archive
```

## Why it matters

PyTorch `.pt`/`.pth`/`.bin` checkpoints, Python `.pkl`/`.pickle` files, and `joblib` dumps rely on Python's `pickle` deserialization protocol. Calling `torch.load` or `pickle.load` on an untrusted or tampered artifact can execute arbitrary Python code inside the inference container at startup.

## How to fix it

Convert weights to `safetensors` (or another data-only format such as `gguf` or `onnx`) where the framework supports it:

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY models/model.safetensors /app/models/model.safetensors
```

If you must load PyTorch checkpoints directly, use `torch.load(..., weights_only=True)` in application code and migrate artifacts to `safetensors` when possible.

## When you might keep it

A legacy model whose framework or custom architecture cannot yet be exported to `safetensors`, where the checkpoint is built and signed internally inside a controlled pipeline and verified by digest before loading.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-ai-pickle-model
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-ai-pickle-model
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
