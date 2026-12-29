# dockerfile-pickle-model-file: Pickle-based model file copied into image

**Severity:** MEDIUM &nbsp;·&nbsp; **Rule ID:** `dockerfile-pickle-model-file`

## What it catches

A `COPY` or `ADD` instruction that copies a pickle-based model file (`*.pt`, `*.pth`, `*.pkl`, `*.pickle`, or `*.joblib`), or a `*.bin` file under a model directory (`model`, `models`, `weights`, `checkpoint`, `checkpoints`, `ckpt`), into the image.

Safe tensor formats such as `*.safetensors` are not flagged.

## Example

```dockerfile
COPY models/classifier.pkl /app/models/classifier.pkl
COPY weights/model.bin /app/weights/model.bin
```

## Why it matters

Python's `pickle` format (used by default by `joblib`, `scikit-learn`, and legacy PyTorch `.pt`/`.pth` checkpoints) can execute arbitrary Python code during deserialization. If an untrusted, tampered, or compromised model file is baked into the image and loaded at startup or inference time, an attacker gains code execution inside the container.

## How to fix it

Convert the model to `safetensors` where your framework supports it:

```dockerfile
COPY models/model.safetensors /app/models/model.safetensors
```

If you must ship a legacy pickle format, load weights with safer options where available (for example `torch.load(..., weights_only=True)` in PyTorch) and verify the file's provenance and SHA-256 checksum before copying it into the image.

## When you might keep it

You are serving a model format whose framework does not yet support `safetensors` or another non-executable format, and the artifact is produced in a controlled, reproducible training pipeline with integrity verification before the image build.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - dockerfile-pickle-model-file
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: dockerfile-pickle-model-file
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/findings.py`](../../docksec/findings.py)
- [All rules](README.md)
