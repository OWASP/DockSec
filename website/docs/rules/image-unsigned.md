---
title: "image-unsigned: Image is not signed"
---

# image-unsigned: Image is not signed

**Severity:** MEDIUM &nbsp;·&nbsp; **Rule ID:** `image-unsigned`

Reported only when image verification is on: with `--verify-images`, or when `.docksec.yml` has a
[`trust_policy`](../configuration.md#verifying-base-images).

## What it catches

A `FROM` image, or the image passed with `-i`, that has neither a cosign signature nor SLSA build
provenance in its registry. An image that has only one of the two is not reported.

## Example

```dockerfile
FROM python:3.12-slim   # <- no cosign signature, no signed provenance
```

## Why it matters

The base image is usually the largest dependency of an image, and a tag can be moved to
different content at any time. Without a signature there is no way to tell whether the content came
from the publisher or from someone who got access to the registry account.

## How to fix it

Use an image whose publisher signs it, for example a distroless or Chainguard image, and add the
expected signer to your trust policy. If you need this image, pin it by digest so that it cannot be
replaced without a change in your repository:

```dockerfile
FROM python:3.12-slim@sha256:<digest>
```

Pinning limits the risk but does not sign the image, so the finding stays.

## When you might keep it

Many widely used images, including the Docker Official Images, have no cosign signature. If you
depend on them, disable this rule and keep `image-unexpected-signer`, which only concerns images that
are signed.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - image-unsigned
```

Or with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: image-unsigned
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/provenance.py`](https://github.com/OWASP/DockSec/blob/main/docksec/provenance.py)
- [Verifying images with cosign](https://docs.sigstore.dev/cosign/verifying/verify/)
- [All rules](index.md)
