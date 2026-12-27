---
title: "image-unexpected-signer: Image is signed by an unexpected identity"
---

# image-unexpected-signer: Image is signed by an unexpected identity

**Severity:** HIGH &nbsp;·&nbsp; **Rule ID:** `image-unexpected-signer`

Reported only when image verification is on: with `--verify-images`, or when `.docksec.yml` has a
[`trust_policy`](../configuration.md#verifying-base-images).

## What it catches

A `FROM` image, or the image passed with `-i`, that is signed, but not by an identity your trust
policy lists for it. That includes a signature made with a key pair, which names no identity.

## Example

```yaml
# .docksec.yml
trust_policy:
  - image: ghcr.io/acme/*
    issuer: https://token.actions.githubusercontent.com
    subject: https://github.com/acme/images/.github/workflows/release.yml@refs/heads/main
```

An image under `ghcr.io/acme/` that was signed by any other workflow, or by a person, is reported.

## Why it matters

A valid signature only says that somebody signed the image. Anyone can sign with their own
identity, so the question that matters is whether it was the publisher you expect. A signer that
changes without notice is what a compromised registry account looks like.

## How to fix it

Do not build on the image until you know why the signer differs. If the publisher changed the
workflow or the account that signs, confirm it in their documentation and update the entry. While a
signer is being replaced, list both identities: one match is enough.

## When you might keep it

Not without an explanation. If the identity turns out to be legitimate, change the trust policy
instead of suppressing the rule.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - image-unexpected-signer
```

Or with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: image-unexpected-signer
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/provenance.py`](https://github.com/OWASP/DockSec/blob/main/docksec/provenance.py)
- [Verifying images with cosign](https://docs.sigstore.dev/cosign/verifying/verify/)
- [All rules](index.md)
