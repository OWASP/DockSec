# DOCKSEC-EOL-BASE: End-of-life base image

**Severity:** HIGH past end of life, MEDIUM within 90 days of it &nbsp;·&nbsp; **Rule ID:** `DOCKSEC-EOL-BASE`

## What it catches

A Dockerfile `FROM` whose base image runs a release that is past its end of life, or reaches it
within 90 days. Support dates come from [endoflife.date](https://endoflife.date).

A tag can name two releases, and each is checked: `python:3.11-slim-bookworm` runs Python 3.11 on
Debian 12, and `node:18-alpine3.20` runs Node.js 18 on Alpine 3.20.

A build stage that does not ship in the final image is reported one level lower: MEDIUM past end
of life, LOW within 90 days.

The operating system in a scanned image is checked too, for `-i` and for the images of a Compose
file. Trivy reads the release from the image, so this also covers images whose tag does not name it,
and private ones. It is HIGH past end of life. An image is not reported again when the Dockerfile
finding already names the same distribution for the final stage.

## Example

```dockerfile
FROM python:3.8-slim   # <- Python 3.8 reached end of life on 2024-10-07
```

## Why it matters

An end-of-life release gets no more security fixes. New vulnerabilities in it are published but
never patched, so its CVE count only grows, and upgrading individual packages cannot resolve
them. Image scanners report those CVEs one at a time without naming the cause. This rule names
it: the fix is a newer base.

## How to fix it

Move to a supported release. The remediation names the nearest one, which is the smallest upgrade
that helps:

```dockerfile
FROM python:3.11-slim
```

Test the application on the new release before deploying it. A major version change can include
breaking changes.

## When you might keep it

A legacy application that cannot move yet, isolated from untrusted input, with a dated plan to
upgrade. Record the decision as a waiver with an expiry, so it is revisited.

## How images are mapped

Only official Docker Hub images with an endoflife.date product are checked, such as `python`,
`node`, `debian`, `ubuntu`, `alpine`, `golang`, `postgres`, `redis`, `nginx`, `ruby`, `php` and
`eclipse-temurin`. `ARG` defaults declared before the first `FROM` are substituted. A `--build-arg`
given at build time is not known to DockSec, so the default is checked.

These are skipped and counted in the coverage notes, rather than guessed at:

- images from another registry or a Docker Hub namespace, such as `ghcr.io/acme/base` or
  `bitnami/python`
- references pinned by digest only, such as `python@sha256:...`
- tags with no version, such as `python:latest`
- an `ARG` with no default
- a version endoflife.date does not list

If the endoflife.date lookup fails, no finding is reported and the scan records a detection gap.

## Network use

The check sends only product names, such as `python`, to endoflife.date. No image names, tags,
file contents or paths are sent. Responses are cached for 24 hours in the results directory.
`--no-eol` turns the check off, and `--offline` implies it.

The check of a scanned image sends nothing: Trivy has the support dates built in. It runs with
`--offline` too, and `--no-eol` turns it off.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - DOCKSEC-EOL-BASE
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: DOCKSEC-EOL-BASE
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/eol.py`](../../docksec/eol.py)
- [endoflife.date API](https://endoflife.date/docs/api)
- [All rules](README.md)
