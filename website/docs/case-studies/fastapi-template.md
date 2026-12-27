---
title: "Full Stack FastAPI Template - from build to security scan"
sidebar_position: 4
---

The [Full Stack FastAPI Template](https://github.com/fastapi/full-stack-fastapi-template)
uses a multi-stage Dockerfile to build its frontend with Bun and package
the application in a Python runtime image.

## Reproduce the scan

- Scan date: 2026-12-26
- Source commit: `7578e890e346fad139e34ce8900fd6b72ef7ccb1`
- DockSec: 2026.12.26
- DockSec commit: `c8e2d94bb2525eb56cc55a31e85774c55f85dbf0`
- Trivy: 0.77.0
- Hadolint: 2.17.0
- Docker: 29.10.1
- Platform: `linux/arm64`
- Built image ID: `sha256:7e9ec92112c9223f53bf0754f49087cf2cf292e56e57f1c5393c2f4c91fb2906`

```bash
git clone https://github.com/fastapi/full-stack-fastapi-template.git
cd full-stack-fastapi-template
git checkout --detach 7578e890e346fad139e34ce8900fd6b72ef7ccb1

docker build --pull \
  --platform linux/arm64 \
  --progress=plain \
  -f backend/Dockerfile \
  -t fastapi-case-study:7578e89 .

docksec backend/Dockerfile \
  -i fastapi-case-study:7578e89 \
  --scan-only \
  --no-config \
  --no-cache \
  --no-color \
  --format json,markdown \
  --output-dir ../fastapi-scan-results
```

The build resolved these base image digests:

| Image | SHA-256 digest |
| --- | --- |
| `oven/bun:1` | `01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8` |
| `python:3.14` | `bc8edbf3f626229631e7e47125380d510ac0388948aba83a9bfa0da98d4452a8` |
| `ghcr.io/astral-sh/uv:0.9.26` | `9a23023be68b2ed09750ae636228e903a54a05ea56ed03a934d00fe9fbeded4b` |

Image tags and vulnerability databases can change between runs.
The recorded digests identify the images resolved during this build.

## Result

| | |
| --- | --- |
| Total findings | 426 |
| CRITICAL | 7 |
| HIGH | 418 |
| MEDIUM | 0 |
| LOW | 1 |
| Dockerfile findings | 2 |
| With a fixed version available upstream | 1 |
| Security score | 35 / 100 |

The following excerpt is from the actual DockSec output:

```text
Security Score  35 / 100   POOR

Quick take
  - 426 security findings (7 critical, 418 high)
  - 1 of 426 have a fixed version available upstream
  - 2 Dockerfile issue(s); most severe: DS002 [HIGH] Image user should not be 'root'
  - Run without --scan-only to add AI-powered explanations and fixes
```

## What DockSec found

The image vulnerability scan returned 424 findings. Dockerfile
analysis contributed two additional findings:

- DS002 (HIGH): Image user should not be 'root'.
- DS026 (LOW): No HEALTHCHECK defined.

The second finding needs deployment context. Although the Dockerfile
does not define a HEALTHCHECK instruction, the backend service in
`compose.yml` already defines a health check.

The vulnerability report also contains repeated CVE identifiers across
different installed packages. The total is therefore a finding count,
not a count of distinct CVEs.

## What to actually do

The scan suggested three mechanical changes:

- Review the reported setuptools upgrade.
- Configure a non-root runtime user and verify application permissions.
- Consider an image-level health check for deployments outside Compose.

Docker Scout separately suggested `python:3.14-slim` as an alternative
base image. This alternative was not built or tested in this study.

## The honest caveat

EPSS scores could not be retrieved during the scan, so findings were
ranked by severity alone. An EPSS-based Fix Now ranking could not be
established. No exploit chains were reported in this scan.

The scan covered the backend Dockerfile and its locally built image.
It did not establish runtime reachability, validate application
behaviour, scan the entire Compose deployment, or perform AI analysis.

The results describe a specific image built on a specific date.
They are not a security verdict on the FastAPI project or its maintainers.
