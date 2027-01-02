---
title: Case studies
sidebar_position: 0
---

Real scans of container images and open-source projects, recorded so the numbers can be
checked rather than taken on trust. Every command is copy-pasteable and every
figure below came from running it.

Official images were chosen deliberately: they are maintained by people who
know what they are doing, they are what most teams actually build on, and
publishing their findings names no third party unfavourably. If DockSec finds
something here, the point is not that the maintainers were careless - it is
that a base image is a supply chain you inherit whether or not you look at it.

**Original three studies scanned 2026-09-20** with DockSec 2026.9.21, Trivy 0.74.0. Vulnerability
counts move as advisories are published, so expect your numbers to differ;
the shape of the result is what these studies are about.

| Study | Image | Findings | The point |
| --- | --- | --- | --- |
| [1](/docs/case-studies/node-18) | `node:18` | 2,200 | Triage: 9 distinct CVEs in the Fix Now tier |
| [2](/docs/case-studies/python-slim) | `python:3.12-slim` | 44 | A well-maintained image with nothing you can fix |
| [3](/docs/case-studies/nginx-alpine) | `nginx:1.31.6-alpine` | 0 | What a clean result looks like, and what it does not prove |
| [4](/docs/case-studies/fastapi-template) | Full Stack FastAPI Template | 426 | Dockerfile findings need deployment context |
| [5](/docs/case-studies/umami) | Umami with PostgreSQL (compose) | 86 | Two services form a chain that neither shows on its own |
| [6](/docs/case-studies/gitea) | Gitea, default and rootless images | 11 and 7 | The project already ships the fix for its main Dockerfile finding |

## Why these examples

The first three illustrate outcomes a user will actually meet, and each one needs a
different response:

- **Overwhelming** (`node:18`) - the case for prioritisation.
- **Unactionable** (`python:3.12-slim`) - findings with no available fix, where
  the honest answer is "change the base image or accept the risk".
- **Clean** (`nginx:1.31.6-alpine`) - where the interesting question becomes
  what the scan did *not* check.

- **Deployment context** (FastAPI template) - interpreting Dockerfile findings alongside application configuration.
- **A stack** (Umami) - what a compose scan adds, and where its advice needs a second look.
- **Two variants** (Gitea) - how the same release compares with and without a root entrypoint.
