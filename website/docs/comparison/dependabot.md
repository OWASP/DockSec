---
title: DockSec vs Dependabot
sidebar_position: 5
description: Why OWASP DockSec and GitHub Dependabot solve different problems and work well together.
---

# DockSec vs Dependabot

Last checked: December 2026, against the GitHub.com service and dependabot-core 0.409.0.

These two are not competitors, and choosing between them is usually the wrong
question. They operate on different inputs at different points in the
lifecycle.

## The difference in one line

**Dependabot updates the dependencies you declare. DockSec analyses the image
you ship.**

Dependabot reads manifests - `package.json`, `requirements.txt`, `go.mod` - and
opens pull requests to bump versions. It also watches image references in
Dockerfiles, Compose files and Kubernetes manifests, and opens pull requests to
bump those tags.

DockSec reads the built image and the Compose file. Most of what it finds is in
operating-system packages installed *inside* the base image, which no manifest
declares and Dependabot never sees.

## Concretely

Scanning `node:18` with DockSec 2026.12.29.1 on 2026-12-29 reported 3,218
CRITICAL and HIGH findings, almost all in Debian packages:
`linux-libc-dev`, `libssl`, `perl`, `libsqlite3`. Your `package.json` declares
none of them. Dependabot's only available move is to suggest a different base
image tag; it cannot tell you which of those 3,218 matter, and it has no
view of how your Compose services combine: it updates their image tags.

Equally, DockSec will not open a pull request when your `express` dependency
has a CVE in a manifest. That is Dependabot's job and it does it well.

## Comparison

| | Dependabot | DockSec |
|---|---|---|
| Input | Declared manifests, image references in Dockerfiles and Compose files | Built image, Dockerfile, Compose file |
| OS packages inside an image | No | Yes |
| Opens pull requests | Yes. Base image and Compose image bumps are version updates, not triggered by CVEs | No |
| Edits local files | No | Dockerfile edits via `--fix` |
| Rebuilds the image to verify | No, relies on your CI | No, `--fix` re-scans the Dockerfile |
| Runs locally | Hosted by GitHub; the open source [Dependabot CLI](https://github.com/dependabot/cli) runs locally with Docker | Yes |
| Requires GitHub | For the hosted service. Dependabot-core also supports GitLab, Azure DevOps, Bitbucket and AWS CodeCommit | No |
| Uses EPSS | Alerts can be sorted or filtered by EPSS score | Yes, combined with severity and KEV into tiers |
| Compose rule checks | No | Yes |
| Cross-service exploit chains | No | Yes |

## Use both

The sensible configuration:

- **Dependabot** keeps declared dependencies and base image tags current.
- **DockSec** gates the build on what is actually in the image, ranked by
  exploitation likelihood, and catches the cross-service problems that no
  manifest describes.

They do not overlap enough to make either redundant.
