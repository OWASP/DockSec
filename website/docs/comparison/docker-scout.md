---
title: DockSec vs Docker Scout
sidebar_position: 3
description: OWASP DockSec compared with Docker Scout - Docker's image analysis CLI and service.
---

# DockSec vs Docker Scout

Last checked: December 2026, against Docker Scout CLI 1.30.0.

Docker Scout comes pre-installed with Docker Desktop, which makes it the path of
least resistance for anyone already there. It is also a
[standalone CLI](https://docs.docker.com/scout/install/) that you can add to
Docker Engine or a CI runner without Docker Desktop.

## Comparison

| | Docker Scout | DockSec |
|---|---|---|
| Setup | Included with Docker Desktop, or a standalone CLI | `pip install docksec`, plus Trivy, Hadolint and Docker |
| Account required | Docker's quickstart and CI guides sign in. `docker scout policy` needs no organization for most uses | No |
| Where analysis runs | Local images are indexed on your machine. Package URLs and layer digests are sent to Docker for matching, and are not stored persistently | On your machine. CVE IDs go to the EPSS service, and the AI pass sends the redacted file and findings to your provider |
| Base image recommendations | Yes, and good | No, only advice to pin a `:latest` or untagged base |
| Policy evaluation | Yes, `docker scout policy` with built-in or Rego policies | Local config file and waivers |
| EPSS | `docker scout cves --epss` shows scores and orders CVEs by them | Four tiers from severity, EPSS and KEV, carried into SARIF |
| CISA KEV | `--only-cisa-kev` filter, and an option in the high-profile policy | KEV-listed CVEs are always `Fix Now` |
| Compose rule checks | No | Yes |
| Cross-service exploit chains | No | Yes |
| Edits your local Dockerfile | No | Yes, `--fix` |
| Opens fix pull requests | No, the GitHub integration was retired in July 2026 | No |
| Images outside Docker Hub | Yes, local images, archives and other registries | Yes |
| Licence | Proprietary | MIT |

## Where Docker Scout is the better choice

- **You want zero setup** and already run Docker Desktop.
- **You want base image recommendations.** Scout's suggestions for a less
  vulnerable base are genuinely useful and DockSec does not offer an
  equivalent.
- **You want policies as code.** `docker scout policy` evaluates built-in or
  custom Rego policies, and Docker documents that it sends no data to the Scout
  service.

## A cheaper base image fix

Often the best fix is a better base image, and that is now free to try. Docker
Hardened Images Community is
[free to use under Apache 2.0](https://docs.docker.com/dhi/). You need a Docker
account to pull from `dhi.io`, and the patching SLA and FIPS or STIG variants are
paid. This applies whichever scanner you use.

## Where DockSec is the better choice

- **You cannot send package metadata to a third party.** Scout sends package
  URLs and layer digests. DockSec sends CVE IDs by default and can run with
  `--offline`. If Docker Scout is installed, DockSec also runs it on `-i` images
  unless you pass `--offline` or `--json`. See
  [data flow and privacy](/docs/privacy).
- **You run Compose stacks.** Scout analyses images. DockSec analyses the
  relationships between services, which is where the interesting failures are.
- **You want one ranked list with commands.** Both tools have CI exit codes and
  SARIF. DockSec adds priority tiers and a command for each fix.

## Using both

Reasonable. Scout for base image recommendations during development, DockSec
in CI for priority tiers, chains and offline operation. They overlap on CVE detection
but their strengths sit in different places.
