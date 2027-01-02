---
title: DockSec vs Grype
sidebar_position: 4
description: OWASP DockSec compared with Anchore Grype.
---

# DockSec vs Grype

Last checked: December 2026, against Grype 0.124.0 and Syft 1.58.0.

Grype (with Syft for SBOM generation) is a well-engineered open source
scanner from Anchore. Unlike Trivy, it also ranks what it finds: results are
sorted by a risk score by default.

## Comparison

| | Grype | DockSec |
|---|---|---|
| CVE detection | Excellent | Via Trivy |
| SBOM generation | Syft, excellent | CycloneDX or SPDX via Trivy |
| Dockerfile linting | No | Yes, via Hadolint and `trivy config` |
| Compose rule checks | No | Yes |
| EPSS and KEV | Yes, both shown in the results | Yes |
| Prioritisation | 0-100 risk score from severity, EPSS and KEV; the default sort order | Four tiers from severity, EPSS and KEV |
| Exploit chains | No | Yes |
| Fix commands | Fixed version only | Runnable command |
| Edits your local Dockerfile | No | Yes, `--fix` |
| Coverage reporting | Warns about end-of-life distributions | Coverage notes on every run |
| Without a network | Yes, with the database on disk and update checks turned off | `--offline`, with the Trivy database and image on disk |
| Usage data | None documented; checks for a new version by default | DockSec collects none; the Trivy it runs sends anonymous usage data unless `TRIVY_DISABLE_TELEMETRY=true` |
| Licence | Apache 2.0 | MIT |

## Where Grype is the better choice

- **You want SBOM-first workflows.** Syft is the better SBOM tool, full stop,
  and it supports more formats.
- **You want minimal, composable Unix-style tools** to wire together yourself.
- **You are standardised on the Anchore ecosystem.**
- **You want ranked CVEs from one binary.** Grype's default order combines
  severity, EPSS and KEV, with nothing else to install.

## Where DockSec is the better choice

- **You want a fix plan, not only an order.** Grype shows the fixed version.
  DockSec groups findings into tiers and prints the command that resolves them.
- **You scan Compose stacks** rather than individual images.
- **You want the Dockerfile analysed too**, not just the built image.
- **You want every scan gap reported.** Grype warns about end-of-life
  distributions. DockSec adds coverage notes to every run, and
  `--incomplete-policy fail` exits 3 on a gap.

## A note on honesty

Grype detects and prioritises. DockSec does not detect CVEs itself; it runs
Trivy. If you scan single images and want a ranked list, Grype may be all you
need. DockSec earns its place when you also need Compose analysis, Dockerfile
checks or runnable fixes.
