---
title: DockSec vs Trivy
sidebar_position: 1
description: How OWASP DockSec relates to Trivy - which it runs internally rather than competes with.
---

# DockSec vs Trivy

Last checked: December 2026, against Trivy 0.77.0. DockSec 2026.12.29.1 bundles Trivy 0.74.0.

**Short answer: DockSec runs Trivy.** They are not alternatives in the usual
sense, and any comparison that treats them as rivals is misleading.

## The relationship

Trivy is the detection engine. DockSec shells out to it for image
vulnerability scanning and `trivy config` misconfiguration checks, structures
the results into its own finding shape, and then does the work Trivy does not
attempt: ranking by exploitation likelihood, correlating across services, and
emitting runnable fixes.

If you install DockSec, you are running Trivy. The container image bundles a
pinned version of it.

## Where Trivy is the better choice

Be clear about this, because it is often the right answer:

- **You want raw detection.** Trivy finds the CVEs. DockSec adds no detection
  capability whatsoever.
- **You need Kubernetes, Helm, Terraform or repository scanning.** Trivy does all
  of these well. DockSec deliberately does not re-expose them - claiming them
  would invite the fair question "why not just run Trivy?"
- **Speed matters most.** DockSec adds an EPSS lookup, chain analysis and
  report generation on top of a Trivy scan. It is necessarily slower.
- **You already have working triage.** If your team has a process that turns
  Trivy output into decisions, DockSec is solving a problem you do not have.

## Where DockSec adds something

| | Trivy | DockSec |
|---|---|---|
| Output on `node:18`, CRITICAL and HIGH | 3,218 findings, grouped by package | 3,218 findings, **38 ranked `Fix Now`** |
| Ordering | Package name, then severity | KEV first, then tiers from severity and EPSS |
| Compose file | Not a supported config type; you scan each image yourself | Rule checks, every service image, and cross-service chains |
| Remediation | Fixed version in a column | `apt-get install --only-upgrade -y openssl=3.0.22-1~deb12u2` |
| Applying fixes | Manual | `--fix` edits the Dockerfile, keeps a `.bak` |
| Incomplete scan | Logged; the exit code reflects findings only | Reported in the output and `--json`. Exit code 3 when a Compose service cannot be scanned, or on any gap with `--incomplete-policy fail` |
| Usage data | Anonymous, on by default; `--disable-telemetry` turns it off | DockSec collects none, but the Trivy it runs still sends its own unless `TRIVY_DISABLE_TELEMETRY=true` |

The `node:18` row is the crux. It was measured on 2026-12-29 with DockSec
2026.12.29.1 and Trivy 0.74.0. Both tools find the same 3,218 CRITICAL and
HIGH findings - DockSec found them *using* Trivy. The difference is that one output can be
acted on this week and the other cannot.

## On EPSS

Trivy's own output has no EPSS or KEV data. Its documentation lists a community
web app that adds EPSS to a Trivy report. DockSec looks both up after the Trivy
scan: findings are sorted into four tiers, the tier drives the order of the fix
commands, and the tier is carried into SARIF so GitHub Code Scanning sees it too.

## Trivy versions to avoid

In March 2026 attackers published malicious Trivy releases. The affected versions
are 0.69.4 (binaries and images) and 0.69.5 and 0.69.6 (Docker Hub images), along
with tags of `trivy-action` and `setup-trivy`. Aqua's advisory
[GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
has the exposure windows and says the malicious artifacts were removed. It
matters here because DockSec uses the Trivy on your `PATH`. `docksec doctor`
fails if that is one of these versions, and releases after 2026.12.29.1 also refuse
to scan with one and exit `3`. See
[configuration](/docs/configuration).

## Running both

Generally unnecessary - DockSec's findings include Trivy's. If you already run
Trivy in CI and want to try DockSec, replace the step rather than add one, and
compare the output on the same image.

The exception is Kubernetes and repository scanning, which DockSec does not do.
Those remain Trivy's job.
