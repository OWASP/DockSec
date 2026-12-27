---
title: Reading the output
sidebar_position: 1
---

# Reading the output

A scan prints blocks in a deliberate order: what is here, what to do first,
what to run, and what could not be checked.

## Results

The severity table and the score.

```text
Results
  Critical 226   High 1974   Total 2200

Security Score  28.6 / 100   POOR
```

The score is deterministic and versioned (`score_version` in `--json`). The
same inputs always produce the same number, because a score that drifts between
identical runs cannot be defended in a CI gate or a compliance review.

Read it as **exposure**, not as a grade on your work.

## Priority

The EPSS tiers help determine which findings to prioritise.

According to the [FIRST EPSS FAQ](https://www.first.org/epss/faq),
the probability estimates the chance of observing exploitation activity
over the next 30 days. The percentile ranks that probability relative
to other scored CVEs.

DockSec uses a percentile threshold of 0.90 (the 90th percentile),
not a probability threshold of 90%. Neither value confirms current
exploitation, and a low score does not rule it out.

```text
Priority
  Fix Now       9
  Fix Soon   2161
```

| Tier | Meaning |
| --- | --- |
| `Fix Now` | CRITICAL or HIGH severity, EPSS percentile at least 0.90 |
| `Fix Soon` | CRITICAL or HIGH severity, EPSS percentile below 0.90 |
| `Monitor` | Other severities or unrated, EPSS percentile at least 0.90 |
| `Low Priority` | Other severities or unrated, EPSS percentile below 0.90 |

A finding with no EPSS data is left untiered rather than assigned an optimistic
one - missing data is not evidence of low risk.

## Unrated findings

Some vulnerabilities have no severity rating yet, usually because they are new.
Trivy reports them as `UNKNOWN`. DockSec always asks for them, whatever
`--severity` is set to. The severity table counts them as Unrated, and the
Coverage block and the HTML, PDF, JSON and Markdown reports say how many there
are.

| Unrated finding | Default | With `UNKNOWN` in `--severity` |
| --- | --- | --- |
| EPSS percentile at least 0.90 | Listed as `Monitor` | Listed as `Monitor` |
| EPSS percentile below 0.90 | Counted | Listed as `Low Priority` |
| No EPSS score | Counted | Listed without a tier |

With `--no-epss` or `--offline` there are no EPSS scores, so by default every
unrated finding is only counted. To list them all:

```bash
docksec --image-only -i myapp:latest --severity CRITICAL,HIGH,UNKNOWN
```

Unrated findings do not change the score and never trip `--fail-on`, because
there is no severity to compare. `--update-baseline` leaves them out, so one
that gets a severity later still counts as new.

## Exploit chains

Cross-service attack paths, when scanning Compose. See
[exploit chains](./exploit-chains).

## Fix commands

Ordered by priority tier, not severity, and labelled with the tier that put
them there.

```text
Fix commands
  > apt-get install --only-upgrade -y openssl=3.5.7-1~deb13u2
      Fix Now  CRITICAL - 3.5.1 -> 3.5.7  (CVE-2025-15467, +6)
```

The block ends with an explicit completion claim:

```text
  Applying all of the above resolves 1712 of 2200 finding(s);
  488 have no mechanical fix yet.
```

You need to know when you are done, and what is left over.

## Coverage

What the scan could **not** determine, split into detection gaps (a scanner
failed, so findings may be missing) and remediation gaps (findings are
complete, the fix data is not).

```text
Coverage
  ! 2 of 2 compose service(s) could not be scanned (web, db)
  . Exploitability and runtime reachability are not proven.
  . Findings depend on scanner versions: hadolint 2.15.1, trivy 0.74.0
```

A scan with a detection gap exits `3`, not `0`. Use `--incomplete-policy fail`
to make CI treat any detection gap as fatal.

## Machine-readable output

| Flag | Output |
| --- | --- |
| `--json` | Full payload on stdout; human output goes to stderr |
| `--sarif` | SARIF 2.1.0, including EPSS and priority per result |
| `--sbom` | CycloneDX SBOM of the scanned image; SPDX with `--sbom-format spdx` |
