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
identical runs cannot be defended in a CI gate or a compliance review. Priority
tiers are not a scoring input: EPSS and KEV annotation change the fix order
below, never the score, so whether the KEV feed was reachable or served from
cache cannot move the number.

Read it as **exposure**, not as a grade on your work.

## Priority

The priority tiers. This is the block that answers "what do I do first".
A CVE in CISA's KEV catalog of known-exploited vulnerabilities is always
`Fix Now`, whatever its severity or EPSS score, and is marked `KEV` with
its CISA due date in the fix plan and reports. The remaining tiers combine
severity with EPSS exploitation likelihood.

```text
Priority
  Fix Now       9
  Fix Soon   2161
```

| Tier | Meaning |
| --- | --- |
| `Fix Now` | In CISA KEV (known exploited), **or** high impact **and** top-decile exploitation likelihood |
| `Fix Soon` | High impact, but not currently being exploited widely |
| `Monitor` | Lower impact or not rated yet, but exploitation is common |
| `Low Priority` | Lower impact, exploitation uncommon |

A finding with no EPSS data is left untiered rather than assigned an optimistic
one - missing data is not evidence of low risk. `--no-kev` turns the KEV
lookup off; `--offline` uses the cached KEV feed only, and if no cached
copy exists the gap is recorded in Coverage.

## Unrated findings

Some vulnerabilities have no severity rating yet, usually because they are new.
Trivy reports them as `UNKNOWN`. DockSec always asks for them, whatever
`--severity` is set to. The severity table counts them as Unrated, and the
Coverage block and the HTML, PDF, JSON and Markdown reports say how many there
are.

| Unrated finding | Default | With `UNKNOWN` in `--severity` |
| --- | --- | --- |
| High EPSS score | Listed as `Monitor` | Listed as `Monitor` |
| Low EPSS score | Counted | Listed as `Low Priority` |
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

In a `--compose` run each command names the image it is for, because two
images can need different versions of the same package:

```text
  > apk add --no-cache busybox=1.36.1-r31  (alpine:3.20.0)
  > apk add --no-cache busybox=1.37.0-r24  (alpine:3.22.0)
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
