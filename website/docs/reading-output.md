---
title: Reading the output
sidebar_position: 1
---

# Reading the output

A scan prints blocks in a deliberate order: what is here, what to do first,
what to run, and what could not be checked.

## Results

The severity table and the score. The samples on this page that quote totals are
from `docksec -i node:18 --image-only`, run with DockSec 2026.12.29.1 on 2026-12-29.
The totals count CRITICAL and HIGH findings, the default `--severity`. The 586
[unrated findings](#unrated-findings) are counted separately.

```text
Results

┌──────────┬──────┬────────┬─────┬─────────┐
│ Critical │ High │ Medium │ Low │ Unrated │
├──────────┼──────┼────────┼─────┼─────────┤
│   233    │ 2985 │   0    │  0  │   586   │
└──────────┴──────┴────────┴─────┴─────────┘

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

The priority tiers help determine which findings to prioritise.
A CVE in CISA's KEV catalog of known-exploited vulnerabilities is always
`Fix Now`, whatever its severity or EPSS score, and is marked `KEV` with
its CISA due date in the fix plan and reports. For other findings, DockSec
combines severity with EPSS.

According to the [FIRST EPSS FAQ](https://www.first.org/epss/faq),
the probability estimates the chance of observing exploitation activity
over the next 30 days. The percentile ranks that probability relative
to other scored CVEs.

DockSec uses a percentile threshold of 0.90 (the 90th percentile),
not a probability threshold of 90%. Neither value confirms current
exploitation, and a low score does not rule it out.

```text
Priority
  Fix Now       38
  Fix Soon      3180
  KEV           10  known exploited (CISA KEV)
```

| Tier | Meaning |
| --- | --- |
| `Fix Now` | Marked KEV, **or** CRITICAL or HIGH severity with EPSS percentile at least 0.90 |
| `Fix Soon` | Not marked KEV; CRITICAL or HIGH severity, EPSS percentile below 0.90 |
| `Monitor` | Not marked KEV; other severities or unrated, EPSS percentile at least 0.90 |
| `Low Priority` | Not marked KEV; other severities or unrated, EPSS percentile below 0.90 |

Unless marked KEV, a finding with no EPSS data is left untiered rather than
assigned an optimistic tier - missing data is not evidence of low risk.
`--no-kev` turns the KEV lookup off; `--offline` uses the cached KEV feed
only, and if no cached copy exists the gap is recorded in Coverage.

The AI pass is sent at most 40 package vulnerabilities. KEV findings are
chosen first, then other `Fix Now` findings, then the rest by severity. This
changes what the model reads, and so what it may say. It does not change the
scanner findings, the score or the exit code.

## Unrated findings

Some vulnerabilities have no severity rating yet, usually because they are new.
Trivy reports them as `UNKNOWN`. DockSec always asks for them, whatever
`--severity` is set to. The severity table counts them as Unrated, and the
Coverage block and the HTML, PDF, JSON and Markdown reports say how many there
are.

| Unrated finding | Default | With `UNKNOWN` in `--severity` |
| --- | --- | --- |
| Marked KEV (any EPSS score or no score) | Listed as `Fix Now` | Listed as `Fix Now` |
| Not marked KEV; EPSS percentile at least 0.90 | Listed as `Monitor` | Listed as `Monitor` |
| Not marked KEV; EPSS percentile below 0.90 | Counted | Listed as `Low Priority` |
| Not marked KEV; no EPSS score | Counted | Listed without a tier |

With `--no-epss` or `--offline` there are no EPSS scores, so by default
unrated findings are only counted unless marked KEV. KEV is independent
of EPSS, and offline runs can still use a cached KEV catalog. To list them all:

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
  > apt-get install --only-upgrade -y openssl=3.0.22-1~deb12u2
      Fix Now  CRITICAL - 3.0.16-1~deb12u1 -> 3.0.22-1~deb12u2  (CVE-2026-31789, CVE-2025-15467, CVE-2025-69421 +6)
```

In a `--compose` run each command names the image it is for, because two
images can need different versions of the same package:

```text
  > apk add --no-cache busybox=1.36.1-r31  (alpine:3.20.0)
  > apk add --no-cache busybox=1.37.0-r24  (alpine:3.22.0)
```

Dockerfile changes in a `--compose` run name the service and file they belong
to. Several services can hit the same rule on the same line in different
Dockerfiles:

```text
Dockerfile changes
  - [HIGH] Add a non-root USER before CMD/ENTRYPOINT (web, web/Dockerfile, line 12)
  - [HIGH] Add a non-root USER before CMD/ENTRYPOINT (api, api/Dockerfile, line 12)
```

A single-Dockerfile scan still prints only the line numbers.

The block ends with an explicit completion claim:

```text
Applying all of the above resolves 2662 of 3218 finding(s); 556 have no mechanical fix yet.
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

The HTML, PDF, Markdown, JSON and SARIF reports name each detection gap too, so
a failed scan does not read as a clean one. In SARIF it is an `invocations`
entry with `executionSuccessful: false`. A score from such a scan is rated
`INCOMPLETE` unless it is already `POOR`, and there is no score (`N/A`, or
`null` in JSON) when nothing could be checked.

## Machine-readable output

| Flag | Output |
| --- | --- |
| `--json` | Full payload on stdout; human output goes to stderr |
| `--sarif` | SARIF 2.1.0, including EPSS and priority per result |
| `--sbom` | CycloneDX SBOM of the scanned image; SPDX with `--sbom-format spdx` |
| `--sbom-check` | The CycloneDX SBOM, plus [which minimum elements it is missing](./sbom-check) |

### Output schema and versioning

The `--json` payload and the JSON report file both carry a top-level
`schema_version`, and are described by one published
[JSON Schema](https://github.com/OWASP/DockSec/blob/main/docs/output-schema/v1.json).
The report file leaves out some blocks that `--json` has, such as
`priority_counts` and `exploit_chains`; the schema marks those as optional.

`schema_version` is an integer that is bumped only for a breaking change:

| Change | Breaking? |
| --- | --- |
| Removing or renaming a key, or no longer always emitting a required one | Yes |
| Changing the type or meaning of a value | Yes |
| Adding a value to, or removing one from, a fixed set such as `Severity` or `scan_mode` | Yes |
| Adding a new key | No |
| New rule IDs, different findings, or changed wording | No |

Each version has its own schema file, so a published URL keeps describing the
same version. Check `schema_version` in your automation and ignore keys you do
not recognise.
The contents of `ai_analysis` are model output and are not covered. A scoring
change bumps `scan_info.score_version` instead, and every bump is recorded in
the [changelog](https://github.com/OWASP/DockSec/blob/main/CHANGELOG.md).
