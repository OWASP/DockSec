---
title: "node:18 - 2,200 findings, 9 in Fix Now"
sidebar_position: 1
---

**2,200 findings. Nine distinct CVEs in the Fix Now tier.**

```bash
docksec -i node:18 --image-only
```

Historical results captured on 2026-09-20 using DockSec 2026.9.21 and Trivy 0.74.0. Current scan results may differ.

## Result

| | |
| --- | --- |
| Total findings | 2,200 |
| CRITICAL | 226 |
| HIGH | 1,974 |
| With a fix available | 1,712 |
| **`Fix Now`** | **9 distinct CVEs** |
| Security score | 28.6 / 100 |

## Why this image is like this

`node:18` is built on Debian and ships a full userland: a compiler toolchain,
`linux-libc-dev`, OpenSSL, SQLite, and the rest. None of that is a mistake -
it is what makes the image useful for building native modules. It is also
2,200 findings worth of surface area, and Node 18 reached end of life in
April 2025, so the base is no longer refreshed on the old cadence.

A conventional scanner reports all 2,200 and stops. That output cannot be
acted on: the team either ignores it or spends a sprint on it, and both
choices are wrong.

## What DockSec does with it

EPSS estimates exploitation likelihood over the next 30 days.
The percentile describes a CVE's relative ranking among scored CVEs.
The historical scan recorded these scores:

```
CVE-2026-31431   HIGH   EPSS 0.999  (100th percentile)  linux-libc-dev
CVE-2026-43284   HIGH   EPSS 0.932  (99.8th)            linux-libc-dev
CVE-2026-43500   HIGH   EPSS 0.929  (99.8th)            linux-libc-dev
CVE-2025-6965    HIGH   EPSS 0.725  (99.4th)            libsqlite3-0
CVE-2025-15467   HIGH   EPSS 0.482  (98.8th)            libssl-dev
CVE-2025-37924   HIGH   EPSS 0.207  (97.4th)            linux-libc-dev
```

`CVE-2026-31431` was at the 100th percentile, with an estimated
exploitation probability of 99.9%. It is rated HIGH, not CRITICAL,
so a severity-only list places it below 226 CRITICAL findings.
This illustrates how EPSS can change prioritisation without proving
that any individual vulnerability is currently being exploited.

EPSS does not confirm observed exploitation or prove that the
vulnerability is reachable in your image. A low EPSS score also does
not rule out exploitation. DockSec does not prove reachability and
says so in its coverage notes.

## What to actually do

The ranked list makes the decision obvious:

1. **Move off `node:18`.** It is end-of-life. `node:22-alpine` is a different
   base with a fraction of the surface - see
   [`examples/dockerfile/Dockerfile.node-hardened`](https://github.com/OWASP/DockSec/tree/main/examples/dockerfile/Dockerfile.node-hardened).
2. **If you cannot move yet**, review the printed `apt-get` remediation
   commands. In the historical scan, fixes were available for 1,712 findings.
   DockSec's `--fix` requires an application Dockerfile and cannot modify an
   image-only scan. From an application directory containing a Dockerfile,
   build and tag the application image before previewing Dockerfile changes:

   ```bash
   docker build -t my-app:local .
   docksec Dockerfile -i my-app:local --scan-only --fix --dry-run
   ```

   Review the proposed changes before applying them.
3. **Gate on severity and new findings**, not the total:
   `docksec -i node:18 --image-only --fail-on high --baseline .docksec-baseline.json`

## The honest caveat

A scan of `node:18` measures the base image, not your application. Your own
dependencies, your configuration and your secrets are separate problems -
scan the Dockerfile and the compose file too.
