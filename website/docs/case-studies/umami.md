---
title: "Umami - an app, its database and the chain between them"
sidebar_position: 5
---

[Umami](https://github.com/umami-software/umami) is a self-hosted web analytics
tool (MIT). Its `docker-compose.yml` starts two services: the app and a
PostgreSQL database. This is the first study of a compose stack, so it looks at
what only shows up when the two services are read together.

## Reproduce the scan

- Scan date: 2026-12-27
- Umami: v3.5.1, commit `4ec811d74d063710dc8f1785b629e8f02fe2c92b`
- DockSec: 2026.12.26
- Trivy: 0.77.0, vulnerability database of 2026-12-27 01:17 UTC
- Hadolint: 2.17.0
- Docker: 28.0.4
- Platform: `linux/amd64`

```bash
git clone https://github.com/umami-software/umami.git
cd umami
git checkout --detach v3.5.1

# The whole stack
docksec --compose docker-compose.yml   --scan-only --no-config --no-cache --no-color   --format json,markdown --output-dir ../umami-results/compose

# The app's Dockerfile with its published image
docksec Dockerfile -i ghcr.io/umami-software/umami:3.5.1   --scan-only --no-config --no-cache --no-color   --format json,markdown --output-dir ../umami-results/dockerfile
```

The images were pulled, not built:

| Image | SHA-256 digest |
| --- | --- |
| `ghcr.io/umami-software/umami:latest` (same as `3.5.1` on that date) | `3a7d6bc4a873db874c0674fd38cddb2507d416dc7beccacd19e2d196d02222a0` |
| `postgres:15-alpine` | `9b8a3e9df409af98166c2faa940273f65a7a09fe4d5639c12027106aaaf3f8c1` |

## Result

| | Compose stack | Dockerfile and app image |
| --- | --- | --- |
| Total findings | 86 | 49 |
| CRITICAL | 2 | 1 |
| HIGH | 74 | 41 |
| MEDIUM | 3 | 2 |
| LOW | 7 | 5 |
| With a fixed version available | 75 | 42 |
| `Fix Now` | 0 | 0 |
| `Fix Soon` | 75 | 42 |
| Security score | 0 / 100 | 35 / 100 |

The two columns overlap: the 42 vulnerabilities of the app image are in both.
From the compose scan:

```text
Security Score  0 / 100   POOR

Priority
  Fix Soon      75
```

```text
Quick take
  - 86 security findings (2 critical, 74 high)
  - 75 of 86 have a fixed version available upstream
  - Run without --scan-only to add AI-powered explanations and fixes
```

## The exploit chain

The most useful result is not a CVE. DockSec combined two compose findings, one
HIGH and one LOW, into a path from the internet to the database:

```text
Exploit chains
  [HIGH] 'umami' is internet-facing and can reach 'db' with a committed credential
      services: umami, db
      combines: compose-plaintext-secret-env, compose-no-network-segmentation
      'umami' accepts connections from outside the host and shares the default network, which every service joins when none is specified with 'db'. 'db' is not exposed directly, but its credential (POSTGRES_PASSWORD) is in the compose file, so compromising 'umami' yields authenticated access to it. Neither service looks critical on its own.
      break it: Put 'db' on its own network that 'umami' does not join, or move POSTGRES_PASSWORD to a Docker secret so a compromise of 'umami' does not hand over the password.
```

The path is real. The app publishes port 3000, both services share the default
network, and the database password is in the file. The database itself publishes
no port, which is the right choice.

The password is the default of a public example file, not a leaked secret. It matters for people who start the stack without changing it.

## Where the CVEs are

The 75 vulnerability findings are 64 distinct CVEs, in few places:

| Where | Findings |
| --- | --- |
| Go standard library inside `gosu`, in the PostgreSQL image | 30 |
| npm package `tar`, in the app image | 22 |
| Alpine packages of the app image (BusyBox, OpenSSL) | 13 |
| Other npm packages of the app image (`undici`, `effect`, `mysql2`, `pnpm`) | 7 |
| Alpine packages of the PostgreSQL image (BusyBox) | 3 |

None is `Fix Now`. The highest EPSS score is 0.023, a modelled 2.3% chance of
exploitation in the next 30 days. The CRITICAL finding in the app image is in
`pnpm`, which installs packages while the image is built. The container's startup
script does not call it.

## What to actually do

1. **Change the database password** before the first start, in both
   `POSTGRES_PASSWORD` and `DATABASE_URL`.
2. **Pin the app image** to a version or digest instead of `latest`.
3. **Pull newer images** as they are published. That is how someone who runs Umami
   gets the package fixes; the printed `npm` and `apk` commands are for whoever
   builds the image.

## What DockSec got wrong

- **A fix from the wrong image.** Both images contain BusyBox, on different Alpine
  releases. The compose scan merged them into one command with the version for the
  PostgreSQL image, which is not the fix listed for the app image:

  ```text
    > apk add --no-cache busybox=1.38.0-r12
        Fix Soon  HIGH - 1.37.0-r31 -> 1.38.0-r12  (CVE-2026-124747, CVE-2026-140044, CVE-2026-38754 +1)
  ```

  The scan of the app image alone names the right one:

  ```text
    > apk add --no-cache busybox=1.37.0-r35
        Fix Soon  HIGH - 1.37.0-r31 -> 1.37.0-r35  (CVE-2026-124747, CVE-2026-140044, CVE-2026-38754)
  ```

- **The advice for the chain is incomplete.** Umami needs its database, so moving
  `db` to a network that `umami` does not join stops the app. Moving only
  `POSTGRES_PASSWORD` to a secret is not enough either, because the same password
  is in the app's `DATABASE_URL`. DockSec did not flag that value.
- **"No Non-Root User" on the app.** The compose file sets no `user:`, but the
  image does: its Dockerfile ends with `USER nextjs`. The compose check does not
  look at the image.
- **"No HEALTHCHECK defined" in the Dockerfile.** True for the file, but the compose
  file defines a health check for both services.

## The honest caveat

This covers the published images and two files on one day. It does not show that any
CVE is reachable in Umami, the images were not rebuilt with the suggested versions,
and no AI analysis was run. A score of 0 for the stack is not a verdict on Umami or
its maintainers: 33 of the 86 findings come from the PostgreSQL image, and the app
already runs as a non-root user, waits for a healthy database and asks for its own
`APP_SECRET`.
