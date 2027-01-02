---
title: "Gitea - one project, two images"
sidebar_position: 6
---

[Gitea](https://github.com/go-gitea/gitea) is a self-hosted Git service (MIT).
Each release publishes two images from two multi-stage Dockerfiles: the default
one, and a "rootless" one. This study scans both, because the most severe
Dockerfile finding on the first image is already solved in the second.

## Reproduce the scan

- Scan date: 2026-12-31
- Gitea: v29.0.0, commit `e6ebf1e5bc01b3221743a1cd0615cf37d7dc8f03`
- DockSec: 2026.12.30
- Trivy: 0.74.0, vulnerability database of 2026-12-31 07:08 UTC
- EPSS scores of 2026-12-30
- Hadolint: 2.15.1
- Docker: 29.10.2
- Docker Scout: 1.28.0
- Platform: `linux/amd64`

```bash
git clone -c core.autocrlf=false --depth 1 --branch v29.0.0 https://github.com/go-gitea/gitea.git
cd gitea

docker pull --platform linux/amd64 gitea/gitea:29.0.0
docker pull --platform linux/amd64 gitea/gitea:29.0.0-rootless

# The default image
docksec Dockerfile -i gitea/gitea:29.0.0 --scan-only --no-config --no-cache --no-color --format json,markdown --output-dir ../results/default

# The rootless image
docksec Dockerfile.rootless -i gitea/gitea:29.0.0-rootless --scan-only --no-config --no-cache --no-color --format json,markdown --output-dir ../results/rootless
```

The images were pulled, not built:

| Image | SHA-256 digest |
| --- | --- |
| `gitea/gitea:29.0.0` | `33bc0c980fc8e4b4760f14b4c0beeed6c0539127f8c14d7b1a474091b54b2605` |
| `gitea/gitea:29.0.0-rootless` | `a9ed3accc5aa651e795321b36a1f615785e32aee89fb33293412b765b14e6e64` |

## Result

| | Default image | Rootless image |
| --- | --- | --- |
| Total findings | 11 | 7 |
| CRITICAL | 0 | 0 |
| HIGH | 5 | 2 |
| MEDIUM | 5 | 3 |
| LOW | 1 | 2 |
| With a fixed version available | 4 | 2 |
| `Fix Now` | 0 | 0 |
| `Fix Soon` | 4 | 2 |
| Security score | 55 / 100 | 65 / 100 |

From the scan of the default image:

```text
Quick take
  - 11 security findings (0 critical, 5 high)
  - 4 of 11 have a fixed version available upstream
  - 7 Dockerfile issue(s); most severe: DS002 [HIGH] Image user should not be 'root'
  - Run without --scan-only to add AI-powered explanations and fixes
```

DockSec reported no exploit chain for either image.

## What the vulnerabilities are

```text
Fix commands
  > apk add --no-cache sqlite=3.54.1-r2
      Fix Soon  HIGH - 3.54.1-r1 -> 3.54.1-r2  (CVE-2026-154739, CVE-2026-154740)
  > apk add --no-cache sqlite-libs=3.54.1-r2
      Fix Soon  HIGH - 3.54.1-r1 -> 3.54.1-r2  (CVE-2026-154739, CVE-2026-154740)
```

Both CVEs are in SQLite, and each is counted once for the `sqlite` package and
once for `sqlite-libs`. The rootless image has only `sqlite-libs`, so it has
half as many. There it comes in with GnuPG, not because the Dockerfile asks for
it.

None is "Fix Now". The highest EPSS score is 0.00547, a modelled 0.55% chance of
exploitation in the next 30 days.

DockSec also ran Docker Scout, which reported no critical or high vulnerabilities
in either image. The two scanners disagree here, and this study did not look into
why. A clean result from one scanner is not proof that an image has no known
vulnerabilities.

Gitea does not need a Dockerfile change to get the fix. The final stage runs
`apk --no-cache upgrade`, so the next image build picks up the newer package.

## Root in one image, not in the other

`DS002: Image user should not be 'root'` is the only HIGH finding about the
default Dockerfile. It is true, but it does not say what runs as root. In a
running container:

```text
USER     PID   COMMAND
root         1 /usr/bin/s6-svscan /etc/s6
root        15 s6-supervise gitea
root        16 s6-supervise openssh
git         17 /usr/local/bin/gitea web
root        18 sshd: /usr/sbin/sshd -D -e [listener] 0 of 10-100 startups
root        73 ps -o user,pid,args
```

The web application runs as `git`. The process supervisor and the SSH server run
as root.

The suggested fix is to add a non-root `USER` before the entrypoint. On this image
that stops the container from starting. The same effect, with `--user 1000:1000`:

```text
mkdir: can't create directory '/data/gitea/': Permission denied
mkdir: can't create directory '/data/gitea/': Permission denied
mkdir: can't create directory '/data/git': Permission denied
mkdir: can't create directory '/data/ssh': Permission denied
s6-svscan: fatal: unable to open .s6-svscan/lock: Permission denied
```

The working fix is the image Gitea already publishes. `Dockerfile.rootless` has a
`USER` instruction, no root supervisor, and exposes port 2222 instead of 22.
`DS002` and `DS004: Port 22 exposed` are both gone from its result.

## What to actually do

1. **Use the rootless image** for a new installation, if it fits your setup. It
   keeps its data in different folders, so an existing installation needs a
   migration and not only a new tag.
2. **Pin the version**, as in the commands above, and update when Gitea publishes
   a new image. That is how someone who runs Gitea gets the package fixes.

## What DockSec got wrong

- **The `USER` advice**, as shown above. It does not notice that the entrypoint
  prepares folders and starts an SSH server as root.
- **"Add a HEALTHCHECK".** Gitea leaves it out on purpose. A comment in the
  Dockerfile points to the reason in `routers/web/healthcheck/check.go`: a slow
  database migration would look unhealthy, and a restart in the middle of it makes
  things worse.
- **"Pin versions in apk add"** (`DL3018`). Alpine repositories normally keep only
  the newest build of a package, so an exact pin can break a later build. It would
  also stop the automatic security update described above.

## What it could not assess

- **C code inside the Gitea program.** Trivy matches Alpine packages and Go modules
  by name and version. Code from another project that is compiled into a Go module
  is not identified, so no findings for the program is not proof that it has none.
- **How Gitea is configured.** Neither the settings nor the database are part of
  this scan.

## The honest caveat

This covers two published images on one day. It does not show that any CVE is
reachable in Gitea, the images were not rebuilt, and no AI analysis was run. The
scores are not a verdict on Gitea or its maintainers: the release had few findings,
the web application does not run as root in either image, and the project already
offers a non-root image.
