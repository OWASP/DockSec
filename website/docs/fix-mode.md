---
title: Fix mode
sidebar_position: 3
---

# `docksec --fix`

Applies the mechanical subset of the suggested Dockerfile changes, re-scans,
and reports the delta.

```bash
docksec Dockerfile --scan-only --fix --dry-run   # preview
docksec Dockerfile --scan-only --fix             # apply
```

## What it will change

| Change | Rule |
| --- | --- |
| Create a non-root user and switch to it before `CMD`/`ENTRYPOINT` in the last build stage, when that stage has or inherits no `USER` line | DS002, DL3002 |
| Convert `ADD` to `COPY` for local paths | DS005, DL3020 |
| Add `--no-install-recommends` to `apt-get install` | DS029 |
| Pin a `:latest` base image | DS001 |

## What it will not change

Anything requiring a judgement call is listed under **Needs review** instead of
applied:

- Moving a secret out of `ENV` - where it goes depends on your deployment
- Changing an explicit `USER root` or `USER 0` - the new user has to exist in the
  image and have access to the files the service needs
- Adding a user to a `scratch` or distroless image - creating one needs a shell,
  which these images do not have. A numeric user such as `USER 65532:65532` works
  without that step, if it has access to the files the service needs
- Switching to an `appuser` your Dockerfile already creates, as a user or a group -
  check the account, then add `USER appuser` if the service does not need root to start
- Choosing a base image version - a version bump can break a build
- Converting an `ADD` that fetches a URL or unpacks an archive, or whose source
  contains a variable such as `${APP_URL}`, because the variable can hold either one
- Adding a `HEALTHCHECK` (DS026) - only you know what "ready" means for your
  service, and a generic check would make the rule pass while checking nothing
  useful
- Editing a Compose file

This restraint is what makes the feature safe enough to run. An auto-fix that
breaks a build gets switched off, and then it fixes nothing at all.

## Safety

- The original is kept as `.bak`. If that file exists, the next free name is
  used (`.bak.1`, `.bak.2`), so no earlier backup is overwritten
- `--dry-run` prints a unified diff and writes nothing
- A file with uncommitted changes is refused unless `--force` is passed, so
  git can always undo the result
- The re-scan reports before and after counts, so the change is measurable

```text
Applied 4 change(s)
Original saved to Dockerfile.bak
Dockerfile findings: 9 -> 4 (5 resolved)
Review the diff and run your build before committing.
```

## Known limits

`--fix` has been exercised mainly on hand-written Dockerfiles. Heredocs,
many-stage builds and unusual BuildKit syntax may hit edit paths that have less
coverage. Always review the diff, and always run your build before committing -
which is why `--dry-run` exists and why the `.bak` is kept.

To apply these fixes as a pull request in CI instead of editing your working tree, see [Fix-PR mode](/docs/fix-pr-mode).
