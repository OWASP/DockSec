---
title: Fix PR-mode
sidebar_position: 4
---

# Fix PR Mode


## What it does

- Turns the safe autofix subset into a pull request instead of editing your working tree. Opens or updates one PR; never merges it.

- See [Fix mode](/docs/fix-mode). It builds on the same ``--fix`` mode so the same subset and limits apply.

## Workflow example

```yaml
name: DockSec fix-PR

on:
  schedule:
    - cron: '0 9 * * 1'     # every Monday 09:00 UTC
  workflow_dispatch:         # manual trigger — this is how you'll test it

permissions:
  contents: write            # create the docksec/fixes branch + commit the Dockerfile
  pull-requests: write       # open / update the PR

jobs:
  fix-pr:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1

      - name: Run DockSec in fix-PR mode
        # Replace <version> with the first release that ships fix-PR mode.
        uses: OWASP/DockSec@<version>
        with:
          open_fix_pr: 'true'
          github_token: ${{ github.token }}
```

- The permissions allow it to create the branch, commit the Dockerfile, and open/update the PR; without them those API calls fail.


## Threat model

- It refuses pull_request events: that trigger runs with write permissions against code from a pull request, possibly from an untrusted fork, where a malicious PR could abuse the token. Fix-PR runs only on trusted events - push, schedule, or manual dispatch - and only on the default branch, so fixes are computed from the tree the PR is based on.

- It commits only the safe subset. Only the deterministic mechanical fixes - the same list as ``--fix``. No judgement calls, no model output. The diff is entirely predictable and reviewable.

- A human still merges. The action opens or updates the PR but never merges it. A person reviews the diff and runs the build.

- The token's scope comes from permissions. The action uses the workflow's GITHUB_TOKEN to create the branch, commit, and open the PR; those powers come from the permissions: block (contents: write, pull-requests: write). The token is repo-scoped and short-lived.

## Safety

- A human must review and merge; DockSec never merges automatically.
- The PR will carry the above message.
