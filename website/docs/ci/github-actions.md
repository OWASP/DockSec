---
title: GitHub Actions
sidebar_position: 0
---

# DockSec in GitHub Actions

## Minimal job

```yaml
- uses: actions/checkout@v7
- uses: OWASP/DockSec@vDOCKSEC_RELEASE_VERSION
  with:
    dockerfile: Dockerfile
    scan_only: 'true'
    fail_on: HIGH
```

`scan_only` runs the scanners without the AI pass, so no API key is needed. To
add it, pass a provider key from your repository secrets, for example
`openai_api_key: ${{ secrets.OPENAI_API_KEY }}`. The Action also accepts
`image`, `image_only`, `compose`, `severity`, `format`, `output_dir` and `sarif`.

With `compose` or `image_only: 'true'`, `dockerfile` is not used, so the
repository does not need one:

```yaml
- uses: OWASP/DockSec@vDOCKSEC_RELEASE_VERSION
  with:
    compose: docker-compose.yml
    scan_only: 'true'
    fail_on: HIGH
```

## Findings on the pull request

`sarif: 'true'` writes a SARIF 2.1.0 report. Upload it with
`github/codeql-action/upload-sarif` to see findings annotated on the pull
request and in the Security tab:

```yaml
- name: Run DockSec
  uses: OWASP/DockSec@vDOCKSEC_RELEASE_VERSION
  with:
    dockerfile: Dockerfile
    scan_only: 'true'
    fail_on: HIGH
    sarif: 'true'
    output_dir: ${{ github.workspace }}/docksec-results

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: docksec-results
    category: docksec
```

`if: always()` matters: without it the upload is skipped whenever `fail_on`
makes DockSec exit non-zero, losing the findings exactly when they matter.

Paths in the report are relative to the folder DockSec runs in. Run it from the
root of the repository, as the action does, so that the findings of
`services/api/Dockerfile` appear on that file.

The upload needs `security-events: write` in the job's permissions. Pin actions
to a commit SHA in workflows you depend on.

Note that DockSec can open a fix pull request on a schedule. See [Fix-PR mode](/docs/fix-pr-mode).
