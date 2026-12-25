---
title: CI integration
sidebar_position: 2
---

Copy-pasteable configurations for the common CI systems. Every example is built
on the same three things, so adapting one to a system not listed here is
straightforward:

- **Exit codes.** `0` clean, `1` findings at or above `--fail-on`, `2` usage
  error, `3` the scan could not complete. Any CI system fails a step on a
  non-zero exit, so `--fail-on` is all the wiring a gate needs.
- **`--json`** for anything that needs to consume results programmatically.
- **`--sarif`** for platforms that render findings inline on a pull request.

| System | Guide |
| --- | --- |
| GitHub Actions | [README](https://github.com/OWASP/DockSec/blob/main/README.md#5-or-run-the-container-image-nothing-to-install) |
| Jenkins | [jenkins.md](https://github.com/OWASP/DockSec/blob/main/docs/ci/jenkins.md) |
| GitLab CI | [gitlab.md](https://github.com/OWASP/DockSec/blob/main/docs/ci/gitlab.md) |
| Azure Pipelines | [azure-pipelines.md](https://github.com/OWASP/DockSec/blob/main/docs/ci/azure-pipelines.md) |
| pre-commit | [pre-commit.md](https://github.com/OWASP/DockSec/blob/main/docs/ci/pre-commit.md) |

## Choosing a threshold

`--fail-on high` is the usual starting point: CRITICAL and HIGH are the levels
where DockSec is confident enough that blocking a merge is defensible.

On an existing project with a backlog, gate on new findings only rather than
lowering the bar:

```bash
# once, committed to the repository
docksec Dockerfile --scan-only --baseline .docksec-baseline.json --update-baseline

# in CI from then on
docksec Dockerfile --scan-only --fail-on high --baseline .docksec-baseline.json
```

## Committing the policy instead of the flags

Repeating flags across pipelines drifts. A `.docksec.yml` at the repository root
applies to every run:

```yaml
severity: CRITICAL,HIGH
fail_on: HIGH
formats: [json, html]
output_dir: ./security-reports
```

CI then needs only `docksec Dockerfile`. Flags still override the file when you
need them to; see [Configuration file](https://github.com/OWASP/DockSec/blob/main/README.md#configuration-file).

## Incomplete scans

If a scanner cannot run, DockSec reports a detection gap rather than claiming
the target is clean - but by default the run still succeeds. To treat an
incomplete scan as a failure:

```bash
docksec Dockerfile --fail-on high --incomplete-policy fail
```

Worth turning on once a pipeline is stable. Until then it can be noisy on
runners with intermittent network.

## Air-gapped environments

```bash
docksec Dockerfile --scan-only --offline --fail-on high
```

`--offline` makes no network calls, including the EPSS lookup, and uses the
Trivy database already on the runner. Refresh that database on a schedule -
a stale vulnerability database is a silent source of wrong results, and
`docksec doctor` reports its age.

## Keeping the report when the gate fires

The most common mistake across all of these: the step that publishes the report
is skipped exactly when the gate fails, because CI stops on the first failing
step. Every guide here shows the fix for its system - `post { always { ... } }`
in Jenkins, `when: always` in GitLab, `condition: always()` in Azure,
`if: always()` in GitHub Actions.

## Audit log

Regulated teams need evidence of what a scan found and what it changed.
`--audit-log FILE` appends one NDJSON record per run to `FILE`. Records are
appended, never rewritten, so two runs produce two lines:

```bash
docksec Dockerfile --scan-only --fail-on high --audit-log audit.ndjson
```

Each record contains the UTC timestamp, DockSec version, scan mode, targets
(Dockerfile path, image name or digest, compose file), severity counts, the
score and its `score_version`, waivers and disabled rules that were applied
(IDs and counts), the completeness status, and the exit code. With `--fix`
it also records the files edited and the findings count before and after.
Failed scans and `--fail-on` gate failures still append a record.

The log never contains secret values: records hold counts and identifiers
rather than finding titles or file content, and every string is masked with
the same redaction used before AI analysis.

Example record (formatted for readability; on disk it is one line):

```json
{
  "audit_log_version": 1,
  "timestamp": "2026-12-26T00:00:00Z",
  "docksec_version": "2026.12.25",
  "scan_mode": "full",
  "targets": {"dockerfile": "Dockerfile", "image": "myapp:latest", "compose_file": null},
  "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0},
  "findings_total": 3,
  "score": 87.5,
  "score_version": 2,
  "waivers": {"count": 1, "ids": ["CVE-2026-0001"], "configured_ids": ["CVE-2026-0001"], "ignore_file": ".docksec-ignore.yml"},
  "disabled_rules": {"count": 0, "ids": [], "configured": []},
  "completeness": {"complete": true, "has_detection_gap": false, "has_remediation_gap": false, "gaps": []},
  "fix": null,
  "exit_code": 1,
  "error": null
}
```

If the audit path is unusable up front, the run is a usage error and exits
`2` before scanning. If a clean run cannot append its record at the end, it
exits `3` instead of reporting success without evidence; a run that already
failed keeps its non-zero exit code.
