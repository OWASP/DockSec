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
| GitHub Actions | [GitHub Actions](/docs/ci/github-actions) |
| Jenkins | [Jenkins](/docs/ci/jenkins) |
| GitLab CI | [GitLab CI](/docs/ci/gitlab) |
| Azure Pipelines | [Azure Pipelines](/docs/ci/azure-pipelines) |
| pre-commit | [pre-commit](/docs/ci/pre-commit) |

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

Image tags and compose line numbers are not part of the comparison, so tagging
every build differently does not make old findings count as new. The image name
and the OS version are. Use one baseline file per image, and after a base image
update (Debian 12.8 to 12.9, or 11 to 12) review the findings and save the
baseline again.

The baseline accepts the findings that were there when you saved it. These still
count as new:

- an accepted finding whose severity rises, for example from HIGH to CRITICAL
- another match of an accepted rule in the same Dockerfile, such as a second
  secret in `ENV`
- in a compose file, another capability, host mount, published port, secret
  variable or disabled security option in the same service

Two things are not new: another copy of an accepted package with the same CVE,
and a match that replaces an accepted one of the same rule in a Dockerfile, such
as one secret in `ENV` instead of another.

A baseline file from an older DockSec version (`"version": 2`, or no version)
does not hold this information. It still works as before, and DockSec asks you to
save it again. Review the findings first, because saving accepts everything the
scan finds.

Dockerfile paths are stored relative to the baseline file, so a committed
baseline works on every machine and in CI. If you move the baseline file or the
Dockerfile, save the baseline again.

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
need them to; see [Configuration file](/docs/configuration).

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
