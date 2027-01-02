---
title: CI integration
sidebar_position: 2
---

Copy-pasteable configurations for the common CI systems. Every example is built
on the same three things, so adapting one to a system not listed here is
straightforward:

- **Exit codes.** `0` means the command succeeded, `1` means findings met
  `--fail-on`, `2` means a usage error, and `3` means a runtime error.
  Use `--incomplete-policy fail` to fail CI on a reported detection gap.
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

Image tags (except for `-i` `image-unexpected-signer` findings) and compose line
numbers are not part of the comparison, so tagging every build differently does
not make old findings count as new. The image name and the OS version are. Use
one baseline file per image, and after a base image update (Debian 12.8 to 12.9,
or 11 to 12) review the findings and save the baseline again.

The baseline accepts the findings that were there when you saved it. These still
count as new:

- an accepted finding whose severity rises, for example from HIGH to CRITICAL
- another match of an accepted rule in the same Dockerfile, such as a second
  secret in `ENV`
- in a compose file, another capability, host mount, published port, secret
  variable or disabled security option in the same service
- for `-i` image verification, an `image-unexpected-signer` finding on a
  different tag or digest (its tag or digest stays in the fingerprint so a newly
  introduced tag signed by an unexpected identity still fails the gate)

Not counted as new: another copy of an accepted package with the same CVE, a
match that replaces an accepted one of the same rule in a Dockerfile (such as
one secret in `ENV` instead of another), and a different tag or digest of a
repository already baselined for `image-unsigned` (up to the accepted count).
This avoids breaking the ratchet on per-build CI tags such as
`ghcr.io/org/api:42` to `ghcr.io/org/api:43`, matching how DockSec already
ignores image tags on Dockerfile `FROM` checks and Trivy image findings, with
the trade-off that swapping to a different, unreviewed unsigned tag or digest
of a baselined repository is also accepted up to that count.

A baseline file from an older DockSec version (`"version": 2`, or no version)
does not hold this information. It still works as before, and DockSec asks you to
save it again. Review the findings first, because saving accepts everything the
scan finds.

Existing `"version": 3` baselines that recorded `image-unsigned` findings with a
tag or digest (for example `ghcr.io/org/api:42`) are normalized in memory on
load to match `"version": 4`, without rewriting the file on disk. A higher
severity is still reported, and entries for several tags of one unsigned
repository accept that many findings for any tag or digest of it;
`image-unexpected-signer` entries keep their tag or digest intact. When loading
normalizes an entry, DockSec prints a warning asking you to review the findings
and save the file again with `--update-baseline`. Older baselines that recorded
an unprefixed relative Dockerfile path on an image signature entry (such as
`Dockerfile` rather than `./Dockerfile`) are not normalized on load: no load
warning is printed, and those findings appear as new until you review them and
save the baseline again with `--update-baseline`.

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

`--offline` skips DockSec network lookups and uses the Trivy database already
on the runner. Set `TRIVY_DISABLE_TELEMETRY=true` to disable Trivy telemetry.
See [offline mode](/docs/privacy#offline-mode). Refresh the database on a schedule -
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
`--audit-log FILE` appends one NDJSON record per scan run to `FILE`.
Records are appended, never rewritten, so two scan runs produce two lines.
Utility exits before audit setup (`--help`, `--version`, argument-parse
errors, and the `doctor`/`install-skill`/`completion` subcommands - `install-skill`
rejects extra arguments rather than ignoring them) write no record:

```bash
docksec Dockerfile -i myapp:latest --fail-on high --audit-log audit.ndjson
```

Each record contains the UTC timestamp, DockSec version, scan mode, targets
(Dockerfile and compose file base names, image name or digest with any
userinfo stripped), severity counts, the
score and its `score_version`, waivers and disabled rules that were applied
(IDs and counts), the completeness status, and the exit code. With `--fix`
it also records the files edited and the findings count before and after.
Failed scans and `--fail-on` gate failures still append a record, as
do `--print-config-schema` and `--export-vex` when combined with
`--audit-log`; those records are marked `"scan_mode": "utility"` with a
complete completeness status, since no scan ran. Each record also carries `findings_total`
and an `error` category (`null` on success), and with `--fix` the
`fix` object records its status, `dry_run`, files edited, findings
before/after, `edits_applied` and the rules applied.

Records hold counts and identifiers rather than finding titles or file
content, and free-text fields are sanitized before writing: userinfo is
stripped from image references, paths are reduced to base names,
identifiers must match a strict allowlist, and the error field carries a
fixed category rather than raw exception or scanner text, with the usual
secret redaction applied on top. That is best-effort protection, not a
guarantee - a credential that happens to look like a rule ID cannot be
told apart from one - so treat audit logs as sensitive evidence.

Example record for the command above, gated by `--fail-on high`
(formatted for readability; on disk it is one line):

```json
{
  "audit_log_version": 1,
  "timestamp": "2026-12-26T00:00:00Z",
  "docksec_version": "2026.12.26",
  "scan_mode": "full",
  "targets": {"dockerfile": "Dockerfile", "image": "myapp:latest", "compose_file": null},
  "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0},
  "findings_total": 3,
  "score": 62.5,
  "score_version": 2,
  "waivers": {"count": 1, "ids": ["CVE-2026-0001"], "configured_ids": ["CVE-2026-0001"], "ignore_file": ".docksec-ignore.yml"},
  "disabled_rules": {"count": 0, "ids": [], "configured": []},
  "completeness": {"complete": true, "has_detection_gap": false, "has_remediation_gap": false, "gaps": []},
  "fix": null,
  "exit_code": 1,
  "error": null
}
```

If the audit path is unusable up front - unwritable, a FIFO, `/dev/null`
or another non-regular file - the run is a usage error and exits `2`
before scanning. At the end of the run, what happens depends on how the
append fails:

- **Nothing was written:** a clean run exits `3` instead of reporting
  success without evidence, and one follow-up append is attempted
  recording that failure with `exit_code: 3`, so the log never claims
  exit `0` for a run CI saw fail. If the follow-up also fails, no
  record is written and the failure is reported; the run still exits
  `3`. A run that already failed (gate `1`, usage `2`, scan failure
  `3`) keeps its exit code, with the same single follow-up attempt
  carrying that code.
- **A partial fragment was written:** it is left as-is - no second
  record after corrupt bytes - and the run exits non-zero (`3` for a
  clean run, otherwise its own code).
- **The record was written in full but syncing/closing it failed:**
  durability is unconfirmed, so a clean run exits `3` (a run that
  already failed keeps its code) and one follow-up record documenting
  the durability failure is attempted. The original record is not
  rewritten; the follow-up is the evidence that its durability could
  not be confirmed.

Interrupting the run (Ctrl-C) during the append itself attempts one
record carrying exit code `130` when nothing had landed yet.

The audit file's identity is pinned when the run starts and verified
again at append time, so a record can never be diverted into a
different file by a symlink or rename swap mid-scan. That means
rotating the log by renaming it and creating a new file *during* a
scan fails the append (non-zero exit, no record in either file)
rather than following the new file. Rotate between runs, or use
`copytruncate`-style rotation, which keeps the same file and so
does not disturb a scan in progress.
