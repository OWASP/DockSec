---
title: Configuration and waivers
sidebar_position: 3
---

# Configuration and waivers

## The config file

Commit a `.docksec.yml` at the root of your repository and the whole team - and
every CI job - scans under the same policy, instead of each developer passing
their own flags.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/OWASP/DockSec/main/docs/docksec-config-schema.json
severity: CRITICAL,HIGH
fail_on: HIGH
formats: [json, html]
output_dir: ./security-reports

rules:
  disabled:
    - compose-missing-healthcheck
```

Every setting is optional; anything you leave out falls back to the environment
variable and then to the built-in default. A full annotated example is in
[`examples/.docksec.yml`](https://github.com/OWASP/DockSec/blob/main/examples/.docksec.yml).

### Precedence

Highest priority first:

```text
CLI flag  >  environment variable  >  .docksec.yml  >  built-in default
```

So a committed `severity: LOW` is still overridden by `--severity CRITICAL` on
the command line, and by `DOCKSEC_DEFAULT_SEVERITY` in the environment.

### Discovery

DockSec looks for `.docksec.yml` (or `.docksec.yaml`) in the working directory
and then walks up to the repository root, so a service in a monorepo
subdirectory inherits the policy committed at the top level. The search stops at
the directory containing `.git`, so it never picks up a file from outside the
repository.

- `--config FILE` uses a specific file instead of searching.
- `--no-config` ignores any config file, for reproducible CI runs.

The config file in force is shown in the scan banner, so it is always clear
which policy was applied.

### Settings

| Setting | Equivalent flag | Notes |
| --- | --- | --- |
| `severity` | `--severity` | Severity levels for the image scan |
| `fail_on` | `--fail-on` | CI gate threshold |
| `formats` | `--format` | List form: `[json, html]` |
| `output_dir` | `--output-dir` | Report destination |
| `provider` | `--provider` | `openai`, `anthropic`, `google`, `ollama` |
| `model` | `--model` | Model name for the provider |
| `offline` | `--offline` | No network; skips AI and Docker Scout |
| `no_redact` | `--no-redact` | Do not mask secrets before the AI call |
| `no_cache` | `--no-cache` | Bypass the scan cache |
| `ignore_file` | `--ignore-file` | Waiver file path |
| `baseline` | `--baseline` | Baseline file path |
| `rules.disabled` | - | Rule IDs to switch off entirely |

An invalid config file - an unknown key, a bad severity - is a hard error that
exits `2` rather than a warning, so a broken policy file can never cause a scan
to run under rules the team did not commit.

### Editor autocomplete

The `# yaml-language-server:` comment on the first line gives completion and
inline validation in VS Code and JetBrains editors. The schema is
[`docs/docksec-config-schema.json`](https://github.com/OWASP/DockSec/blob/main/docs/docksec-config-schema.json)
and can be regenerated with `docksec --print-config-schema`.

### Disabling rules

`rules.disabled` switches a check off entirely, everywhere - it is removed
before scoring, reports, `--json`, and the `--fail-on` gate. Use it for checks
that do not apply to your environment. For individual findings your team has
triaged and accepted, prefer the [waiver file](#waivers), whose entries carry a
reason and an expiry date and so stay auditable.

## Waivers

`--ignore-file FILE` suppresses individual findings a team has triaged and
accepted. Unlike the [baseline](/docs/ci) (a point-in-time snapshot), the ignore
file is an explicit, reviewable list where every entry carries a reason and an
optional expiry date. If a `.docksec-ignore.yml` file exists in the current
directory, it is picked up automatically.

```yaml
# .docksec-ignore.yml
ignores:
  - id: CVE-2023-45853              # Trivy vulnerability ID or DockSec rule ID
    reason: "zlib CVE; code path not reachable, vendor fix pending"
    justification: vulnerable_code_not_in_execute_path  # optional; required for --export-vex
    expires: 2026-12-31              # optional; entry stops applying after this date
  - id: compose-missing-healthcheck
    reason: "healthchecks are handled by the orchestrator"
```

Suppressed findings are removed before scoring, reports, `--json` output, and
the `--fail-on` gate. Expired entries stop applying automatically (with a
warning), and entries without a reason are flagged so waivers stay auditable.
Commit the file to version control so suppressions are reviewed like any other
change.

### Exporting waivers as OpenVEX

`--export-vex FILE` writes the active waivers as an
[OpenVEX](https://github.com/openvex/spec) document, so other tools (Trivy,
Grype, Docker Scout, auditors) can read the team's triage decisions:

```bash
docksec --export-vex waivers.vex.json -i myapp:latest
docksec --export-vex waivers.vex.json -i myapp@sha256:... --ignore-file waivers.yml
```

Each CVE waiver becomes a `not_affected` statement: the vulnerability is the
waiver id, the product is the image (by `pkg:oci` digest when the reference
carries one, or `pkg:docker`, or the Dockerfile's file URI), the impact
statement is the waiver's `reason`, and the expiry date is carried in
`status_notes`. Expired waivers are not exported, and non-CVE rule ids
(compose or Dockerfile rules) are skipped with a warning because VEX describes
vulnerabilities.

The waiver must set `justification` to an
[OpenVEX justification label](https://github.com/openvex/spec#status-justifications).
A waiver without one is skipped with a warning rather than guessed at: a
reason like "accepted risk" or "vendor fix pending" is not a claim that the
code is absent, and a wrong label would make downstream tools suppress the CVE
as verified not affected.

```yaml
ignores:
  - id: CVE-2023-45853
    reason: "code path not reachable"
    justification: vulnerable_code_not_in_execute_path
    expires: 2027-01-31
```
