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

Relative `ignore_file` and `baseline` paths are read from the folder of the config
file. Paths given as flags are read from the working directory.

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
| `verify_images` | `--verify-images` | Verify who signed the base images |
| `trust_policy` | - | [Expected signers](#verifying-base-images); turns `verify_images` on |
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

## Verifying base images

`--verify-images` checks who signed each `FROM` image, and the image passed with
`-i`, using [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
2.6 or later. It is off by default, because many public images, including the
Docker Official Images, are not signed with cosign.

A trust policy says who you expect the signer to be. Adding one to `.docksec.yml`
also turns the check on:

```yaml
trust_policy:
  # Images your own GitHub Actions workflow signs
  - image: ghcr.io/acme/*
    issuer: https://token.actions.githubusercontent.com
    subject: https://github.com/acme/images/.github/workflows/release.yml@refs/heads/main
  # Any workflow of one repository
  - image: ghcr.io/acme/tools/*
    issuer: https://token.actions.githubusercontent.com
    subject_regexp: https://github\.com/acme/tools/\.github/workflows/.*
```

| Key | Meaning |
| --- | --- |
| `image` | Repository pattern without a tag. `*` matches anything, including `/`. `python` and `docker.io/library/python` are the same image. |
| `issuer` | OIDC issuer of the signing certificate |
| `subject` | Exact identity of the signer |
| `subject_regexp` | Regular expression for the identity, instead of `subject`. It has to match all of it. |

If several entries match an image, one matching signer is enough. Expected
signers for `gcr.io/distroless/*` and `cgr.dev/chainguard/*` are built in, as
their publishers document them. Your own entries replace them for the images they
match.

To see who signed an image, so that you can compare it with what the publisher
documents:

```bash
cosign verify IMAGE --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'
```

Each image gets one of these results, also in the `image_signatures` list of the
JSON output:

| Status | Meaning | Finding |
| --- | --- | --- |
| `verified` | Signature or SLSA provenance from an expected signer | - |
| `unexpected_signer` | Signed by somebody else, or with a key pair | `image-unexpected-signer`, HIGH |
| `unsigned` | No signature and no provenance | `image-unsigned`, MEDIUM |
| `signed` | Signed, but no entry covers this image | - |
| `not_checked` | No answer, with the reason | - |

`not_checked` is never reported as unsigned or as verified. What it does to the
exit code depends on the reason:

- **The check failed**, for example because the registry did not answer or
  `FROM ${BASE}` has no default: the scan is incomplete and exits `3`.
- **cosign is not installed, or the scan is of a Compose file**: the scan
  continues and lists a coverage gap. In CI, add `--incomplete-policy fail` so
  that this exits `3` too.
- **`--offline`, an image that was never pushed, or a key-pair signature on an
  image without a policy entry**: a coverage note.

Things to know:

- A tag is verified as it points now. Pin the digest in `FROM` to be sure that
  the build uses the image that was verified.
- `ARG` defaults are used to resolve `FROM ${BASE}`. Values you pass with
  `docker build --build-arg` are not known to DockSec.
- Only identity-based (keyless) signatures are verified, not key pairs.
- Images of a Compose file and `COPY --from=<image>` are not covered.
- The DockSec container image does not include cosign.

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

If no waiver qualifies, DockSec writes nothing, leaves an existing `FILE` as it
is and exits 2, because an OpenVEX document needs at least one statement.

## Scanner safety

DockSec runs the Hadolint and Trivy binaries it finds, so it checks the release of
Trivy before any scan:

- **A compromised release is refused.** Trivy `0.69.4`, `0.69.5` and `0.69.6`
  published compromised artifacts (GHSA-69fq-xp46-6x23). Nothing is scanned and
  DockSec exits `3`, naming the release it read and the advisory.
- **A version that cannot be read is refused too**, for the same reason. The
  message says so; install a released Trivy binary.
- **A missing binary is a different message, not a different code**: it reports
  `Missing required tools: trivy` with install instructions and also exits `3`,
  because nothing was scanned. The code says "cannot run"; the message says why.

The check reads `trivy --version`, and accepts the forms real builds print: a
`Version: X.Y.Z` line (indented, `v`-prefixed or not), or `trivy X.Y.Z`. The
compromised set is compared on the `X.Y.Z` core, so a rebuilt or vendor-patched
artifact of one of those releases is refused with whatever suffix it reports.
There is no flag to skip the check.

### Trivy and Hadolint settings

Trivy reads `TRIVY_*` environment variables and a `trivy.yaml` file. DockSec
decides which of these settings reach Trivy, and a warning names the others:

| Setting | `trivy.yaml` in the current directory | `TRIVY_*` variables, or a file named in `TRIVY_CONFIG` |
| --- | --- | --- |
| Registry login, timeout, log level, telemetry | Applied | Applied |
| What the scan is checked against: database and checks repositories, cache, server, registry mirrors, platform, image source, certificates | Not applied | Applied |
| What is reported, such as `severity`, `scan.scanners` or `vulnerability.ignore-unfixed` | Not applied | Not applied |

A `trivy.yaml` in the current directory can belong to the project being scanned,
so it cannot choose its own vulnerability database. If you trust the file, for
example because it names your database mirror, set `TRIVY_CONFIG=trivy.yaml`.

`.trivyignore`, `.hadolint.yaml` and `HADOLINT_*` variables still work. When they
remove a finding or lower its severity, DockSec counts it and reports the scan as
incomplete with the gap `FINDINGS_HIDDEN_BY_SCANNER_SETTINGS`, so
`--incomplete-policy fail` exits `3`. To accept a finding without a gap, add it to
[`.docksec-ignore.yml`](#waivers). Ignore comments inside the Dockerfile are
applied and not counted.

If the ignore file named in `TRIVY_IGNOREFILE` or `ignorefile` does not exist,
DockSec prints a warning and uses no ignore file, not even `.trivyignore`.
