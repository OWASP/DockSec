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

licenses:
  deny: [AGPL-3.0-only, AGPL-3.0-or-later]
  warn: [GPL-3.0-only]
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
| `licenses.enabled` | `--licenses` | Run Trivy's licence scanner for image scans |
| `licenses.deny` | - | Exact SPDX identifiers that become findings |
| `licenses.warn` | - | Exact SPDX identifiers reported only |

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

### Licence policy

Licence scanning is opt-in: pass `--licenses`, set `licenses.enabled: true`, or
list a deny/warn policy. `licenses.enabled: false` switches off
config-enabled scanning (a committed deny/warn list alone then does nothing),
but an explicit `--licenses` flag overrides it - CLI flags win over
`.docksec.yml` here as everywhere else - and still applies the committed
deny/warn lists, with the explicit-run semantics below (no image exits `3`,
separate cache key). Denied licences become `DOCKSEC-LICENSE-DENIED`
findings at HIGH severity and take part in `--fail-on`; warned licences appear
in the licence summary only. Identifiers are SPDX identifiers matched exactly,
including case and `-only` / `-or-later` suffixes, so list each variant your
policy covers. Compound SPDX expressions are evaluated once, classifying each
component against both lists: `A AND B` takes the worse outcome (both licences
apply, so `MIT AND AGPL-3.0-only` denies when AGPL is denied), `A OR B` takes
the better outcome (the recipient may choose, so `AGPL-3.0-only OR MIT` allows
and `AGPL-3.0-only OR GPL-3.0-only` warns when AGPL is denied and GPL is
warned), and `A WITH exception` keeps licence `A`'s outcome because the
exception modifies `A` rather than adding a licence. An expression that does
not parse falls back to its worst component, so a denied identifier in
malformed scanner output still gates. The summary is included in JSON,
Markdown and HTML reports and in `--json` output. The default scan is
unchanged when licence scanning is off.

Denied findings are a compliance signal, not vulnerabilities: they do not
move the security score, so enabling the policy or changing the deny list
never changes the score for the same image. They still gate via `--fail-on`
and appear in reports and SARIF (tagged `license`/`policy`, with no
CVSS-equivalent security severity). Licence findings also do not make a
skipped image scan measured: with no image vulnerability scan, the
vulnerability score axis stays unmeasured rather than reading as clean.

Denied findings honour `--severity` like every other finding: they are HIGH, so
`--severity CRITICAL` keeps them out of the findings (the licence summary still
reports them). `--fail-on` widens the scan severity to cover its threshold, so
`--severity CRITICAL --fail-on HIGH` still includes and gates on them.

A baseline identifies a denied licence by target, package and licence name. If
the licence on an accepted package changes, it counts as a new finding.

Licences come from image packages, so a run with no image cannot enforce the
policy. A policy enabled only in `.docksec.yml` is skipped with a note on
Dockerfile-only runs (including Dockerfile-only compose services) and the run
still succeeds. The deny list does not gate such a run, even with `--fail-on`
or `--incomplete-policy fail`. Passing `--licenses` explicitly with no image is a failure and
exits `3`, because the requested check could not run. A licence scan that
fails is reported separately from the vulnerability scan (`license_scan` in
`--json`, a `LICENSE_SCAN_FAILED` completeness gap) and also exits `3`; it does
not mark the image vulnerability scan as failed. The scan cache keys
explicit `--licenses` separately from a config-enabled policy, and a skipped
or failed licence outcome is never cached or replayed from the cache.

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
