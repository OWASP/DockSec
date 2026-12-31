# DockSec Roadmap

Share feedback on the general backlog in a
[GitHub issue](https://github.com/OWASP/DockSec/issues) or in
[#project-docksec](https://owasp.slack.com/archives/C0APXGCUW7M) on OWASP Slack.

Dates are intentionally absent: items ship when they are ready. Completed work moves to
the [CHANGELOG](CHANGELOG.md).

## Near term

- **Reusable pull request comment guidance.** Document how repositories using the
  GitHub Action can adapt the existing two-stage [scan](.github/workflows/pr-scan.yml)
  and [comment](.github/workflows/pr-comment.yml) workflows to post priority tiers
  and exploit chains while treating fork results as untrusted data.
- **Faster compose scans.** Scan services in parallel instead of serially.

## Reserved for GSoC 2027

Daemonless registry scanning and measured base-image advice are the
[2027 proposal scope](docs/gsoc-2027.md). See [#262](https://github.com/OWASP/DockSec/issues/262)
for discussion and the [contribution policy](CONTRIBUTING.md#google-summer-of-code-2027)
for when implementation opens.

## Later

- **Scan history and trend tracking.** Keep local scan snapshots and show
  comparable deltas for the same image or service over time.
- **Policy packs.** Named profiles that map findings to container security guidance, with source references in the
  reports.
- **A bundled offline advisory database.** Today `--offline` relies on a previously
  downloaded Trivy database, so air-gapped use carries a precondition.
- **Reachability signal.** Whether a vulnerable package is actually on the
  `CMD`/`ENTRYPOINT` path, rather than a build-stage artifact that never ships.
- **Exploit chains beyond Compose.** Chains spanning a Dockerfile and a compose file,
  and eventually Kubernetes manifests - the differentiator there would be cross-resource
  chain analysis, not the detection itself.

## Recently shipped

- **Audit log.** Opt-in append-only NDJSON records capture scan outcomes,
  coverage gaps, and changes.
- **Versioned JSON output.** The [v1 schema](docs/output-schema/v1.json) defines
  the machine-readable scan contract.

See the [2026.12.25 release notes](CHANGELOG.md#20261225) and the
[CHANGELOG](CHANGELOG.md) for detail. This release added the
[documentation site](https://owasp.github.io/DockSec/) and Docker Hub publishing for
the container image.

Earlier headline changes since 2026.8.19 include the following:

- **Dockerfile findings are first-class.** Hadolint and Trivy's config scanner both run
  and produce structured findings, so Dockerfile issues participate in `--fail-on`,
  `--json`, SARIF and the reports. CI could previously pass on a root-user Dockerfile
  shipping a plaintext credential.
- **EPSS priority tiers.** Every CVE is ranked by severity combined with exploitation
  likelihood: `Fix Now`, `Fix Soon`, `Monitor`, `Low Priority`. Only CVE IDs are sent,
  and `--offline` or `--no-epss` disables the lookup entirely.
- **Cross-service exploit chains.** Separate findings that combine into one attack path
  are reported as a chain, with the services involved and the single change that breaks
  it. Rule-based, so it works offline and without an API key.
- **The AI pass analyses the scan.** It now receives the CVE list, the Dockerfile
  misconfigurations with line numbers, and the compose topology, and returns typed
  findings rather than free text.
- **`--fix`.** Applies the mechanical subset of the suggested Dockerfile changes, keeps
  a `.bak`, re-scans, and reports the delta. Refuses to edit a dirty working tree.
- **Scan completeness.** A scan that could not complete says so, and
  `--incomplete-policy fail` exits non-zero rather than reporting a clean result.
- **Deterministic scoring.** Identical inputs always produce an identical score; the
  model is no longer asked for one.
- **The container image works and is published** to `ghcr.io/owasp/docksec`, multi-arch,
  with build provenance attestation. The previous image shipped without Trivy.
- **Documentation**: a page per compose rule, CI guides for Jenkins, GitLab, Azure
  Pipelines and pre-commit, and a 15-minute evaluation guide.
