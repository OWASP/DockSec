<div align="center">

<picture>
  <source srcset="https://raw.githubusercontent.com/OWASP/DockSec/main/images/docksec-logo-for-github.png" media="(prefers-color-scheme: dark)">
  <img src="https://raw.githubusercontent.com/OWASP/DockSec/main/images/docksec-logo-for-github.png" alt="DockSec Logo" width="600">
</picture><br>
<img src="https://raw.githubusercontent.com/OWASP/DockSec/main/images/owasp-logo.png" alt="OWASP Logo" width="300">

# [DockSec](https://owasp.github.io/DockSec/)

**Docker security scanner that tells you what to fix first, and how.**

[![OWASP Lab](https://img.shields.io/badge/OWASP-Lab%20project-blue?style=for-the-badge)](https://owasp.org/www-project-docksec/) [![Build](https://img.shields.io/github/actions/workflow/status/OWASP/DockSec/python-app.yml?branch=main&style=for-the-badge&label=Build&color=blue)](https://github.com/OWASP/DockSec/actions) [![PyPI](https://img.shields.io/pypi/v/docksec?style=for-the-badge&color=blue)](https://pypi.org/project/docksec/) [![PyPI Downloads](https://img.shields.io/pepy/dt/docksec?style=for-the-badge&color=blue)](https://pepy.tech/project/docksec)
<br>[![OpenSSF Best Practices](https://img.shields.io/cii/level/12939?label=openssf%20best%20practices&style=for-the-badge)](https://www.bestpractices.dev/projects/12939) [![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)](https://github.com/OWASP/DockSec/blob/main/LICENSE) [![Slack](https://img.shields.io/badge/%23project--docksec-blue?label=slack&style=for-the-badge)](https://owasp.slack.com/archives/C0APXGCUW7M)

</div>

DockSec scans Dockerfiles, images and Docker Compose stacks with Trivy, Hadolint
and Docker Scout, then turns hundreds of findings into a short, ordered list:
which CVEs are known to have been exploited or have higher predicted
exploitation likelihood, which findings combine into an attack path, and the
exact change that fixes each one. An optional AI pass explains the
results in plain English. Scanners run on your machine, but a default scan also
uses the network: what it sends, and how to turn it off, is in
[Data flow and privacy](https://owasp.github.io/DockSec/docs/privacy).

<div align="center">
  <img src="https://raw.githubusercontent.com/OWASP/DockSec/main/images/demo.gif" alt="DockSec scanning a Dockerfile, then previewing its automatic fixes" width="900">
</div>

## Quick start

DockSec needs Python 3.12+ and [Trivy](https://trivy.dev/latest/getting-started/installation/).
[Hadolint](https://github.com/hadolint/hadolint#install) is needed for Dockerfile
linting and Docker for image scans. `python -m docksec.setup_external_tools`
installs Trivy and Hadolint for you.

```bash
pip install docksec            # scan-only core, no API key needed
pip install "docksec[ai]"      # adds the AI pass

docksec Dockerfile --scan-only
```

Or run the container image, which bundles pinned Trivy and Hadolint:

```bash
docker run --rm -v "$PWD":/work -w /work ghcr.io/owasp/docksec:latest Dockerfile --scan-only
```

The image is multi-arch (amd64, arm64), also published as `owasp/docksec`, and
carries a build provenance attestation
(`gh attestation verify oci://ghcr.io/owasp/docksec:latest --repo OWASP/DockSec`).
Pin a version such as `ghcr.io/owasp/docksec:2026.12.30` in CI.

Or add the GitHub Action:

```yaml
- uses: OWASP/DockSec@v2026.12.30
  with:
    dockerfile: Dockerfile
    scan_only: 'true'
    fail_on: HIGH
```

## Common commands

```bash
docksec Dockerfile --scan-only                     # Dockerfile only, no API key
docksec Dockerfile -i myapp:latest                 # Dockerfile + image CVEs + AI pass
docksec --compose docker-compose.yml --scan-only   # every service, plus exploit chains
docksec Dockerfile --scan-only --fail-on high      # exit 1 on HIGH or above, for CI
docksec Dockerfile --scan-only --sarif             # SARIF for GitHub Code Scanning
docksec Dockerfile --scan-only --fix --dry-run     # preview the safe automatic fixes
docksec -i myapp:latest --image-only --offline     # air-gapped, local Trivy DB only
docksec --export-vex waivers.vex.json -i myapp:latest  # waivers as an OpenVEX document
docksec doctor                                     # check the local setup
docksec completion bash                            # shell completion (bash, zsh, fish)
docksec Dockerfile --scan-only --audit-log audit.ndjson  # append-only audit evidence per scan run
docksec mcp                                        # MCP server for coding assistants
```

Every flag is in the [CLI reference](https://owasp.github.io/DockSec/docs/cli-reference).

## What you get

- **Priority, not volume.** CVEs in CISA's
  [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  of known-exploited vulnerabilities are always Fix Now; the rest are ranked
  by severity and [EPSS](https://www.first.org/epss/) predicted exploitation
  likelihood, prioritising higher severity findings with higher predicted
  likelihood. `--no-kev` turns the KEV lookup off.
- **Exploit chains.** Compose findings that combine into one attack path, such
  as a published port on a service that mounts the Docker socket, are reported
  as a single chain with the one change that breaks it.
- **Fixes you can run.** Upgrade commands and Dockerfile or compose edits, with
  how many findings each resolves. `--fix` applies the safe subset and keeps a
  `.bak`.
- **Built for CI.** `--fail-on` exit codes, baseline mode that gates only on new
  findings, waivers with a reason and an expiry, `--json`, SARIF, a CycloneDX
  or SPDX SBOM, and an OpenVEX export of the waivers.
- **Honest output.** A deterministic 0-100 score, and coverage notes that say
  what the scan could not check.
- **Local first, not offline by default.** The scanners run on your machine and
  DockSec collects no usage data. A default scan can still pull missing images,
  download the Trivy database and the KEV catalog, send CVE IDs to the EPSS
  service and base image product names to endoflife.date, and run Docker Scout on
  `-i` images if it is installed. `--offline` turns these off. Trivy also sends its
  own anonymous usage data, even with `--offline`, unless you set
  `TRIVY_DISABLE_TELEMETRY=true`.
- **AI on your terms.** Secrets are redacted before anything reaches an AI
  provider, and `--provider ollama` keeps the AI pass on your own hardware.

## AI analysis

The AI pass reads the scanner output and explains it: what each finding means
for your setup and how to fix it. Set a key for one provider and drop
`--scan-only`:

```bash
export OPENAI_API_KEY="sk-..."        # or ANTHROPIC_API_KEY, GOOGLE_API_KEY
docksec Dockerfile

docksec Dockerfile --provider anthropic --model claude-sonnet-5
docksec Dockerfile --provider ollama --model llama3.1   # fully local, no key
```

What is sent, and when, is described in
[Data flow and privacy](https://owasp.github.io/DockSec/docs/privacy).

## Documentation

The full documentation is at **[owasp.github.io/DockSec](https://owasp.github.io/DockSec/)**.

| Guide | What it covers |
| --- | --- |
| [Get started](https://owasp.github.io/DockSec/docs/getting-started) | Install, first scan, gating a build |
| [Reading the output](https://owasp.github.io/DockSec/docs/reading-output) | Score, priority tiers, fix plan, coverage notes |
| [CI integration](https://owasp.github.io/DockSec/docs/ci) | GitHub Actions, GitLab, Jenkins, Azure Pipelines, SARIF, baselines |
| [Configuration and waivers](https://owasp.github.io/DockSec/docs/configuration) | `.docksec.yml`, `.docksec-ignore.yml` |
| [Exploit chains](https://owasp.github.io/DockSec/docs/exploit-chains) | Cross-service attack paths, and their limits |
| [What it does not do](https://owasp.github.io/DockSec/docs/limitations) | The limits, stated plainly |
| [Comparisons](https://owasp.github.io/DockSec/docs/comparison) | Trivy, Snyk, Docker Scout, Grype, Dependabot, Hadolint |
| [Compose rule reference](https://github.com/OWASP/DockSec/blob/main/docs/rules/README.md) | Every compose rule, and when keeping it is reasonable |
| [Examples](https://github.com/OWASP/DockSec/blob/main/examples/README.md) | Dockerfiles and compose stacks with their expected findings |

## Contributing

Issues labelled [good first issue](https://github.com/OWASP/DockSec/labels/good%20first%20issue)
are a good place to start. Read the [contributing guide](https://github.com/OWASP/DockSec/blob/main/CONTRIBUTING.md) and the
[code of conduct](https://github.com/OWASP/DockSec/blob/main/CODE_OF_CONDUCT.md), and see [ROADMAP.md](https://github.com/OWASP/DockSec/blob/main/ROADMAP.md) for
where the project is heading. DockSec is applying to Google Summer of Code 2027;
see the [GSoC proposal page](https://github.com/OWASP/DockSec/blob/main/docs/gsoc-2027.md) and
[#262](https://github.com/OWASP/DockSec/issues/262).

## Community

- [Advait Patel](https://github.com/advaitpatel), project lead
- [Arkadii Yakovets](https://github.com/arkid15r), project co-lead

Find us on [OWASP Slack (#project-docksec)](https://owasp.slack.com/archives/C0APXGCUW7M)
and the [OWASP project page](https://owasp.org/www-project-docksec/).
Changes are listed in the [changelog](https://github.com/OWASP/DockSec/blob/main/CHANGELOG.md), and sponsorship options in
[SPONSORSHIP.md](https://github.com/OWASP/DockSec/blob/main/SPONSORSHIP.md).
