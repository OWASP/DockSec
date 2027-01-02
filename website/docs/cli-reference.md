---
title: CLI reference
sidebar_position: 1
---

# CLI reference

Generated from `docksec --help`. If this page and the tool disagree, the tool
is right - please [open an issue](https://github.com/OWASP/DockSec/issues).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean - no findings at or above `--fail-on` |
| `1` | Findings at or above `--fail-on` |
| `2` | Usage error - bad flags, missing or invalid input |
| `3` | Tool/runtime error - incomplete scan, missing image, or audit-log write failure |

Exit `3` is distinct on purpose: "could not look" is not "nothing found".

With `--audit-log`, an unusable audit path (unwritable, a FIFO,
`/dev/null`) is a usage error (`2`) before scanning. If the final
append writes nothing, a clean run exits `3` and attempts one
follow-up record documenting the failure; a run that already failed
keeps its code. A partial fragment is left as-is with a non-zero
exit, and a record written in full whose sync/close fails makes a
clean run exit `3` with a follow-up record documenting the
durability failure. Audit-log sanitization is best-effort, not a
guarantee - treat audit logs as sensitive evidence.

## Common invocations

```bash
docksec Dockerfile --scan-only                    # lint a Dockerfile
docksec Dockerfile -i myapp:latest --scan-only    # and scan the built image
docksec --image-only -i myapp:latest              # image only
docksec --compose docker-compose.yml --scan-only  # a whole stack
docksec Dockerfile --scan-only --fix --dry-run    # preview mechanical fixes
docksec Dockerfile --scan-only --fail-on high     # gate a build
docksec Dockerfile --scan-only --verify-images    # check who signed the base images
```

## Full options

```text
usage: docksec [-h] [-i IMAGE] [-c [COMPOSE]] [--ai-only] [--scan-only]
               [--image-only] [--provider {openai,anthropic,google,ollama}]
               [--model MODEL] [--compact-output]
               [--severity SEVERITY] [--fail-on SEVERITY] [--format FORMAT]
               [--output-dir DIR] [--json] [--sarif] [--sbom]
               [--sbom-format {cyclonedx,spdx}] [--sbom-check]
               [--offline] [--fix] [--dry-run] [--force] [--no-eol] [--no-epss]
               [--verify-images] [--no-kev]
               [--incomplete-policy {warn,fail}] [--no-redact] [--no-cache]
               [--ignore-file FILE] [--baseline FILE] [--update-baseline]
               [--config FILE] [--no-config] [--print-config-schema] [--quiet]
               [-v] [--log-file FILE] [--audit-log FILE] [--no-color]
               [--version]
               [dockerfile]

Docker Security Analysis Tool

positional arguments:
  dockerfile            Path to the Dockerfile to analyze (optional when using
                        --image-only or --compose)

options:
  -h, --help            show this help message and exit
  -i, --image IMAGE     Docker image name to scan
  -c, --compose [COMPOSE]
                        Path to docker-compose file to scan. If no path is
                        provided, auto-detects in current directory.
  --ai-only             Run only AI-based recommendations (requires
                        Dockerfile)
  --scan-only           Run only Dockerfile/image scanning (requires --image)
  --image-only          Scan only the Docker image without Dockerfile analysis
  --provider {openai,anthropic,google,ollama}
                        LLM provider to use (default: openai, can also set
                        LLM_PROVIDER env var)
  --model MODEL         Model name to use (e.g., gpt-6-luna, claude-haiku-4-5,
                        gemini-3.8-flash, llama3.1)
  --compact-output      Use compact output format (less verbose)
  --severity SEVERITY   Comma-separated severity levels to scan for (default:
                        CRITICAL,HIGH; or set DOCKSEC_DEFAULT_SEVERITY)
  --fail-on SEVERITY    Exit with code 1 if any finding is at or above this
                        severity (CRITICAL, HIGH, MEDIUM, or LOW)
  --format FORMAT       Comma-separated report formats to write: json, csv,
                        pdf, html, markdown (default: all)
  --output-dir DIR      Directory to write reports to (default:
                        ~/.docksec/results or DOCKSEC_RESULTS_DIR)
  --json                Print scan results as JSON to stdout (no report files
                        unless --format is also given)
  --sarif               Write a SARIF 2.1.0 report for GitHub Code Scanning
                        and other SARIF-compatible tools
  --sbom                Write an SBOM of the scanned image for supply-chain
                        tooling (requires an image; see --sbom-format)
  --sbom-format {cyclonedx,spdx}
                        SBOM format to write with --sbom: cyclonedx
                        (.cdx.json, default) or spdx (.spdx.json)
  --sbom-check          Write the SBOM and report which NTIA (2021) and CISA
                        (2026) minimum elements it is missing (implies --sbom;
                        CycloneDX only; does not change the exit code)
  --offline             Run without network access: use the local Trivy DB (no
                        DB update) and skip AI analysis
  --fix                 Apply the safe subset of the suggested Dockerfile
                        changes, keep a .bak, and re-scan to show the delta.
                        Refuses to run on a dirty git working tree unless
                        --force is given.
  --dry-run             With --fix, print the diff without writing anything
  --force               With --fix, apply changes even when the git working
                        tree has uncommitted changes to the target file
  --no-eol              Skip the end-of-life check of Dockerfile base images
                        against endoflife.date (only product names such as
                        "python" are ever sent; implied by --offline)
  --no-epss             Skip the EPSS exploitation-likelihood lookup and rank
                        findings by severity alone (only CVE IDs are ever
                        sent; implied by --offline)
  --verify-images       Verify the signatures and build provenance of the FROM
                        images and the -i image with cosign (needs cosign and
                        network access; also on when .docksec.yml has a
                        trust_policy)
  --no-kev              Skip the CISA KEV known-exploited lookup (only the
                        public feed is downloaded, nothing about the scan is
                        sent; --offline uses the cached feed only)
  --incomplete-policy {warn,fail}
                        What to do when a scanner could not run: 'warn'
                        reports the gap and continues (default), 'fail' exits
                        3 so CI cannot pass on an incomplete scan
  --no-redact           Do not mask secret-looking values before sending file
                        content to the AI provider
  --no-cache            Bypass the scan results cache and force a fresh scan
  --ignore-file FILE    Path to an ignore file listing findings to suppress
                        (default: .docksec-ignore.yml in the current
                        directory, if present)
  --export-vex FILE     Write the active ignore-file waivers as an OpenVEX
                        document to FILE and exit (needs --ignore-file or a
                        .docksec-ignore.yml, plus -i IMAGE or a Dockerfile to
                        record as the product)
  --baseline FILE       Path to a baseline file; with --fail-on, only findings
                        not present in the baseline trigger the gate
  --update-baseline     Write the current scan findings to --baseline instead
                        of gating against it
  --config FILE         Path to a DockSec config file (default: nearest
                        .docksec.yml, searching up to the repository root)
  --no-config           Ignore any .docksec.yml and use only flags,
                        environment variables, and defaults
  --print-config-schema
                        Print the JSON Schema for .docksec.yml to stdout and
                        exit
  --quiet               Reduce output to warnings, errors, and the result
                        summary
  -v, --verbose         Show INFO-level log lines on stderr
  --log-file FILE       Also append log lines to FILE, creating missing parent
                        directories; combine with --verbose to capture INFO-
                        level logs
  --audit-log FILE      Append one NDJSON audit record per scan run to FILE
                        (targets, severity counts, score, waivers,
                        completeness, --fix changes, exit code), creating
                        missing parent directories; records are appended,
                        never rewritten, and free-text fields are sanitized
  --no-color            Disable colored output (also honors the NO_COLOR env
                        var)
  --version             show program's version number and exit

Other commands: 'docksec doctor' checks the local setup; 'docksec install-skill'
writes AI-assistant skill files; 'docksec mcp' runs the MCP server for coding
assistants; 'docksec completion' prints a shell completion script.
```

## `docksec doctor`

Checks the local setup and prints a fix for anything that is not OK. It covers
Trivy (version, known-compromised releases, vulnerability DB age), Hadolint,
Docker daemon access, the AI provider (whether its API key variable is set, or
whether Ollama is reachable), the results directory, `.docksec.yml` and
`.docksec-ignore.yml`. API keys are never printed. It exits `1` if any check
fails; warnings alone exit `0`.

```text
usage: docksec doctor [-h] [--json] [--no-color] [--output-dir DIR]
```

## Shell completion

`docksec completion bash|zsh|fish` prints a completion script. For bash and zsh,
add `eval "$(docksec completion bash)"` (or `zsh`, after `compinit`) to your
shell's startup file. For fish, save the output as
`~/.config/fish/completions/docksec.fish`. The script is generated from the
installed version, so print a saved one again after an upgrade.

## Environment variables

| Variable | Effect |
| --- | --- |
| `DOCKSEC_RESULTS_DIR` | Where reports are written |
| `DOCKSEC_USE_CACHE` | `false` bypasses the scan cache |
| `DOCKSEC_CACHE_TTL_HOURS` | Cache lifetime, default 24 |
| `DOCKSEC_PULL_MISSING_IMAGES` | `false` fails instead of pulling a missing image |
| `DOCKSEC_DEFAULT_SEVERITY` | Default severity filter |
| `LLM_PROVIDER` / `LLM_MODEL` | AI provider selection |
| `DOCKSEC_TIMEOUT_LLM` | Seconds to wait on a stalled AI request, default 60 |
| `NO_COLOR` | Disables colour, same as `--no-color` |

`DOCKSEC_TIMEOUT_LLM` takes a whole number of seconds above zero. It is not a
cap on the total run time: a provider that keeps sending data can take longer.
When an AI request times out, the reports are still written and the run exits `3`.

Ollama loads a model before it answers, so a large model or a slow machine may
need a higher limit, for example `DOCKSEC_TIMEOUT_LLM=600`.

## Reports

Every scan writes four report files by default; `--format` picks a subset:

- **html**: an interactive report with severity cards, the score, a finding
  table with fixed versions, and the AI findings.
- **pdf**: a portable, presentation-ready document.
- **json**: scan metadata, severity counts and every finding. It follows the
  same [versioned schema](/docs/reading-output#output-schema-and-versioning) as
  `--json`, but leaves out some blocks, such as priority counts and exploit
  chains.
- **csv**: one row per finding. With zero findings DockSec still writes a
  header-only file, so automation never breaks on a missing file. It has no
  place for the scan status, so a header-only file can also mean that the scan
  failed. Check the exit code with `--incomplete-policy fail`, or
  `completeness` in the JSON report.
- **markdown**: opt-in. A severity summary and finding table that renders in
  pull request comments and CI job summaries.

The HTML and Markdown reports list up to 50 findings and the PDF up to 20:
known-exploited findings first, then by severity. JSON and CSV list all of them.

Two more are independent of `--format`, because they target tooling:

- `--sarif` writes SARIF 2.1.0 for GitHub Code Scanning; see
  [CI integration](/docs/ci).
- `--sbom` writes a CycloneDX SBOM (`<image>.cdx.json`) of the scanned image,
  produced by Trivy's exporter. It needs a single image (`-i`), so compose runs
  skip it. Feed it to Dependency-Track or any SBOM consumer.
  Add `--sbom-format spdx` to write an SPDX JSON document (`<image>.spdx.json`)
  instead. It lists packages, not vulnerabilities.
- `--sbom-check` writes the CycloneDX SBOM and reports which NTIA and CISA minimum
  elements it is missing. It does not read SPDX. See [SBOM check](./sbom-check).

## AI-assistant skills

`docksec install-skill` writes DockSec usage instructions into the context
files of common AI coding assistants, so an assistant working in your repo
knows how to run DockSec:

- `.claude/commands/docksec.md` (Claude Code `/docksec`)
- `.cursor/rules/docksec.mdc` (Cursor)
- `AGENTS.md` (Codex CLI), `GEMINI.md` (Gemini CLI)
- `.github/copilot-instructions.md` (GitHub Copilot)

The files are plain text you can review and commit; nothing is executed.
Re-running the command updates the DockSec section in place. In the last three
files that is the text from `## DockSec` to the next `#` or `##` heading, so
keep your own notes under another heading.

## MCP server

`docksec mcp` runs DockSec as a local [MCP](https://modelcontextprotocol.io)
server over stdio, so a coding assistant can run scans and read the JSON
results directly. It needs the `mcp` extra:

```bash
pip install "docksec[mcp]"
```

Tools: `scan_dockerfile(path)`, `scan_compose(path)`, `scan_image(image)` and
`explain_finding(id)`. Scans run with the AI pass off, paths must be inside the
folder the server starts in, and secrets are redacted from the results. A scan
that could not run every scanner is returned as an error, not as a result.

Claude Code:

```bash
claude mcp add docksec -- docksec mcp
```

Cursor (`.cursor/mcp.json`):

```json
{ "mcpServers": { "docksec": { "command": "docksec", "args": ["mcp"] } } }
```

VS Code / Copilot (`.vscode/mcp.json`):

```json
{ "servers": { "docksec": { "type": "stdio", "command": "docksec", "args": ["mcp"], "cwd": "${workspaceFolder}" } } }
```
