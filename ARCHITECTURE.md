# DockSec architecture

DockSec is a Python CLI that runs container security scanners and turns their findings into a prioritised fix plan. Trivy supplies package vulnerability matches. Hadolint and Trivy check Dockerfiles, and DockSec adds local rules and Compose configuration analysis. The deterministic path is available through `--scan-only`.

## Scan flow

```mermaid
flowchart LR
    Inputs["CLI and project configuration"] --> Scan["Scanner adapters and Compose rules"]
    Scan --> Findings["Normalised findings and scanner status"]
    Findings --> Triage["Waivers, enrichment, score and coverage"]
    Triage --> Outputs["Terminal and structured reports"]
    Triage --> AI["Optional analysis of redacted context"]
    AI --> Outputs
    Triage --> Gate["Baseline and CI exit status"]
    Outputs --> Fix["Opt-in Dockerfile edits and rescan"]
```

The graph shows data dependencies. The CLI controls when reports, writes, and gates run.

1. [CLI and project config](docksec/cli.py) choose the input, mode, scanners, severity scope, and network settings. [Project config](docksec/project_config.py) reads repository preferences against the [config schema](docs/docksec-config-schema.json). Explicit CLI choices take precedence.
2. [Image scanner](docksec/docker_scanner.py) manages local images, Trivy, the result cache, and optional Docker Scout. [Dockerfile findings](docksec/findings.py) combines Hadolint, Trivy configuration results, and local Dockerfile checks. [Trivy settings](docksec/trivy_settings.py) starts Trivy and decides which settings from `trivy.yaml` and the environment it gets. [Compose scanning](docksec/compose_scanner.py) checks the configuration, calls scanners for known service inputs, and records skipped or failed targets.
3. When requested, [image provenance](docksec/provenance.py) contributes signature results. The pipeline applies [waivers](docksec/ignore.py) and disabled rules before prioritisation. [EPSS](docksec/epss.py) and [KEV](docksec/kev.py) add advisory context. [End-of-life checks](docksec/eol.py) add base-image lifecycle context. [Completeness](docksec/completeness.py) records detection and remediation gaps.
4. [Scoring](docksec/score_calculator.py) uses deterministic inputs. [Compose chain rules](docksec/chains.py) correlate supported configuration evidence. [AI analysis](docksec/ai_analysis.py) can add context from the configured provider, and [redaction](docksec/redact.py) masks supported secrets before the provider request. The provider has no authority to execute commands or choose the deterministic score.
5. [Remediation](docksec/remediation.py) groups candidate upgrades and edits. [Output](docksec/output.py) and [report generation](docksec/report_generator.py) present the results. [OpenVEX](docksec/vex.py) exports qualifying waivers, and [SBOM checks](docksec/sbom_check.py) evaluate inventory documents. The [baseline](docksec/baseline.py) scopes the CI gate to new or worsened findings. With explicit `--fix`, [autofix](docksec/autofix.py) applies supported Dockerfile edits, keeps a backup, and rescans. The optional [audit log](docksec/audit_log.py) records the outcome.

For a Dockerfile-only run, the image vulnerability scan is outside the requested scope. For Compose, a missing declared local Dockerfile or an unresolved include can leave a detection gap even when other services were scanned. Use [the limitations guide](website/docs/limitations.md) to interpret those cases.

## Repository map

| Area | Source |
| --- | --- |
| CLI, scanner adapters, scoring, and renderers | [docksec/](docksec/) and the [HTML template](docksec/templates/report.html.j2) |
| Machine-readable contracts and rule explanations | [Output schema v1](docs/output-schema/v1.json), [config schema](docs/docksec-config-schema.json), and [rule reference](docs/rules/README.md) |
| User guides and design tokens | [Docusaurus site](website/), [website docs](website/docs/), and [design system](DESIGN-SYSTEM.md) |
| Unit tests, golden outputs, and release QA | [tests/](tests/), [tests/golden/](tests/golden/), and [qa/](qa/) |
| GitHub Action and release packaging | [action.yml](action.yml), [entrypoint.sh](entrypoint.sh), [Dockerfile](Dockerfile), and [workflows](.github/workflows/) |

## Contracts and boundaries

- Keep finding identifiers and supported JSON fields compatible with [the published schema](docs/output-schema/v1.json). `schema_version` identifies the output contract. `score_version` identifies the scoring model.
- Preserve exit meanings. A normal scan can succeed with findings. A severity gate uses exit `1`, usage errors use `2`, and incomplete or failed scans can exit `3`. See the [CLI reference](website/docs/cli-reference.md) for mode-specific behavior.
- See [SECURITY.md](SECURITY.md#engineering-standards) for trust boundaries, publication controls, and the distinction between offline mode and third-party tool traffic.

## Extending DockSec

- **Compose rule.** Add the check to [compose_scanner.py](docksec/compose_scanner.py). Test a positive case and a near miss in [test_compose_scanner.py](tests/test_compose_scanner.py). Give the rule a stable ID and document it in the [repository rules](docs/rules/README.md) and [website rules](website/docs/rules/index.md). Update [the example expectations](examples/README.md) when a bundled example changes.
- **Provider.** Put authentication and settings in [config_manager.py](docksec/config_manager.py) and the provider adapter in [utils.py](docksec/utils.py). Reuse the structured analysis and redaction boundary. Add mocked provider tests in [test_utils.py](tests/test_utils.py) and [test_ai_analysis.py](tests/test_ai_analysis.py), and update [privacy guidance](website/docs/privacy.md) if data flow changes.
- **Output format.** Render from the same findings and completeness record in [report_generator.py](docksec/report_generator.py). Register it through [the CLI](docksec/cli.py). Add coverage in [test_report_generator.py](tests/test_report_generator.py) and update [golden outputs](tests/golden/) when an existing contract changes.
