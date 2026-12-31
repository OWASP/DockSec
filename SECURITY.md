# Security Policy

## Supported Versions

DockSec uses calendar versioning (YYYY.MM.DD).

Only the latest released version receives security fixes.
Users running older versions should upgrade to the
[latest release](https://github.com/OWASP/DockSec/releases/latest) to receive security updates.

## Reporting a Vulnerability

We take the security of DockSec seriously. If you believe you have found a security vulnerability, please report it to us as described below.

### Where to Report

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please report them via one of the following methods:

1. **Email**: Send an email to [advaitpa93@gmail.com](mailto:advaitpa93@gmail.com) with the subject line "SECURITY: [Brief Description]"
2. **GitHub Security Advisory**: Use GitHub's private vulnerability reporting feature at https://github.com/OWASP/DockSec/security/advisories/new

### What to Include

Please include the following information in your report:

- **Type of vulnerability** (e.g., code injection, privilege escalation, data exposure)
- **Full paths** of source file(s) related to the vulnerability
- **Location** of the affected source code (tag/branch/commit or direct URL)
- **Step-by-step instructions** to reproduce the issue
- **Proof-of-concept or exploit code** (if possible)
- **Impact** of the vulnerability and how an attacker might exploit it
- **Any possible mitigations** you've identified

### Response Timeline

We will make every effort to respond to your report according to the following timeline:

- **Within 48 hours**: We will acknowledge receipt of your vulnerability report
- **Within 7 days**: We will send an assessment of the vulnerability and an expected timeline for a fix
- **Within 30 days**: We will release a fix or provide a detailed explanation if we disagree that it's a vulnerability

### Disclosure Policy

- We request that you give us reasonable time to investigate and fix the vulnerability before public disclosure
- We will credit you in the security advisory (unless you prefer to remain anonymous)
- We follow a coordinated disclosure process and will work with you on the timing of public disclosure

## Security model

DockSec reads Dockerfiles, Compose files, container images, scanner output, and
project configuration. Treat input content and tool responses as untrusted.
Registry and scanner tools may make network requests. The optional provider
analysis adds a separate boundary for redacted scan context. Reports, caches,
and audit records can contain sensitive information, including package names,
file paths, and deployment details. Restrict access and review them before sharing.

[Data flow and privacy](website/docs/privacy.md) documents what each component
sends and the settings for limiting that traffic.

## Engineering standards

1. **S1. Treat scanned content as data.** Scanner invocations use argument lists,
   without shell evaluation. Keep scanner execution bounded and handle malformed
   results as errors or coverage gaps. Dockerfile instructions, Compose commands,
   and proposed fixes do not become commands for the scanner to run.
2. **S2. Protect credentials and scan data.** Redact supported secret patterns
   before provider requests unless the user explicitly disables redaction. Treat
   redaction as a safeguard and document its limits. Keep credential values out of
   diagnostics and test fixtures. Escape untrusted content for its output format
   and keep generated artifacts local unless a workflow explicitly publishes them.
3. **S3. Keep decisions deterministic.** Provider text can supply explanation.
   Severity gates, scoring, and automated edits depend on the supported local
   scan and rule pipeline. A detection gap must remain visible. Preserve the
   strict incomplete-scan gate and keep incomplete runs from replacing baselines.
4. **S4. Respect network settings.** DockSec adds no usage telemetry. Preserve
   the restrictions of `--offline` for lookups, image pulls, and provider calls.
   External scanners have their own settings. For example, the privacy guide
   documents Trivy telemetry and the switch used to disable it. Verify effective
   network isolation before making a zero-egress guarantee.
5. **S5. Verify shipped tools and artifacts.** Use the versions and verification
   mechanisms in [the scanner installer](docksec/setup_external_tools.py),
   [the container build](Dockerfile), and [the release workflows](.github/workflows/).
   Preserve published integrity checks and provenance when changing distribution.
6. **S6. Separate untrusted CI code from privileged operations.** Use least
   privilege and the existing [code owner review](.github/CODEOWNERS). Keep
   fork-controlled inputs away from credentials and write access. Treat
   artifacts consumed by privileged workflows as untrusted input.
7. **S7. Require deliberate writes.** Keep edits opt-in, constrain their target,
   preserve backups, and rescan where supported. Test changes with a harmless
   build and startup check when they affect Dockerfile behavior.

Use focused regression tests with synthetic inputs when changing a trust
boundary. See [ARCHITECTURE.md](ARCHITECTURE.md) for where these rules apply.

## Security Testing

We encourage security researchers to test DockSec for vulnerabilities. Our testing recommendations:

### In Scope

- Input validation vulnerabilities
- Code injection attacks
- Path traversal issues
- Privilege escalation
- Information disclosure
- Authentication/authorization bypasses

### Out of Scope

- Social engineering attacks
- Physical attacks
- Denial of Service (DoS) attacks against third-party services
- Issues in dependencies (report these to the respective projects)

## Recognition

We believe in recognizing security researchers who help make DockSec more secure:

- Security researchers will be credited in our security advisories (with permission)
- Significant contributions may be featured in our README and documentation
- We will work with you on the disclosure timeline and content

## Questions?

If you have questions about this security policy or DockSec's security in general, please:

1. Review our documentation
2. Check existing GitHub issues
3. Contact us at advaitpa93@gmail.com
