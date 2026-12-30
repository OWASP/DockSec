# Contributing to DockSec

First off, thank you for considering contributing to DockSec!

It's people like you that make DockSec such a great tool. We welcome contributions from everyone, whether you're fixing a typo, reporting a bug, or implementing a major new feature.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [How Can I Contribute?](#how-can-i-contribute)
- [Reporting Bugs](#reporting-bugs)
- [Suggesting Features](#suggesting-features)
- [Your First Code Contribution](#your-first-code-contribution)
- [Pull Requests](#pull-requests)
- [Development Setup](#development-setup)
- [Code Style Guidelines](#code-style-guidelines)
- [Testing](#testing)
- [Documentation](#documentation)
- [Community](#community)

## Code of Conduct

This project and everyone participating in it is governed by our commitment to fostering an open and welcoming environment. By participating, you are expected to uphold this code:

- **Be respectful** and inclusive
- **Be collaborative** and constructive
- **Focus on what is best** for the community
- **Show empathy** towards other community members

## How Can I Contribute?

The following diagram illustrates the complete contribution workflow:

```mermaid
flowchart TD
    Start([Start]) --> CreateIssue[Create New Issue]
    Start --> FindIssue[Find Existing Issue]
    CreateIssue --> GetAssigned[**Get Assigned to Issue**]
    FindIssue --> GetAssigned
    GetAssigned --> ResolveIssue[**Resolve Issue**<br/>work on code/docs/tests]

    ResolveIssue --> RunChecks{**Run `make check-test`**<br/>locally!}
    RunChecks -->|Fails| WP1[ ]
    RunChecks -->|Passes| PushChanges[**Push Changes to<br/>GitHub Fork Branch**]
    WP1 -.-> ResolveIssue

    PushChanges --> CreatePR[Create Pull Request]
    CreatePR --> WaitAutoChecks[**Wait for Automated Checks**]
    
    WaitAutoChecks --> RequestReview[Request Review from<br/>Project Maintainers]
    RequestReview --> WaitMaintainer[Wait for Maintainers' Comments]

    WaitMaintainer --> HasMaintainerComments{**Resolved?**}
    HasMaintainerComments -->|No| ResolveIssue
    HasMaintainerComments -->|Yes| CheckCI{**CI/CD Passing?**}

    CheckCI -->|Yes| ReadyMerge([PR Ready for Merge])
    CheckCI -->|No| ResolveIssue

    style Start fill:#4caf50,stroke:#2e7d32,stroke-width:2px,color:#ffffff
    style ReadyMerge fill:#4caf50,stroke:#2e7d32,stroke-width:2px,color:#ffffff
    style ResolveIssue fill:#ff9800,stroke:#f57c00,stroke-width:2px,color:#000000
```

### Reporting Bugs

Before creating bug reports, please check existing issues to avoid duplicates. When you create a bug report, include as many details as possible:

1. **Use a clear and descriptive title**
2. **Describe the exact steps to reproduce the problem**
3. **Provide specific examples** (commands, Dockerfiles, etc.)
4. **Describe the behavior** you observed and what you expected
5. **Include screenshots or error messages** if applicable
6. **Specify your environment** (OS, Python version, DockSec version)

Use our [Bug Report Template](.github/ISSUE_TEMPLATE/bug_report.md) when creating issues.

### Suggesting Features

Feature suggestions are welcome! Before creating a feature request:

1. **Check if the feature already exists** in the latest version
2. **Search existing issues** to see if someone else suggested it
3. **Provide a clear use case** for the feature
4. **Explain why this feature would be useful** to most users

Use our [Feature Request Template](.github/ISSUE_TEMPLATE/feature_request.md).

### Your First Code Contribution

Unsure where to begin? Look for issues labeled:

- `good first issue` - Good for newcomers
- `help wanted` - Issues where we need community help
- `documentation` - Documentation improvements

Optional: [star DockSec on GitHub](https://github.com/OWASP/DockSec) if it helps your work.
Stars help others discover the project.

### Pull Requests

1. **Fork the repository** and create your branch from `main`
2. **Make your changes** following our code style guidelines
3. **Add or update tests** as needed
4. **Update documentation** if you changed functionality
5. **Ensure all tests pass** before submitting
6. **Write a clear commit message** describing your changes
7. **Submit a pull request** using our PR template

## Development Setup

### Prerequisites

- Python 3.12 or higher
- Git
- Docker (for testing image scanning)
- Trivy and Hadolint (for full functionality)

### Setup Steps

1. **Clone your fork**:
   ```bash
   git clone https://github.com/YOUR_USERNAME/DockSec.git
   cd DockSec
   ```

2. **Create a virtual environment**:
   ```bash
   python -m venv venv
   
   # On Windows
   venv\Scripts\activate
   
   # On macOS/Linux
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -e ".[ai,dev]"
   ```

4. **Install external tools** (optional, for full testing):
   ```bash
   python -m docksec.setup_external_tools
   ```

5. **Set up environment variables**:
   ```bash
   cp .env.example .env
   # Edit .env and add your OpenAI API key if testing AI features
   ```

### Verify Installation

```bash
# Run DockSec
docksec -h

# Run tests
pytest tests/

# Check code style
ruff check .
```

## Code Style Guidelines

We follow Python best practices and use automated tools to maintain code quality.

### AI & Tooling Guidelines

To maintain project integrity and professional standards:
- **No AI Branding**: Do not use "Cursor Agent", "AI Coding Assistant", or similar AI-specific branding in code comments, documentation, or commit messages.
- **Clean Commits**: Do not include "Co-authored-by: Cursor" or other automated AI attribution in git commit messages.
- **Human-Centric**: All code and documentation should be professional, technical, and focused on project functionality.
- **Plain punctuation**: Use normal hyphens, not em-dashes, and no emojis in code, comments, docs, commits or pull requests.

### Style Tools

- **Ruff** for linting and code quality checks

### Running Style Checks

Run the following command to check the codebase:

```bash
ruff check .
```

## Testing

We maintain high test coverage to ensure code quality.

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest tests/test_docker_scanner.py

# Run specific test function
pytest tests/test_docker_scanner.py::test_scan_dockerfile
```

## Documentation

Good documentation is crucial! When contributing:

### Code Documentation

- Add **docstrings** to all public functions and classes
- Use **Google-style docstrings**
- Include **type hints** in function signatures
- Add **inline comments** for complex logic

### User Documentation

- Update the website under `website/docs/` if you add or change a feature; README.md only covers the quick start
- Update **CLI help text** if you change commands
- Add entries to **CHANGELOG.md**

## Project Structure

```
DockSec/
├── docksec/                  # The Python package
│   ├── cli.py                # Entry point: flags, modes, the scan pipeline, exit codes
│   ├── docker_scanner.py     # Trivy image scans, Docker Scout, the results cache
│   ├── findings.py           # Dockerfile findings from Hadolint and Trivy config
│   ├── compose_scanner.py    # Compose rules and per-service scans
│   ├── chains.py             # Cross-service exploit chains (rule-based)
│   ├── epss.py               # EPSS lookups and priority tiers
│   ├── kev.py                # CISA KEV known-exploited signal
│   ├── completeness.py       # What a scan could not determine
│   ├── sbom_check.py         # --sbom-check: NTIA and CISA minimum elements
│   ├── remediation.py        # Fix plan: upgrade commands and file edits
│   ├── autofix.py            # --fix
│   ├── dockerfile.py         # Build stages and the final USER
│   ├── ai_analysis.py        # The AI pass: context, prompt, injection hardening
│   ├── score_calculator.py   # Deterministic 0-100 score
│   ├── report_generator.py   # JSON, CSV, PDF, HTML, Markdown, SARIF, CycloneDX
│   ├── output.py             # Terminal output
│   ├── baseline.py, ignore.py, redact.py
│   ├── config.py, config_manager.py, project_config.py
│   ├── install_skill.py, setup_external_tools.py, utils.py, enums.py
│   └── templates/            # HTML report template
├── tests/                    # pytest suite; golden/ holds recorded output
├── docs/
│   ├── rules/                # One page per compose rule
│   └── docksec-config-schema.json
├── examples/                 # Dockerfiles and compose files with expected findings
├── website/                  # Documentation site (Docusaurus), the canonical user docs
├── images/                   # README logo and demo GIF (demo.tape regenerates it)
├── .github/                  # Workflows, templates, maintainer-agent scripts
├── action.yml, entrypoint.sh # GitHub Action
├── Dockerfile                # Published container image
├── .pre-commit-hooks.yaml    # pre-commit hook definitions
└── pyproject.toml            # Package metadata and dependencies
```

## Development Workflow

1. **Create a branch** for your changes:
   ```bash
   git checkout -b feature/your-feature-name
   # or
   git checkout -b fix/your-bug-fix
   ```

2. **Make your changes** and commit them:
   ```bash
   git add .
   git commit -m "feat: add new feature"
   ```

3. **Keep your branch up to date**:
   ```bash
   git fetch upstream
   git rebase upstream/main
   ```

4. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```

5. **Open a pull request** on GitHub

### Commit Message Guidelines

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): description

[optional body]

[optional footer]
```

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

**Examples:**
```bash
feat(scanner): add Docker Compose support
fix(cli): handle missing Dockerfile gracefully
docs(readme): add installation instructions for Windows
test(scanner): add unit tests for Trivy integration
```

## Release Process

Maintainers follow this process for releases:

1. Merge the release-drafter pull request, which updates `CHANGELOG.md`.
2. Run the "Release DockSec" workflow with the new calendar version (for example `2026.12.25`).
   It sets the version in `pyproject.toml` and `CITATION.cff`, tags the release, and publishes
   the package and the container images. Do not edit the version by hand.

## Community

- **GitHub Issues**: Bug reports and feature requests
- **GitHub Discussions**: Questions and community discussion
- **Pull Requests**: Code contributions

### Getting Help

- Read the [README](../README.md)
- Check [existing issues](https://github.com/OWASP/DockSec/issues)
- Ask questions in [Discussions](https://github.com/OWASP/DockSec/discussions)

## License

By contributing to DockSec, you agree that your contributions will be licensed under the MIT License.

## Recognition

Contributors are recognized in:
- GitHub contributors page
- Release notes for significant contributions
- README acknowledgments (for major features)

## Questions?

Don't hesitate to ask! You can:

1. Open an issue with the `question` label
2. Start a discussion on GitHub Discussions
3. Reach out to the maintainers

---

**Thank you for contributing to DockSec! Your efforts help make Docker security more accessible to everyone.**
