# End-to-end suite

Black-box tests that drive the installed `docksec` command the way a user does.
They are separate from `tests/` (unit tests of the code) and do not run in the
normal CI job. They test what was released, not the source tree.

```bash
pip install -e ".[dev]" -r qa/requirements.txt   # or point DOCKSEC_QA_SPEC at a published version
pytest qa                        # everything this machine can run
pytest qa -m "not slow"          # skip installs and image builds
```

Needs Trivy and Hadolint. Tests that scan an image or build a container skip
themselves when Docker is not running. When it is, the suite first pulls the
images it scans and downloads Trivy's vulnerability database, because the scans
run with `--offline`.

## Environment

| Variable | Effect |
| --- | --- |
| `DOCKSEC_QA_BIN` | Command to test instead of the `docksec` next to the Python interpreter |
| `DOCKSEC_QA_SPEC` | What `test_install.py` installs: a path (default: this checkout) or `docksec==X` |
| `DOCKSEC_QA_EXPECT_VERSION` | Fail unless the installed version contains this string |
| `DOCKSEC_QA_IMAGE` | Image for the image-scan cases (default `alpine:3.20`) |
| `DOCKSEC_QA_IMAGE_UNDER_TEST` | Published container image for `test_container.py` |
| `DOCKSEC_QA_COMPARE_WITH` | pip requirement for the older build `test_regression.py` compares against, for example `docksec==2026.12.26` |
| `DOCKSEC_QA_REQUIRE_SCHEMAS` | Fail, not skip, when an official schema cannot be fetched (the workflows set it) |
| `DOCKSEC_QA_SCHEMA_DIR` | Where fetched schemas are cached (default: a folder in the system temp directory) |
| `DOCKSEC_QA_INDEX_URL` | Package index for installs of published versions (default PyPI; set empty to use pip's own) |

## What is covered

| File | What it checks |
| --- | --- |
| `test_flag_coverage.py` | Every flag in `docksec --help` has a case or a reasoned exemption |
| `test_flags.py` | Each flag's case: exit code and, where it has one, its output file |
| `test_exit_codes.py` | The 0 / 1 / 2 / 3 contract and usage errors |
| `test_examples_expected.py` | `examples/README.md` matches what the scanner reports |
| `test_docs_commands.py` | Every `docksec` command printed in the docs is not a usage error |
| `test_output_formats.py` | SARIF, CycloneDX and OpenVEX validate against the official schemas; JSON, CSV, Markdown and HTML report the same findings; the PDF is a PDF |
| `test_regression.py` | A release loses nothing the previous one found, compared on the examples with the same scanners (set `DOCKSEC_QA_COMPARE_WITH`) |
| `test_workflows.py` | Waivers, VEX export, the baseline ratchet, config files |
| `test_fix_roundtrip.py` | A fixed Dockerfile still builds and starts |
| `test_install.py` | A clean install works and reports the right version |
| `test_container.py` | The published image starts, forwards arguments, and scans |

## Adding a flag

Add the flag to `CASES` in `flag_cases.py`. `test_flag_coverage.py` fails until
you do, which is the point.

## Automation

`qa/run_qa.py` runs the suite, reruns each failure once, and writes
`results.json` and `summary.md`. Only a failure that happens twice counts; one
that passes on the rerun is recorded as flaky. Exit status: 0 no confirmed
failure, 1 at least one, 2 the suite did not run.

| Workflow | When | What it tests |
| --- | --- | --- |
| `qa-nightly.yml` | every night, and by hand | this checkout of `main` |
| `qa-post-release.yml` | after "Release DockSec" succeeds, and by hand | the published PyPI package and container image of that release |

Both are read-only (no secrets, no model) and upload `qa-results` as an
artifact. The post-release run takes its tests from the release tag, so a tag
cut before `qa/` existed has no suite; start the workflow by hand with a `ref`
that does.

## Issues

`qa-report.yml` runs after either workflow above. It reads `results.json` from
the run's artifact, and `.github/scripts/qa_issues.py` opens one `[QA] <test>`
issue per confirmed failure, comments on it when the test fails again, and
closes it when the test passes in a full run. Issues are found by a hidden
marker, not by title. They are labelled `bug` and `needs-maintainer-review`
(not `triaged`) until you trust the suite enough to hand them to contributors.
A model writes the short explanation when `ANTHROPIC_API_KEY` is set; without
it the issue is filed from the evidence alone. At most 5 new issues per run.
Run it by hand on an existing run with `workflow_dispatch` and a `run_id`; the
default is a dry run.

## Known changes

`test_regression.py` fails when a rule finding disappears, changes severity, an
exploit chain vanishes, or the exit code changes between the two builds. New
findings only print. A deliberate change goes in `qa/known_changes.json` under
the example's path, with a reason, for example:

```json
{"examples/dockerfile/Dockerfile.node-insecure": {"-DL3008": "Hadolint dropped the rule in 2.16"}}
```

An entry that stops matching fails the test, so the file cannot go stale.
