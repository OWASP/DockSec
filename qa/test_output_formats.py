"""Every file DockSec writes must be valid, and the formats must agree.

A report that fails its own standard breaks whatever consumes it (GitHub Code
Scanning for SARIF, SBOM tooling for CycloneDX), and a format that disagrees
with the others tells two readers different stories about one scan.
"""

import csv
import json

import pytest

import schemas
from support import INSECURE, LOCAL

SCAN = [INSECURE] + LOCAL + ["--no-epss", "--no-kev"]


def _written(workspace, pattern):
    return sorted((workspace / "out").rglob(pattern))


def test_sarif_report_is_schema_valid(run, workspace):
    res = run(SCAN + ["--sarif", "--output-dir", "out"])
    assert res.code in (0, 1), res.describe()
    (path,) = _written(workspace, "*.sarif*")
    errors = schemas.validate(json.loads(path.read_text()), schemas.load(schemas.SARIF))
    assert not errors, "SARIF does not match the 2.1.0 schema:\n" + "\n".join(errors[:10])


def test_sarif_results_carry_a_line_for_dockerfile_findings(run, workspace):
    run(SCAN + ["--sarif", "--output-dir", "out"])
    (path,) = _written(workspace, "*.sarif*")
    results = json.loads(path.read_text())["runs"][0]["results"]
    assert results, "no SARIF results for an insecure Dockerfile"
    located = [r for r in results if r.get("locations")
               and r["locations"][0]["physicalLocation"].get("region", {}).get("startLine")]
    assert located, "no SARIF result has a line, so GitHub cannot annotate the pull request"


@pytest.mark.needs_image
@pytest.mark.slow
def test_cyclonedx_sbom_is_schema_valid(run, workspace):
    from support import QA_IMAGE
    res = run(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache",
               "--sbom", "--output-dir", "out"])
    assert res.code in (0, 1), res.describe()
    (path,) = _written(workspace, "*.cdx.json")
    doc = json.loads(path.read_text())
    errors = schemas.validate(doc, schemas.cyclonedx_schema(doc))
    assert not errors, "CycloneDX does not match its schema:\n" + "\n".join(errors[:10])


@pytest.mark.needs_image
@pytest.mark.slow
@pytest.mark.xfail(strict=False,
                   reason="#286: Trivy's SPDX 2.3 output has failed the schema (OPERATING-SYSTEM "
                          "enum); passes through DockSec unchanged. Drop once current Trivy is clean.")
def test_spdx_sbom_is_schema_valid(run, workspace):
    from support import QA_IMAGE
    res = run(["-i", QA_IMAGE, "--image-only", "--offline", "--no-config", "--no-cache",
               "--sbom", "--sbom-format", "spdx", "--output-dir", "out"])
    assert res.code in (0, 1), res.describe()
    (path,) = _written(workspace, "*.spdx.json")
    errors = schemas.validate(json.loads(path.read_text()), schemas.load(schemas.SPDX_23))
    assert not errors, "SPDX does not match 2.3:\n" + "\n".join(errors[:10])


def test_openvex_export_is_schema_valid(run, workspace):
    (workspace / "waivers.yml").write_text(
        "ignores:\n  - id: CVE-2099-0001\n    reason: not reachable\n    expires: 2099-01-01\n"
        "    status: not_affected\n    justification: vulnerable_code_not_in_execute_path\n")
    out = workspace / "out.vex.json"
    res = run([INSECURE, "--offline", "--no-config", "--ignore-file", "waivers.yml",
               "--export-vex", str(out)])
    if res.code != 0:
        pytest.skip(f"no document written (exit {res.code}); covered by test_workflows.py")
    errors = schemas.validate(json.loads(out.read_text()), schemas.load(schemas.OPENVEX))
    assert not errors, "OpenVEX does not match its schema:\n" + "\n".join(errors[:10])


def _ids(res_json):
    return sorted(v["VulnerabilityID"] for v in res_json["vulnerabilities"])


def test_all_formats_describe_the_same_findings(run, workspace):
    stdout = run(SCAN + ["--json"])
    assert stdout.code in (0, 1), stdout.describe()
    expected = _ids(json.loads(stdout.out))
    assert expected, "the insecure Dockerfile produced no findings"

    res = run(SCAN + ["--format", "json,csv,markdown,html", "--output-dir", "out"])
    assert res.code in (0, 1), res.describe()

    (jpath,) = _written(workspace, "*.json")
    assert _ids(json.loads(jpath.read_text())) == expected, "JSON report differs from --json"

    (cpath,) = _written(workspace, "*.csv")
    rows = list(csv.DictReader(cpath.read_text().splitlines()))
    column = next((c for c in rows[0] if "id" in c.lower()), None) if rows else None
    assert column, f"cannot find an id column in the CSV: {rows[:1]}"
    assert sorted(r[column] for r in rows) == expected, "CSV differs from --json"

    (mpath,) = _written(workspace, "*.md")
    md = mpath.read_text()
    (hpath,) = _written(workspace, "*.html")
    html = hpath.read_text()
    for finding in set(expected):
        assert finding in md, f"{finding} missing from the Markdown report"
        assert finding in html, f"{finding} missing from the HTML report"


def test_pdf_report_is_written(run, workspace):
    res = run(SCAN + ["--format", "pdf", "--output-dir", "out"])
    assert res.code in (0, 1), res.describe()
    (pdf,) = _written(workspace, "*.pdf")
    assert pdf.read_bytes()[:5] == b"%PDF-", "the PDF report does not start with %PDF-"
