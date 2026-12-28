"""Tests for the OpenVEX export of ignore-file waivers."""

import json
import sys
from pathlib import Path

import jsonschema
import pytest

from docksec import vex
from docksec.ignore import load_ignore_file


VALID_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}

# Copy of openvex_json_schema.json from https://github.com/openvex/spec (CC0)
OPENVEX_SCHEMA = Path(__file__).parent / "data" / "openvex_json_schema.json"


def write_ignore(tmp_path, text):
    path = tmp_path / ".docksec-ignore.yml"
    path.write_text(text, encoding="utf-8")
    return path


def assert_valid_openvex(document):
    """Check the required document and statement fields from the OpenVEX spec."""
    assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert document["@id"].startswith("https://")
    assert document["author"]
    assert document["timestamp"].endswith("Z")
    assert document["version"] >= 1
    assert isinstance(document["statements"], list)
    for statement in document["statements"]:
        assert statement["vulnerability"]["name"]
        assert isinstance(statement["products"], list)
        assert all(product["@id"] for product in statement["products"])
        assert statement["status"] in VALID_STATUSES
        if statement["status"] == "not_affected":
            assert statement.get("justification") or statement.get("impact_statement")


def test_build_document_maps_a_waiver():
    entries = [{
        "id": "CVE-2023-45853",
        "reason": "zlib vendor fix pending",
        "expires": "2027-01-31",
        "justification": "vulnerable_code_not_present",
    }]
    document, warnings = vex.build_vex_document(entries, ["pkg:docker/nginx:latest"])

    assert warnings == []
    assert_valid_openvex(document)
    statement = document["statements"][0]
    assert statement["vulnerability"]["name"] == "CVE-2023-45853"
    assert statement["vulnerability"]["@id"] == "https://nvd.nist.gov/vuln/detail/CVE-2023-45853"
    assert statement["products"] == [{"@id": "pkg:docker/nginx:latest"}]
    assert statement["status"] == "not_affected"
    assert statement["justification"] == "vulnerable_code_not_present"
    assert statement["impact_statement"] == "zlib vendor fix pending"
    assert "2027-01-31" in statement["status_notes"]


def test_non_cve_waivers_are_skipped_with_a_warning():
    entries = [
        {"id": "compose-missing-healthcheck", "reason": "platform handles it",
         "expires": None, "justification": None},
        {"id": "CVE-2024-1111", "reason": "not reachable", "expires": None,
         "justification": "vulnerable_code_not_present"},
    ]
    document, warnings = vex.build_vex_document(entries, ["pkg:docker/app:1"])

    assert [s["vulnerability"]["name"] for s in document["statements"]] == ["CVE-2024-1111"]
    assert any("compose-missing-healthcheck" in w for w in warnings)


def test_waiver_without_justification_is_skipped_with_a_warning():
    entries = [{"id": "CVE-2024-4444", "reason": "accepted risk: not reachable",
                "expires": None, "justification": None}]
    document, warnings = vex.build_vex_document(entries, ["pkg:docker/app:1"])

    assert document["statements"] == []
    assert any("CVE-2024-4444" in w and "justification" in w for w in warnings)


def test_unknown_justification_is_skipped_with_a_warning():
    entries = [{"id": "CVE-2024-4444", "reason": "copied from a template",
                "expires": None, "justification": "not a real label"}]
    document, warnings = vex.build_vex_document(entries, ["pkg:docker/app:1"])

    assert document["statements"] == []
    assert any("unknown justification" in w for w in warnings)


def test_expired_waivers_never_reach_the_document(tmp_path):
    path = write_ignore(tmp_path, (
        "ignores:\n"
        "  - id: CVE-2020-0001\n"
        "    reason: old waiver\n"
        "    justification: vulnerable_code_not_present\n"
        "    expires: 2020-01-01\n"
        "  - id: CVE-2024-2222\n"
        "    reason: still relevant\n"
        "    justification: vulnerable_code_not_present\n"
    ))
    entries, warnings = load_ignore_file(str(path))
    document, _ = vex.build_vex_document(entries, ["pkg:docker/app:1"])

    assert [s["vulnerability"]["name"] for s in document["statements"]] == ["CVE-2024-2222"]
    assert any("expired" in warning for warning in warnings)


def test_image_digest_becomes_an_oci_purl():
    cases = {
        "ghcr.io/org/app@sha256:abc123":
            "pkg:oci/app@sha256:abc123?repository_url=ghcr.io/org/app",
        "nginx@sha256:abc123":
            "pkg:oci/nginx@sha256:abc123?repository_url=index.docker.io/library/nginx",
        # The digest pins the image, so the tag next to it is dropped.
        "org/app:1.0@sha256:abc123":
            "pkg:oci/app@sha256:abc123?repository_url=index.docker.io/org/app",
    }
    for reference, purl in cases.items():
        assert vex.product_identifiers(reference, None) == [purl]


def test_image_tag_becomes_a_docker_and_an_oci_purl():
    cases = {
        "nginx:1.27": [
            "pkg:docker/nginx@1.27",
            "pkg:oci/nginx?repository_url=index.docker.io/library/nginx&tag=1.27",
        ],
        "org/app": [
            "pkg:docker/org/app@latest",
            "pkg:oci/app?repository_url=index.docker.io/org/app&tag=latest",
        ],
        "ghcr.io/org/team/app:1.0": [
            "pkg:docker/org/team/app@1.0?repository_url=ghcr.io",
            "pkg:oci/app?repository_url=ghcr.io/org/team/app&tag=1.0",
        ],
        # The colon before a port is not a tag.
        "localhost:5000/app:1.0": [
            "pkg:docker/app@1.0?repository_url=localhost:5000",
            "pkg:oci/app?repository_url=localhost:5000/app&tag=1.0",
        ],
    }
    for reference, purls in cases.items():
        assert vex.product_identifiers(reference, None) == purls


def test_product_identifiers_fall_back_to_the_dockerfile():
    dockerfile = vex.product_identifiers(None, "Dockerfile")
    assert dockerfile[0].startswith("file://")
    assert vex.product_identifiers(None, None) == []


def test_cli_export_vex_writes_the_document(monkeypatch, tmp_path):
    ignore_file = write_ignore(tmp_path, (
        "ignores:\n"
        "  - id: CVE-2024-5555\n"
        "    reason: not reachable\n"
        "    justification: vulnerable_code_not_in_execute_path\n"
    ))
    output_file = tmp_path / "waivers.vex.json"
    monkeypatch.setattr(sys, "argv", [
        "docksec", "--export-vex", str(output_file),
        "--ignore-file", str(ignore_file), "-i", "nginx:1.27",
    ])

    from docksec.cli import main
    main()

    document = json.loads(output_file.read_text(encoding="utf-8"))
    assert_valid_openvex(document)
    assert [s["vulnerability"]["name"] for s in document["statements"]] == ["CVE-2024-5555"]
    assert document["statements"][0]["justification"] == "vulnerable_code_not_in_execute_path"
    schema = json.loads(OPENVEX_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(document, schema)


@pytest.mark.parametrize("waivers", [
    "ignores:\n  - id: CVE-2024-5555\n    reason: accepted risk\n",
    "ignores:\n  - id: compose-missing-healthcheck\n    reason: platform handles it\n",
    "ignores: []\n",
])
@pytest.mark.parametrize("existing", [None, "previous export"])
def test_cli_export_vex_without_a_statement_writes_nothing(monkeypatch, tmp_path, capsys, waivers, existing):
    ignore_file = write_ignore(tmp_path, waivers)
    output_file = tmp_path / "waivers.vex.json"
    if existing:
        output_file.write_text(existing, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "docksec", "--export-vex", str(output_file),
        "--ignore-file", str(ignore_file), "-i", "nginx:1.27",
    ])

    from docksec.cli import main
    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "Nothing to export" in captured.out + captured.err
    if existing:
        assert output_file.read_text(encoding="utf-8") == existing
    else:
        assert not output_file.exists()


def test_cli_export_vex_honours_the_config_ignore_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".docksec.yml").write_text("ignore_file: waivers.yml\n", encoding="utf-8")
    (tmp_path / "waivers.yml").write_text(
        "ignores:\n"
        "  - id: CVE-2024-6666\n"
        "    reason: not reachable\n"
        "    justification: vulnerable_code_not_present\n",
        encoding="utf-8",
    )
    output_file = tmp_path / "waivers.vex.json"
    monkeypatch.setattr(sys, "argv", [
        "docksec", "--export-vex", str(output_file), "-i", "nginx:1.27",
    ])

    from docksec.cli import main
    main()

    document = json.loads(output_file.read_text(encoding="utf-8"))
    assert [s["vulnerability"]["name"] for s in document["statements"]] == ["CVE-2024-6666"]


def test_cli_export_vex_needs_an_ignore_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "docksec", "--export-vex", str(tmp_path / "out.json"), "-i", "nginx:1.27",
    ])

    from docksec.cli import main
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("expected exit code 2")


def test_cli_export_vex_needs_a_product(monkeypatch, tmp_path):
    ignore_file = write_ignore(tmp_path, "ignores:\n  - id: CVE-2024-5555\n    reason: x\n")
    monkeypatch.setattr(sys, "argv", [
        "docksec", "--export-vex", str(tmp_path / "out.json"),
        "--ignore-file", str(ignore_file),
    ])

    from docksec.cli import main
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("expected exit code 2")
