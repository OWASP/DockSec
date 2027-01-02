"""Regression tests for UTF-8 file I/O under non-UTF-8 locale encodings (issue #647)."""

import builtins
import csv

from docksec.report_generator import ReportGenerator
from docksec.utils import load_docker_file


def _force_cp1252_default_encoding(monkeypatch):
    """Simulate Windows without PYTHONUTF8, where open(..., encoding=None) uses cp1252."""
    real_open = builtins.open

    def cp1252_open(file, mode="r", *args, encoding=None, **kwargs):
        if "b" not in mode and encoding is None:
            encoding = "cp1252"
        return real_open(file, mode, *args, encoding=encoding, **kwargs)

    monkeypatch.setattr(builtins, "open", cp1252_open)


def test_load_docker_file_reads_utf8_under_cp1252_locale(tmp_path, monkeypatch):
    dockerfile = tmp_path / "Dockerfile"
    content = "# the \u201cweb\u201d image — caf\u00e9\nFROM alpine:3.22\n"
    dockerfile.write_text(content, encoding="utf-8")

    _force_cp1252_default_encoding(monkeypatch)
    loaded = load_docker_file(str(dockerfile))
    assert loaded == content


def test_generate_csv_report_writes_utf8_under_cp1252_locale(tmp_path, monkeypatch):
    _force_cp1252_default_encoding(monkeypatch)
    generator = ReportGenerator(image_name="app:1.0", results_dir=str(tmp_path))
    results = {
        "json_data": [
            {
                "VulnerabilityID": "CVE-2026-0001",
                "PkgName": "openssl",
                "InstalledVersion": "3.0.0",
                "FixedVersion": "\u2265 3.0.15",
                "Severity": "HIGH",
                "Title": "Requires version \u2265 3.0.15 (\u201cpatched\u201d)",
                "Description": "Fix available in \u2265 3.0.15",
                "PrimaryURL": "https://example.com/cve",
            }
        ],
        "dockerfile_path": "Dockerfile",
        "timestamp": "2024-01-01T00:00:00",
        "scan_mode": "full",
        "dockerfile_scan": {"skipped": True, "success": True, "output": ""},
    }

    output_path = generator.generate_csv_report(results)
    assert output_path is not None

    with open(output_path, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["ID"] == "CVE-2026-0001"
    assert rows[0]["Title"] == "Requires version \u2265 3.0.15 (\u201cpatched\u201d)"
