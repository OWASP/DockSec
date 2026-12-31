"""
Report Generator Module

This module handles the generation of security scan reports in multiple formats:
- JSON: Structured data for programmatic access
- CSV: Tabular format for spreadsheet analysis
- PDF: Professional document format
- HTML: Interactive web-based report
- Markdown: Readable format for pull request comments and CI/CD job summaries

Each report format is optimized for its specific use case while maintaining
consistent data representation.
"""

import csv
import json
import math
import os
import posixpath
import re
import warnings
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from docksec import completeness, output
from docksec.config import RESULTS_DIR, TEMPLATES_DIR
from docksec.enums import Severity
from docksec.score_calculator import SCORE_VERSION
from docksec.utils import get_custom_logger
from jinja2 import Environment, FileSystemLoader, select_autoescape

# fpdf2 emits a UserWarning at import time when the legacy PyFPDF package shares
# the same module namespace. It is environmental noise that is not actionable
# from a normal DockSec run, so install the filter before importing fpdf. The
# import must follow this statement, hence the E402 exemption.
warnings.filterwarnings("ignore", message=r".*PyFPDF & fpdf2.*")
from fpdf import FPDF  # noqa: E402

# Initialize logger
logger = get_custom_logger(__name__)

# Version of the JSON output shape, shared by the JSON report and `--json`.
# Bumped only for a breaking change: a key removed or renamed, a type or meaning
# changed, or a documented value set changed. A new optional key is not
# breaking. Independent of SCORE_VERSION, which tracks how scores are computed.
# Each version has its own file in docs/output-schema/. For a breaking change,
# add the next one and leave the old one, so its URL keeps describing old output.
#
#   1: first versioned shape
SCHEMA_VERSION = 1


class ReportGenerator:
    """
    Generates security scan reports in multiple formats.

    Supports:
    - JSON reports for machine-readable output
    - CSV reports for spreadsheet analysis
    - PDF reports for professional documentation
    - HTML reports for interactive viewing
    - Markdown reports for CI/CD platforms (pull request comments, job summaries)
    """

    def __init__(self, image_name: str, results_dir: str = RESULTS_DIR):
        """
        Initialize the report generator.

        Args:
            image_name: Name of the Docker image being scanned
            results_dir: Directory to store generated reports
        """
        self.image_name = image_name
        self.results_dir = results_dir
        self.analysis_score: Optional[float] = None

        # Ensure results directory exists
        try:
            os.makedirs(self.results_dir, exist_ok=True)
        except Exception as e:
            logger.error(f"Failed to create results directory {self.results_dir}: {e}")
            
        logger.info(f"ReportGenerator initialized. Reports will be saved to: {self.results_dir}")

    def set_analysis_score(self, score: Optional[float]) -> None:
        """
        Set the security analysis score for reports.

        Args:
            score: Security score (0-100), or None when nothing was checked
        """
        self.analysis_score = score
        logger.debug(f"Analysis score set to: {score}")

    def _get_safe_filename(self, extension: str) -> str:
        """
        Generate a safe filename from image name.

        Args:
            extension: File extension (e.g., 'json', 'csv', 'pdf', 'html')

        Returns:
            Safe filename with proper extension
        """
        safe_name = re.sub(r"[:/.\-]", "_", self.image_name)
        return os.path.join(self.results_dir, f"{safe_name}_scan_results.{extension}")

    def generate_json_report(self, results: Dict) -> str:
        """
        Generate JSON format report.

        Args:
            results: Scan results dictionary

        Returns:
            Path to the generated JSON file, or empty string on failure
        """
        output_file = self._get_safe_filename("json")
        logger.info(f"Generating JSON report: {output_file}")

        json_results = results.get("json_data", [])
        report_data = {
            "schema_version": SCHEMA_VERSION,
            "scan_info": {
                "image": self.image_name,
                "dockerfile": results.get("dockerfile_path", "N/A"),
                "scan_time": results.get(
                    "timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                ),
                "analysis_score": self.analysis_score,
                "score_version": SCORE_VERSION,
                "scan_mode": results.get("scan_mode", "full"),
            },
            "vulnerabilities": json_results,
            "severity_counts": self._count_by_severity(json_results),
        }
        
        if results.get("completeness"):
            report_data["scan_info"]["completeness"] = results["completeness"]

        # Add signature checks if they were requested
        if "image_signatures" in results:
            report_data["image_signatures"] = results["image_signatures"]

        # Add AI findings if available
        if "ai_findings" in results:
            report_data["ai_analysis"] = results["ai_findings"]

        try:
            with open(output_file, "w") as f:
                json.dump(report_data, f, indent=4)
            logger.info("JSON report saved successfully")
            return output_file
        except Exception as e:
            logger.error(f"Error saving JSON report: {e}", exc_info=True)
            output.error(f"Failed to save JSON report: {e}")
            return ""

    def generate_sarif_report(self, results: Dict, tool_version: str = "unknown") -> str:
        """
        Generate a SARIF 2.1.0 report so findings can be uploaded to GitHub Code
        Scanning (or any other SARIF-compatible consumer).

        Each unique VulnerabilityID/rule-id becomes one SARIF rule, and each
        finding becomes one SARIF result pointing at the scanned Dockerfile or
        compose file. Findings with no source file to point at (e.g. an
        image-only scan) still get a result, using the image name as a
        synthetic artifact so they are not silently dropped.

        Args:
            results: Scan results dictionary
            tool_version: DockSec version string to embed in the SARIF driver

        Returns:
            Path to the generated SARIF file, or empty string on failure
        """
        output_file = self._get_safe_filename("sarif")
        logger.info(f"Generating SARIF report: {output_file}")

        vulnerabilities = results.get("json_data", [])
        artifact_uri = self._sarif_artifact_uri(results)
        root_dir, compose_dir = self._sarif_root_and_compose_dir(results)

        rules: Dict[str, Dict] = {}
        sarif_results = []
        for vuln in vulnerabilities:
            rule_id = str(vuln.get("VulnerabilityID") or "UNKNOWN")
            if rule_id not in rules:
                rules[rule_id] = self._sarif_rule(rule_id, vuln)
            else:
                self._sarif_merge_rule(rules[rule_id], vuln)
            sarif_results.append(
                self._sarif_result(
                    rule_id,
                    vuln,
                    artifact_uri,
                    base_dir=root_dir,
                    compose_dir=compose_dir,
                )
            )

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "DockSec",
                            "informationUri": "https://owasp.github.io/DockSec/",
                            "version": tool_version,
                            "rules": list(rules.values()),
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }

        # Without this, a failed scan and a clean one are the same file.
        gaps = self._detection_gaps(results)
        if gaps:
            sarif_doc["runs"][0]["invocations"] = [{
                "executionSuccessful": False,
                "toolExecutionNotifications": [
                    {
                        "descriptor": {"id": gap["code"]},
                        "level": "error",
                        "message": {"text": gap["message"]},
                    }
                    for gap in gaps
                ],
            }]

        try:
            with open(output_file, "w") as f:
                json.dump(sarif_doc, f, indent=2)
            logger.info(f"SARIF report saved successfully with {len(sarif_results)} results")
            return output_file
        except Exception as e:
            logger.error(f"Error saving SARIF report: {e}", exc_info=True)
            output.error(f"Failed to save SARIF report: {e}")
            return ""

    def generate_cyclonedx_report(self, sbom_json: str, tool_version: str = "unknown") -> str:
        """
        Write a CycloneDX SBOM to disk.

        The SBOM document itself is produced by Trivy (see
        DockerSecurityScanner.generate_sbom), which emits a spec-compliant
        CycloneDX BOM covering the full package inventory of the image. This
        method validates it is JSON, stamps DockSec into the tool metadata so
        downstream consumers can see which scanner emitted it, and writes it to
        a ``.cdx.json`` file next to the other reports.

        Args:
            sbom_json: Raw CycloneDX JSON string from Trivy.
            tool_version: DockSec version string to record in BOM metadata.

        Returns:
            Path to the generated SBOM file, or empty string on failure.
        """
        output_file = self._get_safe_filename("cdx.json")
        logger.info(f"Generating CycloneDX SBOM: {output_file}")

        try:
            bom = json.loads(sbom_json)
        except (json.JSONDecodeError, TypeError) as e:
            logger.error(f"SBOM is not valid JSON: {e}")
            output.error(f"Failed to parse SBOM: {e}")
            return ""

        # Record DockSec in the tool metadata without disturbing Trivy's own
        # entry, so the BOM credits both the emitter and the wrapper.
        try:
            metadata = bom.setdefault("metadata", {})
            tools = metadata.get("tools")
            docksec_tool = {"vendor": "OWASP", "name": "DockSec", "version": tool_version}
            if isinstance(tools, dict):
                # CycloneDX 1.5+ shape: {"components": [...]}
                components = tools.setdefault("components", [])
                if isinstance(components, list):
                    components.append({
                        "type": "application",
                        "author": "OWASP",
                        "name": "DockSec",
                        "version": tool_version,
                    })
            elif isinstance(tools, list):
                # CycloneDX 1.4 shape: [{"vendor","name","version"}]
                tools.append(docksec_tool)
            else:
                metadata["tools"] = [docksec_tool]
        except Exception as e:  # metadata stamping is best-effort, never fatal
            logger.debug(f"Could not stamp DockSec into SBOM metadata: {e}")

        try:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(bom, f, indent=2)
            component_count = len(bom.get("components", []) or [])
            logger.info(f"CycloneDX SBOM saved with {component_count} components")
            return output_file
        except Exception as e:
            logger.error(f"Error saving SBOM: {e}", exc_info=True)
            output.error(f"Failed to save SBOM: {e}")
            return ""

    def generate_spdx_report(
        self, sbom_json: str, tool_version: str = "unknown"
    ) -> str:
        """
        Write an SPDX SBOM to disk.

        Like generate_cyclonedx_report, the document comes from Trivy. SPDX has
        no ``metadata.tools`` object; it credits tools as plain strings in
        ``creationInfo.creators``, so DockSec is added there instead.

        Args:
            sbom_json: Raw SPDX JSON string from Trivy.
            tool_version: DockSec version string to record as a creator.

        Returns:
            Path to the generated SBOM file, or empty string on failure.
        """
        output_file = self._get_safe_filename("spdx.json")
        logger.info(f"Generating SPDX SBOM: {output_file}")

        try:
            sbom = json.loads(sbom_json)
        except (json.JSONDecodeError, TypeError) as e:
            logger.error(f"SBOM is not valid JSON: {e}")
            output.error(f"Failed to parse SBOM: {e}")
            return ""

        try:
            creators = sbom["creationInfo"]["creators"]
            creators.append(f"Tool: DockSec-{tool_version}")
        except Exception as e:  # stamping is best-effort, never fatal
            logger.debug(f"Could not stamp DockSec into SPDX creators: {e}")

        try:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(sbom, f, indent=2)
            logger.info("SPDX SBOM saved successfully")
            return output_file
        except Exception as e:
            logger.error(f"Error saving SBOM: {e}", exc_info=True)
            output.error(f"Failed to save SBOM: {e}")
            return ""

    @staticmethod
    def _find_repo_root(start_dir: str) -> Optional[str]:
        """Walk up from ``start_dir`` to find the enclosing git repository root."""
        current = os.path.abspath(start_dir)
        while True:
            if os.path.exists(os.path.join(current, ".git")):
                return current
            parent = os.path.dirname(current)
            if parent == current:
                return None
            current = parent

    @staticmethod
    def _relpath_posix(target_path: str, base_dir: str) -> Optional[str]:
        """Return ``target_path`` relative to ``base_dir`` in POSIX form, or None."""
        try:
            rel = os.path.relpath(os.path.abspath(target_path), os.path.abspath(base_dir))
        except ValueError:
            return None
        return posixpath.normpath(rel.replace("\\", "/"))

    @staticmethod
    def _sarif_root_and_compose_dir(
        results: Dict,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Return ``(root_dir, file_dir)`` for resolving SARIF artifact URIs.

        Prefers the enclosing git repository root, then the current working
        directory when it contains the scanned file, and finally the scanned
        file's own directory.
        """
        dockerfile_path = results.get("dockerfile_path")
        if not dockerfile_path or str(dockerfile_path).startswith("N/A"):
            return None, None
        abs_path = os.path.abspath(str(dockerfile_path))
        file_dir = os.path.dirname(abs_path)
        repo_root = ReportGenerator._find_repo_root(file_dir)
        if repo_root is not None:
            return repo_root, file_dir
        cwd = os.path.abspath(os.getcwd())
        rel_to_cwd = ReportGenerator._relpath_posix(abs_path, cwd)
        if rel_to_cwd is not None and rel_to_cwd != ".." and not rel_to_cwd.startswith("../"):
            return cwd, file_dir
        return file_dir, file_dir

    def _sarif_artifact_uri(self, results: Dict) -> str:
        """Resolve the repo-relative file URI SARIF results should point at.

        Falls back to the file basename when the path cannot be expressed
        relative to the workspace root, or to the image name when there is no
        Dockerfile/compose file on disk (image-only scans).
        """
        dockerfile_path = results.get("dockerfile_path")
        if dockerfile_path and not str(dockerfile_path).startswith("N/A"):
            root_dir, _ = self._sarif_root_and_compose_dir(results)
            normalized = self._normalize_sarif_uri(
                str(dockerfile_path), base_dir=root_dir
            )
            if normalized is not None:
                return normalized
            return os.path.basename(str(dockerfile_path))
        return self.image_name or "docksec-scan"

    @staticmethod
    def _sarif_level(severity) -> str:
        """Map DockSec severities to SARIF result levels."""
        mapping = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "UNKNOWN": "note",
        }
        return mapping.get(str(severity or "UNKNOWN").upper(), "note")

    # GitHub reads `security-severity` to decide how to surface a finding. When
    # a finding has no CVSS score - true of every Hadolint and `trivy config`
    # rule, and of many CVEs - an empty string means GitHub falls back to its
    # own default instead of the severity DockSec assigned. These are the
    # midpoints of the CVSS v3 qualitative bands, used only as a fallback.
    _SEVERITY_SCORES = {
        "CRITICAL": "9.0",
        "HIGH": "7.0",
        "MEDIUM": "5.0",
        "LOW": "3.0",
    }

    @staticmethod
    def _sarif_security_severity(vuln: Dict) -> str:
        """The numeric score GitHub ranks by, falling back to severity."""
        raw = vuln.get("CVSS")
        if raw is not None and not isinstance(raw, bool):
            cvss = str(raw).strip()
            if cvss:
                try:
                    parsed = float(cvss)
                except ValueError:
                    parsed = None
                if parsed is not None and math.isfinite(parsed) and 0.0 <= parsed <= 10.0:
                    return cvss
        severity = str(vuln.get("Severity") or "").upper()
        return ReportGenerator._SEVERITY_SCORES.get(severity, "")

    @staticmethod
    def _sarif_rule(rule_id: str, vuln: Dict) -> Dict:
        """Build the SARIF rule (reportingDescriptor) for one finding type."""
        rule = {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": vuln.get("Title") or rule_id},
            "fullDescription": {"text": vuln.get("Description") or vuln.get("Title") or rule_id},
        }
        ReportGenerator._sarif_merge_rule(rule, vuln)
        primary_url = vuln.get("PrimaryURL")
        if primary_url:
            rule["helpUri"] = primary_url
        return rule

    @staticmethod
    def _sarif_merge_rule(rule: Dict, vuln: Dict) -> None:
        """Keep the highest score and its level, and collect KEV tags."""
        score = ReportGenerator._sarif_security_severity(vuln)
        current_score = rule.get("properties", {}).get("security-severity")
        if "defaultConfiguration" not in rule or (
            score and (current_score is None or float(score) > float(current_score))
        ):
            rule["defaultConfiguration"] = {
                "level": ReportGenerator._sarif_level(vuln.get("Severity")),
            }
            if score:
                rule.setdefault("properties", {})["security-severity"] = score
        if vuln.get("KEV"):
            rule.setdefault("properties", {}).setdefault(
                "tags", ["kev", "known-exploited"]
            )
        # Rules without a score or KEV tag still carry an empty properties object.
        rule.setdefault("properties", {})

    @staticmethod
    def _sarif_result(
        rule_id: str,
        vuln: Dict,
        artifact_uri: str,
        base_dir: Optional[str] = None,
        compose_dir: Optional[str] = None,
    ) -> Dict:
        """Build one SARIF result for a finding."""
        pkg = vuln.get("PkgName")
        version = vuln.get("InstalledVersion")
        message = vuln.get("Title") or rule_id
        if pkg:
            message = f"{message} ({pkg}{'@' + version if version else ''})"

        resolved_uri, region = ReportGenerator._sarif_location(
            vuln, artifact_uri, base_dir=base_dir, compose_dir=compose_dir
        )
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": resolved_uri},
            }
        }
        if region:
            location["physicalLocation"]["region"] = region

        result = {
            "ruleId": rule_id,
            "level": ReportGenerator._sarif_level(vuln.get("Severity")),
            "message": {"text": message},
            "locations": [location],
        }

        # Carry the EPSS signal into SARIF. Without it, Code Scanning users -
        # the largest integration surface - lose the exploitation data that
        # drives DockSec's own ordering.
        properties = {}
        epss = vuln.get("EPSS")
        if epss is not None:
            properties["epss"] = epss
        percentile = vuln.get("EPSSPercentile")
        if percentile is not None:
            properties["epssPercentile"] = percentile
        priority = vuln.get("Priority")
        if priority:
            properties["priority"] = priority
        # KEV is confirmed exploitation, so it travels with the result as
        # properties and a tag Code Scanning can filter on.
        if vuln.get("KEV") is not None:
            properties["kev"] = bool(vuln.get("KEV"))
        if vuln.get("KEVDateAdded"):
            properties["kevDateAdded"] = vuln["KEVDateAdded"]
        if vuln.get("KEVDueDate"):
            properties["kevDueDate"] = vuln["KEVDueDate"]
        if vuln.get("KEV"):
            properties["kevRansomware"] = bool(vuln.get("KEVRansomware"))
            properties["tags"] = ["kev", "known-exploited"]
        if properties:
            result["properties"] = properties

        return result

    @staticmethod
    def _is_valid_line(line) -> bool:
        """Return True when ``line`` is a positive integer (excluding booleans)."""
        return isinstance(line, int) and not isinstance(line, bool) and line > 0

    @staticmethod
    def _extract_service_target_path(target) -> Optional[str]:
        """Extract the inner path from a compose per-service target ``service (path)``."""
        if not target:
            return None
        text = str(target)
        service, sep, rest = text.partition(" (")
        if not service or not sep or not rest.endswith(")"):
            return None
        if any(ch.isspace() for ch in service):
            return None
        inner = rest[:-1].strip()
        return inner or None

    @staticmethod
    def _normalize_sarif_uri(
        path_str: str,
        base_dir: Optional[str] = None,
        compose_dir: Optional[str] = None,
    ) -> Optional[str]:
        """Normalize a file path to a safe repo-relative POSIX SARIF URI.

        Returns None when the path cannot be resolved safely inside ``base_dir``
        (for example, parent traversal, an absolute path outside the workspace,
        or a non-path target such as an image reference with a colon).
        """
        raw = path_str.strip()
        if not raw or "://" in raw:
            return None

        is_windows_abs = bool(re.match(r"^[A-Za-z]:[/\\]", raw)) or raw.startswith("\\\\")
        is_posix_abs = raw.startswith("/")

        if is_windows_abs or is_posix_abs or os.path.isabs(raw):
            if not base_dir or (is_windows_abs and os.name != "nt"):
                return None
            posix_rel = ReportGenerator._relpath_posix(raw, base_dir)
            if posix_rel is None:
                return None
        elif (
            base_dir
            and compose_dir
            and os.path.abspath(compose_dir) != os.path.abspath(base_dir)
            and not os.path.isfile(os.path.join(base_dir, raw))
            and os.path.isfile(os.path.join(compose_dir, raw))
        ):
            posix_rel = ReportGenerator._relpath_posix(
                os.path.join(compose_dir, raw), base_dir
            )
            if posix_rel is None:
                return None
        else:
            posix_rel = posixpath.normpath(raw.replace("\\", "/"))

        if (
            posix_rel in ("", ".", "..")
            or posix_rel.startswith("../")
            or posix_rel.startswith("/")
            or ":" in posix_rel
        ):
            return None
        return posix_rel

    @staticmethod
    def _sarif_location(
        vuln: Dict,
        artifact_uri: str,
        base_dir: Optional[str] = None,
        compose_dir: Optional[str] = None,
    ) -> Tuple[str, Optional[Dict]]:
        """Resolve the SARIF artifact URI and optional region for one finding.

        Compose per-service Dockerfile findings rewrite ``Target`` to
        ``<service> (<dockerfile_path>)`` while retaining the Dockerfile's line
        number. Anchor those findings to the normalized repo-relative Dockerfile
        URI rather than the compose file, or omit the mismatched region if the
        path cannot be safely resolved relative to the workspace.
        """
        target = vuln.get("Target")
        line = vuln.get("Line")

        if vuln.get("PkgName") == "dockerfile":
            inner_path = ReportGenerator._extract_service_target_path(target)
            if inner_path is not None:
                resolved_uri = ReportGenerator._normalize_sarif_uri(
                    inner_path, base_dir=base_dir, compose_dir=compose_dir
                )
                if resolved_uri is not None:
                    region = (
                        {"startLine": line}
                        if ReportGenerator._is_valid_line(line)
                        else None
                    )
                    return resolved_uri, region
                return artifact_uri, None

        return artifact_uri, ReportGenerator._sarif_region(target, line)

    @staticmethod
    def _sarif_region(target, line=None) -> Optional[Dict]:
        """Build a SARIF region for a finding, when its position is known.

        Two sources, in order of reliability:

        - ``line``: set directly by the Dockerfile scanners. Without this, a
          Dockerfile finding lands on the file with no position and GitHub
          cannot annotate the pull request line that caused it.
        - a compose ``Target`` of the form ``file:service:line``.

        Image references with numeric tags (e.g. ``postgres:16`` or
        ``localhost:5000/app:16``) and Trivy package targets produce no region.
        """
        if ReportGenerator._is_valid_line(line):
            return {"startLine": line}
        if not target:
            return None
        parts = str(target).split(":")
        if len(parts) != 3:
            return None
        filename, service, line_str = parts
        if not filename or not service or not line_str.isdigit():
            return None
        if "/" in filename or "\\" in filename:
            return None
        if any(ch in service for ch in ("/", "\\", "@")) or any(
            ch.isspace() for ch in service
        ):
            return None
        line_num = int(line_str)
        if line_num <= 0:
            return None
        return {"startLine": line_num}

    def generate_csv_report(self, results: Dict) -> str:
        """
        Generate CSV format report for vulnerability data.

        Args:
            results: Scan results dictionary

        Returns:
            Path to the generated CSV file, or empty string on failure
        """
        output_file = self._get_safe_filename("csv")
        logger.info(f"Generating CSV report: {output_file}")

        vulnerabilities = results.get("json_data", [])
        if not vulnerabilities:
            logger.warning(
                "No vulnerability data to save to CSV, creating header-only file"
            )

        try:
            # Map internal keys to expected CSV headers
            header_mapping = {
                "VulnerabilityID": "ID",
                "Severity": "Severity",
                "PkgName": "Package",
                "InstalledVersion": "Version",
                "Title": "Title",
                "CVSS": "CVSS",
                "Status": "Status",
                "Target": "Target",
                "PrimaryURL": "URL",
                "KEV": "KEV",
                "KEVDueDate": "KEV Due Date",
            }

            with open(output_file, "w", newline="", encoding="utf-8") as csvfile:
                writer = csv.DictWriter(
                    csvfile, fieldnames=list(header_mapping.values())
                )
                writer.writeheader()

                for vuln in vulnerabilities:
                    row = {header_mapping[k]: vuln.get(k, "") for k in header_mapping}
                    writer.writerow(row)

            logger.info(
                f"CSV report saved successfully with {len(vulnerabilities)} vulnerabilities"
            )
            return output_file

        except Exception as e:
            logger.error(f"Error saving CSV report: {e}", exc_info=True)
            output.error(f"Failed to save CSV report: {e}")
            return ""

    def generate_pdf_report(self, results: Dict) -> str:
        """
        Generate PDF format report with professional formatting.

        Args:
            results: Scan results dictionary

        Returns:
            Path to the generated PDF file, or empty string on failure
        """
        output_file = self._get_safe_filename("pdf")
        logger.info(f"Generating PDF report: {output_file}")

        try:
            from fpdf.enums import XPos, YPos
            # Create custom PDF class with text wrapping
            class PDF(FPDF):
                def __init__(self):
                    super().__init__()
                    self.set_auto_page_break(True, margin=15)

                @staticmethod
                def _safe(text) -> str:
                    # Core fpdf fonts (helvetica/courier) only encode latin-1.
                    # Map the common typographic characters to ASCII equivalents
                    # and replace anything else that is out of range so PDF
                    # generation never raises UnicodeEncodeError on scanner
                    # output, vulnerability titles, or AI findings.
                    if text is None:
                        return ""
                    return (
                        str(text)
                        .replace("—", "--")
                        .replace("–", "-")
                        .replace("‘", "'")
                        .replace("’", "'")
                        .replace("“", '"')
                        .replace("”", '"')
                        .replace("…", "...")
                        .replace("•", "-")
                        .encode("latin-1", errors="replace")
                        .decode("latin-1")
                    )

                def cell(self, w=0, h=0, text="", *args, **kwargs):
                    return super().cell(w, h, self._safe(text), *args, **kwargs)

                def multi_cell(self, w=0, h=0, text="", *args, **kwargs):
                    return super().multi_cell(w, h, self._safe(text), *args, **kwargs)

                def multi_cell_with_title(self, title, content, title_w=40):
                    """Create title-content pair with multi-line support"""
                    self.set_font("helvetica", "B", 10)
                    x_start = self.get_x()
                    y_start = self.get_y()
                    self.cell(title_w, 7, title)
                    self.set_font("helvetica", "", 10)
                    self.set_xy(x_start + title_w, y_start)
                    self.multi_cell(0, 7, self._safe(content), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    self.ln(2)

                def add_section_header(self, title):
                    """Add a section header"""
                    self.set_font("helvetica", "B", 12)
                    self.cell(0, 10, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    self.ln(2)

            pdf = PDF()
            pdf.add_page()

            # Title
            pdf.set_font("helvetica", "B", 16)
            scan_mode = results.get("scan_mode", "full")
            title = f"Docker Security Scan Report ({scan_mode.upper()})"
            pdf.cell(0, 10, title, align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(5)

            # Scan Information
            pdf.add_section_header("Scan Information")
            pdf.multi_cell_with_title("Image:", self.image_name)
            pdf.multi_cell_with_title("Scan Mode:", scan_mode.replace("_", " ").title())
            pdf.multi_cell_with_title(
                "Dockerfile:", results.get("dockerfile_path", "N/A")
            )
            pdf.multi_cell_with_title("Scan Date:", results.get("timestamp", ""))
            pdf.multi_cell_with_title(
                "Analysis Score:",
                "N/A" if self.analysis_score is None else str(self.analysis_score),
            )
            pdf.ln(5)

            gaps = self._detection_gaps(results)
            if gaps:
                pdf.add_section_header("Incomplete Scan")
                pdf.set_font("helvetica", "", 10)
                for gap in gaps:
                    pdf.multi_cell(0, 5, gap["message"], new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                pdf.ln(5)

            # AI Dockerfile Analysis (if available)
            if "ai_findings" in results:
                ai_findings = results["ai_findings"]
                pdf.add_section_header("AI Dockerfile Analysis")
                
                # Vulnerabilities
                if ai_findings.get("vulnerabilities"):
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Vulnerabilities:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for i, vuln in enumerate(ai_findings["vulnerabilities"], 1):
                        pdf.multi_cell(0, 5, pdf._safe(f"{i}. {vuln}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(2)
                
                # Best Practices
                if ai_findings.get("best_practices"):
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Best Practices:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for i, practice in enumerate(ai_findings["best_practices"], 1):
                        pdf.multi_cell(0, 5, pdf._safe(f"{i}. {practice}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(2)
                
                # Security Risks
                if ai_findings.get("security_risks"):
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Security Risks:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for i, risk in enumerate(ai_findings["security_risks"], 1):
                        pdf.multi_cell(0, 5, pdf._safe(f"{i}. {risk}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(2)
                
                # Exposed Credentials
                if ai_findings.get("exposed_credentials"):
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Exposed Credentials:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for i, cred in enumerate(ai_findings["exposed_credentials"], 1):
                        pdf.multi_cell(0, 5, pdf._safe(f"{i}. {cred}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(2)
                
                # Remediation Steps
                if ai_findings.get("remediation"):
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Remediation Steps:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for i, step in enumerate(ai_findings["remediation"], 1):
                        pdf.multi_cell(0, 5, pdf._safe(f"{i}. {step}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(5)

            # Image Information (if available)
            if "image_info" in results:
                pdf.add_section_header("Image Information")
                image_info = results["image_info"]

                if image_info.get("size"):
                    size_mb = round(image_info["size"] / (1024 * 1024), 2)
                    pdf.multi_cell_with_title("Size:", f"{size_mb} MB")

                if image_info.get("created"):
                    pdf.multi_cell_with_title("Created:", image_info["created"][:19])

                if image_info.get("architecture"):
                    pdf.multi_cell_with_title("Architecture:", image_info["architecture"])

                if image_info.get("os"):
                    pdf.multi_cell_with_title("OS:", image_info["os"])

                pdf.ln(5)

            # Configuration Analysis (if available)
            if "config_analysis" in results:
                pdf.add_section_header("Configuration Analysis")
                config_analysis = results["config_analysis"]

                # Count issues
                high_count = len(config_analysis.get("high_risk", []))
                medium_count = len(config_analysis.get("medium_risk", []))
                low_count = len(config_analysis.get("low_risk", []))
                total_count = high_count + medium_count + low_count

                pdf.multi_cell_with_title("Total Issues:", str(total_count))
                if high_count > 0:
                    pdf.multi_cell_with_title("High Risk:", str(high_count))
                if medium_count > 0:
                    pdf.multi_cell_with_title("Medium Risk:", str(medium_count))
                if low_count > 0:
                    pdf.multi_cell_with_title("Low Risk:", str(low_count))

                # Add issue details
                if high_count > 0:
                    pdf.ln(3)
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "High-Risk Issues:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for issue in config_analysis["high_risk"]:
                        pdf.multi_cell(0, 5, f"• {issue}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

                if medium_count > 0:
                    pdf.ln(3)
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Medium-Risk Issues:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for issue in config_analysis["medium_risk"]:
                        pdf.multi_cell(0, 5, f"• {issue}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

                if low_count > 0:
                    pdf.ln(3)
                    pdf.set_font("helvetica", "B", 10)
                    pdf.cell(0, 7, "Low-Risk Issues:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.set_font("helvetica", "", 9)
                    for issue in config_analysis["low_risk"]:
                        pdf.multi_cell(0, 5, f"• {issue}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

                pdf.ln(5)

            # Dockerfile scan results (if not skipped)
            if not results["dockerfile_scan"].get("skipped", False):
                pdf.add_section_header("Dockerfile Scan Results")

                if results["dockerfile_scan"]["success"]:
                    pdf.set_font("helvetica", "", 10)
                    lint_result = (
                        "The Dockerfile was not fully checked."
                        if results.get("dockerfile_scan_errors")
                        else "No Dockerfile linting issues found."
                    )
                    pdf.cell(0, 7, lint_result, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                else:
                    pdf.set_font("helvetica", "", 10)
                    pdf.cell(0, 7, "Dockerfile linting issues:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                    pdf.ln(2)
                    pdf.set_font("courier", "", 8)

                    if results["dockerfile_scan"]["output"]:
                        for line in results["dockerfile_scan"]["output"].split("\n")[
                            :20
                        ]:
                            pdf.multi_cell(0, 5, line, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

                pdf.ln(5)

            # Vulnerability summary
            pdf.add_section_header("Vulnerability Summary")
            vulnerabilities = self._most_urgent_first(results.get("json_data", []))
            unrated_note = self._unrated_note(results)

            pdf.set_font("helvetica", "", 10)
            if not vulnerabilities and (gaps or not unrated_note):
                pdf.cell(
                    0, 7,
                    "No vulnerabilities listed, but the scan is incomplete." if gaps
                    else "No vulnerabilities found.",
                    new_x=XPos.LMARGIN, new_y=YPos.NEXT,
                )
            elif vulnerabilities:
                severity_counts = self._count_by_severity(vulnerabilities)

                pdf.cell(0, 7, f"Total vulnerabilities: {len(vulnerabilities)}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

                for severity, count in severity_counts.items():
                    pdf.cell(0, 7, f"{severity}: {count}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

            if unrated_note:
                pdf.multi_cell(0, 7, f"Unrated: {unrated_note}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

            if vulnerabilities:
                pdf.ln(5)

                # Top vulnerabilities
                if len(vulnerabilities) > 0:
                    pdf.add_section_header("Top Vulnerabilities")

                    for i, vuln in enumerate(vulnerabilities[:20]):
                        if pdf.get_y() > pdf.h - 40:
                            pdf.add_page()

                        pdf.set_font("helvetica", "B", 9)
                        pdf.cell(
                            0,
                            6,
                            f"{i+1}. {vuln.get('VulnerabilityID', 'N/A')} ({vuln.get('Severity', 'N/A')})",
                            new_x=XPos.LMARGIN,
                            new_y=YPos.NEXT,
                        )

                        pdf.set_font("helvetica", "", 8)
                        pdf.multi_cell(
                            0,
                            4,
                            f"Package: {vuln.get('PkgName', 'N/A')} ({vuln.get('InstalledVersion', 'N/A')})",
                            new_x=XPos.LMARGIN,
                            new_y=YPos.NEXT,
                        )

                        title = vuln.get("Title", "")
                        if title:
                            pdf.multi_cell(
                                0,
                                4,
                                f"Title: {title[:100]}{'...' if len(title) > 100 else ''}",
                                new_x=XPos.LMARGIN,
                                new_y=YPos.NEXT,
                            )

                        if vuln.get("KEV"):
                            kev_line = "KEV: known exploited"
                            if vuln.get("KEVDueDate"):
                                kev_line += f", CISA due {vuln['KEVDueDate']}"
                            if vuln.get("KEVRansomware"):
                                kev_line += ", known ransomware use"
                            pdf.multi_cell(
                                0,
                                4,
                                kev_line,
                                new_x=XPos.LMARGIN,
                                new_y=YPos.NEXT,
                            )

                        pdf.ln(2)

                    if len(vulnerabilities) > 20:
                        pdf.ln(3)
                        pdf.set_font("helvetica", "I", 9)
                        pdf.cell(
                            0,
                            5,
                            f"Showing 20 of {len(vulnerabilities)} vulnerabilities. See CSV/JSON for complete list.",
                            new_x=XPos.LMARGIN,
                            new_y=YPos.NEXT,
                        )

            pdf.output(output_file)
            logger.info("PDF report saved successfully")
            return output_file

        except Exception as e:
            logger.error(f"Error saving PDF report: {e}", exc_info=True)
            output.error(f"Failed to save PDF report: {e}")
            return ""

    def generate_html_report(self, results: Dict) -> str:
        """
        Generate HTML format report with interactive features.

        Args:
            results: Scan results dictionary

        Returns:
            Path to the generated HTML file, or empty string on failure
        """
        output_file = self._get_safe_filename("html")
        logger.info(f"Generating HTML report: {output_file}")

        try:
            vulnerabilities = self._most_urgent_first(results.get("json_data", []))
            scan_mode = results.get("scan_mode", "full")
            severity_counts = self._count_by_severity(vulnerabilities)

            env = Environment(
                loader=FileSystemLoader(TEMPLATES_DIR),
                autoescape=select_autoescape(["html", "htm", "xml", "j2"]),
            )
            template = env.get_template("report.html.j2")
            html_content = template.render(
                image_name=self.image_name,
                scan_mode=scan_mode.replace("_", " ").title(),
                scan_mode_title=f"{scan_mode.replace('_', ' ').title()} Scan",
                dockerfile_path=results.get("dockerfile_path", "N/A"),
                scan_date=results.get("timestamp", ""),
                analysis_score=self.analysis_score,
                image_info=results.get("image_info"),
                config_analysis=results.get("config_analysis"),
                ai_findings=results.get("ai_findings"),
                dockerfile_scan=results.get("dockerfile_scan", {"skipped": True}),
                vulnerabilities=vulnerabilities,
                severity_counts=severity_counts,
                suppressed_count=results.get("suppressed_count"),
                ignore_file=results.get("ignore_file"),
                unrated_note=self._unrated_note(results),
                gaps=self._detection_gaps(results),
                dockerfile_unchecked=bool(results.get("dockerfile_scan_errors")),
            )

            # Save the HTML file
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html_content)

            logger.info("HTML report saved successfully")
            return output_file

        except Exception as e:
            logger.error(f"Error saving HTML report: {e}", exc_info=True)
            output.error(f"Failed to save HTML report: {e}")
            return ""

    def generate_markdown_report(self, results: Dict) -> str:
        """
        Generate Markdown format report for CI/CD pipelines.

        Markdown renders natively in pull request comments and job summaries,
        so scan results can be shared without leaving the platform. The report
        reuses the same normalized vulnerability data as the other formats:
        severity counts plus a readable table of findings with fixed versions.

        Args:
            results: Scan results dictionary

        Returns:
            Path to the generated .md file, or empty string on failure
        """
        output_file = self._get_safe_filename("md")
        logger.info(f"Generating Markdown report: {output_file}")

        try:
            vulnerabilities = self._most_urgent_first(results.get("json_data", []))
            scan_mode = results.get("scan_mode", "full")
            severity_counts = self._count_by_severity(vulnerabilities)

            lines = [
                "# Docker Security Scan Report",
                "",
                f"**Image:** {self._escape_markdown(self.image_name)}",
                "**Scan Mode:** "
                f"{self._escape_markdown(scan_mode.replace('_', ' ').title())}",
                "**Dockerfile:** "
                f"{self._escape_markdown(results.get('dockerfile_path', 'N/A'))}",
                "**Scan Date:** "
                f"{self._escape_markdown(results.get('timestamp', 'N/A'))}",
                "**Analysis Score:** "
                f"{self.analysis_score if self.analysis_score is not None else 'N/A'}",
                "",
            ]
            gaps = self._detection_gaps(results)
            for gap in gaps:
                lines.extend([
                    f"> **Incomplete scan:** {self._escape_markdown(gap['message'])}",
                    "",
                ])
            lines += [
                "## Severity Summary",
                "",
                "| Severity | Count |",
                "|----------|-------|",
            ]

            # Zero-count severities are omitted so the summary stays compact.
            for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
                count = severity_counts.get(severity, 0)
                if count:
                    lines.append(f"| {severity} | {count} |")
            unrated_note = self._unrated_note(results)
            empty = (
                "No vulnerabilities listed" if unrated_note or gaps
                else "No vulnerabilities found"
            )
            if not any(severity_counts.values()):
                lines.append(f"| {empty} | 0 |")
            lines.append("")
            if unrated_note:
                lines.extend([f"> **Unrated:** {unrated_note}", ""])

            lines.extend(["## Vulnerabilities", ""])
            waived = []
            suppressed = results.get("suppressed_count")
            if suppressed:
                ignore_file = self._escape_markdown(
                    str(results.get("ignore_file", ""))
                )
                waived = [
                    "",
                    f"> **Waived:** {suppressed} triaged finding(s) "
                    f"suppressed via ignore file `{ignore_file}`",
                ]
            if not vulnerabilities:
                lines.append(f"{empty}.")
                lines.extend(waived)
            else:
                lines.append(
                    f"**Total vulnerabilities:** {len(vulnerabilities)}"
                )
                lines.extend(waived)
                lines.append("")
                lines.append(
                    "| ID | Severity | KEV | Package | Installed Version | "
                    "Fixed Version | Title |"
                )
                lines.append(
                    "|----|----------|-----|---------|-------------------|"
                    "---------------|-------|"
                )

                for vuln in vulnerabilities[:50]:
                    vuln_id = self._escape_markdown(
                        str(vuln.get("VulnerabilityID") or "N/A")
                    )
                    severity = self._escape_markdown(
                        str(vuln.get("Severity") or "N/A")
                    )
                    pkg_name = self._escape_markdown(
                        str(vuln.get("PkgName") or "N/A")
                    )
                    installed_version = self._escape_markdown(
                        str(vuln.get("InstalledVersion") or "N/A")
                    )
                    fixed_version = self._escape_markdown(
                        str(vuln.get("FixedVersion") or "none yet")
                    )
                    title = self._escape_markdown(str(vuln.get("Title") or "N/A"))
                    if len(title) > 80:
                        title = title[:80] + "..."
                    if vuln.get("KEV"):
                        kev_marker = "KEV"
                        if vuln.get("KEVDueDate"):
                            kev_marker += f" (due {vuln['KEVDueDate']})"
                    else:
                        kev_marker = "-"
                    lines.append(
                        f"| {vuln_id} | {severity} | {kev_marker} | {pkg_name} | "
                        f"{installed_version} | {fixed_version} | {title} |"
                    )

                if len(vulnerabilities) > 50:
                    lines.extend(
                        [
                            "",
                            f"> Showing 50 of {len(vulnerabilities)} vulnerabilities. "
                            "See JSON/CSV for the complete list.",
                        ]
                    )

            with open(output_file, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

            logger.info("Markdown report saved successfully")
            return output_file

        except Exception as e:
            logger.error(f"Error saving Markdown report: {e}", exc_info=True)
            output.error(f"Failed to save Markdown report: {e}")
            return ""

    def _escape_markdown(self, text) -> str:
        """
        Make text safe for Markdown tables.

        Table cells break on the pipe character and on line breaks, so those
        are escaped or flattened before a value is embedded in a row.

        Args:
            text: Text to sanitize

        Returns:
            Table-safe text
        """
        if not text:
            return ""
        return (
            str(text)
            .replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("\n", " ")
        )

    @staticmethod
    def _detection_gaps(results: Dict) -> List[Dict]:
        """What the scan could not check, so findings may be missing.

        The CLI records this before it writes reports. Other callers may not,
        so it is derived here when the results say whether the image scan ran.
        """
        record = results.get("completeness")
        if record is None and "image_scan" in results:
            record = completeness.build(
                results, dockerfile_errors=results.get("dockerfile_scan_errors")
            ).to_dict()
        return [
            gap for gap in (record or {}).get("gaps", [])
            if gap.get("impact") == completeness.DETECTION
        ]

    @staticmethod
    def _unrated_note(results: Dict) -> str:
        """The completeness note on findings without a severity rating."""
        gaps = (results.get("completeness") or {}).get("gaps", [])
        return next((gap["message"] for gap in gaps
                     if gap["code"] == "NO_SEVERITY_RATING"), "")

    @staticmethod
    def _most_urgent_first(vulnerabilities: List[Dict]) -> List[Dict]:
        """
        Order findings for the reports that list only the first ones.

        Known-exploited findings come first, then the most severe. Findings
        that tie keep the scan order. The input list is not changed.
        """
        return sorted(
            vulnerabilities,
            key=lambda v: (not v.get("KEV"), -Severity.rank(v.get("Severity"))),
        )

    def _count_by_severity(self, vulnerabilities: List[Dict]) -> Dict[str, int]:
        """
        Count vulnerabilities by severity level.

        Args:
            vulnerabilities: List of vulnerability dictionaries

        Returns:
            Dictionary mapping severity to count
        """
        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "UNKNOWN": 0,
        }
        for vuln in vulnerabilities:
            severity = vuln.get("Severity", "UNKNOWN")
            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                severity_counts["UNKNOWN"] += 1
        return severity_counts

    def generate_all_reports(self, results: Dict, formats=None) -> Dict[str, str]:
        """
        Generate report formats.

        Writing files is effectively instant, so this runs silently and returns
        the written paths; the CLI renders a single report summary from the
        return value (see docksec.output.report_results).

        Args:
            results: Scan results dictionary
            formats: Iterable of formats to write ('json', 'csv', 'pdf', 'html',
                     'markdown'). When None, the default four formats are
                     written.

        Returns:
            Dictionary mapping the requested format(s) to their file path
        """
        writers = {
            "json": self.generate_json_report,
            "csv": self.generate_csv_report,
            "pdf": self.generate_pdf_report,
            "html": self.generate_html_report,
            "markdown": self.generate_markdown_report,
        }
        # Markdown is opt-in: the default bundle keeps the original four
        # formats so existing workflows are untouched. Users opt in with
        # `--format markdown` (alone or alongside any of the others).
        default_formats = ["json", "csv", "pdf", "html"]
        selected = (
            list(default_formats)
            if formats is None
            else [f for f in writers if f in formats]
        )

        logger.info(f"Generating report formats: {', '.join(selected) or 'none'}")
        report_paths = {fmt: writers[fmt](results) for fmt in selected}
        logger.info(f"Reports generated: {report_paths}")
        return report_paths
