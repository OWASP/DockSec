#!/usr/bin/env python3

import sys
import os
import argparse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Named here so the handler below is always bound, even when the
# scanner module is the thing that failed to import.
from docksec.errors import CompromisedScannerError


def get_version() -> str:
    """Return the installed package version.

    Resolution order:
    1. importlib.metadata   — works when installed via pip
    2. pyproject.toml       — works when running from a source checkout
    3. 'unknown'            — last resort fallback
    """
    try:
        from importlib.metadata import version
        return version("docksec")
    except Exception:  # package not installed; fall through to source fallback
        pass

    try:
        import re
        pyproject = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), 'pyproject.toml'
        )
        with open(pyproject, 'r', encoding='utf-8') as f:
            # Match the version in [project] only, not a version constraint in
            # a dependency specifier further down the file.
            match = re.search(
                r'^\s*version\s*=\s*["\']([^"\']+)["\']', f.read(), re.MULTILINE
            )
            if match:
                return match.group(1)
    except Exception:  # pyproject missing or unreadable; fall through to unknown
        pass

    return "unknown"

def _parse_use_cache_env() -> Optional[bool]:
    """Parse DOCKSEC_USE_CACHE when set and non-empty.

    Returns True or False for 'true'/'false' (case-insensitive), None when
    unset or blank, and raises ValueError for unrecognized values so typos
    fail fast with exit 2 instead of silently disabling the cache.
    """
    raw = os.getenv("DOCKSEC_USE_CACHE")
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if not normalized:
        return None
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ValueError(
        f"Invalid DOCKSEC_USE_CACHE value {raw!r}. Valid values: true, false"
    )


def _resolve_no_cache(args, file_no_cache: Optional[bool], output) -> None:
    """Resolve no_cache using CLI > DOCKSEC_USE_CACHE > .docksec.yml > default."""
    try:
        env_use_cache = _parse_use_cache_env()
    except ValueError as exc:
        output.error(str(exc))
        sys.exit(2)

    if getattr(args, "no_cache", None) is None:
        if env_use_cache is not None:
            args.no_cache = not env_use_cache
        elif file_no_cache is not None:
            args.no_cache = file_no_cache


def _load_project_config(args, output):
    """Discover, load, and apply the repo-level config file.

    Returns (file_config, config_path). The path is None when no file was used.

    Precedence is enforced by only filling in settings the user left unset: an
    explicit CLI flag is never overwritten, and env-var-backed settings are
    applied by writing the environment variable only when it is not already set,
    so `LLM_PROVIDER=x docksec ...` still beats a committed provider.

    A config file that exists but is invalid exits 2. Unlike the ignore file,
    where a bad entry is skipped with a warning, a broken policy file must stop
    the run rather than silently scan under rules the team did not commit.
    """
    from docksec.project_config import (
        ConfigFileError,
        DocksecFileConfig,
        find_config_file,
        load_config_file,
    )

    # get_config() calls load_dotenv() lazily, which would otherwise populate
    # the environment *after* the checks below and let the config file win over
    # a .env entry. Load it up front so env-over-file precedence holds.
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:  # python-dotenv is a core dep; tolerate its absence
        pass

    config_path = None
    if not args.no_config:
        if args.config_file:
            # An explicitly named file that is missing is a usage error; a merely
            # absent auto-discovered file is not.
            if not os.path.isfile(args.config_file):
                output.error(f"Config file not found: {args.config_file}")
                sys.exit(2)
            config_path = args.config_file
        else:
            config_path = find_config_file()

    if not config_path:
        _resolve_no_cache(args, None, output)
        return DocksecFileConfig(), None

    try:
        file_config, warnings = load_config_file(config_path)
    except ConfigFileError as exc:
        output.error(str(exc))
        sys.exit(2)

    for warning in warnings:
        output.warn(warning)

    # Settings that reach the rest of the CLI as attributes on `args`.
    # Severity resolves through get_config().default_severity, which cannot
    # distinguish "DOCKSEC_DEFAULT_SEVERITY was set" from "built-in default".
    # Setting the env var here (only when absent) keeps env-over-file ordering
    # without changing how the rest of the CLI reads the value.
    if file_config.severity and not os.getenv("DOCKSEC_DEFAULT_SEVERITY"):
        os.environ["DOCKSEC_DEFAULT_SEVERITY"] = file_config.severity

    for attr, value in (
        ("fail_on", file_config.fail_on),
        ("ignore_file", file_config.ignore_file),
        ("baseline", file_config.baseline),
        ("offline", file_config.offline),
        ("no_redact", file_config.no_redact),
        ("verify_images", file_config.verify_images),
    ):
        if value is not None and getattr(args, attr, None) is None:
            setattr(args, attr, value)

    # output_dir and no_cache also have environment variable equivalents.
    # Only apply the config file value when neither the CLI flag nor the
    # environment variable was set, preserving CLI > env > file > default.
    if (
        file_config.output_dir is not None
        and getattr(args, "output_dir", None) is None
        and not (os.getenv("DOCKSEC_RESULTS_DIR") or "").strip()
    ):
        args.output_dir = file_config.output_dir

    _resolve_no_cache(args, file_config.no_cache, output)

    # A trust policy that is written down but never applied would be a false
    # sense of safety, so having one turns the check on.
    if file_config.trust_policy and getattr(args, "verify_images", None) is None:
        args.verify_images = True

    # --format is parsed from a comma-separated string; the file supplies a list.
    if file_config.formats is not None and args.format is None:
        args.format = ",".join(file_config.formats)

    # Provider and model travel via environment variables. Only set them when
    # the env var is absent, so an explicitly exported value still wins.
    if file_config.provider and not os.getenv("LLM_PROVIDER"):
        os.environ["LLM_PROVIDER"] = file_config.provider
    if file_config.model and not os.getenv("LLM_MODEL"):
        os.environ["LLM_MODEL"] = file_config.model

    return file_config, config_path


def _apply_disabled_rules(results, disabled_rules, output, audit_state=None):
    """Drop findings whose rule ID is disabled in the config file.

    Applied alongside the ignore-file waivers, before scoring, reports, JSON
    output, and the --fail-on gate, so a disabled rule is invisible everywhere.
    Matching is case-insensitive on VulnerabilityID, consistent with waivers.
    """
    if not disabled_rules or (
        not results.get("json_data") and not results.get("dockerfile_findings")
    ):
        if audit_state is not None:
            audit_state.update(disabled_rule_ids=[])
        return 0

    disabled = {rule.lower() for rule in disabled_rules}
    kept = []
    removed = 0
    removed_ids = set()
    for finding in results.get("json_data") or []:
        rule_id = str(finding.get("VulnerabilityID", "")).lower()
        if rule_id in disabled:
            removed += 1
            removed_ids.add(str(finding.get("VulnerabilityID", "")))
        else:
            kept.append(finding)

    if results.get("dockerfile_findings"):
        results["dockerfile_findings"] = [
            finding
            for finding in results["dockerfile_findings"]
            if str(finding.get("VulnerabilityID", "")).lower() not in disabled
        ]

    # Recorded for the audit log even when nothing matched, so a run can
    # prove which rules were switched off and what they suppressed.
    # Audit-only detail: keep it out of the shared results dict so report
    # and --json output cannot gain new keys.
    if audit_state is not None:
        audit_state.update(disabled_rule_ids=sorted(removed_ids))
    if removed:
        results["json_data"] = kept
        results["disabled_rule_count"] = removed
        output.info(
            f"Suppressed {removed} finding(s) from {len(disabled)} disabled rule(s) "
            f"in the config file"
        )
    return removed


@dataclass
class _AuditState:
    """Per-run state for the opt-in --audit-log record.

    One instance is created by main() for each invocation and passed
    explicitly through the scan body, so repeated or concurrent
    in-process runs cannot leak waivers, errors, or the written flag
    into each other. The scan body fills it in as it goes (targets,
    results, score, fix outcome, error); main() writes the record when
    the run ends, whatever exit path it took, so a failed scan leaves
    the same evidence trail as a clean one.

    Until --audit-log is parsed and the path is set, the state is
    disabled and update()/set_error() are no-ops: a run without
    --audit-log records nothing anywhere.
    """

    path: Optional[str] = None
    targets: Dict[str, Any] = field(
        default_factory=lambda: {
            "dockerfile": None,
            "image": None,
            "compose_file": None,
        }
    )
    scan_mode: Optional[str] = None
    results: Optional[Dict[str, Any]] = None
    score: Optional[float] = None
    disabled_rules: List[str] = field(default_factory=list)
    disabled_rule_ids: List[str] = field(default_factory=list)
    waivers: Optional[Dict[str, Any]] = None
    fix: Optional[Dict[str, Any]] = None
    fix_requested: bool = False
    fix_dry_run: bool = False
    error: Optional[str] = None
    written: bool = False
    identity: Any = None

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def update(self, **fields: Any) -> None:
        """Record run detail, but only when --audit-log is enabled."""
        if not self.enabled:
            return
        for name, value in fields.items():
            setattr(self, name, value)

    def set_error(self, message: str, only_if_empty: bool = False) -> None:
        if not self.enabled:
            return
        if only_if_empty and self.error:
            return
        self.error = message


def _audit_targets(args):
    """The scan targets as given on the command line, for the audit record."""
    return {
        "dockerfile": (
            None if args.image_only or args.compose else args.dockerfile
        ),
        "image": args.image,
        "compose_file": (
            args.compose if args.compose and args.compose != "auto" else None
        ),
    }


def _audit_scan_mode(args, results):
    """Stable scan-mode name for the audit record."""
    if results and results.get("scan_mode"):
        return results["scan_mode"]
    if args.compose:
        return "compose"
    if args.image_only:
        return "image_only"
    if args.ai_only:
        return "ai_only"
    if args.scan_only:
        return "scan_only"
    return "full"


def _build_audit_record(state: _AuditState, exit_code: int, error=None):
    from docksec import audit_log
    from docksec.score_calculator import SCORE_VERSION

    results = state.results or {}
    fix = state.fix
    if fix is None and state.fix_requested:
        fix = {
            "status": "not_run",
            # The real --dry-run value, not a hardcoded False: the
            # evidence must say what the user actually asked for.
            "dry_run": state.fix_dry_run,
            "files_edited": [],
            "findings_before": None,
            "findings_after": None,
            "edits_applied": 0,
            "rules": [],
        }
    return audit_log.build_record(
        version=get_version(),
        scan_mode=state.scan_mode or "full",
        targets=state.targets or {},
        exit_code=exit_code,
        score=state.score,
        score_version=SCORE_VERSION,
        findings=results.get("json_data") or [],
        waivers=state.waivers
        or {
            "count": results.get("suppressed_count", 0),
            "ids": [],
        },
        disabled_rules={
            "count": results.get("disabled_rule_count", 0),
            "ids": state.disabled_rule_ids or [],
            "configured": state.disabled_rules or [],
        },
        completeness=results.get("completeness"),
        fix=fix,
        error=state.error if error is None else error,
    )


def _normalize_exit_code(code) -> int:
    """The exit code both the process and the record will carry.

    Normalized once, here, so the two can never disagree: None and
    False mean success, True means 1, and out-of-range integers wrap
    modulo 256 exactly as a POSIX shell reports them (300 -> 44,
    256 -> 0, -1 -> 255). Anything non-integer is a defect and
    becomes 3, never success.
    """
    if code is None:
        return 0
    if isinstance(code, bool):
        return int(code)
    if isinstance(code, int):
        return code % 256
    return 3


def _report_audit_error(output, message: str) -> None:
    """Report an audit failure; reporting must never change the outcome.

    Catches interrupts too, not just Exception: an output layer
    raising SystemExit(0) (or a second Ctrl-C landing here) must not
    turn a failed append into a false success with no record. The
    caller already holds the final exit code; reporting is
    best-effort only.
    """
    try:
        output.error(message)
    except (Exception, KeyboardInterrupt, SystemExit):
        pass  # reporting must not change the outcome


def _append_audit(state: _AuditState, exit_code: int, error=None) -> None:
    from docksec import audit_log

    audit_log.append_record(
        state.path,
        _build_audit_record(state, exit_code, error=error),
        expected_identity=state.identity,
    )


def _followup_code(exc: BaseException, fallback: int) -> int:
    """Exit code after an interrupt during a follow-up append.

    Never 0: the follow-up only runs because the first append
    failed, so an interrupt must not resurrect success.
    """
    if isinstance(exc, KeyboardInterrupt):
        return 130
    if isinstance(exc, SystemExit):
        code = (
            _normalize_exit_code(exc.code)
            if exc.code is None or isinstance(exc.code, (bool, int))
            else 1
        )
        return code if code != 0 else fallback
    return fallback


def _attempt_followup(state: _AuditState, final_code: int, error: str) -> int:
    """One follow-up append; return the final exit code either way.

    An interrupt from the follow-up (double Ctrl-C, SystemExit
    raised by a mocked/failing append) is converted to a non-zero
    code instead of propagating as a false 0 with no record.
    """
    from docksec import output

    try:
        _append_audit(state, final_code, error=error)
    except (Exception, KeyboardInterrupt, SystemExit) as retry_exc:
        if getattr(retry_exc, "complete", False) or getattr(
            retry_exc, "audit_complete", False
        ):
            state.written = True
        _report_audit_error(
            output,
            f"Cannot write to --audit-log '{state.path}': {retry_exc}",
        )
        return _followup_code(retry_exc, final_code)
    state.written = True
    return final_code


def _write_audit_record(state: _AuditState, exit_code: int) -> int:
    """Append the audit record; return the run's final exit code.

    The record must carry the exit code the process actually finishes
    with. If the append fails on a run that would otherwise exit 0,
    the run exits 3 instead of reporting success without evidence -
    and that change of code is itself recorded: one follow-up append
    is attempted with exit_code 3 and an error naming the failed
    write. If the follow-up also fails, no record is left claiming
    exit 0; the failure is reported and the run still exits 3. A
    run that already failed keeps its non-zero code; the same single
    follow-up attempt is made so a transient write failure does not
    silently drop its record either. The follow-up is attempted
    only when nothing was written: a partial fragment is left as-is
    (no second record after corrupt bytes). A complete record whose
    fsync/close failed is not duplicated as-is; instead a follow-up
    record carrying the durability failure and the final (non-zero
    for a clean run) code is attempted, so durability failure never
    exits 0 on the strength of a record that may not survive.

    A KeyboardInterrupt or SystemExit raised *during* the append is
    handled the same way: when nothing landed, one record carrying
    the code the process is about to finish with (130 for Ctrl-C)
    is attempted before the exception propagates. Interrupts during
    that follow-up, or during error reporting, cannot resurrect
    exit 0.
    """
    exit_code = _normalize_exit_code(exit_code)
    if not state.enabled or state.written:
        return exit_code

    from docksec import output

    try:
        _append_audit(state, exit_code)
    except (KeyboardInterrupt, SystemExit) as exc:
        if getattr(exc, "audit_complete", False) or getattr(
            exc, "audit_bytes_written", 0
        ):
            # A record (or fragment) already landed; a second one
            # would duplicate or follow corrupt bytes.
            state.written = True
            raise
        final_code = (
            130
            if isinstance(exc, KeyboardInterrupt)
            else _normalize_exit_code(exc.code)
        )
        state.set_error(
            f"{type(exc).__name__}: run failed", only_if_empty=True
        )
        try:
            _append_audit(state, final_code)
            state.written = True
        except (Exception, KeyboardInterrupt, SystemExit):
            pass  # the original interrupt wins
        raise
    except Exception as exc:  # audit failure sets the code
        final_code = 3 if exit_code == 0 else exit_code
        _report_audit_error(
            output, f"Cannot write to --audit-log '{state.path}': {exc}"
        )
        bytes_written = getattr(exc, "bytes_written", 0)
        if getattr(exc, "complete", False):
            # The record landed but durability (fsync/close) is
            # unconfirmed. Exiting with the recorded code would
            # claim success on evidence that may not survive, so a
            # clean run exits 3 and a follow-up record says why.
            state.written = True
            failure = (
                f"Audit log write failed ({type(exc).__name__}); "
                f"run finished with exit code {final_code}"
            )
            error = f"{state.error}; {failure}" if state.error else failure
            return _attempt_followup(state, final_code, error)
        if bytes_written:
            # A partial fragment may be in the file. Retrying would
            # append a second record after corrupt bytes; leave the
            # fragment as the evidence of failure and exit non-zero.
            _report_audit_error(
                output,
                "Partial audit record may remain in "
                f"'{state.path}'; not retrying",
            )
            return final_code
        failure = (
            f"Audit log write failed ({type(exc).__name__}); "
            f"run finished with exit code {final_code}"
        )
        error = f"{state.error}; {failure}" if state.error else failure
        return _attempt_followup(state, final_code, error)
    state.written = True
    return exit_code


def _flush_streams() -> bool:
    """Flush stdout/stderr; False when output was lost (broken pipe).

    Without this, buffered output (schema, --json, summary) can be
    lost at interpreter shutdown, which exits 120 and overrides
    both the recorded code and a gate failure. On failure the
    stream is redirected to /dev/null so shutdown cannot re-raise.
    """
    ok = True
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (Exception, KeyboardInterrupt, SystemExit):  # lost output
            ok = False
            try:
                devnull = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(devnull, stream.fileno())
                finally:
                    os.close(devnull)
            except (Exception, KeyboardInterrupt, SystemExit):
                pass  # best effort; the lost-output signal stands
    return ok


def _filter_unrated(results, list_all):
    """Count image findings with no severity rating and drop the unlikely ones.

    Unless ``list_all`` is set, only those with a high EPSS score stay listed.
    The counts are kept in ``results`` for the completeness notes.
    Dockerfile rules are left alone: --severity never applied to them.
    """
    from docksec import epss as epss_mod
    from docksec.enums import Severity

    def is_unrated(finding):
        return (Severity.rank(finding.get("Severity")) == 0
                and finding.get("PkgName") != "dockerfile")

    findings = results.get("json_data") or []
    unrated = [f for f in findings if is_unrated(f)]
    low = epss_mod.priority_rank(epss_mod.LOW_PRIORITY)
    listed = [
        f for f in unrated
        if list_all or epss_mod.priority_rank(f.get("Priority")) > low
    ]
    results["unrated_count"] = len(unrated)
    results["unrated_listed"] = len(listed)
    results["unrated_unscored"] = sum(f.get("EPSS") is None for f in unrated)
    if unrated:
        # SARIF uses the first finding for each CVE. Put rated ones first.
        findings[:] = [f for f in findings if not is_unrated(f)] + listed


def build_parser() -> argparse.ArgumentParser:
    """The parser of the scan CLI."""
    from docksec.enums import LLMProvider
    parser = argparse.ArgumentParser(
        description='Docker Security Analysis Tool',
        epilog="Other commands: 'docksec doctor' checks the local setup; "
               "'docksec install-skill' writes AI-assistant skill files; "
               "'docksec completion' prints a shell completion script.",
    )
    parser.add_argument('dockerfile', nargs='?', help='Path to the Dockerfile to analyze (optional when using --image-only or --compose)')
    parser.add_argument('-i', '--image', help='Docker image name to scan')
    parser.add_argument('-c', '--compose', nargs='?', const='auto', help='Path to docker-compose file to scan. If no path is provided, auto-detects in current directory.')
    parser.add_argument('--ai-only', action='store_true', help='Run only AI-based recommendations (requires Dockerfile)')
    parser.add_argument('--scan-only', action='store_true', help='Run only Dockerfile/image scanning (requires --image)')
    parser.add_argument('--image-only', action='store_true', help='Scan only the Docker image without Dockerfile analysis')
    parser.add_argument('--provider', choices=LLMProvider.values(),
                       help='LLM provider to use (default: openai, can also set LLM_PROVIDER env var)')
    parser.add_argument('--model', help='Model name to use (e.g., gpt-6-luna, claude-haiku-4-5, gemini-3.8-flash, llama3.1)')
    parser.add_argument('--compact-output', action='store_true', help='Use compact output format (less verbose)')
    parser.add_argument('--severity', help='Comma-separated severity levels to scan for (default: CRITICAL,HIGH; or set DOCKSEC_DEFAULT_SEVERITY)')
    parser.add_argument('--fail-on', dest='fail_on', metavar='SEVERITY', help='Exit with code 1 if any finding is at or above this severity (CRITICAL, HIGH, MEDIUM, or LOW)')
    parser.add_argument('--format', dest='format', help='Comma-separated report formats to write: json, csv, pdf, html, markdown (default: all)')
    parser.add_argument('--output-dir', dest='output_dir', metavar='DIR', help='Directory to write reports to (default: ~/.docksec/results or DOCKSEC_RESULTS_DIR)')
    parser.add_argument('--json', dest='json_stdout', action='store_true', help='Print scan results as JSON to stdout (no report files unless --format is also given)')
    parser.add_argument('--sarif', dest='sarif', action='store_true', help='Write a SARIF 2.1.0 report for GitHub Code Scanning and other SARIF-compatible tools')
    parser.add_argument('--sbom', dest='sbom', action='store_true', help='Write an SBOM of the scanned image for supply-chain tooling (requires an image; see --sbom-format)')
    parser.add_argument('--sbom-format', dest='sbom_format',
                        choices=['cyclonedx', 'spdx'],
                        help='SBOM format to write with --sbom: cyclonedx '
                             '(.cdx.json, default) or spdx (.spdx.json)')
    parser.add_argument('--sbom-check', dest='sbom_check', action='store_true', help='Write the SBOM and report which NTIA (2021) and CISA (2026) minimum elements it is missing (implies --sbom; CycloneDX only; does not change the exit code)')
    parser.add_argument('--offline', dest='offline', action='store_true', default=None, help='Run without network access: use the local Trivy DB (no DB update) and skip AI analysis')
    parser.add_argument('--fix', dest='fix', action='store_true', help='Apply the safe subset of the suggested Dockerfile changes, keep a .bak, and re-scan to show the delta. Refuses to run on a dirty git working tree unless --force is given.')
    parser.add_argument('--dry-run', dest='dry_run', action='store_true', help='With --fix, print the diff without writing anything')
    parser.add_argument('--force', dest='force', action='store_true', help='With --fix, apply changes even when the git working tree has uncommitted changes to the target file')
    parser.add_argument('--no-eol', dest='no_eol', action='store_true', default=None, help='Skip the end-of-life check of Dockerfile base images against endoflife.date (only product names such as "python" are ever sent; implied by --offline)')
    parser.add_argument('--no-epss', dest='no_epss', action='store_true', default=None, help='Skip the EPSS exploitation-likelihood lookup and rank findings by severity alone (only CVE IDs are ever sent; implied by --offline)')
    parser.add_argument('--verify-images', dest='verify_images', action='store_true', default=None, help='Verify the signatures and build provenance of the FROM images and the -i image with cosign (needs cosign and network access; also on when .docksec.yml has a trust_policy)')
    parser.add_argument('--no-kev', dest='no_kev', action='store_true', default=None, help='Skip the CISA KEV known-exploited lookup (only the public feed is downloaded, nothing about the scan is sent; --offline uses the cached feed only)')
    parser.add_argument('--incomplete-policy', dest='incomplete_policy', choices=['warn', 'fail'], default='warn', help="What to do when a scanner could not run: 'warn' reports the gap and continues (default), 'fail' exits 3 so CI cannot pass on an incomplete scan")
    parser.add_argument('--no-redact', dest='no_redact', action='store_true', default=None, help='Do not mask secret-looking values before sending file content to the AI provider')
    parser.add_argument('--no-cache', dest='no_cache', action='store_true', default=None, help='Bypass the scan results cache and force a fresh scan')
    parser.add_argument('--ignore-file', dest='ignore_file', metavar='FILE', help='Path to an ignore file listing findings to suppress (default: .docksec-ignore.yml in the current directory, if present)')
    parser.add_argument('--export-vex', dest='export_vex', metavar='FILE', help='Write the active ignore-file waivers as an OpenVEX document to FILE and exit (needs --ignore-file or a .docksec-ignore.yml, plus -i IMAGE or a Dockerfile to record as the product)')
    parser.add_argument('--baseline', dest='baseline', metavar='FILE', help='Path to a baseline file; with --fail-on, only findings not present in the baseline trigger the gate')
    parser.add_argument('--update-baseline', dest='update_baseline', action='store_true', help='Write the current scan findings to --baseline instead of gating against it')
    parser.add_argument('--config', dest='config_file', metavar='FILE', help='Path to a DockSec config file (default: nearest .docksec.yml, searching up to the repository root)')
    parser.add_argument('--no-config', dest='no_config', action='store_true', help='Ignore any .docksec.yml and use only flags, environment variables, and defaults')
    parser.add_argument('--print-config-schema', dest='print_config_schema', action='store_true', help='Print the JSON Schema for .docksec.yml to stdout and exit')
    parser.add_argument('--quiet', action='store_true', help='Reduce output to warnings, errors, and the result summary')
    parser.add_argument('-v', '--verbose', action='store_true', help='Show INFO-level log lines on stderr')
    parser.add_argument('--log-file', dest='log_file', metavar='FILE', help='Also append log lines to FILE, creating missing parent directories; combine with --verbose to capture INFO-level logs')
    parser.add_argument(
        '--audit-log', dest='audit_log', metavar='FILE',
        help='Append one NDJSON audit record per scan run to FILE (targets, '
             'severity counts, score, waivers, completeness, --fix changes, '
             'exit code), creating missing parent directories; records are '
             'appended, never rewritten, and free-text fields are sanitized')
    parser.add_argument('--no-color', action='store_true', help='Disable colored output (also honors the NO_COLOR env var)')
    parser.add_argument('--version', action='version', version=f'DockSec {get_version()}')
    return parser


def main() -> None:
    """Main entry point: run the CLI and write the audit record, if asked.

    The record is written here rather than inside the scan body so every
    scan exit path that reaches audit setup - clean, gated, usage
    error, failed scan - appends a record with the exit code the run
    actually finished with. Utility exits before audit setup
    (--help, --version, argument-parse errors, doctor, install-skill,
    completion)
    write no record. An
    audit path that is unusable up front is a usage error (exit 2); a
    clean run whose final append fails exits 3 instead of reporting
    success without evidence (see _write_audit_record). Stdout/stderr
    are flushed before the record is written: lost output (broken
    pipe, /dev/full) is a runtime failure (exit 3), never a shutdown
    flush overriding the recorded code with 120.
    """
    audit_state = _AuditState()
    try:
        code = _main_impl(audit_state)
        if code is not None and not isinstance(code, (bool, int)):
            # A non-int return is a defect and must not be recorded
            # or exited as success.
            audit_state.set_error("Scan failed", only_if_empty=True)
        # Normalize once: record and process carry the same code
        # (False -> 0, 300 -> 44, -1 -> 255, non-int -> 3).
        code = _normalize_exit_code(code)
        if not _flush_streams():
            # Output the user/CI was meant to see is lost: runtime
            # failure, overriding even a gate code (3 > 1).
            audit_state.set_error("Scan failed", only_if_empty=True)
            code = 3
    except SystemExit as exc:
        code = (
            _normalize_exit_code(exc.code)
            if exc.code is None or isinstance(exc.code, (bool, int))
            else 1
        )
        if not _flush_streams():
            audit_state.set_error("Scan failed", only_if_empty=True)
            code = 3
        if code in (2, 3):
            audit_state.set_error(
                "Usage error" if code == 2 else "Scan failed",
                only_if_empty=True,
            )
        final_code = _write_audit_record(audit_state, code)
        # Type-aware: SystemExit(False) must exit 0, not re-raise a
        # bool that merely compares equal to 0.
        if type(final_code) is not type(exc.code) or final_code != exc.code:
            sys.exit(final_code)
        raise
    except KeyboardInterrupt as exc:
        # Type only: exception text can embed scanner output or secrets,
        # and the audit record must not carry either. A shell reports
        # an uncaught Ctrl-C as 130; the evidence trail must agree
        # with what CI observed.
        _flush_streams()
        audit_state.set_error(
            f"{type(exc).__name__}: run failed", only_if_empty=True
        )
        _write_audit_record(audit_state, 130)
        raise
    except Exception as exc:
        # An uncaught failure is a tool/runtime error: exit 3 per the
        # documented contract, and record exactly that code instead
        # of letting a traceback exit 1 contradict the record.
        _flush_streams()
        audit_state.set_error(
            f"{type(exc).__name__}: run failed", only_if_empty=True
        )
        final_code = _write_audit_record(audit_state, 3)
        # Say why, on the terminal only: the record must not carry the text.
        from docksec import output
        output.error(f"{type(exc).__name__}: {exc}")
        sys.exit(final_code if final_code != 0 else 3)
    if code in (2, 3):
        audit_state.set_error(
            "Usage error" if code == 2 else "Scan failed",
            only_if_empty=True,
        )
    final_code = _write_audit_record(audit_state, code)
    if final_code != 0:
        sys.exit(final_code)


def _main_impl(audit_state: _AuditState) -> int:
    """Parse arguments and coordinate AI analysis and security scanning.

    Returns the run's exit code on every path - clean, gated, usage
    error, or failed scan - instead of calling sys.exit() deep in the
    body. main() records exactly this value in the audit log and then
    exits with it, so the record can never claim exit 0 for a run the
    process finished non-zero. (argparse still raises SystemExit for
    --help/--version and argument errors; main() handles those.)
    """
    # Set CLI mode to suppress INFO logs for user-facing output
    os.environ["DOCKSEC_CLI_MODE"] = "true"

    # Subcommand dispatch (backward compatible): the historical CLI takes a
    # positional Dockerfile, so we intercept known verbs as the first argument
    # before argparse runs. Anything else falls through to the existing
    # flag-based scan CLI unchanged.
    if len(sys.argv) > 1 and sys.argv[1] == "install-skill":
        from docksec import output
        output.configure()
        if len(sys.argv) > 2:
            # Reject extra arguments instead of silently ignoring
            # them (including --audit-log/--help) and writing files.
            output.error(
                "docksec install-skill takes no arguments; "
                f"got: {' '.join(sys.argv[2:])}"
            )
            return 2
        from docksec.install_skill import install_skill
        install_skill()
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "doctor":
        from docksec.doctor import doctor
        return doctor(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "completion":
        from docksec.completion import print_completion
        print_completion(build_parser(), sys.argv[2:])
        return 0

    parser = build_parser()
    args = parser.parse_args()
    if args.sbom_check:
        args.sbom = True

    # Configure the terminal output layer before anything is printed.
    from docksec import output
    no_color = args.no_color or bool(os.getenv("NO_COLOR"))
    if no_color:
        # Every Rich console (including the AI-findings console in utils) honors
        # NO_COLOR, so set it before those modules are imported.
        os.environ["NO_COLOR"] = "1"
    output.configure(quiet=args.quiet, no_color=no_color, json_mode=args.json_stdout)

    # --audit-log: record the run from here on, so usage errors and failed
    # scans below still append a record with their exit code. Opening the
    # path now surfaces an unwritable destination as a clean CLI error
    # before the scan starts, matching --log-file.
    if args.audit_log is not None and (
        not args.audit_log.strip() or "\x00" in args.audit_log
    ):
        output.error("--audit-log requires a non-empty file path")
        return 2
    if args.audit_log:
        audit_state.path = args.audit_log
        audit_state.update(
            targets=_audit_targets(args),
            scan_mode=_audit_scan_mode(args, None),
            fix_requested=bool(args.fix),
            fix_dry_run=bool(args.dry_run),
        )
        try:
            # Rejects non-regular files (FIFO, /dev/null) up front:
            # evidence must not hang the run or silently vanish.
            from docksec import audit_log

            audit_state.identity = audit_log.ensure_audit_file(
                args.audit_log
            )
        except (OSError, ValueError) as exc:
            audit_state.path = None
            output.error(
                f"Cannot write to --audit-log '{args.audit_log}': {exc}"
            )
            return 2

    # --print-config-schema is a utility action: emit the schema and exit
    # before any input validation, so it works from any directory with no
    # arguments. Audit setup above runs first, so combining it with
    # --audit-log still appends a record for the run.
    if args.print_config_schema:
        import json as _json
        from docksec.project_config import config_json_schema
        # Recorded as what it is: a utility run that completed, not
        # a scan with a detection gap.
        audit_state.update(
            scan_mode="utility",
            results={
                "json_data": [],
                "completeness": {
                    "complete": True,
                    "has_detection_gap": False,
                    "has_remediation_gap": False,
                    "gaps": [],
                },
            },
        )
        print(_json.dumps(config_json_schema(), indent=2))
        return 0

    # Repo-level config file (.docksec.yml). Values here sit below CLI flags and
    # environment variables: a flag always wins, an env var wins over the file,
    # and the file wins over the built-in default. Applied before anything reads
    # the resolved settings below.
    try:
        file_config, config_path = _load_project_config(args, output)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    disabled_rules = [rule.strip() for rule in file_config.rules.disabled if rule.strip()]
    audit_state.update(disabled_rules=disabled_rules)

    # --export-vex turns the ignore-file waivers into an OpenVEX document and
    # exits: there is nothing to scan, only the triage decisions to translate.
    # It runs after the config load so an ignore_file set in .docksec.yml is
    # the same file the scan would apply.
    if args.export_vex:
        import json as _json
        from docksec import vex
        # Like --print-config-schema: a utility run, not a scan, so the
        # audit record must not claim a full scan with no findings.
        audit_state.update(
            scan_mode="utility",
            results={
                "json_data": [],
                "completeness": {
                    "complete": True,
                    "has_detection_gap": False,
                    "has_remediation_gap": False,
                    "gaps": [],
                },
            },
        )
        from docksec.ignore import (IgnoreFileError, find_default_ignore_file,
                                    load_ignore_file)
        ignore_path = args.ignore_file or find_default_ignore_file()
        if not ignore_path:
            output.error("--export-vex needs an ignore file: pass "
                         "--ignore-file FILE or add .docksec-ignore.yml")
            sys.exit(2)
        products = vex.product_identifiers(args.image, args.dockerfile)
        if not products:
            output.error("--export-vex needs a product: pass -i IMAGE or a "
                         "Dockerfile path")
            sys.exit(2)
        try:
            entries, ignore_warnings = load_ignore_file(ignore_path, strict=True)
            document, vex_warnings = vex.build_vex_document(entries, products)
        except IgnoreFileError as exc:
            output.error(str(exc))
            sys.exit(2)
        for warning in ignore_warnings + vex_warnings:
            output.warn(warning)
        # OpenVEX requires at least one statement, so an empty document is not
        # valid. FILE is left alone, and exit 0 always means it was written.
        if not document['statements']:
            output.error(f"Nothing to export: no waiver in {ignore_path} "
                         f"qualifies as a VEX statement. "
                         f"'{args.export_vex}' was not written")
            sys.exit(2)
        try:
            with open(args.export_vex, 'w', encoding='utf-8') as handle:
                _json.dump(document, handle, indent=2)
                handle.write("\n")
        except OSError as exc:
            output.error(f"Cannot write OpenVEX document to "
                         f"'{args.export_vex}': {exc}")
            sys.exit(2)
        output.success(f"Wrote {len(document['statements'])} VEX statement(s) "
                       f"from {ignore_path} to {args.export_vex}")
        return 0

    # Set provider and model from CLI args if provided (overrides env vars)
    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider
    if args.model:
        os.environ["LLM_MODEL"] = args.model

    # Set compact output mode if requested
    if args.compact_output:
        os.environ["DOCKSEC_COMPACT_OUTPUT"] = "true"

    # --no-cache (or DOCKSEC_USE_CACHE / .docksec.yml no_cache resolved in
    # _load_project_config): DockerSecurityScanner (and every per-service
    # scanner in compose runs) reads DOCKSEC_USE_CACHE at construction time.
    if args.no_cache:
        os.environ["DOCKSEC_USE_CACHE"] = "false"

    if args.verbose and not os.getenv("DOCKSEC_LOG_LEVEL"):
        os.environ["DOCKSEC_LOG_LEVEL"] = "INFO"

    # Resolve --log-file before any logger is built, so get_custom_logger can
    # attach its file handler. Opening the path here surfaces an unwritable
    # destination as a clean CLI error instead of a traceback mid-scan.
    if args.log_file:
        try:
            parent = os.path.dirname(os.path.abspath(args.log_file))
            os.makedirs(parent, exist_ok=True)
            with open(args.log_file, 'a', encoding='utf-8'):
                pass
        except OSError as exc:
            output.error(f"Cannot write to --log-file '{args.log_file}': {exc}")
            return 2
        os.environ["DOCKSEC_LOG_FILE"] = args.log_file

    # Resolve the severity filter: CLI flag > DOCKSEC_DEFAULT_SEVERITY env > default.
    from docksec.config_manager import get_config
    from docksec.enums import Severity
    severity = args.severity or get_config().default_severity
    severity_list = [s.strip().upper() for s in severity.split(',') if s.strip()]
    invalid_severities = [s for s in severity_list if s not in Severity.values()]
    if not severity_list or invalid_severities:
        output.error(
            f"Invalid --severity value '{severity}'. "
            f"Valid levels: {', '.join(Severity.values())}"
        )
        return 2
    severity = ','.join(severity_list)

    # Validate --fail-on and widen the scan severity so the gate can see the
    # levels it needs (e.g. --fail-on medium with the default CRITICAL,HIGH scan
    # would otherwise never observe MEDIUM findings). Compose static findings are
    # always emitted at all severities, so widening only affects the image scan.
    if args.fail_on:
        args.fail_on = args.fail_on.strip().upper()
        if args.fail_on not in Severity.gate_levels():
            output.error(
                f"Invalid --fail-on value '{args.fail_on}'. "
                f"Choose one of: {', '.join(Severity.gate_levels())}"
            )
            return 2
        needed = {lvl for lvl in Severity.gate_levels()
                  if Severity.rank(lvl) >= Severity.rank(args.fail_on)}
        widened = set(severity_list) | needed
        if widened != set(severity_list):
            severity_list = [lvl for lvl in Severity.values() if lvl in widened]
            severity = ','.join(severity_list)
            output.info(f"Widened scan severity to {severity} to satisfy --fail-on {args.fail_on}")

    # Always fetch unrated findings as well. Without them, a vulnerability that
    # no source has rated yet is dropped by Trivy and never mentioned.
    list_unrated = Severity.UNKNOWN.value in severity_list
    scan_severity = severity if list_unrated else f"{severity},UNKNOWN"

    # Resolve report formats and output directory.
    from docksec.config import RESULTS_DIR
    valid_formats = ["json", "csv", "pdf", "html", "markdown"]
    report_formats = None  # None = write all formats (default)
    if args.format:
        requested = [f.strip().lower() for f in args.format.split(',') if f.strip()]
        invalid_formats = [f for f in requested if f not in valid_formats]
        if not requested or invalid_formats:
            output.error(
                f"Invalid --format value '{args.format}'. "
                f"Valid formats: {', '.join(valid_formats)}"
            )
            return 2
        # Preserve a stable order and drop duplicates.
        report_formats = [f for f in valid_formats if f in requested]
    elif args.json_stdout:
        # --json alone means "just print JSON to stdout" - it does not also
        # write the report file bundle unless the user explicitly asks via
        # --format. Passing an empty list writes nothing.
        report_formats = []
    output_dir = args.output_dir or RESULTS_DIR

    # Validate argument combinations
    if args.update_baseline and not args.baseline:
        output.error("--update-baseline requires --baseline FILE")
        return 2

    # Read the baseline before the scan, so that an invalid file fails at once.
    baseline_fingerprints = []
    if args.baseline and args.fail_on and not args.update_baseline:
        from docksec import baseline as baseline_mod
        try:
            baseline_fingerprints = baseline_mod.load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            output.error(str(exc))
            sys.exit(2)

    if args.sbom_format and not args.sbom:
        output.error("--sbom-format requires --sbom")
        sys.exit(2)

    if args.sbom_check and args.sbom_format == "spdx":
        output.error("--sbom-check reads CycloneDX only; remove --sbom-format spdx")
        sys.exit(2)

    # --fix edits a Dockerfile in place, so it needs one. Compose changes alter
    # runtime topology and are deliberately never applied automatically.
    if args.fix:
        if args.compose:
            output.error(
                "--fix applies Dockerfile changes; compose changes alter runtime "
                "topology and are reported for you to apply yourself."
            )
            return 2
        if not args.dockerfile:
            output.error("--fix requires a Dockerfile path")
            return 2
    elif args.dry_run:
        output.error("--dry-run applies to --fix; it has no effect on its own")
        return 2

    if args.image_only and args.ai_only:
        output.error("--image-only and --ai-only cannot be used together (AI analysis requires a Dockerfile)")
        return 2
    
    if args.image_only and args.scan_only:
        output.error("--image-only and --scan-only cannot be used together (use --image-only for image-only scanning)")
        return 2

    if args.ai_only and args.scan_only:
        output.error("--ai-only and --scan-only cannot be used together")
        return 2
    
    # Validate Dockerfile requirement
    if not args.image_only and not args.compose and not args.dockerfile:
        output.error("Dockerfile path is required unless using --image-only or --compose")
        print("Usage examples:")
        print("  docksec Dockerfile -i myapp:latest          # Analyze both Dockerfile and image")
        print("  docksec --image-only -i myapp:latest        # Scan only the image")
        print("  docksec --compose docker-compose.yml        # Scan compose file and its services")
        print("  docksec --ai-only Dockerfile                # AI analysis only")
        print("  docksec doctor                              # Check the local setup")
        print("  docksec install-skill                       # Install AI-assistant skill files")
        print("  docksec completion bash                     # Print a shell completion script")
        return 2
    
    # Validate that the Dockerfile exists (if provided)
    if args.dockerfile and not os.path.isfile(args.dockerfile):
        output.error(f"Dockerfile not found at {args.dockerfile}")
        return 2
    
    # Validate image requirement for image-based operations
    if args.image_only and not args.image:
        output.error("Image name is required for image-only scanning. Use -i/--image to specify the Docker image.")
        print("Example: docksec --image-only -i myapp:latest")
        return 2
    
    # A scan-only run without an image is a complete Dockerfile-only scan, not a
    # missing input, so the default output says nothing about it here; --verbose
    # adds the hint for anyone who meant to scan an image as well.
    if args.scan_only and not args.image and not args.compose and args.verbose:
        output.info("Scanning the Dockerfile only; pass -i/--image to scan an image too.")
    
    # Determine which tools to run
    if args.compose:
        run_ai = not args.scan_only
        run_scan = True
        run_compose_analysis = True
        mode_desc = "Compose Analysis"
        
        # Auto-detect compose file if needed
        compose_path = args.compose
        if compose_path == 'auto':
            for name in ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml']:
                if os.path.isfile(name):
                    compose_path = name
                    break
            if compose_path == 'auto':
                output.error("Could not auto-detect a docker-compose file in the current directory.")
                return 2
        
        if not os.path.isfile(compose_path):
            output.error(f"Compose file not found at {compose_path}")
            return 2
            
        args.compose = compose_path
    elif args.image_only:
        run_ai = False
        run_scan = True
        run_compose_analysis = False
        mode_desc = "Image-only Scan"
    elif args.ai_only:
        # AI analysis correlates over scanner output, so the local Dockerfile
        # scan still runs - it is fast, needs no image, and without it the model
        # has nothing to correlate. What --ai-only now means is "do not scan an
        # image": no registry pull, no Trivy image scan, no Docker Scout.
        run_ai = True
        run_scan = True
        run_compose_analysis = False
        args.image = None
        mode_desc = "AI Analysis (Dockerfile only)"
    elif args.scan_only:
        run_ai = False
        run_scan = True
        run_compose_analysis = False
        mode_desc = "Security Scan Only"
    else:
        # Default mode. The scan pass runs whenever there is anything to scan -
        # a Dockerfile alone now yields structured findings from Hadolint and
        # Trivy's config scanner, so it no longer requires an image. This also
        # matters for the AI pass, which correlates over scanner output and so
        # runs inside the scan block.
        run_ai = bool(args.dockerfile)
        run_scan = bool(args.image) or bool(args.dockerfile)
        run_compose_analysis = False
        mode_desc = "Full Analysis (AI + Scanner)"
    
    # Offline mode: no network calls. AI providers all require network (except
    # a local Ollama, but we keep this simple and predictable), so --offline
    # forces local scanning + local scoring only. The scan still runs against
    # the already-downloaded Trivy DB.
    if args.offline:
        run_ai = False
        mode_desc = f"{mode_desc} (offline)"

    # Targets and mode are final now (compose auto-detection and --ai-only
    # have resolved), so refresh the audit record's view of the run.
    audit_state.update(
        targets=_audit_targets(args), scan_mode=_audit_scan_mode(args, None)
    )

    from docksec.config_manager import get_config

    output.banner(get_version(), mode_desc)
    if config_path:
        # Surface which committed policy is in force; a silently-applied config
        # file is a support burden when a scan behaves unexpectedly.
        try:
            shown = os.path.relpath(config_path)
        except ValueError:
            # On Windows, there is no relative path to another drive.
            shown = os.path.abspath(config_path)
        output.kv("Config", shown)
    output.kv("Reports", output_dir)
    if run_scan:
        output.kv("Severity", severity)
    if run_ai:
        config = get_config()
        output.kv("AI Provider", str(config.llm_provider))
    
    # Initialize AI findings storage
    ai_findings = None
    
    # Prepare the file content for the AI pass, but do not call the model yet.
    # The analysis runs after the scan so it can correlate against real scanner
    # output; loading and redacting here keeps the failure modes (missing file,
    # unreadable content) next to the other input validation.
    ai_ok = None  # None = AI not run, True = success, False = failed
    ai_file_content = None
    ai_file_type = None
    if run_ai:
        from pathlib import Path

        from docksec.config import truncate_dockerfile
        from docksec.utils import load_docker_file

        if run_compose_analysis:
            ai_file_type = "docker-compose file"
            ai_file_content = load_docker_file(docker_file_path=Path(args.compose))
        else:
            ai_file_type = "Dockerfile"
            ai_file_content = load_docker_file(docker_file_path=Path(args.dockerfile))

        if not ai_file_content:
            audit_state.set_error("No input content found")
            output.error(f"No {ai_file_type} content found.")
            return 2

        # Redact secret-looking values before the content leaves the machine.
        # Keys stay visible so the model can still flag exposed credentials;
        # the secret material itself is masked.
        if not args.no_redact:
            from docksec.redact import redact_content
            ai_file_content, redacted_count = redact_content(ai_file_content)
            if redacted_count:
                output.info(
                    f"Masked {redacted_count} secret-looking value(s) before AI analysis "
                    f"(--no-redact to disable)"
                )

        # Cap very large inputs to bound token usage; warn when anything is
        # dropped so a partial analysis is never mistaken for a full one.
        if run_compose_analysis:
            capped = truncate_dockerfile(ai_file_content, max_lines=600, max_chars=24000)
        else:
            capped = truncate_dockerfile(ai_file_content, max_lines=400, max_chars=16000)
        if capped != ai_file_content:
            output.warn(
                f"{ai_file_type} is very large; AI analysis covers only the first part "
                f"of the file. Scanner results are unaffected."
            )
        ai_file_content = capped

    # Run the scanner tool
    scan_ok = None  # None = scan not run, True = success, False = failed
    gate_triggered = False  # True when findings meet the --fail-on threshold
    if run_scan:
        scan_title = "Compose" if run_compose_analysis else ("Image" if args.image_only else "Full")
        output.section(f"{scan_title} security scan")
        try:
            from docksec.docker_scanner import DockerSecurityScanner

            if run_compose_analysis:
                from docksec.compose_scanner import ComposeOrchestrator
                orchestrator = ComposeOrchestrator(
                    args.compose,
                    scan_only=not run_ai,
                    offline=args.offline
                )
                output.info(f"Scanning Compose file: {args.compose}")
                results = orchestrator.run_full_scan(scan_severity)

                # We need a scanner instance just for scoring and reporting
                scanner = DockerSecurityScanner(None, None, results_dir=output_dir, scan_only=not run_ai, offline=args.offline)
                scanner.image_name = "Multiple Services"
                scanner.dockerfile_path = args.compose
            else:
                # Initialize the scanner
                dockerfile_path = None if args.image_only else args.dockerfile
                scanner = DockerSecurityScanner(
                    dockerfile_path,
                    args.image,
                    results_dir=output_dir,
                    scan_only=not run_ai,
                    offline=args.offline
                )

                # Run appropriate scan based on mode
                if args.image_only:
                    # Image-only scan - skip Dockerfile analysis
                    output.info(f"Scanning Docker image: {args.image}")
                    results = scanner.run_image_only_scan(scan_severity)
                else:
                    # Full scan including Dockerfile
                    results = scanner.run_full_scan(scan_severity)

            # End-of-life base images. Added before suppressions and disabled
            # rules, so DOCKSEC-EOL-BASE can be waived like any other finding.
            # Only product names are sent; a failed lookup is recorded as a
            # detection gap rather than failing the scan.
            eol_summary = None
            if not run_compose_analysis and not args.image_only and args.dockerfile:
                from docksec import eol as eol_mod
                eol_enabled = not args.no_eol and not args.offline
                try:
                    eol_findings, eol_summary = eol_mod.scan(
                        args.dockerfile,
                        cache_dir=scanner.RESULTS_DIR,
                        enabled=eol_enabled,
                    )
                except Exception as exc:
                    # An advisory, network-fed check must not abort the scan.
                    from docksec.utils import get_custom_logger
                    get_custom_logger(__name__).warning(f"End-of-life check failed: {exc}")
                    eol_findings = []
                    eol_summary = {
                        "enabled": eol_enabled,
                        "checked": 0,
                        "skipped": {},
                        "failed_products": ["the base images"],
                    }
                if eol_findings:
                    results.setdefault("json_data", []).extend(eol_findings)
                    for finding in eol_findings:
                        output.warn(f"[{finding['Severity']}] {finding['Title']}")
                results["eol_check"] = eol_summary

            # Signatures and provenance of the images this build trusts. Opt-in.
            # Runs before the waivers so these findings can be waived, scored and
            # gated like any other.
            unverified_images = []
            if args.verify_images:
                unverified_images = _verify_images(
                    output, args, file_config.trust_policy, results
                )

            audit_state.update(
                results=results, scan_mode=_audit_scan_mode(args, results)
            )

            # Apply ignore-file suppressions before scoring, reports, JSON
            # output, and the --fail-on gate see the findings.
            ignore_path = args.ignore_file
            if not ignore_path:
                from docksec.ignore import find_default_ignore_file
                ignore_path = find_default_ignore_file()
            if ignore_path:
                from docksec.ignore import load_ignore_file, apply_ignores
                ignore_entries, ignore_warnings = load_ignore_file(ignore_path)
                for warning in ignore_warnings:
                    output.warn(warning)
                kept_findings, suppressed_count, removed_findings = (
                    apply_ignores(results.get("json_data", []), ignore_entries)
                )
                # Which waivers actually applied, for the audit log: IDs
                # come from the findings apply_ignores removed, so ids and
                # count always come from the same operation. Kept in
                # the per-run audit state, not results, so output cannot drift.
                waived_ids = sorted({
                    str(finding.get("VulnerabilityID", ""))
                    for finding in removed_findings
                })
                audit_state.update(waivers={
                    "count": suppressed_count,
                    "ids": waived_ids,
                    "configured_ids": [
                        entry['id'] for entry in ignore_entries
                    ],
                    "ignore_file": ignore_path,
                })
                if suppressed_count:
                    results["json_data"] = kept_findings
                    if results.get("dockerfile_findings"):
                        results["dockerfile_findings"], _, _ = apply_ignores(
                            results["dockerfile_findings"], ignore_entries
                        )
                    # Recorded so the reports and JSON payload can state that
                    # findings were waived rather than silently absent.
                    results["suppressed_count"] = suppressed_count
                    results["ignore_file"] = ignore_path
                    output.info(
                        f"{suppressed_count} finding(s) suppressed by ignore file {ignore_path}"
                    )

            # Rules disabled in the config file are dropped before scoring, so a
            # rule a team has switched off cannot influence the score, reports,
            # --json, or the --fail-on gate.
            _apply_disabled_rules(results, disabled_rules, output, audit_state)

            # EPSS exploitation likelihood, after suppressions so no request is
            # made for a finding the team has already waived. Only CVE IDs are
            # sent; any failure degrades to severity-only ranking and is
            # recorded as a remediation gap rather than failing the scan.
            epss_enabled = not args.no_epss and not args.offline
            # Counted from the CVE findings themselves, not from either
            # signal's candidate set: EPSS and KEV each gate on this, so
            # --no-epss (or a future EPSS candidate filter) can never
            # silently switch KEV off for a rated CVE.
            cve_candidates = sum(
                1 for v in results.get("json_data", [])
                if str(v.get("VulnerabilityID", "")).upper().startswith("CVE-")
            )
            epss_annotated = 0
            if epss_enabled and cve_candidates:
                from docksec import epss as epss_mod
                epss_annotated = epss_mod.annotate(
                    results["json_data"], cache_dir=scanner.RESULTS_DIR, enabled=True
                )
            results["epss_enabled"] = epss_enabled

            # CISA KEV, after EPSS so a known-exploited CVE is forced to
            # Fix Now whatever its EPSS tier, and still after waivers and
            # before scoring. Priority is not a scoring input (the
            # calculator reads Severity and rule IDs only), so feed or
            # cache state cannot move the score. Only the public feed is
            # downloaded; nothing about the scan is sent. --no-kev
            # disables it, --offline
            # restricts it to the cached feed, and --no-epss does not imply
            # it: confirmed exploitation is a separate signal from the
            # EPSS prediction, so each has its own switch.
            kev_enabled = not args.no_kev
            kev_available = True
            if kev_enabled and cve_candidates:
                from docksec import kev as kev_mod
                _kev_count, kev_available = kev_mod.annotate(
                    results["json_data"],
                    cache_dir=scanner.RESULTS_DIR,
                    enabled=True,
                    offline=bool(args.offline),
                )
            results["kev_enabled"] = kev_enabled

            # After EPSS and KEV, which decide which unrated findings are
            # listed: a known-exploited unrated CVE is Fix Now, so it stays.
            _filter_unrated(results, list_all=list_unrated)

            # Record what this scan could not determine, before anything
            # renders it.
            from docksec import completeness as completeness_mod
            scan_completeness = completeness_mod.build(
                results,
                dockerfile_errors=results.get("dockerfile_scan_errors"),
                epss_enabled=epss_enabled,
                epss_annotated=epss_annotated,
                epss_candidates=cve_candidates,
                kev_enabled=kev_enabled,
                kev_available=kev_available,
                kev_candidates=cve_candidates,
                eol_summary=eol_summary,
            )
            results["completeness"] = scan_completeness.to_dict()

            # Calculate security score
            scanner.analysis_score = scanner.get_security_score(results)
            audit_state.update(score=scanner.analysis_score)

            # Cross-service exploit chains. Detected by rules over the compose
            # topology, so the flagship output works with --scan-only, offline,
            # and without an API key. The AI pass ranks and explains them; it is
            # not load bearing for finding them.
            compose_data = None
            if run_compose_analysis:
                from docksec import chains as chains_mod
                compose_data = _load_compose_topology(args.compose)
                detected = chains_mod.detect(compose_data, results.get("json_data"))
                if detected:
                    results["exploit_chains"] = chains_mod.to_ai_shape(detected)

            # AI correlation pass. Runs here, after suppressions, disabled
            # rules, EPSS tiering and scoring, so the model reasons over exactly
            # the finding set the user will see - not a raw dump, and not
            # findings the team has already waived.
            if run_ai and ai_file_content:
                output.section("AI correlation and triage")
                ai_findings, ai_ok = _run_ai_correlation(
                    output, ai_file_content, ai_file_type, results, compose_data
                )
                if ai_ok is False:
                    audit_state.set_error("AI analysis failed")
                if ai_findings:
                    results["ai_findings"] = ai_findings

            # Generate reports (all formats by default, or the requested subset)
            report_paths = scanner.generate_all_reports(results, formats=report_formats)

            # SARIF is opt-in via --sarif (not part of --format's default bundle)
            # since it targets GitHub Code Scanning / CI rather than local reading.
            if args.sarif:
                report_paths["sarif"] = _generate_sarif_report(scanner, results)

            # SBOM is opt-in via --sbom or --sbom-check. It needs a real image to
            # inventory, so it is skipped (with a note) for compose runs and when
            # no image was scanned.
            if args.sbom:
                if run_compose_analysis or not args.image:
                    sbom_flag = "--sbom-check" if args.sbom_check else "--sbom"
                    output.warn(f"{sbom_flag} needs a single image (-i); skipping SBOM for this run.")
                else:
                    sbom_path = _generate_sbom_report(
                        scanner, args.sbom_format or "cyclonedx"
                    )
                    if sbom_path:
                        report_paths["sbom"] = sbom_path
                    if args.sbom_check:
                        sbom_report = _check_sbom(output, sbom_path)
                        if sbom_report:
                            results["sbom_check"] = sbom_report

            # Run advanced scan if available and image is provided (skip for compose
            # and for --json, since Docker Scout output is not part of the payload
            # and would otherwise print to stdout alongside it; skip in --offline
            # since Docker Scout reaches out to Docker's servers)
            if hasattr(scanner, 'advanced_scan') and args.image and not run_compose_analysis \
                    and not args.json_stdout and not args.offline:
                output.section("Advanced scan (Docker Scout)")
                scanner.advanced_scan()

            # A compose run whose services could not be fully scanned must not
            # report success: findings may be missing, and exiting 0 would let CI
            # pass on a scan that never inspected an image or a Dockerfile. Exit 3
            # (tool/runtime error) rather than 1, since this is a scan that did
            # not complete, not a policy violation.
            failed_services = _failed_service_names(results.get("failed_services"))
            scan_ok = not failed_services

            # The same goes for a signature check that was asked for and gave no
            # answer: a trust policy that could not be applied must not pass.
            if unverified_images:
                scan_ok = False

            # --incomplete-policy fail: a detection gap means findings may be
            # missing, so CI can choose to treat that as a failed scan rather
            # than a clean one.
            if args.incomplete_policy == "fail" and (results.get("completeness") or {}).get("has_detection_gap"):
                scan_ok = False
                audit_state.set_error(
                    "Scan incomplete and --incomplete-policy is 'fail'",
                    only_if_empty=True,
                )

            if args.json_stdout:
                _print_json_results(results, scanner, report_paths)
            else:
                _render_scan_summary(output, args, scanner, results, report_paths,
                                     run_ai, run_compose_analysis)

            # --fix runs last, after the user has seen what was found: the
            # changes only make sense in the context of the findings above.
            if args.fix:
                # _apply_autofix publishes its outcome dict into
                # audit_state.fix before applying anything, and mutates
                # that same dict as the outcome settles.
                fix_applied = _apply_autofix(
                    output, args, results, audit_state
                )
                if fix_applied is False:
                    scan_ok = False
                    audit_state.set_error(
                        "Automatic fixes could not be applied",
                        only_if_empty=True,
                    )

            if failed_services:
                total = results.get("total_services")
                scope = (f"{len(failed_services)} of {total}"
                         if isinstance(total, int) and total > 0
                         else f"{len(failed_services)}")
                audit_state.set_error(
                    "One or more services could not be scanned"
                )
                output.error(
                    f"{scope} service(s) could not be fully scanned: "
                    f"{', '.join(failed_services)}. Findings may be missing."
                )

            if unverified_images:
                output.error(
                    f"{len(unverified_images)} image signature(s) could not be "
                    f"checked: {', '.join(unverified_images)}."
                )

            # --update-baseline: never replace a baseline with incomplete scan results.
            if args.update_baseline:
                completeness = results.get("completeness") or {}
                baseline_update_blocked = bool(
                    failed_services
                    or unverified_images
                    or completeness.get("has_detection_gap")
                )

                if baseline_update_blocked:
                    scan_ok = False
                    output.warn(
                        "Baseline update skipped because the scan was incomplete. "
                        "The existing baseline was preserved."
                    )
                else:
                    from docksec import baseline as baseline_mod
                    baseline_mod.save_baseline(args.baseline, results)
                    output.info(f"Baseline written to {args.baseline}")

            # --fail-on gate: flag findings at or above the chosen threshold.
            # With --baseline (and not --update-baseline), only findings not
            # already present in the baseline count toward the gate.
            if args.fail_on and not args.update_baseline:
                triggering = _findings_at_or_above(results, args.fail_on)
                if args.baseline:
                    from docksec import baseline as baseline_mod
                    triggering = baseline_mod.new_findings({"json_data": triggering}, baseline_fingerprints)
                if triggering:
                    gate_triggered = True
                    suffix = " (new since baseline)" if args.baseline else ""
                    output.warn(
                        f"{len(triggering)} finding(s) at or above {args.fail_on}"
                        f"{suffix} (--fail-on {args.fail_on}) -> exit 1"
                    )

        except CompromisedScannerError as e:
            # Refused, not run: the installed scanner release is compromised.
            output.error(str(e))
            sys.exit(3)
        except ValueError as e:
            # Expected, actionable failures (missing image, missing tools, bad input).
            audit_state.set_error(f"Scanner input error ({type(e).__name__})")
            output.error(str(e))
            scan_ok = False
        except ImportError as e:
            audit_state.set_error("Scanner modules not found")
            output.error(f"Scanner modules not found - {e}")
            return 3
        except Exception as e:
            audit_state.set_error(f"Scanner failed ({type(e).__name__})")
            output.error(f"Scanner failed: {e}")
            scan_ok = False

    # The separate AI-only report path that used to live here is gone. It
    # existed because the AI pass ran without a scan and so produced no report;
    # the correlation pass now runs inside the scan block, which already writes
    # reports containing the AI findings.

    # Exit codes (CI-friendly): 0 clean, 1 findings at/above --fail-on,
    # 2 usage error, 3 tool/runtime error.
    if scan_ok is False or ai_ok is False:
        return 3

    if gate_triggered:
        return 1

    return 0


def _verify_images(output, args, trust_policy, results):
    """Check who signed the images, and add what is wrong to the findings.

    Every outcome is kept in ``results["image_signatures"]``, from which the
    completeness record reports the checks that gave no answer. Returns the
    images whose check was requested and failed; those make the scan incomplete.
    """
    from docksec import provenance

    output.section("Image signatures")
    if args.compose:
        checks = [provenance.compose_not_covered(args.compose)]
    else:
        checks = provenance.check_images(
            None if args.image_only else args.dockerfile,
            args.image,
            policy=trust_policy,
            offline=bool(args.offline),
        )
    for check in checks:
        show = {
            provenance.VERIFIED: output.success,
            provenance.SIGNED: output.info,
        }.get(check.status, output.warn)
        show(provenance.describe(check))

    results["image_signatures"] = [check.to_dict() for check in checks]
    results["json_data"].extend(provenance.to_findings(checks, args.dockerfile))
    return [check.image for check in checks if check.reason_kind == provenance.FAILED]


def _report_manual_fixes(output, needs_review):
    """Say that --fix changed nothing and list what is left to do by hand."""
    output.info("No automatically applicable changes for this Dockerfile.")
    for edit in needs_review[:5]:
        output.detail(f"  - {edit.get('instruction')} ({edit.get('reason')})")


def _apply_autofix(output, args, results, audit_state=None):
    """Apply the safe subset of the fix plan to the Dockerfile.

    Returns True on success, False when the run should be treated as
    failed, and None when there was nothing to do. The outcome detail
    for the audit log (files edited and the findings count before and
    after) is published through ``audit_state`` as described below. Refuses to edit a file with uncommitted
    changes unless --force: git is the real undo, so the tool makes sure git is
    in a position to help.

    ``info`` is published into ``audit_state`` before anything is
    applied and mutated in place from then on, so a failure after
    the file was edited (apply, rescan or diff rendering raising)
    still records the edit instead of claiming nothing changed.
    """
    from docksec import autofix, remediation

    dockerfile = args.dockerfile
    findings = results.get("json_data") or []
    plan = remediation.build_plan(findings, dockerfile)

    before = len(results.get("dockerfile_findings") or [])
    info = {
        "status": "no_changes",
        "dry_run": bool(args.dry_run),
        "files_edited": [],
        "findings_before": before,
        "findings_after": None,
        "edits_applied": 0,
        "rules": [],
    }

    if audit_state is not None:
        audit_state.update(fix=info)

    applicable, needs_review = autofix.plan_edits(plan)
    if not applicable:
        output.section("Automatic fixes")
        _report_manual_fixes(output, needs_review)
        return None

    if not args.dry_run and not args.force:
        dirty = autofix.working_tree_is_dirty(dockerfile)
        if dirty:
            output.error(
                f"{dockerfile} has uncommitted changes. Commit or stash them "
                f"first so the edits can be reviewed and reverted, or pass "
                f"--force to edit anyway."
            )
            output.detail("  Preview the changes without writing: --fix --dry-run")
            info["status"] = "refused_dirty_working_tree"
            return False

    output.section("Automatic fixes")

    # Publish the planned edit before applying it: if apply, rescan
    # or diff rendering raises after the file changed, the audit
    # record already carries the edit. The outcome below corrects
    # this tentative record when apply returns normally.
    try:
        with open(dockerfile, "rb") as handle:
            original_content = handle.read()
    except OSError:
        original_content = None
    info["edits_applied"] = len(applicable)
    info["rules"] = sorted(
        {edit.get("rule") for edit in applicable if edit.get("rule")}
    )
    if args.dry_run:
        info["status"] = "dry_run"
    else:
        info["status"] = "applied"
        info["files_edited"] = [dockerfile]

    try:
        result = autofix.apply_to_dockerfile(
            dockerfile, plan, dry_run=args.dry_run, backup=True
        )
    except OSError as exc:
        output.error(f"Could not apply fixes to {dockerfile}: {exc}")
        info["status"] = "failed"
        # Apply may have edited the file before failing; only claim
        # the edit when the content actually changed.
        try:
            with open(dockerfile, "rb") as handle:
                changed = handle.read() != original_content
        except OSError:
            changed = original_content is not None
        if not changed or args.dry_run:
            info["files_edited"] = []
            info["edits_applied"] = 0
            info["rules"] = []
        return False

    if not result.applied:
        if result.skipped:
            _report_manual_fixes(output, result.skipped)
        else:
            output.info("Nothing to change: the applicable fixes are already in place.")
        info["status"] = "no_changes"
        info["files_edited"] = []
        info["edits_applied"] = 0
        info["rules"] = []
        return None

    info["edits_applied"] = len(result.applied)
    info["rules"] = sorted(
        {edit.get("rule") for edit in result.applied if edit.get("rule")}
    )

    if args.dry_run:
        info["status"] = "dry_run"
        info["files_edited"] = []
        output.fix_diff(result.diff(os.path.basename(dockerfile)), result.applied,
                        result.skipped, dry_run=True)
        return True

    info["status"] = "applied"
    info["files_edited"] = [dockerfile]
    result.findings_before = before
    try:
        result.findings_after = autofix.rescan(
            dockerfile, offline=bool(args.offline)
        )
    except Exception as exc:  # noqa: BLE001 - edits stand, rescan failed
        output.error(f"Fixes applied but re-scan failed: {exc}")
        info["status"] = "failed"
        info["findings_after"] = None
        return False
    info["findings_after"] = result.findings_after
    output.fix_diff(result.diff(os.path.basename(dockerfile)), result.applied,
                    result.skipped, dry_run=False,
                    backup_path=result.backup_path,
                    before=result.findings_before, after=result.findings_after)
    return True


def _compose_yaml():
    """Return a safe YAML loader that reads Compose's own tags.

    ``!reset`` removes a value and ``!override`` replaces the one from an earlier
    file. In a single file they read as null and as the value written there.
    """
    from ruamel.yaml import YAML
    from ruamel.yaml.constructor import SafeConstructor

    class ComposeConstructor(SafeConstructor):
        def construct_object(self, node, deep=False):
            if node.tag == "!reset":
                return None
            if node.tag == "!override":
                # Give the node the tag it would have without "!override".
                # A plain scalar has the style None, or '' with ruamel's C parser.
                plain = not getattr(node, "style", None)
                node.tag = self.resolver.resolve(type(node), node.value, (plain, False))
            return super().construct_object(node, deep=deep)

    yaml = YAML(typ="safe")
    yaml.Constructor = ComposeConstructor
    return yaml


def _load_compose_topology(compose_path):
    """Parse the compose file for its service topology.

    The topology - what each service publishes, mounts, and connects to - is
    what makes cross-service correlation possible. A parse failure is not fatal:
    the analysis degrades to per-service reasoning.
    """
    try:
        from docksec.compose_scanner import expand_compose_defaults

        with open(compose_path, "r", encoding="utf-8") as handle:
            text = handle.read()
        return _compose_yaml().load(expand_compose_defaults(text))
    except Exception as exc:  # noqa: BLE001 - topology is optional context
        from docksec.utils import get_custom_logger
        get_custom_logger(__name__).debug(f"Could not parse compose topology: {exc}")
        return None


# What each provider reports when the model finished its answer. "completed" is
# the OpenAI Responses API; the others are chat finish, stop, and done reasons.
_FINISHED_REASONS = (
    "stop", "end_turn", "tool_use", "tool_calls", "function_call", "stop_sequence",
    "completed",
    # Spellings used by OpenAI-compatible servers.
    "eos", "eos_token", "end_of_turn", "complete",
)


def _complete_reply(result, provider):
    """Return the parsed analysis, or raise if the model did not finish it.

    LangChain repairs JSON that was cut off, so a partial reply parses and looks
    like a model that found less. Only the provider's own stop reason tells them
    apart. The Anthropic and Google APIs always state one on a finished reply.
    Some OpenAI-compatible servers send none, so that is accepted for OpenAI.
    Ollama marks a finished reply with "done", so a stream that stopped before
    that is not one. Every reason present has to say finished: a second field, or
    the Responses API's "incomplete_details", must not be hidden by the first.
    """
    from docksec.enums import LLMProvider

    metadata = result["raw"].response_metadata
    keys = ("finish_reason", "stop_reason", "done_reason", "status")
    reasons = [str(metadata[key]) for key in keys if metadata.get(key)]
    if provider == LLMProvider.OLLAMA:
        unconfirmed = not metadata.get("done")
    else:
        unconfirmed = not reasons and provider != LLMProvider.OPENAI
    unfinished = [value for value in reasons if value.lower() not in _FINISHED_REASONS]
    details = metadata.get("incomplete_details")
    if details:
        unfinished.append(details.get("reason") or "incomplete")
    if unconfirmed or unfinished:
        reason = next(iter(unfinished or reasons), None)
        raise ValueError(f"The model did not finish its reply (stop reason: {reason})")
    if result["parsing_error"]:
        raise result["parsing_error"]
    if result["parsed"] is None:
        raise ValueError("The model returned no analysis")
    return result["parsed"]


def _run_ai_correlation(output, file_content, file_type, results, compose_data=None):
    """Run the AI correlation pass over the scan output.

    Returns ``(ai_findings, ok)``. A model failure is reported and returns
    ``ok=False``; it never raises, because a scan that produced real findings
    should still deliver them when the optional analysis layer is unavailable.
    """
    from docksec import ai_analysis
    from docksec.config_manager import get_config
    from docksec.utils import CorrelatedAnalysis, get_llm

    try:
        llm = get_llm()
        # LangChain's default sends the answer format with the request for every
        # provider. OpenAI's json_mode does not, and it rejects a prompt that
        # never mentions JSON.
        structured = llm.with_structured_output(CorrelatedAnalysis, include_raw=True)

        context = ai_analysis.build_context(
            file_content, file_type, results=results, compose_data=compose_data
        )
        messages = ai_analysis.build_messages(context)

        finding_count = len(results.get("json_data") or [])
        output.info(
            f"Correlating {finding_count} scanner finding(s) "
            f"(prompt v{ai_analysis.PROMPT_VERSION})"
        )

        response = _complete_reply(
            structured.invoke(messages), get_config().llm_provider
        )
        analysis = ai_analysis.normalize_response(response)
        output.ai_analysis(analysis)
        return ai_analysis.to_legacy_shape(analysis), True

    except ImportError as exc:
        output.error(f"AI analysis needs the [ai] extra: {exc}")
        output.detail('  Install it with: pip install "docksec[ai]"')
        return None, False
    except Exception as exc:  # noqa: BLE001 - the scan result still stands
        output.error(f"AI analysis failed: {exc}")
        output.detail("  Scanner findings above are unaffected.")
        return None, False


def _generate_sarif_report(scanner, results):
    """Write a SARIF 2.1.0 report for the scan and return its path.

    Uses ReportGenerator directly (rather than DockerSecurityScanner's
    generate_all_reports) because SARIF needs the DockSec version embedded in
    the report and is opt-in via --sarif rather than part of --format's
    default bundle.
    """
    from docksec.report_generator import ReportGenerator

    generator = ReportGenerator(scanner.image_name or "docksec_report", scanner.RESULTS_DIR)
    generator.set_analysis_score(getattr(scanner, "analysis_score", None))
    return generator.generate_sarif_report(results, tool_version=get_version())


def _generate_sbom_report(scanner, sbom_format):
    """Generate an SBOM for the scanned image and return its path.

    The SBOM is produced by Trivy via the scanner (full package inventory) and
    written by ReportGenerator with DockSec stamped into the tool metadata.
    Returns an empty string if the image could not be inventoried.
    """
    from docksec.report_generator import ReportGenerator

    sbom_json = scanner.generate_sbom(sbom_format)
    if not sbom_json:
        return ""
    generator = ReportGenerator(scanner.image_name or "docksec_report", scanner.RESULTS_DIR)
    if sbom_format == "spdx":
        return generator.generate_spdx_report(
            sbom_json, tool_version=get_version()
        )
    return generator.generate_cyclonedx_report(sbom_json, tool_version=get_version())


def _check_sbom(output, sbom_path):
    """Check the written SBOM. Warns and returns None if it could not run."""
    from docksec import sbom_check

    if not sbom_path:
        output.warn("SBOM check did not run: no SBOM was generated.")
        return None
    try:
        return sbom_check.check_file(sbom_path)
    except (OSError, ValueError) as e:
        output.warn(f"SBOM check did not run: {e}")
        return None


def _print_json_results(results, scanner, report_paths):
    """Print scan results as a single JSON object to stdout.

    Mirrors the shape ReportGenerator.generate_json_report writes to disk, so
    --json and the JSON report file stay consistent. stdout carries only this
    payload; all human-readable output goes to stderr in --json mode (see
    docksec.output.configure).
    """
    import json as json_module

    from docksec import output
    from docksec.report_generator import SCHEMA_VERSION
    from docksec.score_calculator import SCORE_VERSION

    vulnerabilities = results.get("json_data", [])
    payload = {
        "schema_version": SCHEMA_VERSION,
        "scan_info": {
            "image": scanner.image_name,
            "dockerfile": results.get("dockerfile_path", "N/A"),
            "scan_time": results.get("timestamp", ""),
            "analysis_score": getattr(scanner, "analysis_score", None),
            # Identifies the scoring model, so automation can distinguish a
            # model change from a real change in posture.
            "score_version": SCORE_VERSION,
            "scan_mode": results.get("scan_mode", "full"),
        },
        "vulnerabilities": vulnerabilities,
        "severity_counts": output.count_by_severity(vulnerabilities),
    }
    from docksec import epss as epss_mod

    if results.get("completeness"):
        payload["scan_info"]["completeness"] = results["completeness"]
    payload["priority_counts"] = epss_mod.counts_by_priority(vulnerabilities)
    if results.get("exploit_chains"):
        payload["exploit_chains"] = results["exploit_chains"]
    if "image_signatures" in results:
        payload["image_signatures"] = results["image_signatures"]
    if results.get("suppressed_count"):
        payload["scan_info"]["suppressed_count"] = results["suppressed_count"]
        payload["scan_info"]["ignore_file"] = results.get("ignore_file")
    if results.get("failed_services"):
        payload["scan_info"]["failed_services"] = results["failed_services"]
        payload["scan_info"]["total_services"] = results.get("total_services")
    if "ai_findings" in results:
        payload["ai_analysis"] = results["ai_findings"]
    if results.get("sbom_check"):
        payload["sbom_check"] = results["sbom_check"]
    if report_paths:
        payload["report_files"] = {fmt: path for fmt, path in report_paths.items() if path}

    print(json_module.dumps(payload, indent=2))


def _render_scan_summary(output, args, scanner, results, report_paths,
                         run_ai, run_compose_analysis):
    """Render the consolidated result summary.

    Ordered so a reader gets the answer before the detail: what is here
    (severity table, score), what to do first (priority tiers), what to run
    (fix plan), and what was not checked (coverage).
    """
    from docksec import completeness as completeness_mod
    from docksec import epss as epss_mod
    from docksec import remediation as remediation_mod

    vulnerabilities = results.get("json_data", [])
    counts = output.count_by_severity(vulnerabilities)

    # The table is all that --quiet leaves, so it counts unlisted ones too.
    unlisted = results.get("unrated_count", 0) - results.get("unrated_listed", 0)

    output.section("Results")
    output.severity_table({**counts, "UNKNOWN": counts.get("UNKNOWN", 0) + unlisted})
    output.score(
        getattr(scanner, "analysis_score", None),
        incomplete=bool((results.get("completeness") or {}).get("has_detection_gap")),
    )
    output.priority_summary(
        epss_mod.counts_by_priority(vulnerabilities),
        kev_count=sum(1 for v in vulnerabilities if v.get("KEV")),
    )

    # Rule-detected chains render here so they appear with or without AI. When
    # the AI pass has already shown its own (richer) chain analysis, these are
    # not repeated.
    ai_structured = (results.get("ai_findings") or {}).get("structured") or {}
    if results.get("exploit_chains") and not ai_structured.get("chains"):
        output.ai_analysis({"chains": results["exploit_chains"]})

    output.quick_take(_quick_take_lines(results, counts, run_ai))

    dockerfile_path = results.get("dockerfile_path")
    if dockerfile_path and str(dockerfile_path).startswith("N/A"):
        dockerfile_path = None
    output.fix_plan(remediation_mod.build_plan(vulnerabilities, dockerfile_path))

    gap_messages = [
        gap["message"] for gap in (results.get("completeness") or {}).get("gaps", [])
    ]
    output.coverage(
        completeness_mod.coverage_notes(results, ai_ran=bool(results.get("ai_findings"))),
        gaps=gap_messages,
    )
    output.sbom_check(results.get("sbom_check"))

    if report_paths:
        output.report_results(report_paths, scanner.RESULTS_DIR)
    output.next_command(_suggest_next_command(args, results, run_ai, run_compose_analysis))


def _failed_service_names(failed_services):
    """Return the distinct service names in ``failed_services``, in order.

    A service that fails both its Dockerfile and its image scan is recorded
    once per scan, so de-duplicate before counting.
    """
    names = []
    for entry in failed_services or []:
        name = entry.get("service") if isinstance(entry, dict) else entry
        if not name:
            continue
        name = str(name)
        if name not in names:
            names.append(name)
    return names


def _quick_take_lines(results, counts, run_ai):
    """Build a few high-signal lines summarizing what matters most."""
    from docksec.enums import Severity

    lines = []

    vulnerabilities = results.get("json_data", [])
    total_vulns = sum(counts.values())
    if total_vulns:
        crit, high = counts.get("CRITICAL", 0), counts.get("HIGH", 0)
        lines.append(f"{total_vulns} security findings ({crit} critical, {high} high)")

        # How many findings have a known fixed version available upstream — a
        # high-signal, actionable number (mirrors cve-lite's fixable count).
        fixable = sum(1 for v in vulnerabilities if v.get("FixedVersion"))
        if fixable:
            lines.append(f"{fixable} of {total_vulns} have a fixed version available upstream")

    # Dockerfile findings are structured and already counted in the severity
    # table above; surface how many came from the Dockerfile specifically, since
    # those are the ones the user can fix by editing a file they own.
    dockerfile_findings = results.get("dockerfile_findings") or []
    if dockerfile_findings:
        worst = max(dockerfile_findings, key=lambda f: Severity.rank(f.get("Severity")))
        location = f" (line {worst['Line']})" if worst.get("Line") else ""
        lines.append(
            f"{len(dockerfile_findings)} Dockerfile issue(s); most severe: "
            f"{worst['VulnerabilityID']} [{worst['Severity']}] "
            f"{worst['Title']}{location}"
        )

    ai_findings = results.get("ai_findings") or {}
    exposed = ai_findings.get("exposed_credentials") or []
    if exposed:
        lines.append(f"{len(exposed)} likely exposed credential(s) flagged by AI analysis")

    suppressed = results.get("suppressed_count")
    if suppressed:
        lines.append(f"{suppressed} triaged finding(s) suppressed via ignore file")

    # A compose service whose scan failed still leaves the run with a score, so
    # say so here: otherwise the summary reads as if every service was covered.
    failed_names = _failed_service_names(results.get("failed_services"))
    if failed_names:
        names = ", ".join(failed_names)
        total = results.get("total_services")
        if isinstance(total, int) and total > 0:
            lines.append(f"{len(failed_names)} of {total} services could not be fully scanned: {names}")
        else:
            lines.append(f"{len(failed_names)} service(s) could not be fully scanned: {names}")

    if not run_ai and not results.get("ai_findings"):
        if results.get("scan_mode") == "image_only":
            lines.append("Add a Dockerfile scan for AI-powered explanations and fixes: docksec <Dockerfile> -i <image>")
        else:
            lines.append("Run without --scan-only to add AI-powered explanations and fixes")

    return lines


def _findings_at_or_above(results, threshold):
    """Return the scan findings whose severity is at or above the threshold.

    Operates on the structured findings in ``json_data`` (image vulnerabilities
    and compose misconfigurations). Hadolint lint warnings are not severity-ranked
    and do not participate in the --fail-on gate.
    """
    from docksec.enums import Severity

    threshold_rank = Severity.rank(threshold)
    return [
        v for v in results.get("json_data", [])
        if Severity.rank(v.get("Severity")) >= threshold_rank
    ]


def _format_hadolint_line(line):
    """Turn a raw Hadolint line into a compact, path-free summary.

    Input:  '/abs/path/Dockerfile:2 DL3020 error: Use COPY instead of ADD'
    Output: 'DL3020 error: Use COPY instead of ADD (line 2)'
    """
    head, _, rest = line.partition(" ")
    rest = rest.strip()
    if not rest:
        return line
    line_no = head.rsplit(":", 1)[-1]
    if line_no.isdigit():
        return f"{rest} (line {line_no})"
    return rest


def _suggest_fix_commands(results, limit=5):
    """Build copy-pasteable upgrade hints from findings that have a fixed version.

    Trivy reports the first fixed version per vulnerable package; we surface the
    most severe fixable packages as concrete 'upgrade PKG to VERSION' lines so a
    user has an immediate next action, not just a CVE list. Deduplicated by
    package name (a package can carry several CVEs), most severe first.
    """
    from docksec.enums import Severity

    fixable = [v for v in results.get("json_data", []) if v.get("FixedVersion") and v.get("PkgName")]
    fixable.sort(key=lambda v: Severity.rank(v.get("Severity")), reverse=True)

    seen = set()
    commands = []
    for v in fixable:
        pkg = v.get("PkgName")
        if pkg in seen:
            continue
        seen.add(pkg)
        installed = v.get("InstalledVersion") or "current"
        fixed = v.get("FixedVersion")
        commands.append(f"upgrade {pkg} {installed} -> {fixed}")
        if len(commands) >= limit:
            break
    return commands


def _suggest_next_command(args, results, run_ai, run_compose_analysis):
    """Suggest the most useful follow-up command for the current run."""
    if run_compose_analysis:
        return ""
    dockerfile = getattr(args, "dockerfile", None)
    # No image was scanned but a Dockerfile is present: suggest adding one.
    image_skipped = results.get("image_scan", {}).get("skipped")
    if dockerfile and image_skipped and not args.image:
        return f"docksec {dockerfile} -i <your-image>:<tag>"
    return ""

if __name__ == "__main__":
    main()
