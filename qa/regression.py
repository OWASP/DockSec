"""Compare two DockSec builds on the same inputs.

Normalises a `--json` payload to what a release must not lose: each rule
finding's id and severity, each exploit chain, and the exit code. CVE rows are
left out because they depend on the vulnerability database, not on DockSec.
"""

import json
import re
from typing import Dict, List, Set, Tuple

CVE_LIKE = re.compile(r"^(CVE|GHSA|GO|RUSTSEC|PYSEC|OSV)-", re.I)


def normalise(payload: dict, exit_code: int) -> dict:
    findings: Dict[str, str] = {}
    for item in payload.get("vulnerabilities", []):
        vid = item.get("VulnerabilityID") or ""
        if vid and not CVE_LIKE.match(vid):
            # The strongest severity seen for a rule, so an extra instance is not a change.
            order = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
            old = findings.get(vid)
            sev = (item.get("Severity") or "UNKNOWN").upper()
            if old is None or order.index(sev) > order.index(old):
                findings[vid] = sev
    chains: Set[str] = set()
    for chain in payload.get("exploit_chains") or []:
        chains.add(str(chain.get("id") or chain.get("type") or chain.get("title") or chain)[:120])
    return {"exit": exit_code, "findings": findings, "chains": sorted(chains)}


def diff(old: dict, new: dict) -> Tuple[List[str], List[str]]:
    """(regressions, additions) from the old build to the new one, as short tokens."""
    regressions: List[str] = []
    additions: List[str] = []
    if old["exit"] != new["exit"]:
        regressions.append(f"exit:{old['exit']}->{new['exit']}")
    for rule, sev in sorted(old["findings"].items()):
        if rule not in new["findings"]:
            regressions.append(f"-{rule}")
        elif new["findings"][rule] != sev:
            regressions.append(f"~{rule}:{sev}->{new['findings'][rule]}")
    for rule in sorted(set(new["findings"]) - set(old["findings"])):
        additions.append(f"+{rule}")
    for chain in sorted(set(old["chains"]) - set(new["chains"])):
        regressions.append(f"-chain:{chain}")
    for chain in sorted(set(new["chains"]) - set(old["chains"])):
        additions.append(f"+chain:{chain}")
    return regressions, additions


def parse(stdout: str) -> dict:
    return json.loads(stdout)
