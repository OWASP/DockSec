#!/usr/bin/env python3
"""Run the end-to-end suite and write results a person or a script can read.

A failure only counts when it happens twice. Every test that fails is run again
on its own; if it passes the second time it is recorded as flaky and does not
fail the run. That keeps a network blip from reading as a regression.

Writes, into --out:
  results.json   confirmed failures, flaky tests, passed ids, counts, versions, environment
  summary.md     the same, for a pull request or the Actions summary page
  run1.xml       JUnit output of the first run
  run2.xml       JUnit output of the rerun (only when something failed)

Exit status: 0 no confirmed failure, 1 at least one, 2 the suite did not run.

Usage: python qa/run_qa.py --out qa-results [-- extra pytest arguments]
"""

import argparse
import json
import platform
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
MAX_OUTPUT = 6000


def node_id(classname: str, name: str) -> str:
    """Turn a JUnit classname and name back into a pytest node id."""
    parts = classname.split(".")
    classes = []
    while parts and parts[-1][:1].isupper():
        classes.insert(0, parts.pop())
    path = "/".join(parts) + ".py"
    return "::".join([path, *classes, name])


def parse_junit(path: Path) -> Dict[str, Dict]:
    """Map node id to {"status": passed|failed|skipped, "message", "output"}."""
    results: Dict[str, Dict] = {}
    if not path.exists():
        return results
    for case in ET.parse(path).getroot().iter("testcase"):
        nid = node_id(case.get("classname", ""), case.get("name", ""))
        problem = case.find("failure")
        if problem is None:
            problem = case.find("error")
        if problem is not None:
            body = (problem.text or "")[-MAX_OUTPUT:]
            results[nid] = {"status": "failed",
                            "message": (problem.get("message") or "")[:500],
                            "output": body}
        elif case.find("skipped") is not None:
            results[nid] = {"status": "skipped", "message": "", "output": ""}
        else:
            results[nid] = {"status": "passed", "message": "", "output": ""}
    return results


def classify(first: Dict[str, Dict], second: Dict[str, Dict]) -> Dict[str, List[Dict]]:
    """Split the first run's failures into confirmed and flaky using the rerun."""
    confirmed, flaky = [], []
    for nid, res in sorted(first.items()):
        if res["status"] != "failed":
            continue
        again = second.get(nid)
        if again is not None and again["status"] == "failed":
            confirmed.append({"id": nid, "message": again["message"], "output": again["output"],
                              "first_message": res["message"]})
        else:
            flaky.append({"id": nid, "message": res["message"]})
    return {"confirmed": confirmed, "flaky": flaky}


def counts(results: Dict[str, Dict]) -> Dict[str, int]:
    out = {"passed": 0, "failed": 0, "skipped": 0}
    for res in results.values():
        out[res["status"]] += 1
    return out


def tool_version(command: List[str]) -> str:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=30)
        return (proc.stdout or proc.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def environment() -> Dict[str, str]:
    import os
    bin_ = os.environ.get("DOCKSEC_QA_BIN", "docksec").split()
    return {
        "docksec": tool_version(bin_ + ["--version"]),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "trivy": tool_version(["trivy", "--version"]) if shutil.which("trivy") else "missing",
        "hadolint": tool_version(["hadolint", "--version"]) if shutil.which("hadolint") else "missing",
        "docker": tool_version(["docker", "--version"]) if shutil.which("docker") else "missing",
    }


def pytest_run(junit: Path, extra: List[str], targets: Optional[List[str]] = None) -> int:
    cmd = [sys.executable, "-m", "pytest", *(targets or ["qa"]), "-q", "-p", "no:cacheprovider",
           f"--junitxml={junit}", *extra]
    return subprocess.run(cmd, cwd=str(REPO)).returncode


def summary(report: Dict) -> str:
    c = report["counts"]
    lines = [f"## DockSec end-to-end run: {report['environment']['docksec']}", "",
             f"{c['passed']} passed, {c['failed']} failed on the first run, {c['skipped']} skipped. "
             f"{len(report['confirmed'])} confirmed failure(s), {len(report['flaky'])} flaky.", ""]
    if report["confirmed"]:
        lines += ["### Confirmed failures (failed twice)", ""]
        for item in report["confirmed"]:
            lines += [f"- `{item['id']}`: {item['message']}"]
        lines.append("")
    if report["flaky"]:
        lines += ["### Flaky (failed once, passed on the rerun)", ""]
        lines += [f"- `{item['id']}`: {item['message']}" for item in report["flaky"]]
        lines.append("")
    lines += ["### Environment", ""]
    lines += [f"- {k}: {v}" for k, v in report["environment"].items()]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", default="qa-results", help="directory for the results")
    parser.add_argument("pytest_args", nargs="*", help="extra pytest arguments, after --")
    args = parser.parse_args()

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")

    pytest_run(out / "run1.xml", args.pytest_args)
    first = parse_junit(out / "run1.xml")
    if not first:
        print("The suite produced no results; it did not run.", file=sys.stderr)
        return 2

    failed = [nid for nid, res in first.items() if res["status"] == "failed"]
    second: Dict[str, Dict] = {}
    if failed:
        print(f"\nRerunning {len(failed)} failed test(s) to separate real failures from flakes\n")
        pytest_run(out / "run2.xml", [], failed)
        second = parse_junit(out / "run2.xml")

    verdict = classify(first, second)
    report = {
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": environment(),
        "counts": counts(first),
        "pytest_args": args.pytest_args,
        "passed": sorted(nid for nid, res in first.items() if res["status"] == "passed"),
        **verdict,
    }
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    text = summary(report)
    (out / "summary.md").write_text(text)
    print("\n" + text)
    return 1 if verdict["confirmed"] else 0


if __name__ == "__main__":
    sys.exit(main())
