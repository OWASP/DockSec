"""The examples' documented findings must match what the scanner reports.

examples/README.md is the published promise. This reads its table and runs
every Dockerfile in it.
"""

import json
import re

import pytest

from support import HADOLINT_NEW_RULES, LOCAL, REPO

README = (REPO / "examples/README.md").read_text()


def documented():
    rows = {}
    for line in README.splitlines():
        m = re.match(r"\|\s*`(Dockerfile\.[\w.-]+)`\s*\|[^|]*\|\s*([^|]*)\|", line)
        if m:
            rules = set(re.findall(r"\b(DS\d+|DL\d+)\b", m.group(2)))
            rows[m.group(1)] = rules
    return rows


# Known drift, tracked in #309: the scanner now also reports DS002 (runs as
# root) on these three, and the table has not caught up. strict=True makes this
# fail the day #309 is fixed, so the entry is removed instead of forgotten.
KNOWN_DRIFT = {"Dockerfile.node-insecure", "Dockerfile.java-insecure",
               "Dockerfile.python-insecure"}


HADOLINT_DRIFT = {"Dockerfile.ai-serving-hardened", "Dockerfile.buildkit-secrets",
                  "Dockerfile.golang-multistage", "Dockerfile.java-hardened",
                  "Dockerfile.node-hardened", "Dockerfile.python-hardened"}


def _params():
    for name, rules in sorted(documented().items()):
        marks = []
        if name in HADOLINT_DRIFT:
            marks.append(pytest.mark.xfail(
                condition=HADOLINT_NEW_RULES, strict=False,
                reason="#309: Hadolint 2.15+ reports DL3025/DL3066 here; fix in #319"))
        if name in KNOWN_DRIFT:
            marks.append(pytest.mark.xfail(
                strict=True, reason="#309: examples/README.md omits DS002"))
        yield pytest.param(name, rules, id=name, marks=marks)


@pytest.mark.parametrize("name,rules", list(_params()))
def test_documented_rules_match_the_scan(name, rules, run):
    res = run([f"examples/dockerfile/{name}"] + LOCAL + ["--json", "--no-epss", "--no-kev"])
    assert res.code in (0, 1), res.describe()
    payload = json.loads(res.out)
    found = {v.get("VulnerabilityID") for v in payload["vulnerabilities"]}
    found = {f for f in found if f and re.match(r"(DS|DL)\d+", f)}
    assert found == rules, (
        f"{name}: documented {sorted(rules)}, scan reported {sorted(found)}. "
        "Either the scanner or examples/README.md is out of date.")


def test_the_readme_table_was_parsed():
    assert len(documented()) >= 8, "could not read the examples table; its format changed"
