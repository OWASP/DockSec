"""Every flag in `docksec --help` must have an end-to-end case or a reasoned exemption."""

import re
import subprocess

from flag_cases import CASES, COVERED_ELSEWHERE, EXEMPT
from support import docksec_command


def help_flags():
    out = subprocess.run(docksec_command() + ["--help"], capture_output=True, text=True).stdout
    flags = set()
    for line in out.splitlines():
        if not re.match(r"^  -", line):
            continue
        # "  -i IMAGE, --image IMAGE" or "  --scan-only"
        spec = re.split(r"\s{2,}", line.strip())[0]
        flags.update(re.findall(r"(--[a-z][a-z0-9-]+)", spec))
    return flags


def test_every_flag_has_a_case_or_an_exemption():
    known = set(CASES) | set(COVERED_ELSEWHERE) | set(EXEMPT)
    missing = sorted(help_flags() - known)
    assert not missing, (
        "These flags are in `docksec --help` but have no end-to-end case. Add one to "
        f"qa/flag_cases.py, or exempt it there with a reason: {missing}")


def test_no_case_names_a_flag_that_no_longer_exists():
    stale = sorted((set(CASES) | set(COVERED_ELSEWHERE) | set(EXEMPT)) - help_flags())
    assert not stale, f"qa/flag_cases.py lists flags that `docksec --help` does not: {stale}"


def test_exemptions_have_reasons():
    assert all(reason.strip() for reason in EXEMPT.values())
