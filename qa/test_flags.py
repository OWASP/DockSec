"""Run each flag's case and check its exit code and, where defined, its artifact."""

import pytest

from flag_cases import CASES


def _params():
    for flag, case in CASES.items():
        marks = [pytest.mark.needs_image] if case.image else []
        yield pytest.param(flag, case, id=flag, marks=marks)


@pytest.mark.parametrize("flag,case", list(_params()))
def test_flag(flag, case, run, workspace):
    res = run(case.args)
    assert res.code in case.codes, (
        f"{flag}: expected exit {case.codes}, got {res.code}\n{res.describe()}")
    if case.check:
        case.check(res, workspace)
