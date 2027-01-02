"""Multi-step workflows: waivers, VEX export, the baseline ratchet, config files."""

import json

from support import INSECURE, LOCAL


def _rule_ids(res):
    return {v.get("VulnerabilityID") for v in json.loads(res.out)["vulnerabilities"]}


def test_only_the_given_dockerfile_is_scanned(run, workspace):
    """The insecure Dockerfile in the folder below is another service's. The names
    hold characters that are special in a regular expression."""
    clean = "FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n"
    insecure = (workspace / "Dockerfile").read_text()
    for name in ("Dockerfile", "Dockerfile+gpu"):
        service = workspace / "repo" / "services" / "api" / name
        service.parent.mkdir(parents=True, exist_ok=True)
        service.write_text(insecure)
        (workspace / "repo" / name).write_text(clean)
        root = run([f"repo/{name}"] + LOCAL + ["--json", "--incomplete-policy", "fail"])
        assert root.code == 0, root.describe()
        assert not {"DS002", "DS026", "DS031"} & _rule_ids(root), root.describe()
        below = run([f"repo/services/api/{name}"] + LOCAL + ["--json"])
        assert "DS031" in _rule_ids(below), below.describe()


def test_a_waiver_suppresses_a_finding(run, workspace):
    first = run([INSECURE] + LOCAL + ["--json", "--no-epss", "--no-kev"])
    assert "DS031" in _rule_ids(first), first.describe()
    (workspace / "waivers.yml").write_text(
        "ignores:\n  - id: DS031\n    reason: accepted for the end-to-end test\n"
        "    expires: 2099-01-01\n")
    second = run([INSECURE] + LOCAL + ["--json", "--no-epss", "--no-kev",
                                       "--ignore-file", "waivers.yml"])
    assert second.code in (0, 1), second.describe()
    assert "DS031" not in _rule_ids(second), second.describe()


def test_an_expired_waiver_does_not_suppress(run, workspace):
    (workspace / "waivers.yml").write_text(
        "ignores:\n  - id: DS031\n    reason: expired\n    expires: 2001-01-01\n")
    res = run([INSECURE] + LOCAL + ["--json", "--no-epss", "--no-kev",
                                    "--ignore-file", "waivers.yml"])
    assert "DS031" in _rule_ids(res), res.describe()


def test_export_vex_writes_a_valid_document_or_refuses(run, workspace):
    (workspace / "waivers.yml").write_text(
        "ignores:\n  - id: CVE-2099-0001\n    reason: not reachable\n    expires: 2099-01-01\n"
        "    status: not_affected\n    justification: vulnerable_code_not_in_execute_path\n")
    out = workspace / "out.vex.json"
    res = run([INSECURE, "--offline", "--no-config", "--ignore-file", "waivers.yml",
               "--export-vex", str(out)])
    if res.code == 0:
        doc = json.loads(out.read_text())
        assert doc.get("statements"), f"wrote a VEX document with no statements\n{res.describe()}"
    else:
        assert res.code == 2, res.describe()
        assert not out.exists() or json.loads(out.read_text()).get("statements"), res.describe()


def test_baseline_ratchet(run, workspace):
    base = [INSECURE] + LOCAL + ["--baseline", "base.json"]
    update = run(base + ["--update-baseline"])
    assert update.code == 0, update.describe()
    assert (workspace / "base.json").exists()
    gated = run(base + ["--fail-on", "high"])
    assert gated.code == 0, "a finding already in the baseline must not fail the gate\n" + gated.describe()


def test_config_file_is_loaded_and_invalid_config_is_rejected(run, workspace):
    (workspace / ".docksec.yml").write_text("fail_on: high\n")
    gated = run([INSECURE, "--scan-only", "--offline", "--no-cache"])
    assert gated.code == 1, "fail_on from .docksec.yml was not applied\n" + gated.describe()
    ignored = run([INSECURE, "--scan-only", "--offline", "--no-cache", "--no-config"])
    assert ignored.code == 0, ignored.describe()
    (workspace / ".docksec.yml").write_text("not_a_real_setting: true\n")
    bad = run([INSECURE, "--scan-only", "--offline", "--no-cache"])
    assert bad.code == 2, "an invalid .docksec.yml must be a hard error\n" + bad.describe()
