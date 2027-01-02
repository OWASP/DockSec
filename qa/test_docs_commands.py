"""Run the `docksec` commands printed in the README and the docs.

A command a reader copies must not die with a usage error (exit 2). This is
the check that would have caught the published `--image-only --scan-only`
command, which exited 2 on the landing page for weeks.

Commands run in a scratch workspace with a Dockerfile and a docker-compose.yml,
with a `docker` that always fails (see conftest) so a command that names an image fails fast with a
runtime error (3) instead of pulling it. Only usage errors (2) fail here.
"""

import re
import shlex

import pytest

from support import REPO

SOURCES = ["README.md", "examples/README.md", "website/docs", "docs"]
SKIP_FILES = {"docksec-config-schema.json"}
# Commands that write outside the workspace, need a service, or change the machine.
SKIP_SUBSTRINGS = ("install-skill", " doctor", " completion", "docksec mcp", "|", "&&", ";",
                   "$(", "`", ">")
PLACEHOLDER = re.compile(r"[<>]|\.\.\.|\bPATH/TO\b|\bYOUR_", re.I)


def doc_files():
    for source in SOURCES:
        root = REPO / source
        if root.is_file():
            yield root
        elif root.is_dir():
            for path in sorted(root.rglob("*")):
                if path.suffix in (".md", ".mdx") and path.name not in SKIP_FILES:
                    yield path


def commands():
    seen = set()
    for path in doc_files():
        in_block = False
        pending = ""
        for raw in path.read_text(encoding="utf-8").splitlines():
            if raw.strip().startswith("```"):
                in_block = not in_block
                pending = ""
                continue
            if not in_block:
                continue
            line = raw.strip().lstrip("$ ").rstrip()
            if pending:
                line = pending + " " + line
                pending = ""
            if line.endswith("\\"):
                pending = line[:-1].strip()
                continue
            if not line.startswith("docksec ") or line.startswith("docksec #"):
                continue
            line = re.sub(r"\s+#.*$", "", line)
            if any(s in line for s in SKIP_SUBSTRINGS) or PLACEHOLDER.search(line):
                continue
            key = line
            if key in seen:
                continue
            seen.add(key)
            yield pytest.param(line, f"{path.relative_to(REPO)}", id=f"{path.relative_to(REPO)}::{line[:70]}")


@pytest.mark.parametrize("command,source", list(commands()))
def test_documented_command_is_not_a_usage_error(command, source, run, workspace,
                                                 path_without_docker):
    args = shlex.split(command)[1:]
    target = next((a for a in args if not a.startswith("-")), None)
    if target and ("/" in target or "Dockerfile" in target) and ":" not in target \
            and not (workspace / target).exists():
        pytest.skip(f"names a file from another repository: {target}")
    # Keep every report inside the workspace and never touch the network for AI.
    res = run(args + ["--output-dir", "results"] if "--output-dir" not in args else args,
              path=path_without_docker, timeout=240)
    assert res.code != 2, (
        f"documented in {source} but it fails with a usage error:\n{res.describe()}")


def test_the_docs_were_scanned_for_commands():
    assert len(list(commands())) >= 15, "found too few documented commands; the extractor broke"
