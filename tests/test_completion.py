"""Unit tests for the completion subcommand."""

import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

from docksec.cli import build_parser, main
from docksec.completion import SHELLS, SUBCOMMANDS, completion_script
from docksec.enums import LLMProvider, Severity
from docksec.project_config import VALID_FORMATS

BASH = shutil.which("bash")


def _flags():
    return [
        flag for action in build_parser()._actions for flag in action.option_strings
    ]


def _bash_flag_words(script):
    """The words offered for a word that starts with a dash."""
    line = next(line for line in script.splitlines() if '-W "-h ' in line)
    return line.split('-W "', 1)[1].split('"', 1)[0].split()


def _complete_in_bash(*words, cwd=None):
    """What the generated script offers for the last of *words*."""
    driver = (
        completion_script(build_parser(), "bash")
        + 'COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1)); _docksec\n'
        + "printf '%s\\n' \"${COMPREPLY[@]}\"\n"
    )
    result = subprocess.run(
        [BASH, "--norc", "-c", driver, "bash", *words],
        capture_output=True,
        text=True,
        check=True,
        cwd=cwd,
    )
    assert result.stderr == ""
    return [line for line in result.stdout.splitlines() if line]


def test_every_flag_is_in_the_bash_script():
    assert _bash_flag_words(completion_script(build_parser(), "bash")) == _flags()


def test_every_flag_is_in_the_zsh_and_fish_scripts():
    zsh = completion_script(build_parser(), "zsh")
    fish = completion_script(build_parser(), "fish")
    for flag in _flags():
        name = flag.lstrip("-")
        assert f"{flag}[" in zsh or f"{flag}=[" in zsh or f"{flag}+[" in zsh, flag
        option = f" -l {name} " if flag.startswith("--") else f" -s {name} "
        assert option in fish, flag


def test_a_new_flag_is_completed_without_a_change_here():
    parser = build_parser()
    parser.add_argument(
        "--brand-new", choices=["one", "two"], help="It's [new]: 5%% more"
    )
    for shell in SHELLS:
        script = completion_script(parser, shell)
        assert "brand-new" in script
        assert "one two" in script


@pytest.mark.parametrize("shell", SHELLS)
def test_scripts_parse_in_their_shell(shell, tmp_path):
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is not installed")
    parser = build_parser()
    parser.add_argument(
        "--quoted", metavar="FILE", help="It's a [path]: C:\\dir `x` $HOME"
    )
    script = tmp_path / "script"
    script.write_text(completion_script(parser, shell), encoding="utf-8")
    result = subprocess.run(
        [executable, "-n", str(script)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(BASH is None or sys.platform == "win32", reason="needs bash")
class TestInBash:
    def test_values(self):
        assert _complete_in_bash("docksec", "--provider", "") == LLMProvider.values()
        assert _complete_in_bash("docksec", "--fail-on", "") == Severity.gate_levels()
        assert _complete_in_bash("docksec", "--incomplete-policy", "f") == ["fail"]
        assert _complete_in_bash("docksec", "--format", "") == list(VALID_FORMATS)

    def test_the_last_value_of_a_list(self):
        assert _complete_in_bash("docksec", "--format", "json,c") == ["json,csv"]
        assert _complete_in_bash("docksec", "--severity", "HIGH,L") == ["HIGH,LOW"]

    def test_a_value_after_an_equals_sign(self):
        assert _complete_in_bash("docksec", "--format", "=", "m") == ["markdown"]
        assert _complete_in_bash("docksec", "--provider", "=") == LLMProvider.values()

    def test_flags(self):
        assert _complete_in_bash("docksec", "--fo") == ["--format", "--force"]
        # The value of --compose is optional, so a flag can follow it.
        assert _complete_in_bash("docksec", "--compose", "--sca") == ["--scan-only"]

    def test_subcommands_and_files(self, tmp_path):
        (tmp_path / "images").mkdir()
        (tmp_path / "my file").touch()
        first = _complete_in_bash("docksec", "", cwd=tmp_path)
        assert sorted(first) == sorted([*SUBCOMMANDS, "images", "my file"])
        assert _complete_in_bash("docksec", "--sarif", "i", cwd=tmp_path) == ["images"]
        assert _complete_in_bash("docksec", "--output-dir", "", cwd=tmp_path) == [
            "images"
        ]
        assert _complete_in_bash("docksec", "completion", "") == list(SHELLS)
        assert _complete_in_bash("docksec", "install-skill", "", cwd=tmp_path) == []
        assert _complete_in_bash("docksec", "doctor", "", cwd=tmp_path) == []


@pytest.mark.parametrize("shell", SHELLS)
def test_cli_prints_the_script(shell, capsys):
    with patch("sys.argv", ["docksec", "completion", shell]):
        main()
    assert capsys.readouterr().out == completion_script(build_parser(), shell)


@pytest.mark.parametrize("argv", [[], ["tcsh"]])
def test_cli_rejects_a_missing_or_unknown_shell(argv, capsys):
    with patch("sys.argv", ["docksec", "completion", *argv]):
        with pytest.raises(SystemExit) as error:
            main()
    assert error.value.code == 2
    assert "bash" in capsys.readouterr().err
