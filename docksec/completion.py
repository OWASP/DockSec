"""
completion subcommand.

Prints a completion script for bash, zsh or fish. The script is generated from
the argparse parser of the scan CLI, so a flag added there is completed without
a change here. Nothing is executed or installed: the user sources the output or
saves it where their shell looks for completions.
"""

import argparse
import re
from dataclasses import dataclass

from docksec.enums import Severity
from docksec.project_config import VALID_FORMATS

SHELLS = ("bash", "zsh", "fish")

# The verbs main() dispatches before argparse runs, so the parser can't list them.
SUBCOMMANDS = {
    "doctor": "Check the local setup",
    "install-skill": "Install AI-assistant skill files",
    "completion": "Print a shell completion script",
    "mcp": "Run the MCP server for coding assistants",
}

# Values main() validates itself, so argparse has no choices for them. True
# means a comma-separated list.
_VALUES = {
    "format": (VALID_FORMATS, True),
    "severity": (Severity.values(), True),
    "fail_on": (Severity.gate_levels(), False),
}


@dataclass(frozen=True)
class _Option:
    flags: tuple[str, ...]
    description: str
    takes_value: bool
    value_optional: bool
    values: tuple[str, ...]
    is_list: bool
    kind: str  # "file", "dir" or "" for a value that can't be completed


def _short_help(text: str) -> str:
    """The first clause of a help text, short enough for a completion menu."""
    return re.split(r" \(|[;:] |\. ", text)[0].rstrip(".")


def _options(parser: argparse.ArgumentParser) -> list[_Option]:
    options = []
    for action in parser._actions:
        if not action.option_strings or action.help == argparse.SUPPRESS:
            continue
        values, is_list = _VALUES.get(action.dest, (action.choices or (), False))
        kind = {"FILE": "file", "DIR": "dir"}.get(str(action.metavar), "")
        if action.dest == "compose":
            kind = "file"
        options.append(
            _Option(
                flags=tuple(action.option_strings),
                description=_short_help(action.help or ""),
                takes_value=action.nargs != 0,
                value_optional=action.nargs == "?",
                values=tuple(str(value) for value in values),
                is_list=is_list,
                kind=kind,
            )
        )
    return options


def _bash(options: list[_Option]) -> str:
    flags = " ".join(flag for option in options for flag in option.flags)
    cases = []
    for option in options:
        # An optional value may be left out, so flags stay available after it.
        if not option.takes_value or option.value_optional:
            continue
        pattern = "|".join(option.flags)
        words = " ".join(option.values)
        if option.is_list:
            body = (
                '[[ "$cur" == *,* ]] && prefix="${cur%,*},"\n'
                f"""            COMPREPLY=($(compgen -P "$prefix" -W "{words}" -- "${{cur##*,}}"))"""
            )
        elif option.values:
            body = f'COMPREPLY=($(compgen -W "{words}" -- "$cur"))'
        elif option.kind == "dir":
            body = "_docksec_paths -d"
        elif option.kind == "file":
            body = "_docksec_paths -f"
        else:
            body = ":"
        cases.append(f"        {pattern})\n            {body}\n            return ;;")
    return f"""\
# bash completion for docksec

_docksec_paths() {{
    local path
    compopt -o filenames 2>/dev/null
    while IFS= read -r path; do
        COMPREPLY+=("$path")
    done < <(compgen "$1" -- "$cur")
}}

_docksec() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}" prev="${{COMP_WORDS[COMP_CWORD-1]}}" prefix=""
    COMPREPLY=()

    # bash splits --flag=value into three words.
    if [[ "$cur" == "=" ]]; then
        cur=""
    elif [[ "$prev" == "=" ]]; then
        prev="${{COMP_WORDS[COMP_CWORD-2]}}"
    fi

    if ((COMP_CWORD > 1)); then
        case "${{COMP_WORDS[1]}}" in
            completion)
                ((COMP_CWORD == 2)) && COMPREPLY=($(compgen -W "{' '.join(SHELLS)}" -- "$cur"))
                return ;;
            doctor|install-skill|mcp)
                return ;;
        esac
    fi

    case "$prev" in
{chr(10).join(cases)}
    esac

    if [[ "$cur" == -* ]]; then
        COMPREPLY=($(compgen -W "{flags}" -- "$cur"))
        return
    fi
    ((COMP_CWORD == 1)) && COMPREPLY=($(compgen -W "{' '.join(SUBCOMMANDS)}" -- "$cur"))
    _docksec_paths -f
}}

complete -F _docksec docksec
"""


def _single_quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _zsh_escape(text: str) -> str:
    return re.sub(r"([\\\[\]:])", r"\\\1", text)


def _zsh_action(option: _Option) -> str:
    words = " ".join(option.values)
    if option.is_list:
        return f"_values -s , value {words}"
    if option.values:
        return f"({words})"
    return {"file": "_files", "dir": "_files -/"}.get(option.kind, "")


def _zsh(options: list[_Option]) -> str:
    specs = []
    for option in options:
        exclusive = f"({' '.join(option.flags)})" if len(option.flags) > 1 else ""
        value = ""
        if option.takes_value:
            colons = "::" if option.value_optional else ":"
            name = option.flags[-1].lstrip("-")
            value = f"{colons}{name}:{_zsh_action(option)}"
        for flag in option.flags:
            suffix = ""
            if option.takes_value:
                suffix = "=" if flag.startswith("--") else "+"
            spec = (
                f"{exclusive}{flag}{suffix}[{_zsh_escape(option.description)}]{value}"
            )
            specs.append(f"        {_single_quoted(spec)}")
    commands = " ".join(
        _single_quoted(f"{name}:{_zsh_escape(description)}")
        for name, description in SUBCOMMANDS.items()
    )
    spec_lines = " \\\n".join(specs)
    return f"""\
#compdef docksec

_docksec_target() {{
    local -a commands=({commands})
    ((CURRENT == 2)) && _describe -t commands command commands
    _files
}}

_docksec() {{
    if ((CURRENT > 2)); then
        case "$words[2]" in
            completion)
                ((CURRENT == 3)) && compadd {' '.join(SHELLS)}
                return ;;
            doctor|install-skill|mcp)
                return ;;
        esac
    fi

    _arguments \\
{spec_lines} \\
        '1:Dockerfile:_docksec_target'
}}

# Autoloaded from fpath, the file is the function body; sourced, it registers it.
if [[ "$funcstack[1]" == "_docksec" ]]; then
    _docksec "$@"
else
    compdef _docksec docksec
fi
"""


def _fish_quoted(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _fish(options: list[_Option]) -> str:
    lines = [
        "# fish completion for docksec",
        "",
        "function __docksec_list --description 'Complete a comma-separated list'",
        "    set -l prefix (string match -r '^.*,' -- (commandline -ct | string replace -r '^--[^=]*=' ''))",
        "    printf '%s\\n' \"$prefix\"$argv",
        "end",
        "",
        f"set -l no_command 'not __fish_seen_subcommand_from {' '.join(SUBCOMMANDS)}'",
        "",
    ]
    for name, description in SUBCOMMANDS.items():
        lines.append(
            f"complete -c docksec -n __fish_is_first_arg -a {name} "
            f"-d {_fish_quoted(description)}"
        )
    lines.append(
        "complete -c docksec -n '__fish_seen_subcommand_from "
        f"{' '.join(SUBCOMMANDS)}' -f"
    )
    lines.append(
        "complete -c docksec -n '__fish_seen_subcommand_from completion; "
        f"and test (count (commandline -opc)) -eq 2' -a {_fish_quoted(' '.join(SHELLS))}"
    )
    for option in options:
        parts = ['complete -c docksec -n "$no_command"']
        for flag in option.flags:
            parts.append(
                f"-l {flag[2:]}" if flag.startswith("--") else f"-s {flag[1:]}"
            )
        words = " ".join(option.values)
        # An optional value may be left out, and fish offers files anyway.
        if option.takes_value and not option.value_optional:
            if option.is_list:
                parts.append(f"-x -a '(__docksec_list {words})'")
            elif option.values:
                parts.append(f"-x -a {_fish_quoted(words)}")
            elif option.kind == "dir":
                parts.append("-x -a '(__fish_complete_directories)'")
            elif option.kind == "file":
                parts.append("-r -F")
            else:
                parts.append("-x")
        parts.append(f"-d {_fish_quoted(option.description)}")
        lines.append(" ".join(parts))
    return "\n".join(lines) + "\n"


def completion_script(parser: argparse.ArgumentParser, shell: str) -> str:
    """The completion script of *parser* for ``bash``, ``zsh`` or ``fish``."""
    return {"bash": _bash, "zsh": _zsh, "fish": _fish}[shell](_options(parser))


def print_completion(parser: argparse.ArgumentParser, argv: list[str]) -> None:
    """Handle ``docksec completion SHELL``."""
    command = argparse.ArgumentParser(
        prog="docksec completion",
        description="Print a shell completion script to source or save.",
    )
    command.add_argument("shell", choices=SHELLS, help="Shell to complete in")
    args = command.parse_args(argv)
    print(completion_script(parser, args.shell), end="")
