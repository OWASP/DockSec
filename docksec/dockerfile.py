"""The build stages of a Dockerfile, the user its final image runs as, and
whether that image has an active HEALTHCHECK.

Shared by --fix, which edits the USER, and the score, which charges for root
and for a missing HEALTHCHECK.
"""

from typing import List, Optional, Tuple

from docksec.provenance import _instructions


def build_stages(lines: List[str]) -> List[List[Tuple[int, List[str]]]]:
    """The build stages, each a list of ``(line index, words)`` per instruction.

    Works on whole instructions: the ``CMD`` on the second line of a HEALTHCHECK
    is not a CMD instruction. Raises DockerfileError when the file cannot be split.
    """
    stages: List[List[Tuple[int, List[str]]]] = [[]]
    for number, instruction in _instructions("".join(lines)):
        words = instruction.split()
        if not words:  # a line with only the escape character
            continue
        if words[0].upper() == "FROM":
            stages.append([])
        stages[-1].append((number - 1, words))
    return stages


def final_stages(lines: List[str], target: Optional[str] = None) -> List[List[Tuple[int, List[str]]]]:
    """The last stage, then the stage it builds on, and so on.

    With ``target``, the name or number of a stage as in ``docker build --target``,
    starts from that stage instead. Empty when there is no such stage.
    """
    found = []
    stages = build_stages(lines)
    wanted = None  # the name of the stage to look at next; None for the last stage
    if target and target.isdecimal():
        stages = stages[:int(target) + 2] if int(target) + 1 < len(stages) else []
    elif target:
        wanted = target.lower()
    for stage in reversed(stages):
        # FROM [--platform=...] image [AS name]
        origin = [word.lower() for word in stage[0][1] if not word.startswith("--")] if stage else []
        name = origin[3] if len(origin) > 3 else ""
        if wanted is not None and name != wanted:
            continue
        found.append(stage)
        wanted = origin[1] if len(origin) > 1 else ""
    return found


def final_user(lines: List[str], target: Optional[str] = None) -> Optional[Tuple[int, str]]:
    """The USER the final image runs as, with its line index, or None.

    A stage without a USER line keeps the user of the stage it builds on.
    ``target`` is the stage to build, as in ``final_stages``.
    """
    for stage in final_stages(lines, target):
        users = [(index, words[1]) for index, words in stage
                 if words[0].upper() == "USER" and len(words) > 1]
        if users:
            return users[-1]
    return None


def final_healthcheck(lines: List[str]) -> bool:
    """Whether the final image has an active HEALTHCHECK.

    A stage without a HEALTHCHECK line keeps the check of the stage it builds
    on. HEALTHCHECK NONE disables an inherited check.
    """
    for stage in final_stages(lines):
        checks = [words for _, words in stage if words[0].upper() == "HEALTHCHECK"]
        if not checks:
            continue
        for word in checks[-1][1:]:
            if word.startswith("--"):
                continue
            return word.upper() == "CMD"
        return False
    return False
