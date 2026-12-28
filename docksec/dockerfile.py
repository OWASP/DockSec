"""The build stages of a Dockerfile, and the user its final image runs as.

Shared by --fix, which edits the USER, and the score, which charges for root.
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


def final_stages(lines: List[str]) -> List[List[Tuple[int, List[str]]]]:
    """The last stage, then the stage it builds on, and so on."""
    found = []
    wanted = None  # the name of the stage to look at next; None for the last stage
    for stage in reversed(build_stages(lines)):
        # FROM [--platform=...] image [AS name]
        origin = [word.lower() for word in stage[0][1] if not word.startswith("--")] if stage else []
        name = origin[3] if len(origin) > 3 else ""
        if wanted is not None and name != wanted:
            continue
        found.append(stage)
        wanted = origin[1] if len(origin) > 1 else ""
    return found


def final_user(lines: List[str]) -> Optional[Tuple[int, str]]:
    """The USER the final image runs as, with its line index, or None.

    A stage without a USER line keeps the user of the stage it builds on.
    """
    for stage in final_stages(lines):
        users = [(index, words[1]) for index, words in stage
                 if words[0].upper() == "USER" and len(words) > 1]
        if users:
            return users[-1]
    return None
