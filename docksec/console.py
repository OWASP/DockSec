"""Shared Rich console for DockSec.

Kept in its own module, importing nothing from the rest of DockSec,
so both ``docksec.output`` and ``docksec.utils`` can use it without
an import cycle (output lazily imports epss, which imports utils).
"""

import os
import sys

from rich.console import Console


class DockSecConsole(Console):
    """Rich console whose broken pipe is a runtime failure (exit 3).

    Rich's default ``on_broken_pipe`` dup2s /dev/null over stdout and
    raises ``SystemExit(1)`` - DockSec's ``--fail-on`` gate code - so
    ``docksec ... | head`` on a clean scan exited 1 mid-render, before
    the CLI's flush-failure override could fire, and the audit record
    corroborated a false gate failure. Lost output is a runtime
    failure: exit 3, the same code the CLI assigns when flushing
    stdout/stderr fails at the end of a run.

    ``SystemExit``, not ``BrokenPipeError``, so the ``except
    Exception`` handlers around scan/AI rendering cannot swallow it
    and go on to report success or a gate result for output nobody
    received. The CLI records exit code 3 for it like any other
    ``SystemExit`` reaching ``main()``.
    """

    def on_broken_pipe(self) -> None:
        self.quiet = True
        # Redirect the broken stream (and stdout, as Rich's default
        # does) to /dev/null so the interpreter-shutdown flush cannot
        # override exit 3 with 120.
        for stream in (self.file, sys.stdout):
            try:
                fd = stream.fileno()
            except Exception:  # noqa: BLE001 - no fd, nothing to redirect
                continue
            try:
                devnull = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(devnull, fd)
                finally:
                    os.close(devnull)
            except Exception:  # noqa: BLE001 - best effort; exit 3 stands
                pass
        raise SystemExit(3)
