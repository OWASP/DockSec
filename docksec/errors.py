"""Exceptions the CLI maps to a specific exit code.

They live here, apart from the scanner, so `cli.py` can name them at import time:
a handler whose exception class comes from a module that failed to import would
raise NameError while handling the very ImportError it should report.
"""


class CompromisedScannerError(RuntimeError):
    """A scanner's installed release is compromised, or cannot be vouched for."""
