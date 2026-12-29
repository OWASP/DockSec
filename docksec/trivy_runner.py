"""Run several ``trivy image`` processes at once without conflicts.

Trivy keeps its state in one cache directory that it does not protect against
concurrent use. Three things go wrong when scans simply overlap:

- The layer cache can be opened by one process at a time. The others give up
  after a short wait with "cache may be in use by another process".
- Processes that all find the vulnerability DB missing or stale download it
  over each other, and some then fail to read it.
- The same race on the Java DB is worse: a scan can read a half-written DB,
  exit 0, and silently report only some of the image's JARs.

``ParallelTrivy`` keeps every DB download exclusive and gives the shared layer
cache to one scan at a time. A scan that would have to wait for it uses an
in-memory layer cache instead. That one is lost when the process exits, so each
image is analyzed once and the text report is rendered from the JSON result.
"""

import json
import os
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from typing import Dict, Iterator, List, Set

from docksec.utils import get_custom_logger

logger = get_custom_logger(__name__)

TRIVY_TIMEOUT = 600

# How long a scan waits for the shared layer cache. An image that is already in
# there takes well under a second, so a short wait keeps repeated scans fast
# without holding up first-time ones.
LAYER_CACHE_WAIT = 1.0

_CACHE_LOCKED = "cache may be in use by another process"
_JAVA_DB_MISSING = "'--skip-java-db-update' cannot be specified"

# How long a failed scan waits to learn whether Ctrl-C caused the failure.
_STOP_GRACE = 0.2


class ScanStopped(BaseException):
    """Ends a worker after ``ParallelTrivy.stop``.

    Not an ``Exception``, so it passes the handlers that turn an error into a
    failed scan. A scan the user interrupted must not be cached as a failure.
    """


def run_trivy(cmd: List[str]) -> subprocess.CompletedProcess:
    """Run one Trivy command and capture its output."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TRIVY_TIMEOUT,
        shell=False,
    )


class ParallelTrivy:
    """Runs ``trivy image`` for the worker threads of one compose scan.

    Args:
        offline: Never download a DB. The scan commands already carry Trivy's
            own offline flags in this case.
    """

    def __init__(self, offline: bool = False):
        self.offline = offline
        self._prepare_lock = threading.Lock()
        self._prepared = False
        self._scan_flags: List[str] = []
        self._layer_cache = threading.Lock()
        self._json_results: Dict[str, subprocess.CompletedProcess] = {}
        self._gate = threading.Condition()
        self._active_scans = 0
        self._downloading = False
        self._stopped = threading.Event()
        self._processes: Set[subprocess.Popen] = set()
        self._processes_lock = threading.Lock()

    def stop(self) -> None:
        """End the running commands and start no others.

        Workers end with ``ScanStopped``.
        """
        with self._processes_lock:
            self._stopped.set()
            for process in self._processes:
                process.terminate()

    def raise_if_stopped(self) -> None:
        """End the calling worker if ``stop`` was called."""
        if self._stopped.is_set():
            raise ScanStopped

    def scan_table(
        self, table_cmd: List[str], json_cmd: List[str], severity: str
    ) -> subprocess.CompletedProcess:
        """Return what ``table_cmd`` would, keeping the JSON for ``scan_json``.

        The last argument of both commands is the image.
        """
        result = self._run(json_cmd)
        if result.returncode != 0:
            # With TRIVY_EXIT_CODE set, findings alone make a finished scan
            # exit non-zero. Its report is still wanted, as text.
            return self._run(table_cmd) if result.stdout else result
        self._json_results[json_cmd[-1]] = result
        try:
            table = self._to_table(result.stdout, severity)
        except OSError as exc:
            logger.warning(f"Could not write a temporary report: {exc}")
            return self._run(table_cmd)
        return table if table.returncode == 0 else self._run(table_cmd)

    def scan_json(self, json_cmd: List[str]) -> subprocess.CompletedProcess:
        """Return the JSON result, reusing the one from ``scan_table``."""
        kept = self._json_results.pop(json_cmd[-1], None)
        return kept or self._run(json_cmd)

    def _command(self, cmd: List[str]) -> subprocess.CompletedProcess:
        """``run_trivy``, but ``stop`` ends the command early."""
        with self._processes_lock:
            self.raise_if_stopped()
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                shell=False,
            )
            self._processes.add(process)
        with process:
            try:
                stdout, stderr = process.communicate(timeout=TRIVY_TIMEOUT)
            except BaseException:
                process.kill()
                raise
            finally:
                with self._processes_lock:
                    self._processes.discard(process)
        self.raise_if_stopped()
        return subprocess.CompletedProcess(
            cmd, process.returncode, stdout, stderr
        )

    def _to_table(
        self, report: str, severity: str
    ) -> subprocess.CompletedProcess:
        # convert must be told what was scanned for to show the right columns.
        scanners = os.getenv("TRIVY_SCANNERS") or "vuln,secret"
        with tempfile.TemporaryDirectory(prefix="docksec-") as folder:
            path = os.path.join(folder, "report.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(report)
            cmd = ["trivy", "convert", "--quiet", "--format", "table"]
            cmd += ["--scanners", scanners, "--severity", severity, path]
            return self._command(cmd)

    def _run(self, cmd: List[str]) -> subprocess.CompletedProcess:
        self._prepare()
        cmd = cmd[:-1] + self._scan_flags + cmd[-1:]
        result = self._scan(cmd)
        java_db_missing = _JAVA_DB_MISSING in (result.stderr or "")
        if result.returncode != 0 and java_db_missing:
            with self._exclusive():
                # Returns at once if another worker has just fetched it.
                self._download("--download-java-db-only")
            result = self._scan(cmd)
        if result.returncode != 0 and self._stopped.wait(_STOP_GRACE):
            raise ScanStopped
        return result

    def _scan(self, cmd: List[str]) -> subprocess.CompletedProcess:
        with self._shared():
            self.raise_if_stopped()
            if os.getenv("TRIVY_CACHE_BACKEND"):
                # The user chose a backend, such as Redis. Leave it alone.
                return self._command(cmd)
            if self._layer_cache.acquire(timeout=LAYER_CACHE_WAIT):
                try:
                    result = self._command(cmd)
                finally:
                    self._layer_cache.release()
                # A Trivy outside this process can hold the cache too.
                locked = _CACHE_LOCKED in (result.stderr or "")
                if result.returncode == 0 or not locked:
                    return result
            in_memory = ["--cache-backend", "memory"]
            return self._command(cmd[:-1] + in_memory + cmd[-1:])

    def _prepare(self) -> None:
        """Bring the DBs up to date once, before the first scan starts.

        The Java DB is large and most stacks do not need it, so it is refreshed
        only if already present. Otherwise the scans are told not to download
        it, and ``_run`` fetches it when an image turns out to contain JARs.
        """
        with self._prepare_lock:
            if self._prepared:
                return
            self._prepared = True
            if self.offline:
                return
            if self._download("--download-db-only"):
                self._scan_flags.append("--skip-db-update")
            if self._has_java_db():
                self._download("--download-java-db-only")
            self._scan_flags.append("--skip-java-db-update")

    def _download(self, flag: str) -> bool:
        cmd = ["trivy", "image", flag, "--quiet", "--skip-version-check"]
        try:
            result = self._command(cmd)
        except (subprocess.SubprocessError, OSError) as exc:
            logger.warning(f"trivy image {flag} failed: {exc}")
            return False
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[-300:]
            logger.warning(f"trivy image {flag} failed: {detail}")
            return False
        return True

    def _has_java_db(self) -> bool:
        try:
            result = self._command(["trivy", "version", "-f", "json"])
            return "JavaDB" in json.loads(result.stdout or "{}")
        except (subprocess.SubprocessError, OSError, ValueError, TypeError):
            return False

    @contextmanager
    def _shared(self) -> Iterator[None]:
        """Hold off DB downloads while a scan is reading the DBs."""
        with self._gate:
            self._gate.wait_for(lambda: not self._downloading)
            self._active_scans += 1
        try:
            yield
        finally:
            with self._gate:
                self._active_scans -= 1
                self._gate.notify_all()

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        """Wait for running scans to finish, and hold off new ones."""
        with self._gate:
            self._gate.wait_for(lambda: not self._downloading)
            self._downloading = True
            self._gate.wait_for(lambda: self._active_scans == 0)
        try:
            yield
        finally:
            with self._gate:
                self._downloading = False
                self._gate.notify_all()
