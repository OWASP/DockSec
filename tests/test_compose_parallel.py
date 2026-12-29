"""Parallel compose scans: result order, concurrency limit and isolation."""

import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from docksec import compose_scanner, findings, output
from docksec.compose_scanner import DEFAULT_COMPOSE_WORKERS as DEFAULT_WORKERS
from docksec.compose_scanner import ComposeOrchestrator
from docksec.docker_scanner import ScanResultsCache
from docksec.trivy_runner import _CACHE_LOCKED, ParallelTrivy, ScanStopped

# Upper bound for a thread to be let through; never reached on success.
WAIT = 10


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    monkeypatch.delenv("DOCKSEC_COMPOSE_WORKERS", raising=False)
    monkeypatch.delenv("TRIVY_CACHE_BACKEND", raising=False)
    monkeypatch.delenv("TRIVY_SCANNERS", raising=False)
    # Other tests can leave quiet or JSON mode on.
    for name in ("quiet", "no_color", "json_mode"):
        monkeypatch.setitem(output._state, name, False)
    # Recreated on first use, so it writes to the stdout capsys has installed.
    monkeypatch.setattr(output, "_console", None)


def write_compose(tmp_path, images):
    lines = ["services:"]
    for service, image in images.items():
        lines += [f"  {service}:", f"    image: {image}"]
    path = tmp_path / "docker-compose.yml"
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def stack(count):
    return {f"svc{i}": f"image{i}:1.0" for i in range(count)}


def fake_scanner(monkeypatch, scan):
    """Replace the per-service scanner; ``scan(image)`` does its work."""

    class FakeScanner:
        def __init__(self, dockerfile_path, image_name, **kwargs):
            self.image_name = image_name

        def run_image_only_scan(self, severity):
            return scan(self.image_name)

    monkeypatch.setattr(compose_scanner, "DockerSecurityScanner", FakeScanner)


def image_result(image, success=True):
    return {
        "image_scan": {"success": success, "output": f"output of {image}"},
        "json_data": [{"VulnerabilityID": f"CVE-{image}", "Target": image}],
    }


def comparable(results):
    return {key: value for key, value in results.items() if key != "timestamp"}


class ConcurrencyProbe:
    """Records how many scans overlap, and holds each until ``expected`` do."""

    def __init__(self, expected):
        self.expected = expected
        self.active = self.peak = 0
        self.changed = threading.Condition()

    def scan(self, image):
        with self.changed:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.changed.notify_all()
            self.changed.wait_for(lambda: self.peak >= self.expected, WAIT)
        time.sleep(0.02)  # Leave room for a scan over the limit to show up.
        with self.changed:
            self.active -= 1
        return image_result(image)


def test_output_matches_serial_when_services_finish_in_reverse(
    tmp_path, monkeypatch, capsys
):
    count = DEFAULT_WORKERS
    path = write_compose(tmp_path, stack(count))
    finished = []
    done = [threading.Event() for _ in range(count + 1)]
    done[count].set()

    def scan(image):
        index = int(image.removeprefix("image").split(":")[0])
        output.info(f"start {image}")
        if parallel:
            # Each service waits for the one after it.
            assert done[index + 1].wait(WAIT)
        output.info(f"end {image}")
        finished.append(index)
        done[index].set()
        if index == 2:
            raise RuntimeError("registry unavailable")
        return image_result(image, success=index != 1)

    fake_scanner(monkeypatch, scan)

    parallel = False
    monkeypatch.setenv("DOCKSEC_COMPOSE_WORKERS", "1")
    serial_results = ComposeOrchestrator(path).run_full_scan()
    serial_terminal = capsys.readouterr().out
    assert finished == list(range(count))

    parallel = True
    finished.clear()
    for event in done[:count]:
        event.clear()
    monkeypatch.delenv("DOCKSEC_COMPOSE_WORKERS")
    parallel_results = ComposeOrchestrator(path).run_full_scan()
    parallel_terminal = capsys.readouterr().out

    assert finished == list(reversed(range(count)))
    assert comparable(parallel_results) == comparable(serial_results)
    assert "start image0:1.0" in serial_terminal
    notice = f"info  Scanning {count} services, up to {count} at a time\n"
    assert parallel_terminal == notice + serial_terminal
    assert parallel_results["failed_services"] == [
        {"service": "svc1", "reason": "Image scan failed"},
        {"service": "svc2", "reason": "registry unavailable"},
    ]


@pytest.mark.parametrize(
    "setting, limit",
    [
        (None, DEFAULT_WORKERS),
        ("2", 2),
        ("1", 1),
        ("100", 8),  # Never more workers than services.
        ("0", DEFAULT_WORKERS),
        ("many", DEFAULT_WORKERS),
    ],
)
def test_concurrency_reaches_but_never_exceeds_the_limit(
    tmp_path, monkeypatch, capsys, setting, limit
):
    if setting is not None:
        monkeypatch.setenv("DOCKSEC_COMPOSE_WORKERS", setting)
    probe = ConcurrencyProbe(expected=limit)
    fake_scanner(monkeypatch, probe.scan)

    ComposeOrchestrator(write_compose(tmp_path, stack(8))).run_full_scan()

    assert probe.peak == limit
    warned = "Ignoring DOCKSEC_COMPOSE_WORKERS" in capsys.readouterr().out
    assert warned == (setting in ("0", "many"))


def test_healthcheck_exemption_applies_in_parallel(tmp_path, monkeypatch):
    calls = {}

    class FakeScanner:
        def __init__(self, dockerfile_path, image_name, **kwargs):
            self.image_name = image_name
            assert kwargs["parallel_trivy"] is not None

        def run_full_scan(self, severity, ignored_dockerfile_ids=None):
            calls[self.image_name] = ignored_dockerfile_ids
            result = image_result(self.image_name)
            return {**result, "dockerfile_scan": {"success": True}}

    monkeypatch.setattr(compose_scanner, "DockerSecurityScanner", FakeScanner)
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.21\n")
    path = tmp_path / "docker-compose.yml"
    path.write_text(
        "services:\n"
        "  checked: {build: ., image: a, healthcheck: {test: [CMD, 'true']}}\n"
        "  unchecked: {build: ., image: b}\n"
    )

    ComposeOrchestrator(str(path)).run_full_scan()

    assert calls == {"a": {"DS026"}, "b": None}


def test_services_sharing_an_image_do_not_overlap(tmp_path, monkeypatch):
    """The second one must find the first one's result in the cache."""
    active = []

    def scan(image):
        assert image not in active
        active.append(image)
        time.sleep(0.02)
        active.remove(image)
        return image_result(image)

    fake_scanner(monkeypatch, scan)
    images = {
        "web": "app:1",
        "db": "postgres:15",
        "worker": "app:1",
        "cron": "app:1",
    }
    path = write_compose(tmp_path, images)

    results = ComposeOrchestrator(path).run_full_scan()

    assert results["failed_services"] == []
    targets = [
        f["Target"]
        for f in results["json_data"]
        if f["VulnerabilityID"].startswith("CVE-")
    ]
    assert targets == [
        "web (app:1)",
        "db (postgres:15)",
        "worker (app:1)",
        "cron (app:1)",
    ]


def test_concurrent_cache_writes_are_all_kept(tmp_path):
    count = 16
    # Separate instances, all created before any of them writes.
    caches = [ScanResultsCache(str(tmp_path)) for _ in range(count)]
    barrier = threading.Barrier(count)

    def write(index):
        barrier.wait(WAIT)
        caches[index].set(f"sha256:{index}", {"index": index})

    with ThreadPoolExecutor(count) as pool:
        list(pool.map(write, range(count)))

    fresh = ScanResultsCache(str(tmp_path))
    entries = [fresh.get(f"sha256:{i}") or {} for i in range(count)]
    kept = [entry.get("results") for entry in entries]
    assert kept == [{"index": i} for i in range(count)]
    assert [p.name for p in tmp_path.iterdir()] == [".docksec_cache.json"]


def test_cache_keeps_results_in_memory_if_it_cannot_be_saved(tmp_path):
    cache = ScanResultsCache(str(tmp_path / "missing"))
    cache.set("sha256:1", {"index": 1})
    cache.set("sha256:2", {"index": 2})

    kept = [cache.get(image) for image in ("sha256:1", "sha256:2")]
    assert [entry["results"]["index"] for entry in kept] == [1, 2]


def fake_trivy(monkeypatch, run):
    """Replace the commands of ``ParallelTrivy`` and ``subprocess.run``."""
    monkeypatch.setattr(ParallelTrivy, "_command", staticmethod(run))
    monkeypatch.setattr("docksec.trivy_runner.subprocess.run", run)


class FakeTrivy:
    """Stands in for the trivy binary and how it fails when overlapped."""

    def __init__(self, java_db=False, cache_locked=False):
        self.java_db = java_db
        self.cache_locked = cache_locked  # By a process outside DockSec.
        self.commands = []
        self.lock = threading.Lock()
        self.scanning = self.on_disk_cache = 0

    def __call__(self, cmd, **kwargs):
        with self.lock:
            self.commands.append(cmd)
        if cmd[1] == "version":
            dbs = {"JavaDB": {}} if self.java_db else {}
            return self.result(cmd, stdout=json.dumps(dbs))
        if cmd[1] == "convert":
            with open(cmd[-1]) as handle:
                return self.result(cmd, stdout=f"table of {handle.read()}")
        if "--download-db-only" in cmd:
            return self.result(cmd)
        if "--download-java-db-only" in cmd:
            assert self.scanning == 0, "Java DB downloaded during a scan"
            time.sleep(0.02)
            assert self.scanning == 0, "scan started during the download"
            self.java_db = True
            return self.result(cmd)

        on_disk = "memory" not in cmd
        with self.lock:
            self.scanning += 1
            self.on_disk_cache += on_disk
            locked = on_disk and (self.cache_locked or self.on_disk_cache > 1)
        time.sleep(0.01)
        with self.lock:
            self.scanning -= 1
            self.on_disk_cache -= on_disk
        if locked:
            return self.result(cmd, _CACHE_LOCKED)
        if "--skip-java-db-update" in cmd and not self.java_db:
            return self.result(
                cmd,
                "Java DB update failed: '--skip-java-db-update' cannot be "
                "specified on the first run",
            )
        return self.result(cmd, stdout=f"scan of {cmd[-1]}")

    @staticmethod
    def result(cmd, stderr="", stdout=""):
        returncode = 1 if stderr else 0
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

    def scans(self):
        """The commands that analyzed an image."""
        return [cmd for cmd in self.commands if cmd[-1].startswith("app")]


def scan_images(trivy, count):
    """Scan ``count`` images at once, the way DockerSecurityScanner does."""

    def scan(image):
        json_cmd = ["trivy", "image", "-f", "json", image]
        table = trivy.scan_table(["trivy", "image", image], json_cmd, "HIGH")
        return table, trivy.scan_json(json_cmd)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(scan, [f"app{i}" for i in range(count)]))


@pytest.mark.parametrize("cache_wait", [0, WAIT])
@pytest.mark.parametrize("cache_locked", [False, True])
@pytest.mark.parametrize("java_db", [False, True])
def test_parallel_trivy_scans_succeed_despite_shared_state(
    monkeypatch, java_db, cache_locked, cache_wait
):
    fake = FakeTrivy(java_db=java_db, cache_locked=cache_locked)
    fake_trivy(monkeypatch, fake)
    monkeypatch.setattr("docksec.trivy_runner.LAYER_CACHE_WAIT", cache_wait)

    results = scan_images(ParallelTrivy(), 4)

    assert [(table.stdout, scan.stdout) for table, scan in results] == [
        (f"table of scan of app{i}", f"scan of app{i}") for i in range(4)
    ]
    assert fake.commands[0][2] == "--download-db-only"
    assert sum("--download-db-only" in cmd for cmd in fake.commands) == 1
    assert all("--skip-db-update" in cmd for cmd in fake.scans())


def test_parallel_trivy_analyzes_each_image_once(monkeypatch):
    fake = FakeTrivy(java_db=True)
    fake_trivy(monkeypatch, fake)

    scan_images(ParallelTrivy(), 4)

    scanned = sorted(cmd[-1] for cmd in fake.scans())
    assert scanned == ["app0", "app1", "app2", "app3"]


def test_parallel_trivy_respects_a_configured_cache_backend(monkeypatch):
    fake = FakeTrivy(java_db=True)
    fake_trivy(monkeypatch, fake)
    monkeypatch.setenv("TRIVY_CACHE_BACKEND", "redis://localhost:6379")

    scan_images(ParallelTrivy(), 1)

    assert not any("--cache-backend" in cmd for cmd in fake.commands)


def test_parallel_trivy_reports_other_failures_without_retrying(monkeypatch):
    commands = []

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        stderr = "no such image" if cmd[-1] == "app" else ""
        return FakeTrivy.result(cmd, stderr)

    fake_trivy(monkeypatch, fake_run)

    result = ParallelTrivy().scan_json(["trivy", "image", "app"])

    assert result.stderr == "no such image"
    assert len([cmd for cmd in commands if cmd[-1] == "app"]) == 1


def test_table_is_text_when_findings_set_the_exit_code(monkeypatch):
    """TRIVY_EXIT_CODE makes a finished scan with findings exit non-zero."""

    def fake_run(cmd, **kwargs):
        stdout = "{}" if "json" in cmd else "table"
        returncode = int(cmd[-1] == "app")
        return subprocess.CompletedProcess(cmd, returncode, stdout, "")

    fake_trivy(monkeypatch, fake_run)

    table_cmd = ["trivy", "image", "app"]
    json_cmd = ["trivy", "image", "-f", "json", "app"]
    result = ParallelTrivy().scan_table(table_cmd, json_cmd, "HIGH")

    assert (result.returncode, result.stdout) == (1, "table")


def test_table_does_not_depend_on_a_writable_temp_folder(monkeypatch):
    def no_space(**kwargs):
        raise OSError("No space left on device")

    fake = FakeTrivy(java_db=True)
    fake_trivy(monkeypatch, fake)
    monkeypatch.setattr("tempfile.TemporaryDirectory", no_space)

    [(table, scan)] = scan_images(ParallelTrivy(), 1)

    assert table.stdout == scan.stdout == "scan of app0"


def test_interrupted_scans_stop_and_are_not_cached(tmp_path, monkeypatch):
    """Ctrl-C kills the running Trivy too. That is not a failed scan."""
    scanning = threading.Barrier(3)  # Two workers and the "user".
    interrupted = threading.Event()
    scans = []

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["trivy", "image"] and cmd[-1].startswith("image"):
            scans.append(cmd[-1])
            scanning.wait(WAIT)
            assert interrupted.wait(WAIT)
            return subprocess.CompletedProcess(cmd, -2, "", "")
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    class PendingFuture:
        def result(self):
            scanning.wait(WAIT)
            interrupted.set()
            raise KeyboardInterrupt

    real_submit = ThreadPoolExecutor.submit

    def submit(pool, *args):
        real_submit(pool, *args)
        return PendingFuture()

    fake_trivy(monkeypatch, fake_run)
    monkeypatch.setattr(ThreadPoolExecutor, "submit", submit)
    monkeypatch.setenv("DOCKSEC_COMPOSE_WORKERS", "2")
    cached = []
    monkeypatch.setattr(ScanResultsCache, "get", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        ScanResultsCache,
        "set",
        lambda *args, **kwargs: cached.append(args),
    )

    with pytest.raises(KeyboardInterrupt):
        # svc6 shares the first image, so the same worker would scan it next.
        images = {**stack(6), "svc6": "image0:1.0"}
        ComposeOrchestrator(write_compose(tmp_path, images)).run_full_scan()

    assert sorted(scans) == ["image0:1.0", "image1:1.0"]
    assert cached == []


def test_stop_ends_running_commands_and_starts_no_others():
    trivy = ParallelTrivy()
    sleep = [sys.executable, "-c", "import time; time.sleep(60)"]

    with ThreadPoolExecutor(2) as pool:
        running = [pool.submit(trivy._command, sleep) for _ in range(2)]
        deadline = time.monotonic() + WAIT
        while len(trivy._processes) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        started = time.monotonic()
        trivy.stop()
        for future in running:
            with pytest.raises(ScanStopped):
                future.result()

    assert time.monotonic() - started < WAIT
    assert not trivy._processes
    with pytest.raises(ScanStopped):
        trivy._command(sleep)


def test_a_command_that_takes_too_long_is_killed(monkeypatch):
    monkeypatch.setattr("docksec.trivy_runner.TRIVY_TIMEOUT", 0.1)
    trivy = ParallelTrivy()

    with pytest.raises(subprocess.TimeoutExpired):
        trivy._command([sys.executable, "-c", "import time; time.sleep(60)"])

    assert not trivy._processes


def test_a_stopped_runner_starts_no_scan(monkeypatch):
    fake = FakeTrivy(java_db=True)
    fake_trivy(monkeypatch, fake)
    trivy = ParallelTrivy()
    trivy.stop()

    with pytest.raises(ScanStopped):
        trivy.scan_json(["trivy", "image", "app"])

    assert fake.scans() == []


def test_parallel_trivy_downloads_nothing_offline(monkeypatch):
    fake = FakeTrivy()
    fake_trivy(monkeypatch, fake)
    cmd = ["trivy", "image", "--offline-scan", "--skip-db-update", "app"]

    ParallelTrivy(offline=True).scan_json(cmd)

    assert fake.commands == [cmd]


def test_first_trivy_config_scan_runs_alone(monkeypatch):
    """It downloads the checks bundle the others then share."""
    events = []

    def fake_run(cmd, **kwargs):
        events.append("start")
        time.sleep(0.02)
        events.append("end")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("docksec.findings.subprocess.run", fake_run)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(findings.run_trivy_config, ["Dockerfile"] * 4))

    assert events[:2] == ["start", "end"]
    assert events.count("end") == 4
