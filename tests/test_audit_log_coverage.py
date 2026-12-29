"""Behavioural tests for audit-log coercion and append failure paths.

These complement ``test_audit_log.py``: they pin down how malformed
record fields are normalised before they become evidence, and what
``append_record``/``ensure_audit_file`` report when the filesystem
misbehaves mid-append (locking unavailable, fsync/close failures,
identity swaps, interrupts). OS calls are only faked at the syscall
boundary, and only where the real failure cannot be produced
portably -- for example a write-only file, whose permission bits root
ignores, or a filesystem that rejects ``flock``.
"""

import errno
import json
import math
import os
import stat
import sys
from datetime import datetime, timezone

import pytest

from docksec import audit_log
from docksec.redact import REDACTED


def _build(**overrides):
    fields = {
        "version": "2026.12.29",
        "scan_mode": "full",
        "targets": {},
        "exit_code": 0,
    }
    fields.update(overrides)
    return audit_log.build_record(**fields)


def _read_records(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


# ---------------------------------------------------------------------------
# Field coercion: malformed input must never become false evidence.
# ---------------------------------------------------------------------------


def test_bytes_fields_are_decoded_and_invalid_bytes_dropped():
    record = _build(
        version=b"2026.12.29",
        targets={
            "dockerfile": b"/srv/app/Dockerfile",
            "image": b"app:latest",
            "compose_file": None,
        },
    )
    assert record["docksec_version"] == "2026.12.29"
    assert record["targets"]["dockerfile"] == "Dockerfile"
    assert record["targets"]["image"] == "app:latest"

    # Invalid UTF-8 in a bytes identifier is dropped, not recorded raw
    # and not allowed to break JSON encoding of the record.
    record = _build(version=b"2026.\xff12")
    assert record["docksec_version"] == "2026.12"
    json.dumps(record)


def test_bool_and_float_counts_are_coerced_safely():
    # A bool is not a count of 1, and a float count truncates/clamps
    # instead of being recorded as a fractional or unbounded number.
    record = _build(
        waivers={"count": True, "ids": []},
        disabled_rules={"count": 2.9, "ids": []},
        fix={"status": "applied", "edits_applied": 3.9},
    )
    assert record["waivers"]["count"] == 0
    assert record["disabled_rules"]["count"] == 2
    assert record["fix"]["edits_applied"] == 3

    record = _build(fix={"status": "applied", "edits_applied": 2e9})
    assert record["fix"]["edits_applied"] == 1_000_000_000

    record = _build(fix={"status": "applied", "edits_applied": False})
    assert record["fix"]["edits_applied"] == 0


def test_score_accepts_numeric_text_and_rejects_containers():
    assert _build(score=" 87.5 ")["score"] == 87.5
    assert _build(score="bogus")["score"] is None
    # A container/object score is unusable evidence, never str()-ed.
    assert _build(score=[87.5])["score"] is None
    assert _build(score={"value": 87.5})["score"] is None


@pytest.mark.parametrize(
    ("exit_code", "expected"),
    [
        (2.0, 2),
        (300.0, 255),
        (-1.0, 1),
        (2.5, 1),
        (math.nan, 1),
        (math.inf, 1),
        ("bogus", 1),
        ("03", 1),  # leading zero: not a canonical exit code spelling
        ("3.0", 1),
        ("+3", 3),
        (" 3 ", 3),
        ("300", 255),
        ("-1", 1),
    ],
)
def test_exit_code_float_and_text_spellings(exit_code, expected):
    # Garbage must become 1, never a false 0 that claims success.
    assert _build(exit_code=exit_code)["exit_code"] == expected


def test_invalid_timestamp_with_t_is_replaced_with_generated_utc():
    before = datetime.now(timezone.utc)
    record = _build(timestamp="2026-02-30T10:00:00Z")  # 30 February
    after = datetime.now(timezone.utc)

    assert record["timestamp"] != "2026-02-30T10:00:00Z"
    assert record["timestamp"].endswith("Z")
    parsed = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
    assert before <= parsed <= after


def test_bool_fields_accept_text_and_numeric_spellings():
    record = _build(
        completeness={
            "complete": "yes",
            "has_detection_gap": " TRUE ",
            "has_remediation_gap": "0",
            "gaps": [{"code": "IMAGE_SCAN_FAILED", "impact": "detection"}],
        },
        fix={"status": "dry_run", "dry_run": "false"},
    )
    assert record["completeness"]["complete"] is True
    assert record["completeness"]["has_detection_gap"] is True
    assert record["completeness"]["has_remediation_gap"] is False
    assert record["fix"]["dry_run"] is False

    record = _build(
        completeness={
            "complete": "no",
            "has_detection_gap": 1,
            "has_remediation_gap": 0.0,
            "gaps": [],
        },
        fix={"status": "applied", "dry_run": 2},
    )
    # Explicit "no" overrides the no-gaps default of complete.
    assert record["completeness"]["complete"] is False
    assert record["completeness"]["has_detection_gap"] is True
    assert record["completeness"]["has_remediation_gap"] is False
    assert record["fix"]["dry_run"] is True

    assert _build(fix={"status": "applied", "dry_run": ""})["fix"]["dry_run"] is False


def test_secret_shaped_identifier_is_redacted():
    # An AWS-access-key-shaped value matches the identifier allowlist
    # shape and is short enough to pass the token check, so the
    # redaction layer is what must stop it being recorded verbatim.
    secret_shaped = "AKIA" + "A" * 16
    record = _build(version=secret_shaped)
    assert record["docksec_version"] == REDACTED
    assert secret_shaped not in json.dumps(record)


def test_single_segment_token_image_is_redacted():
    # One long alphanumeric segment is a token, not an image name,
    # even though it matches the image-reference shape.
    record = _build(targets={"image": "a1" * 12})
    assert record["targets"]["image"] == REDACTED

    record = _build(targets={"image": "registry.example/app:latest"})
    assert record["targets"]["image"] == "registry.example/app:latest"


def test_free_text_errors_are_reduced_to_fixed_categories():
    record = _build(error="Service web could not be scanned after a timeout")
    assert record["error"] == "One or more services could not be scanned"
    assert "web" not in record["error"]

    record = _build(error="No Dockerfile content found.")
    assert record["error"] == "No input content found"

    # Composed errors keep each recognised category, in order.
    record = _build(
        error="Service web could not be scanned; No Dockerfile content found."
    )
    assert record["error"] == (
        "One or more services could not be scanned; No input content found"
    )


def test_non_dict_completeness_gaps_are_skipped():
    record = _build(
        completeness={
            "complete": False,
            "has_detection_gap": True,
            "has_remediation_gap": False,
            "gaps": [
                "IMAGE_SCAN_FAILED",
                None,
                42,
                {"code": "IMAGE_SCAN_FAILED", "impact": "detection"},
            ],
        }
    )
    assert record["completeness"]["gaps"] == [
        {
            "impact": "detection",
            "code": "IMAGE_SCAN_FAILED",
            "message": "The image vulnerability scan failed.",
        }
    ]


# ---------------------------------------------------------------------------
# Append/ensure failure paths.
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "pread"), reason="POSIX pread")
def test_append_falls_back_to_write_only_and_starts_new_line(tmp_path, monkeypatch):
    # A write-only audit file (mode 0o200) cannot be opened read-write
    # and its last byte cannot be read back. Root ignores permission
    # bits, so simulate the open failure at the syscall boundary; the
    # write-only descriptor itself is real, so pread fails for real.
    path = tmp_path / "audit.ndjson"
    path.write_text('{"previous": true}', encoding="utf-8")
    real_open = os.open
    attempts = []

    def open_write_only(path_arg, flags, mode=0o600, *, dir_fd=None):
        attempts.append(flags)
        if flags & os.O_ACCMODE == os.O_RDWR:
            raise PermissionError(errno.EACCES, "read access denied", str(path_arg))
        return real_open(path_arg, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_write_only)
    audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    assert attempts[0] & os.O_ACCMODE == os.O_RDWR
    assert attempts[1] & os.O_ACCMODE == os.O_WRONLY
    assert attempts[1] & os.O_APPEND
    assert attempts[1] & os.O_CREAT
    # The unreadable previous line is left intact and the new record
    # starts on its own line instead of merging into it.
    assert _read_records(path) == [{"previous": True}, {"exit_code": 0}]


@pytest.mark.skipif(os.name != "posix", reason="fcntl locking is POSIX")
def test_append_warns_and_continues_when_fcntl_unavailable(tmp_path, monkeypatch):
    # Platforms without fcntl (Windows) append unlocked, but never
    # silently: the interleave race must be surfaced as a warning.
    path = tmp_path / "audit.ndjson"
    monkeypatch.setitem(sys.modules, "fcntl", None)

    with pytest.warns(RuntimeWarning, match="locking is unavailable"):
        audit_log.append_record(str(path), {"exit_code": 0})

    assert _read_records(path) == [{"exit_code": 0}]


@pytest.mark.parametrize(
    "err",
    [errno.EOPNOTSUPP, errno.ENOLCK, errno.EINVAL],
    ids=["eopnotsupp", "enolck", "einval"],
)
def test_append_warns_and_continues_when_locking_unsupported(
    tmp_path, monkeypatch, err
):
    # Some NFS/FUSE mounts reject flock: warn and append unlocked
    # rather than failing the run or interleaving silently.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"

    def flock_unsupported(fd, operation):
        raise OSError(err, "locking unsupported")

    monkeypatch.setattr(fcntl, "flock", flock_unsupported)
    with pytest.warns(RuntimeWarning, match="locking is unsupported"):
        audit_log.append_record(str(path), {"exit_code": 0})

    assert _read_records(path) == [{"exit_code": 0}]


def test_append_lock_io_error_writes_nothing(tmp_path, monkeypatch):
    # A flock failure that is neither contention nor "unsupported"
    # is a real error: nothing is written and the caller is told so,
    # so it can retry with a follow-up record.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"

    def flock_fails(fd, operation):
        raise OSError(errno.EIO, "lock failed")

    monkeypatch.setattr(fcntl, "flock", flock_fails)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})

    assert raised.value.bytes_written == 0
    assert raised.value.complete is False
    assert "lock failed" in str(raised.value)
    assert path.read_text(encoding="utf-8") == ""


def test_ensure_lock_failure_closes_descriptor_and_reraises(tmp_path, monkeypatch):
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"
    real_open, real_close = os.open, os.close
    opened, closed = [], []

    def recording_open(path_arg, flags, mode=0o600, *, dir_fd=None):
        fd = real_open(path_arg, flags, mode, dir_fd=dir_fd)
        opened.append((str(path_arg), fd))
        return fd

    def recording_close(fd):
        closed.append(fd)
        return real_close(fd)

    def flock_fails(fd, operation):
        raise OSError(errno.EIO, "lock failed")

    monkeypatch.setattr(os, "open", recording_open)
    monkeypatch.setattr(os, "close", recording_close)
    monkeypatch.setattr(fcntl, "flock", flock_fails)
    with pytest.raises(OSError) as raised:
        audit_log.ensure_audit_file(str(path))
    monkeypatch.undo()

    assert raised.value.errno == errno.EIO
    audit_fds = [fd for opened_path, fd in opened if opened_path == str(path)]
    assert audit_fds and audit_fds[0] in closed
    assert path.read_text(encoding="utf-8") == ""


def test_ensure_close_failure_reports_complete_and_close_failed(tmp_path, monkeypatch):
    path = tmp_path / "audit.ndjson"
    real_open, real_close = os.open, os.close
    audit_fds = []

    def recording_open(path_arg, flags, mode=0o600, *, dir_fd=None):
        fd = real_open(path_arg, flags, mode, dir_fd=dir_fd)
        if str(path_arg) == str(path):
            audit_fds.append(fd)
        return fd

    def close_fails(fd):
        real_close(fd)
        if fd in audit_fds:
            raise OSError(errno.EIO, "close failed")

    monkeypatch.setattr(os, "open", recording_open)
    monkeypatch.setattr(os, "close", close_fails)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.ensure_audit_file(str(path))
    monkeypatch.undo()

    assert raised.value.complete is True
    assert raised.value.close_failed is True
    assert raised.value.bytes_written == 0
    assert "close failed" in str(raised.value)
    assert path.read_text(encoding="utf-8") == ""


def test_append_succeeds_when_parent_directory_cannot_be_opened(tmp_path, monkeypatch):
    # Parent-directory fsync is best-effort when the directory itself
    # cannot be opened; the record must still be appended.
    path = tmp_path / "audit.ndjson"
    real_open = os.open

    def open_parent_denied(path_arg, flags, mode=0o600, *, dir_fd=None):
        if str(path_arg) == str(tmp_path) and flags == os.O_RDONLY:
            raise PermissionError(errno.EACCES, "directory open denied")
        return real_open(path_arg, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_parent_denied)
    audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    assert _read_records(path) == [{"exit_code": 0}]


@pytest.mark.parametrize(
    "err",
    [errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP],
    ids=["einval", "enotsup", "eopnotsupp"],
)
def test_append_tolerates_unsupported_parent_fsync(tmp_path, monkeypatch, err):
    # Filesystems that cannot fsync a directory report these errnos;
    # the append still succeeds.
    path = tmp_path / "audit.ndjson"
    real_fsync = os.fsync

    def fsync_dir_unsupported(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(err, "directory fsync unsupported")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync_dir_unsupported)
    audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    assert _read_records(path) == [{"exit_code": 0}]


@pytest.mark.parametrize("target", ["file", "parent"])
def test_fsync_failure_reports_complete_record(tmp_path, monkeypatch, target):
    # The record reached the file but durability could not be
    # confirmed: report complete + fsync_failed so the caller does
    # not retry and duplicate it. A real parent-fsync I/O error is
    # propagated the same way, unlike the unsupported errnos above.
    path = tmp_path / "audit.ndjson"
    real_fsync = os.fsync

    def fsync_fails(fd):
        mode = os.fstat(fd).st_mode
        if (target == "file" and stat.S_ISREG(mode)) or (
            target == "parent" and stat.S_ISDIR(mode)
        ):
            raise OSError(errno.EIO, "fsync failed")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync_fails)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    expected_line = json.dumps({"exit_code": 0}) + "\n"
    assert raised.value.complete is True
    assert raised.value.fsync_failed is True
    assert raised.value.bytes_written == len(expected_line.encode("utf-8"))
    assert _read_records(path) == [{"exit_code": 0}]


def test_append_refuses_when_validated_path_unlinked_after_lock(tmp_path, monkeypatch):
    # The path is unlinked after the append opens and locks the
    # validated file: writing would send the record to an unlinked
    # inode while exiting 0, so the append must refuse.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"
    identity = audit_log.ensure_audit_file(str(path))
    real_flock = fcntl.flock

    def unlink_after_lock(fd, operation):
        real_flock(fd, operation)
        path.unlink()

    monkeypatch.setattr(fcntl, "flock", unlink_after_lock)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0}, expected_identity=identity)

    assert raised.value.bytes_written == 0
    assert raised.value.complete is False
    assert "no longer names the validated file" in str(raised.value)
    assert not path.exists()


def test_append_refuses_when_validated_path_swapped_after_lock(tmp_path, monkeypatch):
    # Same race, but the path now names a different file: refuse and
    # leave the replacement untouched.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"
    replacement = tmp_path / "replacement.txt"
    replacement.write_text("replacement\n", encoding="utf-8")
    identity = audit_log.ensure_audit_file(str(path))
    real_flock = fcntl.flock

    def swap_after_lock(fd, operation):
        real_flock(fd, operation)
        os.replace(replacement, path)

    monkeypatch.setattr(fcntl, "flock", swap_after_lock)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0}, expected_identity=identity)

    assert raised.value.bytes_written == 0
    assert raised.value.complete is False
    assert "no longer names the validated file" in str(raised.value)
    assert path.read_text(encoding="utf-8") == "replacement\n"


@pytest.mark.parametrize("partial", [0, 5])
def test_append_short_write_reports_bytes_written(tmp_path, monkeypatch, partial):
    # os.write returning 0 makes no progress: fail with exactly how
    # much landed, so a partial fragment is never retried blindly.
    path = tmp_path / "audit.ndjson"
    real_write = os.write
    calls = []

    def write_stalls(fd, data):
        calls.append(data)
        if partial and len(calls) == 1:
            return real_write(fd, data[:partial])
        return 0

    monkeypatch.setattr(os, "write", write_stalls)
    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    expected_line = json.dumps({"exit_code": 0}) + "\n"
    assert "short write" in str(raised.value)
    assert raised.value.bytes_written == partial
    assert raised.value.complete is False
    assert path.read_text(encoding="utf-8") == expected_line[:partial]


def test_append_to_directory_reports_nothing_written(tmp_path):
    # A plain OSError from opening the destination is wrapped with
    # the retry-relevant state: nothing written, not complete.
    path = tmp_path / "audit-dir"
    path.mkdir()

    with pytest.raises(audit_log.AuditAppendError) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})

    assert raised.value.bytes_written == 0
    assert raised.value.complete is False
    assert path.is_dir()


@pytest.mark.parametrize(
    ("stage", "interrupt"),
    [
        ("lock", KeyboardInterrupt),
        ("lock", SystemExit),
        ("fsync", KeyboardInterrupt),
    ],
)
def test_interrupt_mid_append_is_annotated_with_landed_state(
    tmp_path, monkeypatch, stage, interrupt
):
    # An interrupt outside the write syscall itself is annotated
    # with how much actually landed, so the caller only writes a
    # follow-up record when nothing did.
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.ndjson"

    def raise_interrupt(*args):
        raise interrupt(42) if interrupt is SystemExit else interrupt()

    if stage == "lock":
        monkeypatch.setattr(fcntl, "flock", raise_interrupt)
    else:
        monkeypatch.setattr(os, "fsync", raise_interrupt)

    with pytest.raises(interrupt) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    expected_line = json.dumps({"exit_code": 0}) + "\n"
    if interrupt is SystemExit:
        assert raised.value.code == 42
    if stage == "lock":
        assert raised.value.audit_bytes_written == 0
        assert raised.value.audit_complete is False
        assert path.read_text(encoding="utf-8") == ""
    else:
        # The whole line was written; only fsync was interrupted, so
        # the byte count is full but completeness was not confirmed.
        assert raised.value.audit_bytes_written == len(expected_line.encode("utf-8"))
        assert raised.value.audit_complete is False
        assert _read_records(path) == [{"exit_code": 0}]


@pytest.mark.parametrize("primary", ["partial_write", "fsync_failure"])
def test_close_interrupt_preserves_primary_error_state(tmp_path, monkeypatch, primary):
    # Ctrl-C during close, after an append error already occurred:
    # the annotation must describe the primary error's landed state
    # (partial fragment vs complete-but-unfsynced record), never a
    # default that would invite a duplicate retry.
    path = tmp_path / "audit.ndjson"
    real_write, real_close = os.write, os.close
    writes = []

    def write_then_fail(fd, data):
        writes.append(data)
        if len(writes) == 1:
            return real_write(fd, data[:5])
        raise OSError(errno.ENOSPC, "disk full")

    def fsync_fails(fd):
        raise OSError(errno.EIO, "fsync failed")

    def close_interrupted(fd):
        real_close(fd)
        raise KeyboardInterrupt

    if primary == "partial_write":
        monkeypatch.setattr(os, "write", write_then_fail)
    else:
        monkeypatch.setattr(os, "fsync", fsync_fails)
    monkeypatch.setattr(os, "close", close_interrupted)

    with pytest.raises(KeyboardInterrupt) as raised:
        audit_log.append_record(str(path), {"exit_code": 0})
    monkeypatch.undo()

    expected_line = json.dumps({"exit_code": 0}) + "\n"
    if primary == "partial_write":
        assert raised.value.audit_bytes_written == 5
        assert raised.value.audit_complete is False
        assert path.read_text(encoding="utf-8") == expected_line[:5]
    else:
        assert raised.value.audit_bytes_written == len(expected_line.encode("utf-8"))
        assert raised.value.audit_complete is True
        assert _read_records(path) == [{"exit_code": 0}]
