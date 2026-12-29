"""Tests for the open_fix_pr context guards and the fixes-branch flow. No test makes a real
   API call -- urlopen is always mocked.
"""

import io
import json
import os
import base64
from urllib.error import HTTPError
import pytest

from docksec.fix_pr import FixPR, FixPRContextError, render_pr_body
from docksec.autofix import FixResult


FIXED_DOCKERFILE = "FROM python:3.12-slim\nRUN useradd --create-home app\nUSER app\n"

class FakeResponse:
    """Stand-in for urllib's response: _api only uses .status and .read()."""

    def __init__(self, payload=None, status=200):
        self.status = status
        self._payload = payload

    def read(self):
        return json.dumps(self._payload if self._payload is not None else {}).encode()


def repo_api_stub(default_branch="main", tip_sha="abc123"):
    """Stub for FixPR._api covering the two context calls run_fix_pr makes
    before scanning: the repo lookup and the default-branch tip."""
    def fake_api(method, path, payload=None):
        if "/git/ref/heads/" in path:
            return (200, {"object": {"sha": tip_sha}})
        return (200, {"default_branch": default_branch})
    return fake_api


def test_commit_dockerfile_creates_when_absent(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))

        if req.method == "GET":
            raise HTTPError(req.full_url, 404, "Not Found", {},
                            io.BytesIO(b'{"message}: "Not Found'))
        return FakeResponse({}, status=201)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    result = fp.commit_dockerfile(FIXED_DOCKERFILE, "fix: apply safe autofixes")

    puts = [c for c in calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][1] == "https://api.github.com/repos/owner/repo/contents/Dockerfile"
    payload = puts[0][2]
    assert payload["message"] == "fix: apply safe autofixes"
    assert base64.b64decode(payload["content"]).decode() == FIXED_DOCKERFILE
    assert payload["branch"] == "docksec/fixes"
    assert "sha" not in payload
    assert result is True


def test_commit_dockerfile_updates_when_different(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))

        if req.method == "GET":
            return FakeResponse({"sha": "oldblobsha",
                                "content": base64.b64encode(b"FROM python:3.11\n").decode()})
        return FakeResponse({}, status=200)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    result = fp.commit_dockerfile(FIXED_DOCKERFILE, "fix: apply safe updates")

    puts = [c for c in calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][1] == "https://api.github.com/repos/owner/repo/contents/Dockerfile"
    payload = puts[0][2]
    assert payload["message"] == "fix: apply safe updates"
    assert base64.b64decode(payload["content"]).decode() == FIXED_DOCKERFILE
    assert payload["branch"] == "docksec/fixes"
    assert payload["sha"] == "oldblobsha"
    assert result is True

def test_commit_dockerfile_skips_when_identical(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))

        if req.method == "GET":
            return FakeResponse({"sha": "oldblobsha",
                                "content": base64.b64encode(FIXED_DOCKERFILE.encode()).decode()})
        return FakeResponse({}, status=200)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    result = fp.commit_dockerfile(FIXED_DOCKERFILE, "skip: identical files")

    puts = [c for c in calls if c[0] == "PUT"]
    assert puts == []
    assert len(calls) == 1
    assert result is False


def test_ensure_branch_creates_when_missing(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if "/git/ref/heads/" in req.full_url:
            raise HTTPError(req.full_url, 404, "Not Found", {},
                            io.BytesIO(b'{"message":"Not Found"}'))

        return FakeResponse({"ref": "refs/heads/docksec/fixes"}, status=201)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.ensure_branch("abc123sha")

    posts = [c for c in calls if c[0] == "POST"]
    assert len(posts) == 1
    assert posts[0][1] == "https://api.github.com/repos/owner/repo/git/refs"
    assert posts[0][2] == {"ref": "refs/heads/docksec/fixes", "sha": "abc123sha"}

def test_ensure_branch_resets_stale_branch(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if req.method == "GET":
            return FakeResponse({"object": {"sha": "stalesha"}}, status=200)
        if req.method == "PATCH":
            return FakeResponse({"object": {"sha": "abc123sha"}}, status=200)
        raise AssertionError(f"unexpected call: {req.method} {req.full_url}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.ensure_branch("abc123sha")

    posts = [c for c in calls if c[0] == "POST"]
    assert posts == []
    patches = [c for c in calls if c[0] == "PATCH"]
    assert len(patches) == 1
    assert patches[0][1] == "https://api.github.com/repos/owner/repo/git/refs/heads/docksec%2Ffixes"
    assert patches[0][2] == {"sha": "abc123sha", "force": True}

def test_ensure_branch_noop_when_already_at_base(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if req.method == "GET":
            return FakeResponse({"object": {"sha": "abc123sha"}}, status=200)
        raise AssertionError(f"unexpected call: {req.method} {req.full_url}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.ensure_branch("abc123sha")

    assert len(calls) == 1
    assert calls[0][0] == "GET"

def test_refuses_pull_request_event(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()

    with pytest.raises(FixPRContextError, match="pull_request"):
        fp.check_context()

def test_refuses_unknown_event(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "issue_comment")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()

    with pytest.raises(FixPRContextError, match="triggered"):
        fp.check_context()

def test_refuses_missing_event_name(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()

    with pytest.raises(FixPRContextError, match="GITHUB_EVENT_NAME"):
        fp.check_context()

def test_refuses_missing_token(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    fp = FixPR()

    with pytest.raises(FixPRContextError, match="GITHUB_TOKEN"):
        fp.check_context()

def test_refuses_empty_token(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "")

    fp = FixPR()

    with pytest.raises(FixPRContextError, match="GITHUB_TOKEN"):
        fp.check_context()

def test_refuses_missing_github_sha(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.delenv("GITHUB_SHA", raising=False)

    fp = FixPR()
    with pytest.raises(FixPRContextError, match="GITHUB_SHA"):
        fp.check_context()

def test_accepts_push_context(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")

    fp = FixPR()
    fp.check_context()
    assert fp.event_name == "push"

def test_create_or_update_pr_creates_when_no_open_pr(monkeypatch):
    calls = []
    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if req.method == "GET":
            return FakeResponse([])
        if req.method == "POST":
            return FakeResponse({"number": 42}, status=201)
        raise AssertionError(f"unexpected call: {req.method} {req.full_url}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    result = fp.create_or_update_pr("docksec: apply safe autofixes", "## Changes\n- DS001", "main")

    gets = [c for c in calls if c[0] == "GET"]
    assert "state=open" in gets[0][1]
    assert "head=acme:docksec%2Ffixes" in gets[0][1]

    posts = [c for c in calls if c[0] == "POST"]
    assert len(posts) == 1
    payload = posts[0][2]
    assert payload["title"] == "docksec: apply safe autofixes"
    assert payload["head"] == "docksec/fixes"
    assert payload["base"] == "main"
    assert payload["body"] == "## Changes\n- DS001"
    assert result == 42
    assert [c for c in calls if c[0] == "PATCH"] == []

def test_create_or_update_pr_updates_when_open_pr_exists(monkeypatch):
    calls = []
    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if req.method == "GET":
            return FakeResponse([{"number": 7}])
        if req.method == "PATCH":
            return FakeResponse({"number": 7}, status=200)
        raise AssertionError(f"unexpected call: {req.method} {req.full_url}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    body = "## Changes\n- DS001"
    result = fp.create_or_update_pr("docksec: apply safe autofixes", body, "main")

    posts = [c for c in calls if c[0] == "POST"]
    assert posts == []

    patches = [c for c in calls if c[0] == "PATCH"]
    assert len(patches) == 1
    assert patches[0][1].endswith("/pulls/7")
    payload = patches[0][2]
    assert set(payload.keys()) == {"title", "body"}
    assert payload["title"] == "docksec: apply safe autofixes"
    assert payload["body"] == body
    assert result == 7

def test_create_or_update_pr_error_shaped_body_creates(monkeypatch):
    calls = []
    def fake_urlopen(req, timeout=None):
        calls.append(req.method)
        if req.method == "GET":
            return FakeResponse({})
        if req.method == "POST":
            return FakeResponse({"number": 9}, status=201)
        raise AssertionError(f"unexpected call: {req.method}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    assert fp.create_or_update_pr("t", "b", "main") == 9
    assert calls == ["GET", "POST"]

def test_render_pr_body_full_result(monkeypatch):
    result = FixResult()
    result.applied = [{"rule": "DS001", "severity": "high", "description": "pin base image"}]
    result.skipped = [{"instruction": "verify multi-stage", "reason": "needs context"}]
    result.findings_before = 7
    result.findings_after = 3
    result.original_content = "FROM python:3.9\n"
    result.new_content = "FROM python:3.12-slim\n"

    body = render_pr_body(result)

    assert "## What changed" in body
    assert "DS001" in body
    assert "pin base image" in body
    assert "## Skipped" in body
    assert "verify multi-stage" in body
    assert "7 -> 3" in body
    assert "4 resolved" in body
    assert "## Diff" in body
    assert "```diff" in body
    assert "never merges automatically" in body

def test_render_pr_body_delta_none(monkeypatch):
    result = FixResult()
    result.applied = [{"rule": "DS001", "severity": "high", "description": "pin base image"}]
    result.skipped = [{"instruction": "verify multi-stage", "reason": "needs context"}]
    result.findings_before = None
    result.findings_after = None
    result.original_content = "FROM python:3.9\n"
    result.new_content = "FROM python:3.12-slim\n"

    body = render_pr_body(result)

    assert "## What changed" in body
    assert "DS001" in body
    assert "pin base image" in body
    assert "## Skipped" in body
    assert "verify multi-stage" in body
    assert "7 -> 3" not in body
    assert "not compared" in body
    assert "resolved" not in body
    assert "## Diff" in body
    assert "```diff" in body
    assert "never merges automatically" in body

def test_render_pr_body_empty_skipped(monkeypatch):
    result = FixResult()
    result.applied = [{"rule": "DS001", "severity": "high", "description": "pin base image"}]
    result.skipped = []
    result.findings_before = None
    result.findings_after = None
    result.original_content = "FROM python:3.9\n"
    result.new_content = "FROM python:3.12-slim\n"

    body = render_pr_body(result)

    assert "## What changed" in body
    assert "DS001" in body
    assert "pin base image" in body
    assert "Skipped" not in body
    assert "not compared" in body
    assert "7 -> 3" not in body
    assert "## What changed" in body
    assert "## Diff" in body
    assert "```diff" in body
    assert "never merges automatically" in body

def test_run_fix_pr_no_applicable_fixes_makes_no_writes(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")

    fp = FixPR()
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    def explode(*a, **k):
        raise AssertionError("write path called when nothing is applicable")
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)
    monkeypatch.setattr(fp, "create_or_update_pr", explode)

    # make the scan return EMPTY findings -> build_plan/plan_edits (real)
    # naturally yield nothing applicable -> early exit
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": []})

    assert fp.run_fix_pr() == 0

def test_run_fix_pr_happy_path_opens_pr(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)

    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": [1]*7})

    fixed = FixResult()
    fixed.applied = [{"rule": "DS001", "edit_kind": "add_user", "severity": "high",
                      "description": "pin base image"}]
    fixed.skipped = []
    fixed.original_content = "FROM python:3.9\n"
    fixed.new_content = "FROM python:3.12-slim\n"
    monkeypatch.setattr("docksec.autofix.plan_edits", lambda p: ([{"rule": "DS001"}], []))
    monkeypatch.setattr("docksec.autofix.apply_to_dockerfile", lambda *a, **k: fixed)
    monkeypatch.setattr("docksec.autofix.rescan", lambda d, **k: 3)
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    recorded = {}
    monkeypatch.setattr(fp, "ensure_branch", lambda sha: recorded.update(ensure=sha))
    monkeypatch.setattr(fp, "commit_dockerfile",
                        lambda c, m, repo_path=None: recorded.update(commit=(c, m, repo_path)) or True)
    monkeypatch.setattr(fp, "create_or_update_pr",
                        lambda t, b, base: recorded.update(pr=(t, b, base)) or 42)

    assert fp.run_fix_pr() == 0
    assert recorded["ensure"] == "abc123"
    assert recorded["commit"][0] == "FROM python:3.12-slim\n"
    assert recorded["commit"][2] == "Dockerfile"
    title, body, base = recorded["pr"]
    assert "DS001" in body
    assert "7 -> 3" in body and "4 resolved" in body
    assert base == "main"
    assert "apply 1 safe Dockerfile fixes" in title

def test_run_fix_pr_commit_false_still_opens_pr(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)

    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": [1]*7})

    fixed = FixResult()
    fixed.applied = [{"rule": "DS001", "edit_kind": "add_user", "severity": "high",
                      "description": "pin base image"}]
    fixed.skipped = []
    fixed.original_content = "FROM python:3.9\n"
    fixed.new_content = "FROM python:3.12-slim\n"
    monkeypatch.setattr("docksec.autofix.plan_edits", lambda p: ([{"rule": "DS001"}], []))
    monkeypatch.setattr("docksec.autofix.apply_to_dockerfile", lambda *a, **k: fixed)
    monkeypatch.setattr("docksec.autofix.rescan", lambda d, **k: 3)
    monkeypatch.setattr(fp, "_api", repo_api_stub())


    recorded = {}
    monkeypatch.setattr(fp, "ensure_branch", lambda sha: recorded.update(ensure=sha))
    monkeypatch.setattr(fp, "commit_dockerfile",
                        lambda c, m, repo_path=None: recorded.update(commit=(c, m)) or False)
    monkeypatch.setattr(fp, "create_or_update_pr",
                        lambda t, b, base: recorded.update(pr=(t, b, base)) or 42)

    assert fp.run_fix_pr() == 0
    assert recorded["ensure"] == "abc123"
    # A skipped commit (fixed text equals the reset base) must not suppress
    # PR creation: create_or_update_pr still opens one when none is open.
    assert "pr" in recorded

def test_run_fix_pr_rescan_none_body_says_not_compared(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)

    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": [1]*7})

    fixed = FixResult()
    fixed.applied = [{"rule": "DS001", "edit_kind": "add_user", "severity": "high",
                      "description": "pin base image"}]
    fixed.skipped = []
    fixed.original_content = "FROM python:3.9\n"
    fixed.new_content = "FROM python:3.12-slim\n"
    monkeypatch.setattr("docksec.autofix.plan_edits", lambda p: ([{"rule": "DS001"}], []))
    monkeypatch.setattr("docksec.autofix.apply_to_dockerfile", lambda *a, **k: fixed)
    monkeypatch.setattr("docksec.autofix.rescan", lambda d, **k: None)
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    recorded = {}
    monkeypatch.setattr(fp, "ensure_branch", lambda sha: recorded.update(ensure=sha))
    monkeypatch.setattr(fp, "commit_dockerfile",
                        lambda c, m, repo_path=None: recorded.update(commit=(c, m)) or True)
    monkeypatch.setattr(fp, "create_or_update_pr",
                        lambda t, b, base: recorded.update(pr=(t, b, base)) or 42)

    assert fp.run_fix_pr() == 0
    title, body, base = recorded["pr"]
    assert "not compared" in body
    assert "resolved" not in body

def test_run_fix_pr_refuses_missing_dockerfile(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr(fp, "_api", repo_api_stub())
    monkeypatch.setenv("INPUT_DOCKERFILE", "fake-path")

    with pytest.raises(FixPRContextError, match="Dockerfile not found"):
        fp.run_fix_pr()

def test_repo_dockerfile_path_subdir():
    fp = FixPR()
    assert fp.repo_dockerfile_path("sub/dir/Dockerfile", "/ws") == os.path.join("sub", "dir", "Dockerfile")

def test_repo_dockerfile_path_rejects_parent_escape():
    fp = FixPR()
    with pytest.raises(FixPRContextError, match="inside the workspace"):
        fp.repo_dockerfile_path("../outside/Dockerfile", "/ws")

def test_repo_dockerfile_path_rejects_absolute_escape():
    fp = FixPR()
    with pytest.raises(FixPRContextError, match="inside the workspace"):
        fp.repo_dockerfile_path("/etc/Dockerfile", "/ws")

def test_ensure_branch_reraises_non_404(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise HTTPError(req.full_url, 500, "Server Error", {}, io.BytesIO(b"{}"))

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    with pytest.raises(HTTPError):
        fp.ensure_branch("abc123sha")

def test_commit_dockerfile_reraises_non_404(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"message":"forbidden"}'))

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    with pytest.raises(HTTPError):
        fp.commit_dockerfile(FIXED_DOCKERFILE, "fix: apply safe autofixes")

def test_commit_dockerfile_large_file_commits(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if req.method == "GET":
            # Files over 1 MB come back without inline content.
            return FakeResponse({"sha": "bigfilesha"})
        if req.method == "PUT":
            return FakeResponse({}, status=200)
        raise AssertionError(f"unexpected call: {req.method} {req.full_url}")

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    result = fp.commit_dockerfile(FIXED_DOCKERFILE, "fix: apply safe updates")

    puts = [c for c in calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][2]["sha"] == "bigfilesha"
    assert result is True

def test_run_fix_pr_real_engine_commits_fixed_subdir_dockerfile(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("INPUT_DOCKERFILE", "sub/dir/Dockerfile")

    dockerfile = tmp_path / "sub" / "dir" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    original = 'FROM python:3.12-slim\nRUN useradd --create-home app\nCMD ["python", "app.py"]\n'
    dockerfile.write_text(original)

    fp = FixPR()

    # Only the scan is stubbed: build_plan, plan_edits and apply_to_dockerfile
    # run for real against a real Dockerfile, so the committed content is the
    # engine's output, not a fixture.
    finding = {"VulnerabilityID": "DS002", "Severity": "HIGH", "Line": 3,
               "Title": "last USER should not be root"}
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [finding], "dockerfile_findings": [finding]})
    monkeypatch.setattr("docksec.autofix.rescan", lambda d, **k: 0)

    recorded = {}
    monkeypatch.setattr(fp, "ensure_branch", lambda sha: recorded.update(ensure=sha))
    monkeypatch.setattr(fp, "commit_dockerfile",
                        lambda c, m, repo_path=None: recorded.update(commit=(c, m, repo_path)) or True)
    monkeypatch.setattr(fp, "_api", repo_api_stub())
    monkeypatch.setattr(fp, "create_or_update_pr",
                        lambda t, b, base: recorded.update(pr=(t, b, base)) or 42)

    assert fp.run_fix_pr() == 0

    assert recorded["ensure"] == "abc123"
    content, message, repo_path = recorded["commit"]
    assert repo_path == os.path.join("sub", "dir", "Dockerfile")
    assert "USER appuser" in content
    assert content != original
    # The workspace is never modified: the fix is computed in memory (dry
    # run) and only the committed content reaches the branch.
    assert dockerfile.read_text() == original
    title, body, base = recorded["pr"]
    assert base == "main"
    assert "DS002" in body
    assert "apply 1 safe Dockerfile fixes" in title

def test_run_fix_pr_raises_on_scan_errors(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    # A scanner that could not run (missing binary, scanner error) reports
    # errors; the run must fail rather than look like a clean Dockerfile.
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": [],
                                      "dockerfile_scan_errors": ["Hadolint failed"]})

    def explode(*a, **k):
        raise AssertionError("write path called after an incomplete scan")
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)
    monkeypatch.setattr(fp, "create_or_update_pr", explode)

    with pytest.raises(RuntimeError, match="incomplete"):
        fp.run_fix_pr()

def test_run_fix_pr_raises_when_scan_reported_no_findings_key(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    # No dockerfile_findings key at all: the scan never processed the file,
    # which must not read as "zero findings".
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_scan_errors": []})

    def explode(*a, **k):
        raise AssertionError("write path called after an incomplete scan")
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)
    monkeypatch.setattr(fp, "create_or_update_pr", explode)

    with pytest.raises(RuntimeError, match="incomplete"):
        fp.run_fix_pr()

def test_run_fix_pr_refuses_edits_outside_allowlist(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)
    monkeypatch.setattr(fp, "_api", repo_api_stub())
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [], "dockerfile_findings": [1] * 7})

    # plan_edits says an edit is applicable, but apply_to_dockerfile returns
    # something outside the allowlist -- the run must refuse to commit it.
    fixed = FixResult()
    fixed.applied = [{"rule": "DS001", "edit_kind": "pin_base_image", "severity": "HIGH",
                      "description": "pin base image"}]
    monkeypatch.setattr("docksec.autofix.plan_edits",
                        lambda p: ([{"rule": "DS001", "edit_kind": "add_user"}], []))
    monkeypatch.setattr("docksec.autofix.apply_to_dockerfile", lambda *a, **k: fixed)

    def explode(*a, **k):
        raise AssertionError("write path called for an out-of-allowlist edit")
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)
    monkeypatch.setattr(fp, "create_or_update_pr", explode)

    with pytest.raises(RuntimeError, match="allowlist"):
        fp.run_fix_pr()

def test_run_fix_pr_refuses_non_default_branch(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/feature-branch")
    fp = FixPR()

    monkeypatch.setattr(fp, "_api", repo_api_stub())

    def explode(*a, **k):
        raise AssertionError("scan or write reached from a non-default branch")
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile", explode)
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)

    with pytest.raises(FixPRContextError, match="default branch"):
        fp.run_fix_pr()

def test_run_fix_pr_refuses_missing_github_ref(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.delenv("GITHUB_REF", raising=False)
    fp = FixPR()

    monkeypatch.setattr(fp, "_api", repo_api_stub())

    def explode(*a, **k):
        raise AssertionError("scan or write reached without GITHUB_REF")
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile", explode)

    with pytest.raises(FixPRContextError, match="GITHUB_REF"):
        fp.run_fix_pr()

def test_commit_dockerfile_quotes_repo_path(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url))
        if req.method == "GET":
            raise HTTPError(req.full_url, 404, "Not Found", {},
                            io.BytesIO(b'{"message":"Not Found"}'))
        return FakeResponse({}, status=201)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.commit_dockerfile(FIXED_DOCKERFILE, "fix: apply safe autofixes",
                         repo_path="sub dir/Docker#1")

    puts = [c for c in calls if c[0] == "PUT"]
    assert len(puts) == 1
    assert puts[0][1] == "https://api.github.com/repos/owner/repo/contents/sub%20dir/Docker%231"

def test_api_handles_empty_body(monkeypatch):
    class EmptyBodyResponse:
        status = 200

        def read(self):
            return b""

    monkeypatch.setattr("docksec.fix_pr.urlopen", lambda req, timeout=None: EmptyBodyResponse())
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    status, body = fp._api("GET", "/repos/owner/repo")

    assert status == 200
    assert body == {}

def test_api_non_json_body_raises_runtime_error(monkeypatch):
    class HtmlResponse:
        status = 200

        def read(self):
            return b"<html>502 Bad Gateway</html>"

    monkeypatch.setattr("docksec.fix_pr.urlopen", lambda req, timeout=None: HtmlResponse())
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    with pytest.raises(RuntimeError, match="non-JSON response"):
        fp._api("GET", "/repos/owner/repo")

def test_run_fix_pr_refuses_when_default_branch_moved(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "oldsha")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    fp = FixPR()

    # The run checked out oldsha but the default branch tip has moved on:
    # fixing from this tree would commit content derived from an older tree.
    monkeypatch.setattr(fp, "_api", repo_api_stub(tip_sha="newsha"))

    def explode(*a, **k):
        raise AssertionError("scan or write reached with a stale GITHUB_SHA")
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile", explode)
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)

    with pytest.raises(FixPRContextError, match="moved"):
        fp.run_fix_pr()

def test_run_fix_pr_skips_findings_below_severity(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("INPUT_SEVERITY", "CRITICAL")
    fp = FixPR()

    monkeypatch.setattr("os.path.isfile", lambda p: True)
    monkeypatch.setattr(fp, "_api", repo_api_stub())

    # A HIGH finding is below the requested CRITICAL severity: it must not
    # reach the autofix engine.
    finding = {"VulnerabilityID": "DS002", "Severity": "HIGH", "Line": 3}
    monkeypatch.setattr("docksec.fix_pr._scan_dockerfile",
                        lambda d, s: {"json_data": [finding], "dockerfile_findings": [finding]})

    def explode(*a, **k):
        raise AssertionError("autofix engine reached for an out-of-scope finding")
    monkeypatch.setattr("docksec.autofix.apply_to_dockerfile", explode)
    monkeypatch.setattr(fp, "ensure_branch", explode)
    monkeypatch.setattr(fp, "commit_dockerfile", explode)
    monkeypatch.setattr(fp, "create_or_update_pr", explode)

    assert fp.run_fix_pr() == 0