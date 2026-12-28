"""Tests for the open_fix_pr context guards and the fixes-branch flow. No test makes a real
   API call -- urlopen is always mocked.
"""

import io
import json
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

def test_ensure_branch_noop_when_exists(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.method, req.full_url, json.loads(req.data) if req.data else None))
        if "/git/ref/heads/" in req.full_url:
            return FakeResponse({"object": {"sha": "existing"}}, status=200)

    monkeypatch.setattr("docksec.fix_pr.urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.ensure_branch("abc123sha")

    posts = [c for c in calls if c[0] == "POST"]
    assert posts == []
    assert len(calls) == 1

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
    assert "head=acme:docksec/fixes" in gets[0][1]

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
    assert set(payload.keys()) == {"body"}
    assert payload["body"] == body
    assert result == 7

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