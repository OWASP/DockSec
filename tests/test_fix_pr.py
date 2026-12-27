"""Tests for the open_fix_pr context guards."""

import pytest

from docksec.fix_pr import FixPR, FixPRContextError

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


def test_accepts_push_context(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    fp = FixPR()
    fp.check_context()
    assert fp.event_name == "push"