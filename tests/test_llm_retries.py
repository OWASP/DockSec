"""DOCKSEC_MAX_RETRIES_LLM counts retries: the real SDK against a local fake server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from docksec.config_manager import reset_config
from docksec.utils import get_llm

pytest.importorskip("langchain_google_genai")

REPLY = {
    "candidates": [
        {"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP"}
    ]
}


@pytest.fixture
def gemini(monkeypatch):
    """Run one Gemini call against scripted statuses; return (requests, succeeded)."""
    statuses, hits = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            status = statuses[min(len(hits), len(statuses) - 1)]
            hits.append(status)
            body = REPLY if status == 200 else {"error": {"code": status, "message": "x"}}
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    monkeypatch.setenv("LLM_PROVIDER", "google")
    monkeypatch.setenv("LLM_MODEL", "gemini-3.8-flash")
    monkeypatch.setenv("GOOGLE_API_KEY", "fake-key")
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_GENAI_USE_VERTEXAI", raising=False)
    # Skip the SDK's backoff waits. Replace only tenacity's reference to the time
    # module, so time.sleep keeps working for everything else in the process.
    monkeypatch.setattr("tenacity.nap.time", SimpleNamespace(sleep=lambda seconds: None))

    def call(retries, script):
        statuses[:] = script
        hits.clear()
        monkeypatch.setenv("DOCKSEC_MAX_RETRIES_LLM", retries)
        reset_config()
        try:
            get_llm().invoke("hi")
        except Exception:
            return len(hits), False
        return len(hits), True

    yield call
    server.shutdown()
    server.server_close()
    reset_config()


@pytest.mark.parametrize("retries,requests", [("0", 1), ("1", 2), ("2", 3), ("5", 6)])
def test_persistent_503_makes_one_attempt_plus_retries(gemini, retries, requests):
    assert gemini(retries, [503]) == (requests, False)


@pytest.mark.parametrize("retries,script", [("1", [503, 200]), ("2", [503, 503, 200])])
def test_transient_503_recovers_within_the_retry_budget(gemini, retries, script):
    assert gemini(retries, script) == (len(script), True)


@pytest.mark.parametrize("status", [400, 401, 403])
def test_permanent_errors_are_not_retried(gemini, status):
    assert gemini("5", [status]) == (1, False)
