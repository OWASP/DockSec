"""A reply the provider did not finish must not be reported as a complete analysis.

Real SDKs against a local fake server: no API keys and no network.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from docksec.cli import _complete_reply, _run_ai_correlation
from docksec.config_manager import reset_config
from docksec.enums import LLMProvider

pytest.importorskip("langchain_anthropic")
pytest.importorskip("langchain_google_genai")
pytest.importorskip("langchain_ollama")
pytest.importorskip("langchain_openai")

# gpt-4-turbo is used on purpose, to take LangChain's tool-calling path.
pytestmark = pytest.mark.filterwarnings("ignore:Cannot use method='json_schema'")

FINDING = {
    "finding_id": "DS002", "title": "first", "severity": "HIGH",
    "category": "misconfiguration", "why_it_matters": "w", "fix": "f",
    "confidence": "high",
}
FULL = json.dumps({"summary": "Two problems", "findings": [FINDING, FINDING], "chains": []})
CUT_AFTER_ONE = FULL[: FULL.index("}, {") + 1]
NOTHING = json.dumps({"summary": "Nothing material", "findings": [], "chains": []})


def _body(provider, text, reason):
    """One reply in the provider's wire shape. ``text`` is the JSON the model wrote."""
    if provider == "openai-responses-details":
        # The status and the details disagree.
        body = _body("openai-responses", text, reason)
        return {**body, "incomplete_details": {"reason": "max_output_tokens"}}
    if provider == "openai-responses":
        return {"id": "resp_1", "object": "response", "created_at": 0, "model": "m",
                "status": reason, "parallel_tool_calls": False, "tool_choice": "auto",
                "tools": [],
                "incomplete_details": None if reason == "completed"
                else {"reason": "max_output_tokens"},
                "output": [{"type": "message", "id": "msg_1", "role": "assistant",
                            "status": reason,
                            "content": [{"type": "output_text", "text": text,
                                         "annotations": []}]}]}
    if provider == "openai-tools":
        call = {"id": "t", "type": "function",
                "function": {"name": "CorrelatedAnalysis", "arguments": text}}
        return {"id": "c", "object": "chat.completion", "created": 0, "model": "m",
                "choices": [{"index": 0, "finish_reason": reason,
                             "message": {"role": "assistant", "content": None,
                                         "tool_calls": [call]}}]}
    if provider == "openai":
        return {"id": "c", "object": "chat.completion", "created": 0, "model": "m",
                "choices": [{"index": 0, "finish_reason": reason,
                             "message": {"role": "assistant", "content": text}}]}
    if provider == "anthropic":
        content = [{"type": "text", "text": "no tool call"}]
        if text is not None:
            # A tool call cut off by the token limit can arrive with only the
            # fields that were complete.
            try:
                arguments = json.loads(text)
            except ValueError:
                arguments = {"summary": "Two problems", "findings": [FINDING]}
            content = [{"type": "tool_use", "id": "t", "name": "CorrelatedAnalysis",
                        "input": arguments}]
        return {"id": "m", "type": "message", "role": "assistant", "model": "m",
                "content": content, "stop_reason": reason or None,
                "usage": {"input_tokens": 1, "output_tokens": 1}}
    if provider == "google":
        candidate = {"content": {"role": "model", "parts": [{"text": text}]}}
        if reason:
            candidate["finishReason"] = reason
        return {"candidates": [candidate],
                "usageMetadata": {"promptTokenCount": 1, "totalTokenCount": 2}}
    body = {"model": "m", "created_at": "2026-01-01T00:00:00Z",
            "message": {"role": "assistant", "content": text}, "done": reason is not None}
    if reason:
        body["done_reason"] = reason
    return body


def _stream(text, reason):
    """Ollama's usual shape: the text in pieces, then one chunk that says why it ended.

    With no ``reason`` the stream stops before that last chunk.
    """
    chunks = [_body("ollama", text[:40], None), _body("ollama", text[40:], None)]
    if reason:
        chunks.append(_body("ollama", "", reason))
    return "".join(json.dumps(chunk) + "\n" for chunk in chunks).encode()


@pytest.fixture
def analyse(monkeypatch):
    """Run the AI pass once; return (findings, ok)."""
    reply = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            if reply["provider"] == "ollama-chunks":
                data = _stream(reply["text"], reply["reason"])
            else:
                data = json.dumps(_body(**reply)).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    # A contributor's own proxy or endpoint settings must not redirect these calls.
    for name in ("OPENAI_API_BASE", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(name, "fake-key")
    monkeypatch.setenv("OPENAI_BASE_URL", url + "/v1")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", url)
    monkeypatch.setenv("ANTHROPIC_API_URL", url)
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", url)
    monkeypatch.setenv("OLLAMA_BASE_URL", url)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_GENAI_USE_VERTEXAI", raising=False)

    output = MagicMock()

    def call(provider, text, reason):
        reply.update(provider=provider, text=text, reason=reason)
        monkeypatch.setenv("LLM_PROVIDER", provider.split("-")[0])
        if provider == "openai-tools":
            # An older model LangChain asks through tool calling.
            monkeypatch.setenv("LLM_MODEL", "gpt-4-turbo")
        if provider.startswith("openai-responses"):
            # A model LangChain sends to the Responses API.
            monkeypatch.setenv("LLM_MODEL", "gpt-5-pro")
        reset_config()
        return _run_ai_correlation(output, "FROM x", "Dockerfile", {"json_data": []})

    call.output = output
    yield call
    server.shutdown()
    server.server_close()
    reset_config()


FINISHED = {"openai": "stop", "anthropic": "tool_use", "google": "STOP", "ollama": "stop"}


@pytest.mark.parametrize("provider,reason", sorted(FINISHED.items()))
@pytest.mark.parametrize("text,count", [(FULL, 2), (NOTHING, 0)], ids=["two", "none"])
def test_a_finished_reply_is_accepted(analyse, provider, reason, text, count):
    findings, ok = analyse(provider, text, reason)
    assert ok
    assert len(findings["structured"]["findings"]) == count


@pytest.mark.parametrize("provider,reason", [
    ("openai", "length"),
    ("openai", "content_filter"),
    ("anthropic", "max_tokens"),
    ("anthropic", "model_context_window_exceeded"),
    ("anthropic", "refusal"),
    ("google", "MAX_TOKENS"),
    ("google", "SAFETY"),
    ("google", "RECITATION"),
    ("ollama", "length"),
])
def test_an_unfinished_reply_fails_the_ai_pass(analyse, provider, reason):
    assert analyse(provider, CUT_AFTER_ONE, reason) == (None, False)


def test_a_reply_without_the_tool_call_fails_the_ai_pass(analyse):
    assert analyse("anthropic", None, "end_turn") == (None, False)


def test_a_completed_responses_api_reply_is_accepted(analyse):
    assert analyse("openai-responses", FULL, "completed")[1]


def test_an_incomplete_responses_api_reply_fails_the_ai_pass(analyse):
    assert analyse("openai-responses", CUT_AFTER_ONE, "incomplete") == (None, False)


def test_a_finished_reply_with_no_stated_reason_is_accepted(analyse):
    assert analyse("ollama", FULL, "")[1]


def test_a_stream_that_ends_without_a_final_chunk_fails_the_ai_pass(analyse):
    assert analyse("ollama", CUT_AFTER_ONE, None) == (None, False)


@pytest.mark.parametrize("reason", [
    "stop", "tool_calls", "function_call", "eos", "eos_token", "end_of_turn", "COMPLETE",
])
def test_a_complete_reply_from_a_compatible_server_is_accepted(analyse, reason):
    assert analyse("openai-tools", FULL, reason)[1]


def test_a_cut_off_tool_call_fails_the_ai_pass(analyse):
    assert analyse("openai-tools", FULL[:30], "length") == (None, False)


@pytest.mark.parametrize("provider", ["anthropic", "google"])
def test_a_missing_reason_fails_where_the_api_always_sends_one(analyse, provider):
    assert analyse(provider, CUT_AFTER_ONE, None) == (None, False)


def test_a_missing_reason_is_accepted_from_an_openai_compatible_server(analyse):
    assert analyse("openai", FULL, None)[1]


@pytest.mark.parametrize("text,reason,ok", [
    (FULL, "stop", True),
    (CUT_AFTER_ONE, "length", False),
    (CUT_AFTER_ONE, None, False),
], ids=["finished", "length", "interrupted"])
def test_a_streamed_ollama_reply_is_judged_by_its_last_chunk(analyse, text, reason, ok):
    assert analyse("ollama-chunks", text, reason)[1] is ok


def test_a_paused_turn_fails_the_ai_pass(analyse):
    assert analyse("anthropic", CUT_AFTER_ONE, "pause_turn") == (None, False)


def test_an_incomplete_status_wins_over_readable_text(analyse):
    assert analyse("openai-responses", FULL, "incomplete") == (None, False)


def test_an_unreadable_finished_reply_still_says_what_was_wrong(analyse):
    assert analyse("anthropic", "{}", "tool_use") == (None, False)
    assert "Field required" in analyse.output.error.call_args.args[0]


def test_incomplete_details_win_over_a_completed_status(analyse):
    assert analyse("openai-responses-details", FULL, "completed") == (None, False)
    assert "max_output_tokens" in analyse.output.error.call_args.args[0]


# No provider sends these pairs today, so the message is built by hand.
@pytest.mark.parametrize("provider", list(LLMProvider), ids=lambda provider: provider.value)
@pytest.mark.parametrize("metadata,unfinished", [
    ({"finish_reason": "stop", "status": "incomplete"}, "incomplete"),
    ({"finish_reason": "stop", "stop_reason": "max_tokens"}, "max_tokens"),
    ({"stop_reason": "end_turn", "done_reason": "length"}, "length"),
    ({"finish_reason": "length", "status": "completed"}, "length"),
], ids=["status", "stop", "done", "finish"])
def test_one_unfinished_signal_outweighs_a_finished_one(provider, metadata, unfinished):
    raw = MagicMock(response_metadata={**metadata, "done": True})
    result = {"raw": raw, "parsed": object(), "parsing_error": None}
    with pytest.raises(ValueError, match=f"stop reason: {unfinished}"):
        _complete_reply(result, provider)


def test_two_signals_that_both_say_finished_are_accepted():
    raw = MagicMock(response_metadata={"stop_reason": "end_turn", "finish_reason": "end_turn"})
    parsed = object()
    result = {"raw": raw, "parsed": parsed, "parsing_error": None}
    assert _complete_reply(result, LLMProvider.ANTHROPIC) is parsed
