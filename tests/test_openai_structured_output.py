"""Tests for how OpenAI models are asked for a structured answer."""

from unittest.mock import MagicMock

import pytest
from langchain_core.messages import AIMessage
from langchain_openai import ChatOpenAI

from docksec import config_manager
from docksec.cli import _run_ai_correlation
from docksec.config_manager import DocksecConfig
from docksec.utils import CorrelatedAnalysis


def _options_sent_for(model, tmp_path, monkeypatch):
    """Run the AI step without the network and return the options it sends."""
    for key in ("LLM_PROVIDER", "LLM_MODEL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    config = DocksecConfig(llm_model=model, results_dir=str(tmp_path))
    monkeypatch.setattr(config_manager, "_config", config)

    sent = {}

    def fake_invoke(self, messages, config=None, **kwargs):
        sent.update(kwargs)
        answer = CorrelatedAnalysis(summary="s")
        if "tools" in kwargs:
            call = {"name": "CorrelatedAnalysis", "args": answer.model_dump(), "id": "1"}
            return AIMessage(content="", tool_calls=[call])
        return AIMessage(
            content=answer.model_dump_json(), additional_kwargs={"parsed": answer}
        )

    monkeypatch.setattr(ChatOpenAI, "invoke", fake_invoke)
    _, ok = _run_ai_correlation(MagicMock(), "FROM x", "Dockerfile", {})
    assert ok
    return sent


@pytest.mark.parametrize("model", ["", "gpt-4o"])
def test_the_answer_format_is_sent_with_the_request(model, tmp_path, monkeypatch):
    sent = _options_sent_for(model, tmp_path, monkeypatch)
    assert sent["response_format"] is CorrelatedAnalysis


@pytest.mark.filterwarnings("ignore:Cannot use method='json_schema'")
def test_older_models_use_tool_calling(tmp_path, monkeypatch):
    sent = _options_sent_for("gpt-4-turbo", tmp_path, monkeypatch)
    assert sent["tools"][0]["function"]["name"] == "CorrelatedAnalysis"
    assert "response_format" not in sent
