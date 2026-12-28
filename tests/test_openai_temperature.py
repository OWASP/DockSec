"""Tests for which OpenAI models are sent a temperature."""

import pytest

from docksec import config_manager
from docksec.config_manager import DEFAULT_MODELS, DocksecConfig
from docksec.utils import get_llm


def _request_for(model, tmp_path, monkeypatch):
    for key in ("LLM_PROVIDER", "LLM_MODEL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    config = DocksecConfig(llm_model=model, results_dir=str(tmp_path))
    monkeypatch.setattr(config_manager, "_config", config)
    return get_llm()._get_request_payload([("user", "hi")])


@pytest.mark.parametrize("model", ["gpt-4o", "gpt-4-turbo", "gpt-3.5-turbo"])
def test_older_models_are_sent_the_temperature(model, tmp_path, monkeypatch):
    assert _request_for(model, tmp_path, monkeypatch)["temperature"] == 0.0


def test_default_model_is_not_sent_a_temperature(tmp_path, monkeypatch):
    request = _request_for(DEFAULT_MODELS["openai"], tmp_path, monkeypatch)
    assert "temperature" not in request
