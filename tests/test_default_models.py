"""Tests for how DockSec picks a model when the user has or has not chosen one."""

import pytest

from docksec.config_manager import DEFAULT_MODELS, DocksecConfig
from docksec.enums import LLMProvider


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in ("LLM_PROVIDER", "LLM_MODEL"):
        monkeypatch.delenv(key, raising=False)


def test_every_provider_has_a_default():
    assert set(DEFAULT_MODELS) == set(LLMProvider.values())


@pytest.mark.parametrize("provider", LLMProvider.values())
def test_no_choice_uses_provider_default(provider, tmp_path):
    config = DocksecConfig(llm_provider=provider, results_dir=str(tmp_path))
    assert config.llm_model == DEFAULT_MODELS[provider]


@pytest.mark.parametrize("provider", LLMProvider.values())
def test_no_choice_uses_provider_default_from_env(provider, tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv("DOCKSEC_RESULTS_DIR", str(tmp_path))
    assert DocksecConfig.from_env().llm_model == DEFAULT_MODELS[provider]


@pytest.mark.parametrize("provider", LLMProvider.values())
def test_model_set_in_config_is_kept(provider, tmp_path):
    config = DocksecConfig(
        llm_provider=provider, llm_model="gpt-4o", results_dir=str(tmp_path)
    )
    assert config.llm_model == "gpt-4o"


@pytest.mark.parametrize("provider", LLMProvider.values())
def test_model_set_in_environment_is_kept(provider, tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_MODEL", "gpt-4o")
    config = DocksecConfig(llm_provider=provider, results_dir=str(tmp_path))
    assert config.llm_model == "gpt-4o"
