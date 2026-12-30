"""Regression test for Ollama timeout forwarding (#594)."""

from unittest.mock import MagicMock, patch


def test_get_llm_passes_timeout_via_client_kwargs(monkeypatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("DOCKSEC_TIMEOUT_LLM", "17")
    monkeypatch.setattr("docksec.config_manager._config", None)
    fake_ollama = MagicMock()
    with patch("docksec.utils.ChatOllama", fake_ollama, create=True), patch(
        "docksec.utils.OLLAMA_AVAILABLE", True
    ):
        from docksec.utils import get_llm

        get_llm()

    _, kwargs = fake_ollama.call_args
    assert kwargs["client_kwargs"] == {"timeout": 17}
    assert "timeout" not in kwargs
