"""Keeps tests away from real data and real providers.

The environment is set before anything imports the app, because settings are
read at import time and load_dotenv() never overrides a variable already set."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="webscan-tests-"))
os.environ.update({
    "WEBSCAN_DB": str(_TMP / "history.db"), "WEBSCAN_CACHE_DIR": str(_TMP / "cache"),
    "LLM_BACKEND": "gemini", "LLM_MODEL": "gemini-3.5-flash-lite", "WEBSCAN_HOST": "127.0.0.1",
    "GEMINI_API_KEY": "test-key", "GROQ_API_KEY": "", "DEEPSEEK_API_KEY": "",
    "GEMINI_PLAN": "", "GROQ_PLAN": "", "DEEPSEEK_PLAN": "",
    "OLLAMA_URL": "http://127.0.0.1:1",
})
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def no_provider_calls(monkeypatch):
    from core import llm_analyzer

    def offline(backend):
        raise ConnectionError("tests do not contact providers")

    def forbidden(*args, **kwargs):
        raise AssertionError("a test tried to call a real model")

    monkeypatch.setattr(llm_analyzer, "_list_models", offline)
    monkeypatch.setattr(llm_analyzer, "_invoke", forbidden)
    llm_analyzer._key_checks.clear()


@pytest.fixture
def client():
    from app import app
    return app.test_client()


@pytest.fixture
def project(tmp_path):
    """Write {relative path: text} into a temporary folder."""
    def make(files: dict[str, str]) -> Path:
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return tmp_path
    return make
