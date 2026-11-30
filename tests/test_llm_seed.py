"""LLM_SEED: the draw client's sampling seed is env-configurable offline.

eval.run_evals.build_client wraps agent.client.build_client and re-stamps the
seed read from the module-level LLM_SEED constant (``LLM_SEED`` env var,
default 7) onto the inner OpenAIClient, so three judged draws can run at
distinct seeds without a code edit per draw. The judge client keeps its own
fixed seed 7 and is not covered here.

LLM_SEED is resolved at import time, so each test reloads the module with the
env var set/unset and an autouse fixture reloads it back afterwards.

Offline and hermetic: the OpenAIClient is only constructed (no request is
sent); the base URL points at a dead localhost port that is never dialed.
"""
from __future__ import annotations

import importlib

import pytest

import eval.run_evals as run_evals
from config import settings


@pytest.fixture(autouse=True)
def _restore_module():
    """Leave eval.run_evals exactly as it was imported for other tests."""
    yield
    importlib.reload(run_evals)


def _live_draw_settings(monkeypatch) -> None:
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "openai_api_key", "test-key")
    monkeypatch.setattr(settings, "openai_base_url", "http://127.0.0.1:9/v1")
    monkeypatch.setattr(settings, "openai_model", "test-model")


def test_llm_seed_env_honored(monkeypatch):
    _live_draw_settings(monkeypatch)
    monkeypatch.setenv("LLM_SEED", "17")
    module = importlib.reload(run_evals)
    assert module.LLM_SEED == 17
    client = module.build_client(mode="live")
    assert client.seed == 17


def test_llm_seed_unset_defaults_to_7(monkeypatch):
    _live_draw_settings(monkeypatch)
    monkeypatch.delenv("LLM_SEED", raising=False)
    module = importlib.reload(run_evals)
    assert module.LLM_SEED == 7
    client = module.build_client(mode="live")
    assert client.seed == 7


def test_judge_client_keeps_fixed_seed_7(monkeypatch):
    _live_draw_settings(monkeypatch)
    monkeypatch.setattr(settings, "judge_model", "judge-model-1")
    monkeypatch.setattr(settings, "judge_base_url", "http://127.0.0.1:9/v1")
    monkeypatch.setattr(settings, "judge_api_key", "judge-key")
    monkeypatch.setenv("LLM_SEED", "17")
    module = importlib.reload(run_evals)
    judge = module.build_judge_client(mode="live")
    assert judge is not None
    assert judge.seed == 7  # the judge seed is deliberately not env-driven
