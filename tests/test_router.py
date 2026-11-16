"""Shared test setup: a fake embedder so tests run without Ollama."""
import hashlib
import math
import re

import pytest

from app import config
from app.guardrails import classifier
from app.rag import embeddings, ingest


# Fixed settings so DLP tests do not depend on your personal .env
config.DLP_KNOWN_NAMES = ["Priya Nair", "Marcus Webb", "Elena Garcia"]
config.DLP_ALLOWLIST = ["riverton", "brightwave", "brightwave labs", "brightdesk"]


def fake_embed(texts, kind="document"):
    vectors = []
    for t in texts:
        v = [0.0] * 256
        for w in re.findall(r"[a-z0-9]+", t.lower()):
            v[int(hashlib.md5(w.encode()).hexdigest(), 16) % 256] += 1
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        vectors.append([x / norm for x in v])
    return vectors


@pytest.fixture(autouse=True)
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(embeddings, "embed", fake_embed)
    monkeypatch.setattr(config, "CHROMA_PATH", str(tmp_path / "chroma"))
    monkeypatch.setattr(config, "MAX_DISTANCE", 2.0)
    monkeypatch.setattr(config, "LOG_FILE", str(tmp_path / "log.jsonl"))
    monkeypatch.setattr(config, "CACHE_ENABLED", True)
    monkeypatch.setattr(config, "CACHE_MAX_DISTANCE", 0.03)
    monkeypatch.setattr(config, "CACHE_TTL_SECONDS", 3600)
    monkeypatch.setitem(config.MODELS["large"], "model", config.MODELS["small"]["model"])
    monkeypatch.setitem(config.MODELS["large"], "base_url", config.MODELS["small"]["base_url"])
    monkeypatch.setitem(config.MODELS["large"], "api_key", config.MODELS["small"]["api_key"])
    ingest.ingest()


@pytest.fixture(autouse=True)
def reset_guard(monkeypatch):
    # Tests must not depend on your .env: force "rules only" and shadow mode.
    classifier.set_classifier(classifier.NoClassifier())
    monkeypatch.setattr(config, "GUARD_ML_USER_MODE", "shadow")
    monkeypatch.setattr(config, "GUARD_ML_SOURCE_MODE", "shadow")
    monkeypatch.setattr(config, "GUARD_ML_USER_THRESHOLD", 0.97)
    monkeypatch.setattr(config, "GUARD_ML_SOURCE_THRESHOLD", 0.97)
    yield
    classifier.set_classifier(classifier.NoClassifier())