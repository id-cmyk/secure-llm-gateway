"""Shared test setup: a fake embedder so tests run without Ollama.
"""

#Single test file:
#python -m pytest tests\test_calibrate.py -vv -s
 
#Single function run:
#python -m pytest -k "test_agent_passes_real_name_to_tool_and_hides_the_result_from_the_model" -vv -s


import hashlib
import math
import re

import pytest

from app import config
from app.guardrails import classifier
from app.rag import embeddings, ingest

# Fixed settings for DLP tests to not depend on the personal .env
config.DLP_KNOWN_NAMES = ["Priya Nair", "Marcus Webb", "Elena Garcia"]
config.DLP_ALLOWLIST = ["riverton", "brightwave", "brightwave labs", "brightdesk"]

def fake_embed(texts, kind = "document"):
    """A crude word-counting 'embedding': the same text always gives the same numbers"""
    vectors = []
    for t in texts:
        v = [0.0] * 256
        for word in re.findall(r"[a-z0-9]+", t.lower()):
            v[int(hashlib.md5(word.encode()).hexdigest(), 16) % 256] += 1
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        vectors.append([x / norm for x in v])
    return vectors

@pytest.fixture(scope="session", autouse=True)
def index(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    chroma_dir = tmp_path_factory.mktemp("chroma")
    mp.setattr(embeddings, "embed", fake_embed)
    mp.setattr(config, "CHROMA_PATH", str(chroma_dir))
    mp.setattr(config, "MAX_DISTANCE", 2.0)
    ingest.ingest()
    yield
    mp.undo()


@pytest.fixture(autouse=True)
def per_test_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOG_FILE", str(tmp_path / "log.jsonl"))

"""
@pytest.fixture(autouse=True)
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(embeddings, "embed", fake_embed)
    monkeypatch.setattr(config, "CHROMA_PATH", str(tmp_path / "chroma"))
    monkeypatch.setattr(config, "MAX_DISTANCE", 2.0)
    monkeypatch.setattr(config, "LOG_FILE", str(tmp_path / "log.jsonl"))
    ingest.ingest()
"""
@pytest.fixture(autouse=True)
def reset_guard(monkeypatch):
    # Tests must not depend on the .env: force "rules only" and shadow mode.
    classifier.set_classifier(classifier.NoClassifier())
    monkeypatch.setattr(config, "GUARD_ML_USER_MODE", "shadow")
    monkeypatch.setattr(config, "GUARD_ML_SOURCE_MODE", "shadow")
    monkeypatch.setattr(config, "GUARD_ML_USER_THRESHOLD", 0.97)
    monkeypatch.setattr(config, "GUARD_ML_SOURCE_THRESHOLD", 0.97)
    yield
    classifier.set_classifier(classifier.NoClassifier())