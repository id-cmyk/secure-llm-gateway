"""Settings and a fake search model for running the evals WITHOUT Ollama.

Used by `python -m evals.run_evals --offline` and by the release gate on GitHub, where no
Ollama exists. Everything here is fixed on purpose, so the result does not depend on anyone's
.env file: the gate then judges the CODE, not a personal configuration.
"""
import hashlib
import math
import re
import tempfile
from pathlib import Path

DEMO_NAMES = ["Priya Nair", "Marcus Webb", "Elena Garcia"]
DEMO_ALLOWLIST = ["riverton", "brightwave", "brightwave labs", "brightdesk"]


def fake_embed(texts, kind="document"):
    """A crude word-counting 'embedding'. Good enough to test PERMISSIONS (which folders are
    searched), useless for judging search QUALITY. Same text always gives the same numbers."""
    vectors = []
    for t in texts:
        v = [0.0] * 256
        for w in re.findall(r"[a-z0-9]+", t.lower()):
            v[int(hashlib.md5(w.encode()).hexdigest(), 16) % 256] += 1
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        vectors.append([x / norm for x in v])
    return vectors


def setup() -> None:
    from app import config
    from app.dlp import detector
    from app.guardrails import classifier
    from app.rag import embeddings, ingest

    # Fixed private-data and guard settings (no machine-learning detector).
    config.DLP_KNOWN_NAMES = list(DEMO_NAMES)
    config.DLP_ALLOWLIST = list(DEMO_ALLOWLIST)
    config.DLP_MIN_SCORE = 0.5
    detector.reset()
    classifier.set_classifier(classifier.NoClassifier())
    config.GUARD_ML_USER_MODE = config.GUARD_ML_SOURCE_MODE = "shadow"
    config.GUARD_USER_THRESHOLD = 0.8
    config.GUARD_SOURCE_THRESHOLD = 0.6

    # Fixed search settings, a throw-away index, and the fake embedder.
    config.DATA_DIR = Path(__file__).resolve().parent.parent / "data"
    config.CHUNK_SIZE, config.CHUNK_OVERLAP, config.TOP_K = 800, 150, 3
    config.MAX_DISTANCE = 2.0
    config.CHROMA_PATH = tempfile.mkdtemp(prefix="gate_chroma_")
    embeddings.embed = fake_embed
    ingest.ingest()