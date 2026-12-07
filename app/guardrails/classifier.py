"""An optional machine-learning model to identify potentially malicious text
that pattern rules may miss such as prompt injection and jailbreak attempts.

Off by default (GUARD_MODEL empty). If you turn it on and it cannot load, requests are
refused rather than let through: a security check that silently switches itself off
is worse than none.
"""
from transformers import pipeline
import threading
from app import config

INJECTION_LABELS = {"injection", "label_1", "malicious", "jailbreak", "unsafe", "prompt_injection"}

class GuardUnavailable(Exception):
    """The security classifier is configured but cannot run."""

class NoClassifier:
    """ disable the classifier """
    name = "none"

    def score(self, text: str) -> float:
        return 0.0

def _windows(text: str, size: int = 1500, overlap: int = 200, limit: int = 4) -> list[str]:
    """ character level text chunking for easy loading """
    if len(text) <= size:
        return [text]
    out, start = [], 0
    while start < len(text) and len(out) < limit:
        out.append(text[start:start + size])
        start += size - overlap
    return out

class HfClassifier:
    """Runs a Hugging Face text-classification model """
    def __init__(self, model_name: str):
        self.name = model_name
        self._pipe = None
        self._lock = threading.Lock()

    def _load(self):
        try:
            self._pipe = pipeline("text-classification", model=self.name,
                                  top_k=None, truncation=True, max_length=512)
        # model loading error
        except Exception as exc:
            raise GuardUnavailable(
                f"Could not load the security model '{self.name}'. "
                "Run: pip install -r requirements-guard.txt  (or empty GUARD_MODEL in .env)"
            ) from exc

    def score(self, text: str) -> float:
        with self._lock:
            if self._pipe is None:
                self._load()
            try:
                outputs = self._pipe(_windows(text))
            # model inference error
            except Exception as exc:
                raise GuardUnavailable("The security model failed while checking text.") from exc
        best = 0.0
        for out in outputs:
            for item in (out if isinstance(out, list) else [out]):
                if str(item["label"]).lower() in INJECTION_LABELS:
                    best = max(best, float(item["score"]))
        return best

_classifier = None

def get_classifier():
    global _classifier
    if _classifier is None:
        _classifier = HfClassifier(config.GUARD_MODEL) if config.GUARD_MODEL else NoClassifier()
    return _classifier

def set_classifier(classifier) -> None:
    """Manually replace the existing classifier (for tests). None = rebuild from settings."""
    global _classifier
    _classifier = classifier