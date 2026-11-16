"""Finds private data in text.

Two methods work together:
  * REGEX / checksum rules: emails, phone numbers, card numbers (with the Luhn check),
    IBANs, IP addresses, SSNs, API keys. Exact and predictable.
  * NER (a small language model that spots names) plus a list of names you always
    want caught. Names have no fixed pattern, so this part is never perfect.
"""
import logging
import threading
from dataclasses import dataclass

from app import config

# Presidio's entity name -> the short label used in tokens like <EMAIL_1>
LABELS = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD": "CARD",
    "IBAN_CODE": "IBAN",
    "IP_ADDRESS": "IP",
    "US_SSN": "SSN",
    "PERSON": "PERSON",
    "SECRET": "SECRET",
}
REGEX_LABELS = {"EMAIL", "PHONE", "CARD", "IBAN", "IP", "SSN", "SECRET"}


@dataclass(frozen=True)
class Finding:
    label: str     # EMAIL, PHONE, ...
    start: int
    end: int
    score: float


_engine = None
_lock = threading.Lock()


def _build():
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_analyzer.predefined_recognizers import (
        CreditCardRecognizer,
        IbanRecognizer,
        IpRecognizer,
        SpacyRecognizer,
    )

    logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)

    try:
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": config.DLP_NER_MODEL}],
        }).create_engine()
    except OSError as exc:
        raise RuntimeError(
            f"The name-spotting model '{config.DLP_NER_MODEL}' is not installed. "
            f"Run:  python -m spacy download {config.DLP_NER_MODEL}"
        ) from exc

    def rx(entity, name, regex, score):
        return PatternRecognizer(
            supported_entity=entity, name=name, supported_language="en",
            patterns=[Pattern(name, regex, score)],
        )

    registry = RecognizerRegistry(supported_languages=["en"])
    # Ready-made checkers (they verify checksums, so random digits are not flagged)
    registry.add_recognizer(CreditCardRecognizer())
    registry.add_recognizer(IbanRecognizer())
    registry.add_recognizer(IpRecognizer())
    # Our own patterns. Email and phone are written by hand because the ready-made
    # versions either download data from the internet or miss common formats.
    registry.add_recognizer(rx("EMAIL_ADDRESS", "email",
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b", 1.0))
    registry.add_recognizer(PatternRecognizer(
        supported_entity="PHONE_NUMBER", name="phone", supported_language="en",
        patterns=[
            Pattern("intl", r"(?<![\w+])\+\d[\d\s().\-]{6,16}\d", 0.85),
            Pattern("us", r"(?<![\w.\-])(?:\(\d{3}\)\s?|\d{3}[\s.\-])\d{3}[\s.\-]\d{4}(?!\d)", 0.85),
        ]))
    registry.add_recognizer(rx("US_SSN", "ssn",
        r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", 0.85))
    registry.add_recognizer(PatternRecognizer(
        supported_entity="SECRET", name="secret", supported_language="en",
        patterns=[
            Pattern("openai_style", r"\bsk-[A-Za-z0-9_\-]{20,}", 0.95),
            Pattern("aws_key", r"\bAKIA[0-9A-Z]{16}\b", 0.95),
            Pattern("github_token", r"\bghp_[A-Za-z0-9]{36}\b", 0.95),
            Pattern("assignment",
                    r"(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*[\"']?[A-Za-z0-9_\-/+=.]{8,}", 0.8),
        ]))
    # Names: the language model, restricted to PERSON only (its other labels are noisy)
    registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))
    if config.DLP_KNOWN_NAMES:
        registry.add_recognizer(PatternRecognizer(
            supported_entity="PERSON", name="known_names", supported_language="en",
            deny_list=config.DLP_KNOWN_NAMES, deny_list_score=1.0))

    return AnalyzerEngine(nlp_engine=nlp, registry=registry, supported_languages=["en"])


def _is_guess_in_heading(result, text: str) -> bool:
    """True if a name was only GUESSED by the language model (not on your known-names list)
    and sits on a markdown heading line such as '# Board Meeting Notes'."""
    meta = getattr(result, "recognition_metadata", None) or {}
    if meta.get("recognizer_name") == "known_names":
        return False
    line_start = text.rfind("\n", 0, result.start) + 1
    return text[line_start:].lstrip().startswith("#")


def reset() -> None:
    """Forget the loaded engine (used when settings change)."""
    global _engine
    _engine = None


def detect(text: str) -> list[Finding]:
    """Return non-overlapping findings, in the order they appear in the text."""
    global _engine
    if not text or not text.strip():
        return []
    with _lock:
        if _engine is None:
            _engine = _build()
        results = _engine.analyze(
            text=text, language="en", entities=list(LABELS),
            score_threshold=config.DLP_MIN_SCORE,
        )

    # Overlaps: keep the most confident, then the longest.
    ranked = sorted(results, key=lambda r: (-r.score, -(r.end - r.start), r.start))
    kept: list[Finding] = []
    for r in ranked:
        if any(r.start < k.end and k.start < r.end for k in kept):
            continue
        span = text[r.start:r.end].strip().lower()
        if r.entity_type == "PERSON" and any(a in span or span in a for a in config.DLP_ALLOWLIST):
            continue  # a company, product or place name we were told is NOT a person
        if r.entity_type == "PERSON" and _is_guess_in_heading(r, text):
            continue  # Title Case headings ("Salary Bands") fool the name spotter
        kept.append(Finding(LABELS[r.entity_type], r.start, r.end, round(r.score, 2)))
    return sorted(kept, key=lambda f: f.start)