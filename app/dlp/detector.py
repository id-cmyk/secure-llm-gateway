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

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    IbanRecognizer,
    IpRecognizer,
    SpacyRecognizer,
)

from app import config

# Define labels for placeholders by mapping Presidio's entity names to short labels 
LABELS = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD": "CARD",
    "IBAN_CODE": "IBAN",
    "IP_ADDRESS": "IP",
    "DE_SOCIAL_SECURITY": "SSN",
    "PERSON": "PERSON",
    "SECRET": "SECRET",
}
# labels for regex-based detection. "PERSON" name is handled differently
REGEX_LABELS = {"EMAIL", "PHONE", "CARD", "IBAN", "IP", "SSN", "SECRET"}

@dataclass(frozen=True)
class Finding:
    """ Common structure to store sensitive information findings """
    label: str   # category  
    start: int   # starting character
    end: int     # ending character
    score: float # confidence score of detection

_engine = None
_lock = threading.Lock()

def _build():
    """initializing the NLP engine that Presidio will use to recognize 
    sensitive information, particularly person names.
    """
    # set the logging level
    logging.getLogger("presidio-analyzer").setLevel(logging.ERROR) 
    # initialize the NLP engine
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
        """helper function that creates a regex-based recognizer for Presidio."""
        return PatternRecognizer(
            supported_entity=entity, name=name, supported_language="en",
            patterns=[Pattern(name, regex, score)],
        )
    # Create the registry for English-language recognizers.
    registry = RecognizerRegistry(supported_languages=["en"])

    # Register Presidio's predefined recognizers.
    # Credit cards and IBANs include checksum validation;
    # the IP recognizer checks IP address formats.
    registry.add_recognizer(CreditCardRecognizer())
    registry.add_recognizer(IbanRecognizer())
    registry.add_recognizer(IpRecognizer())

    # Register custom regex-based recognizers for email addresses.
    registry.add_recognizer(rx("EMAIL_ADDRESS", "email",
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b", 1.0))

    # Detect international and German domestic phone-number formats.
    registry.add_recognizer(PatternRecognizer(
        supported_entity="PHONE_NUMBER", name="phone", supported_language="en",
        patterns=[
            # International format, e.g. +1 151 12345678
            Pattern("intl", r"(?<![\w+])\+\d[\d\s().\-]{6,16}\d", 0.85),
            # German domestic format, e.g. 0151 12345678 or 030 12345678
            Pattern("german", r"(?<!\d)0\d{2,5}[\s./-]?\d[\d\s./-]{4,11}\d(?!\d)", 0.85),
            # US domestic format, e.g. (415) 555-2671 or 415-555-2671
            Pattern("us", r"(?<!\d)(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)", 0.85),
        ]))

    # Detect German social security numbers (Sozialversicherungsnummer).
    registry.add_recognizer(
    rx("DE_SOCIAL_SECURITY", "ssn", r"\b\d{2}\s?\d{6}\s?[A-Z]\s?\d{3}\b", 0.85)
    )
    # Register secret-detection patterns for common API key formats
    # and generic credential assignments.
    registry.add_recognizer(PatternRecognizer(
        supported_entity="SECRET", name="secret", supported_language="en",
        patterns=[
            Pattern("openai_style", r"\bsk-[A-Za-z0-9_\-]{20,}", 0.95),
            Pattern("aws_key", r"\bAKIA[0-9A-Z]{16}\b", 0.95),
            Pattern("github_token", r"\bghp_[A-Za-z0-9]{36}\b", 0.95),
            Pattern("assignment",
                    r"(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*[\"']?[A-Za-z0-9_\-/+=.]{8,}", 0.8),
        ]))
    
    # Register spaCy-based name recognition.
    # Restrict detected entities to PERSON to avoid unrelated entity types.
    registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))

    # Optionally register additional known names from application configuration.
    # These supplement spaCy's NLP-based name recognition.
    if config.DLP_KNOWN_NAMES:
        registry.add_recognizer(PatternRecognizer(
            supported_entity="PERSON", name="known_names", supported_language="en",
            deny_list=config.DLP_KNOWN_NAMES, deny_list_score=1.0))

    # Build the analyzer using the configured NLP engine and recognizer registry.
    return AnalyzerEngine(nlp_engine=nlp, registry=registry, supported_languages=["en"])


def _is_guess_in_heading(result, text: str) -> bool:
    """Check whether an NLP-detected person name appears in a Markdown heading."""
    # Retrieve the name of the recognizer that produced this finding.
    meta = getattr(result, "recognition_metadata", None) or {}
    if meta.get("recognizer_name") == "known_names":
        return False
    line_start = text.rfind("\n", 0, result.start) + 1
    return text[line_start:].lstrip().startswith("#")

def reset() -> None:
    """Clear the cached detection engine so it can be rebuilt with updated settings."""
    global _engine
    _engine = None

def detect(text: str) -> list[Finding]:
    """Detect sensitive information and return filtered, non-overlapping findings."""
    global _engine
    if not text or not text.strip():
        return []
    with _lock:
        if _engine is None:
            _engine = _build()
        # Run Presidio analysis using the configured entity types and minimum score.
        results = _engine.analyze(
            text=text, language="en", entities=list(LABELS),
            score_threshold=config.DLP_MIN_SCORE,
        )

    # Prioritize detection results based on highest confidence, longest result
    ranked = sorted(results, key=lambda r: (-r.score, -(r.end - r.start), r.start))
    kept: list[Finding] = []
    for r in ranked:
        # Skip the current finding if it overlaps with an already accepted finding.
        if any(r.start < k.end and k.start < r.end for k in kept):
            continue
        # Extract the detected text and normalize it for case-insensitive comparison.
        span = text[r.start:r.end].strip().lower()
        if r.entity_type == "PERSON" and any(a in span or span in a for a in config.DLP_ALLOWLIST):
            continue  # a company, product or place name is NOT a person
        if r.entity_type == "PERSON" and _is_guess_in_heading(r, text):
            continue  # Title Case headings ("Salary Bands") mislead the detection
        kept.append(Finding(LABELS[r.entity_type], r.start, r.end, round(r.score, 2)))
    return sorted(kept, key=lambda f: f.start)