"""Checks text before it reaches the model: user inputs, document content, tool outputs. 
Documents and tool results are held to a stricter
standard, because they hcannot give instructions to the AI.

Two layers:
  rules       - always on, predictable, computationally less expensive.
  classifier  - optional machine-learning detector. In "shadow" mode it only records what it
                would have blocked. In "enforce" mode it blocks.
"""
from dataclasses import dataclass, field

from app import config
from app.guardrails import rules
from app.guardrails.classifier import GuardUnavailable, get_classifier

@dataclass
class Verdict:
    allowed: bool
    score: float                           # strength of the pattern rules, 0 to 1
    reasons: list[str] = field(default_factory=list)
    layer: str = "none"                    # rules, classifier, or none
    ml_score: float = 0.0                  # the classifier's score (0 if it is off)
    shadow_flagged: bool = False           # classifier would have blocked, but is only watching
    ml_error: bool = False                 # classifier failed while only watching

def threshold(source: str) -> float:
    """ thresholds for the rules. Scores lesser than the threadhold will be allowed """
    return config.GUARD_USER_THRESHOLD if source == "user" else config.GUARD_SOURCE_THRESHOLD

def _ml_mode(source: str) -> str:
    """ Working mode of the ML model (shadow or enforce) """
    return config.GUARD_ML_USER_MODE if source == "user" else config.GUARD_ML_SOURCE_MODE

def _ml_threshold(source: str) -> float:
    """ thresholds for the ML model """
    return config.GUARD_ML_USER_THRESHOLD if source == "user" else config.GUARD_ML_SOURCE_THRESHOLD

def check_input(text: str, source: str = "user") -> Verdict:
    """source is 'user', 'document' or 'tool'.
    May raise GuardUnavailable, but only in enforce mode (a broken blocker must not be ignored)."""
    rule_score, reasons = rules.scan(text, source)
    if rule_score >= threshold(source):
        return Verdict(False, rule_score, reasons, "rules")       # no need to run the slow check

    enforce = _ml_mode(source) == "enforce"
    ml_score, ml_error = 0.0, False
    if (text or "").strip():
        try:
            ml_score = get_classifier().score(text)
        except GuardUnavailable:
            if enforce:
                raise
            ml_error = True

    flagged = ml_score >= _ml_threshold(source)
    if flagged and enforce:
        return Verdict(False, rule_score, reasons + [f"classifier:{ml_score:.2f}"],
                       "classifier", round(ml_score, 3))
    return Verdict(True, rule_score, reasons, "none", round(ml_score, 3),
                   shadow_flagged=flagged, ml_error=ml_error)