"""Decides which model answers: the small cheap one, or the large strong one.

Simple rules, written down so you can read and tune them:
  * Easy, short, factual questions -> small.
  * Long, multi-part, or reasoning-heavy questions -> large.
  * Suspicious input -> large (a stronger model resists tricks better).
  * Tool use -> large (small models often call tools wrongly).
If no large model is configured, everything stays on small, but we still record
what we WOULD have chosen, so you can see how often the large model is needed.
"""
import re
from dataclasses import dataclass, field

from app import config

_REASONING = re.compile(
    r"\b(compare|contrast|analy[sz]e|evaluate|trade-?offs?|pros and cons|step by step|"
    r"explain why|justify|recommend|what should (i|we) do|summari[sz]e (all|everything|the whole))\b",
    re.IGNORECASE,
)
_NUMBERED = re.compile(r"(^|\n)\s*\d+[.)]\s")

@dataclass
class Route:
    tier: str                      # the model to use : small or large: 
    wanted: str                    # the model the rules would pick if a large one existed
    reasons: list[str] = field(default_factory=list)

def choose_tier(question: str, *, risky: bool = False, tools: bool = False) -> Route:
    reasons: list[str] = []
    if len(question.split()) > config.LONG_QUESTION_WORDS:
        reasons.append("long_question")
    if question.count("?") >= 3 or _NUMBERED.search(question):
        reasons.append("multi_part")
    if _REASONING.search(question):
        reasons.append("needs_reasoning")
    if "```" in question:
        reasons.append("contains_code")
    if risky:
        reasons.append("suspicious_input")
    if tools and config.ROUTE_TOOLS_TO_LARGE:
        reasons.append("tool_use")
    wanted = "large" if reasons else "small"
    tier = "large" if wanted == "large" and config.large_available() else "small"
    return Route(tier, wanted, reasons)

def escalation_reason(answer: str, warnings: list[str], pieces: list[dict] | None) -> str | None:
    """Identify situations where the small model's answer is potentially unreliable."""
    if not (answer or "").strip():
        return "empty_answer"
    if "answer_has_numbers_not_in_sources" in warnings:
        return "numbers_not_in_sources"
    if (answer.strip().lower().startswith("i couldn't find") and pieces
            and min(p["distance"] for p in pieces) <= config.ESCALATE_NOT_FOUND_DISTANCE):
        return "said_not_found_but_documents_are_close"
    return None