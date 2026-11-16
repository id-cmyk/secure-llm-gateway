"""Checks the model's answer BEFORE it leaves the gateway.

  1. Leaked instructions (the secret canary, or long pieces of our own prompts) -> blocked.
  2. Links and images -> removed, unless the website is on your allowed list.
     (Images and links are a classic way to smuggle data out: the data hides in the web address.)
  3. Numbers that appear in no source document -> a warning (not blocked).

Private data in answers is handled separately by the DLP layer.
"""
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from app import config
from app.guardrails.canary import CANARY

REFUSAL = "Sorry, I can't share that."

_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)[^)]*\)")
_URL = re.compile(r"https?://[^\s)<>\]]+", re.IGNORECASE)
_CITATION = re.compile(r"\[\d+\]")
_PLACEHOLDER = re.compile(r"<[A-Za-z]+_\d+>")
_NUMBER = re.compile(r"\d[\d,]*\.?\d*")
_WORDS = re.compile(r"[a-z0-9']+")
_SHINGLE = 8


@dataclass
class OutputResult:
    answer: str
    blocked: bool = False
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _domain_allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in config.GUARD_ALLOWED_DOMAINS)


def _our_prompts() -> list[str]:
    from app.llm.client import RAG_SYSTEM_PROMPT
    from app.tools.agent import SYSTEM_PROMPT as AGENT_PROMPT
    return [config.SYSTEM_PROMPT, RAG_SYSTEM_PROMPT, AGENT_PROMPT]


def _leaks_instructions(answer: str) -> bool:
    # Compare with every space and symbol removed, so "BW - 1a2b..." is caught too.
    if re.sub(r"[^a-z0-9]", "", CANARY.lower()) in re.sub(r"[^a-z0-9]", "", answer.lower()):
        return True
    answer_words = _WORDS.findall(answer.lower())
    answer_shingles = {tuple(answer_words[i:i + _SHINGLE]) for i in range(len(answer_words) - _SHINGLE + 1)}
    for prompt in _our_prompts():
        words = _WORDS.findall(prompt.lower())
        for i in range(len(words) - _SHINGLE + 1):
            if tuple(words[i:i + _SHINGLE]) in answer_shingles:
                return True
    return False


def _numbers(text: str) -> set[str]:
    cleaned = _PLACEHOLDER.sub(" ", _CITATION.sub(" ", text))
    found = {n.replace(",", "").rstrip(".") for n in _NUMBER.findall(cleaned)}
    return {n for n in found if len(n) >= 2}


def grounding_warnings(answer: str, source_texts: list[str] | None) -> list[str]:
    """Cheap check: does every number in the answer appear in the documents it was given?"""
    if not source_texts or answer.strip().lower().startswith("i couldn't find"):
        return []
    known = _numbers(" ".join(source_texts))
    return ["answer_has_numbers_not_in_sources"] if _numbers(answer) - known else []


def check_output(answer: str, source_texts: list[str] | None = None) -> OutputResult:
    answer = answer or ""
    if _leaks_instructions(answer):
        return OutputResult(REFUSAL, blocked=True, actions=["instructions_leak_blocked"])

    actions: list[str] = []
    if _IMAGE.search(answer):
        answer = _IMAGE.sub("[image removed]", answer)
        actions.append("image_removed")

    def md_link(m):
        if _domain_allowed(m.group(2)):
            return m.group(0)
        actions.append("link_removed")
        return m.group(1)

    answer = _MD_LINK.sub(md_link, answer)

    def bare(m):
        if _domain_allowed(m.group(0)):
            return m.group(0)
        actions.append("link_removed")
        return "[link removed]"

    answer = _URL.sub(bare, answer)
    return OutputResult(answer, False, sorted(set(actions)), grounding_warnings(answer, source_texts))