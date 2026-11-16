"""The full path a question takes, in one place.

main.py (the web app) and the evals both call these functions, so what we test
is exactly what runs.

Order for every question:
  hide private data -> check for attacks -> (cache) -> (search documents / use tools;
  check those too) -> pick a model -> model -> check the answer (maybe retry with the
  large model) -> show real values only where this person is allowed -> log placeholders only
"""
import time

from app import config
from app.auth.login import User
from app.auth.rbac import allowed_levels
from app.cache import semantic_cache as cache
from app.dlp.policy import can_see_source_pii, finish
from app.dlp.token_map import TokenMap
from app.guardrails.input_check import GuardUnavailable, check_input
from app.guardrails.output_check import OutputResult, check_output
from app.llm.client import ask, ask_with_context, use_tier
from app.observability.logger import log_event
from app.rag import embeddings
from app.rag.retriever import IndexNotReady, retrieve
from app.router.model_router import choose_tier, escalation_reason
from app.tools.agent import run_agent
from app.tools.permissions import allowed_tools

BLOCK_MESSAGE = "Your message was blocked by the security filter. Please rephrase it."
GUARD_DOWN_MESSAGE = "The security filter is unavailable, so your request was not processed."
NOT_FOUND = "i couldn't find"


class PipelineError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _log_verdict(request_id: str, stage: str, verdict, **extra) -> None:
    """Record anything the guards noticed, including what the ML detector would have blocked."""
    if verdict.score > 0 or not verdict.allowed or verdict.shadow_flagged or verdict.ml_error:
        log_event("guard", request_id=request_id, stage=stage, allowed=verdict.allowed,
                  score=verdict.score, ml_score=verdict.ml_score,
                  shadow_flagged=verdict.shadow_flagged, ml_error=verdict.ml_error,
                  reasons=verdict.reasons, layer=verdict.layer, **extra)


def _guard_user_input(safe_q: str, user: User, request_id: str):
    """Returns the verdict (so callers can treat suspicious-but-allowed input with extra care)."""
    try:
        verdict = check_input(safe_q, source="user")
    except GuardUnavailable as exc:
        log_event("error", request_id=request_id, stage="guard", error=str(exc)[:200])
        raise PipelineError(503, GUARD_DOWN_MESSAGE)
    _log_verdict(request_id, "input", verdict, user=user.username)
    if not verdict.allowed:
        raise PipelineError(400, BLOCK_MESSAGE)
    return verdict


def _is_risky(verdict) -> bool:
    return verdict.score > 0 or verdict.shadow_flagged


def _cut(text: str, limit: int) -> str:
    """Shorten text without chopping a placeholder like <EMAIL_1> in half."""
    short = text[:limit]
    if short.rfind("<") > short.rfind(">"):
        short = short[: short.rfind("<")]
    return short


def _deliver(request_id: str, result: dict, tm: TokenMap, user: User,
             source_texts: list[str] | None = None, out: OutputResult | None = None):
    """Returns (what this person may see, warnings, whether the answer was untouched)."""
    out = out or check_output(result["answer"], source_texts)
    if out.actions or out.warnings:
        log_event("guard", request_id=request_id, stage="output", user=user.username,
                  blocked=out.blocked, actions=out.actions, warnings=out.warnings)
    masked, final = finish(out.answer, tm, user.role)
    # The log gets the masked answer (placeholders only). The person gets `final`.
    log_event("response", request_id=request_id, **{**result, "answer": masked, "dlp": tm.counts()})
    clean = not (out.blocked or out.actions or out.warnings)
    return final, out.warnings, clean


def _add_usage(first: dict, second: dict) -> dict:
    """Combine two model calls so the log shows the true cost of an answer."""
    total = lambda k: (first.get(k) or 0) + (second.get(k) or 0)  # noqa: E731
    return {**second, "prompt_tokens": total("prompt_tokens"),
            "completion_tokens": total("completion_tokens"), "latency_ms": total("latency_ms")}


def chat_plain(question: str, user: User, request_id: str) -> dict:
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    log_event("request", request_id=request_id, route="chat", user=user.username,
              role=user.role, question=safe_q, dlp=tm.counts())
    verdict = _guard_user_input(safe_q, user, request_id)

    route = choose_tier(safe_q, risky=_is_risky(verdict))
    log_event("route", request_id=request_id, tier=route.tier, wanted=route.wanted,
              reasons=route.reasons)
    try:
        with use_tier(route.tier):
            result = ask(safe_q)
    except Exception as exc:
        log_event("error", request_id=request_id, stage="llm", error=type(exc).__name__)
        raise PipelineError(502, "Could not reach the model. Is Ollama running?")
    final, _, _ = _deliver(request_id, result, tm, user)
    return {**result, "answer": final, "tier": route.tier}


def _cached_answer_is_safe(payload: dict, levels: list[str]) -> bool:
    """Last lock on the cache: refuse an entry that mentions a folder this person may not see."""
    return all(s.get("access_level") in levels for s in payload.get("sources", []))


def ask_documents(question: str, user: User, request_id: str) -> dict:
    started = time.perf_counter()
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    levels = allowed_levels(user.role)
    see = can_see_source_pii(user.role)
    log_event("request", request_id=request_id, route="ask", user=user.username,
              role=user.role, allowed_levels=levels, question=safe_q, dlp=tm.counts())
    verdict = _guard_user_input(safe_q, user, request_id)
    risky = _is_risky(verdict)

    # ---- semantic cache: only for plain questions with no private data and no suspicion ----
    vector = scope = None
    skip: list[str] = []
    if config.CACHE_ENABLED:
        if tm.counts():
            skip.append("private_data_in_question")   # placeholders only mean something inside one request
        if risky:
            skip.append("suspicious_input")
        if safe_q != question and not tm.counts():
            skip.append("question_altered_by_filter")
        if skip:
            log_event("cache", request_id=request_id, outcome="skipped", reasons=skip)
    if config.CACHE_ENABLED and not skip:
        try:
            vector = embeddings.embed([safe_q], kind="query")[0]
            scope = cache.scope_key(levels, see)
            found = cache.lookup(vector, scope, safe_q)
            if found.hit and _cached_answer_is_safe(found.hit.payload, levels):
                payload = found.hit.payload
                ms = int((time.perf_counter() - started) * 1000)
                log_event("cache", request_id=request_id, outcome="hit", distance=found.hit.distance)
                log_event("response", request_id=request_id, answer=payload["answer"], model="cache",
                          cached=True, latency_ms=ms, prompt_tokens=0, completion_tokens=0)
                return {"answer": payload["answer"], "model": "cache", "tier": "cache",
                        "latency_ms": ms, "prompt_tokens": 0, "completion_tokens": 0,
                        "sources": payload["sources"], "warnings": [], "cached": True}
            log_event("cache", request_id=request_id, outcome="miss", nearest=found.nearest,
                      rejected=found.rejected or None)
        except Exception as exc:   # a broken cache must never break the request
            log_event("error", request_id=request_id, stage="cache", error=type(exc).__name__)
            scope = None

    # ---- search the documents this person may see ----
    search_text = question if config.EMBED_RAW_QUERY else safe_q
    reuse = vector if (vector is not None and search_text == safe_q) else None
    try:
        pieces = retrieve(search_text, allowed_levels=levels, query_vector=reuse)
    except IndexNotReady as exc:
        raise PipelineError(503, f"Documents are not loaded yet. {exc}")
    except Exception as exc:
        log_event("error", request_id=request_id, stage="retrieve", error=type(exc).__name__)
        raise PipelineError(502, "Search failed. Is Ollama running with nomic-embed-text?")

    # Second lock: forbidden pieces are removed again before anything reaches the model.
    allowed = [p for p in pieces if p["access_level"] in levels]
    if len(allowed) != len(pieces):
        log_event("rbac_violation_blocked", request_id=request_id, user=user.username,
                  blocked=[p["id"] for p in pieces if p["access_level"] not in levels])

    # Each piece: hide private data, then check it for hidden orders (indirect injection).
    warnings: list[str] = []
    kept: list[tuple[dict, dict]] = []
    for raw in allowed:
        safe = {**raw, "text": tm.redact(raw["text"], origin="source")}
        try:
            piece_verdict = check_input(safe["text"], source="document")
        except GuardUnavailable as exc:
            log_event("error", request_id=request_id, stage="guard", error=str(exc)[:200])
            raise PipelineError(503, GUARD_DOWN_MESSAGE)
        _log_verdict(request_id, "document", piece_verdict, user=user.username, chunk_id=raw["id"])
        if piece_verdict.allowed:
            kept.append((raw, safe))
        elif "document_quarantined" not in warnings:
            warnings.append("document_quarantined")

    safe_pieces = [s for _, s in kept]
    log_event("retrieval", request_id=request_id,
              chunk_ids=[p["id"] for p in safe_pieces],
              distances=[p["distance"] for p in safe_pieces], dlp=tm.counts())

    # ---- pick a model, answer, and retry with the large model if the answer looks doubtful ----
    route = choose_tier(safe_q, risky=risky)
    source_texts = [p["text"] for p in safe_pieces]
    try:
        with use_tier(route.tier):
            result = ask_with_context(safe_q, safe_pieces)
        out = check_output(result["answer"], source_texts)

        escalated = None
        doubt = escalation_reason(result["answer"], out.warnings, safe_pieces) if route.tier == "small" else None
        if doubt and config.large_available():
            with use_tier("large"):
                second = ask_with_context(safe_q, safe_pieces)
            result = _add_usage(result, second)
            out = check_output(second["answer"], source_texts)
            escalated = doubt
        final_tier = "large" if (route.tier == "large" or escalated) else "small"
    except Exception as exc:
        log_event("error", request_id=request_id, stage="llm", error=type(exc).__name__)
        raise PipelineError(502, "Could not reach the model. Is Ollama running?")

    log_event("route", request_id=request_id, tier=final_tier, wanted=route.wanted,
              reasons=route.reasons, escalated=escalated, escalation_wanted=doubt)

    answer, out_warnings, clean = _deliver(request_id, result, tm, user, out=out)
    sources = []
    for i, (raw, safe) in enumerate(kept, 1):
        snippet = tm.rehydrate(_cut(safe["text"], 200), can_see_source=see)
        sources.append({"number": i, "source": raw["source"], "access_level": raw["access_level"],
                        "distance": raw["distance"], "snippet": snippet})
    all_warnings = warnings + out_warnings

    # ---- remember the answer, but only if nothing about this request was unusual ----
    # (Private values that came from DOCUMENTS are fine to cache: the cache key already includes
    # exactly which folders and which private values this person may see, so everyone who
    # shares the entry was entitled to the same text. Values the USER typed, or that the
    # MODEL invented, are never cached.)
    if config.CACHE_ENABLED and not skip:
        why_not: list[str] = []
        if scope is None or vector is None:
            why_not.append("cache_lookup_failed")
        if out.blocked:
            why_not.append("answer_blocked")
        if out.actions:
            why_not.append("answer_changed:" + ",".join(out.actions))
        if not kept:
            why_not.append("no_usable_documents")
        if all_warnings:
            why_not.append("warnings:" + ",".join(all_warnings))
        if tm.has_origin("model"):
            why_not.append("model_invented_private_data")
        if out.answer.strip().lower().startswith(NOT_FOUND):
            why_not.append("answer_was_not_found")
        if why_not:
            log_event("cache", request_id=request_id, outcome="not_stored", reasons=why_not)
        else:
            try:
                cache.store(vector, scope, safe_q, {"answer": answer, "sources": sources})
                log_event("cache", request_id=request_id, outcome="stored")
            except Exception as exc:
                log_event("error", request_id=request_id, stage="cache", error=type(exc).__name__)

    return {**result, "answer": answer, "sources": sources, "warnings": all_warnings,
            "tier": final_tier, "cached": False}


def ask_agent(question: str, user: User, request_id: str) -> dict:
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    log_event("request", request_id=request_id, route="agent", user=user.username,
              role=user.role, allowed_tools=allowed_tools(user.role),
              question=safe_q, dlp=tm.counts())
    verdict = _guard_user_input(safe_q, user, request_id)

    route = choose_tier(safe_q, risky=_is_risky(verdict), tools=True)
    log_event("route", request_id=request_id, tier=route.tier, wanted=route.wanted,
              reasons=route.reasons)
    try:
        with use_tier(route.tier):
            result = run_agent(safe_q, user, request_id, tm)
    except Exception as exc:
        log_event("error", request_id=request_id, stage="agent", error=repr(exc)[:300])
        raise PipelineError(502, f"The agent failed: {exc}")
    final, _, _ = _deliver(request_id, result, tm, user)
    return {**result, "answer": final, "tier": route.tier}