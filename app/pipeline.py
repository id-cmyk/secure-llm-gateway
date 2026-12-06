"""The full path a question takes.

main.py (the web app) and the evals both call these functions

Order for every question:
  hide private data -> check for attacks -> (search documents / use tools;
  -> model -> check the answer -> show real values only where this person is allowed 
  -> log only the placeholders 
"""
import time

from app import config
from app.auth.login import User
from app.auth.rbac import allowed_levels
from app.dlp.policy import can_see_source_pii, finish
from app.dlp.token_map import TokenMap
from app.guardrails.input_check import GuardUnavailable, check_input
from app.guardrails.output_check import OutputResult, check_output
from app.llm.client import ask, ask_with_context
from app.observability.logger import log_event
from app.rag import embeddings
from app.rag.retriever import IndexNotReady, retrieve
from app.tools.agent import run_agent
from app.tools.permissions import allowed_tools

BLOCK_MESSAGE = "Your message was blocked by the security filter. Please rephrase it."
GUARD_DOWN_MESSAGE = "The security filter is unavailable, Therefore your request was not processed."

class PipelineError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message

def _log_verdict(request_id: str, stage: str, verdict, **extra) -> None:
    """Record anything the guards noticed, including what the ML detector would have blocked."""
    if verdict.score > 0 or not verdict.allowed or verdict.shadow_flagged or verdict.ml_error:
        log_event("guard", request_id=request_id, 
                  stage=stage, 
                  allowed=verdict.allowed,
                  score=verdict.score, 
                  ml_score=verdict.ml_score,
                  shadow_flagged=verdict.shadow_flagged, 
                  ml_error=verdict.ml_error,
                  reasons=verdict.reasons, 
                  layer=verdict.layer, **extra)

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

def _cut(text: str, limit: int) ->str:
    """Shorten text without chopping a placeholder like <EMAIL_1> in half"""
    short = text[:limit]
    if short.rfind("<") > short.rfind(">"):
        short = short[: short.rfind("<")]
    return short

def _deliver(request_id: str, result: dict, tm: TokenMap, user: User,
             source_texts: list[str] | None = None, out: OutputResult | None = None):
    """Returns (what this person may see, warnings, whether the answer was untouched)."""

    out = check_output(result["answer"], source_texts)
    if out.actions or out.warnings:
        log_event("guard", request_id=request_id, stage="output", user=user.username,
                  blocked=out.blocked, actions=out.actions, warnings=out.warnings)
    masked, final = finish(out.answer, tm, user.role)
    # The log gets the masked answer (placeholders only). The person gets 'final'.
    log_event("response", request_id=request_id, **{**result, "answer": masked, "dlp": tm.counts()})
    #clean = not (out.blocked or out.actions or out.warnings)
    return final, out.warnings #,clean

def chat_plain(question: str, user: User, request_id: str) -> dict:
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    log_event("request", request_id=request_id, route="chat", user=user.username,
              role=user.role, question=safe_q, dlp=tm.counts())
    verdict = _guard_user_input(safe_q, user, request_id)
    try:
        result = ask(safe_q)
    except Exception as exc:
        log_event("error", request_id=request_id, stage="llm", error=type(exc).__name__)
        raise PipelineError(502, "Could not reach the model. Is Ollama running?")
    final, _ = _deliver(request_id, result, tm, user)
    return {**result, "answer": final}

def ask_documents(question: str, user: User, request_id: str) -> dict:
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    levels = allowed_levels(user.role)
    see = can_see_source_pii(user.role)
    log_event("request", request_id=request_id, route="ask", user=user.username,
              role=user.role, allowed_levels=levels, question=safe_q, dlp=tm.counts())
    _guard_user_input(safe_q, user, request_id)
    # search the results in vector database
    search_text = question if config.EMBED_RAW_QUERY else safe_q
    try:
        pieces = retrieve(search_text, allowed_levels=levels)
    except IndexNotReady as exc:
        raise PipelineError(503, f"Documents are not loaded yet. {exc}")
    except Exception as exc:
        log_event("error", request_id=request_id, stage="retrieve", error=type(exc).__name__)
        raise PipelineError(502, "Search failed. Is Ollama running with nomic-embed-text?")

    # Second lock: forbidden pieces are removed again before anything reaches the model.
    allowed = [piece for piece in pieces if piece["access_level"] in levels] 
    if len(allowed) != len(pieces): # check if there's a mismatch in the allowed list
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

    safe_pieces = [s for _, s in kept] # raw pieces "_" are not passed to the LLM 
    log_event("retrieval", request_id=request_id,
              chunk_ids=[piece["id"] for piece in safe_pieces],
              distances=[piece["distance"] for piece in safe_pieces], dlp=tm.counts())
    try:
        result = ask_with_context(safe_q, safe_pieces)
    except Exception as exc:
        log_event("error", request_id=request_id, stage="llm", error=type(exc).__name__)
        raise PipelineError(502, "Could not reach the model. Is Ollama running?")
    
    answer, out_warnings = _deliver(request_id, result, tm, user, 
                                    source_texts=[piece["text"] for piece in safe_pieces])
    see = can_see_source_pii(user.role)
    sources = []
    for i, (raw, safe) in enumerate(kept, 1):
        snippet = tm.rehydrate(_cut(safe["text"], 200), can_see_source=see)
        sources.append({"number": i, "source": raw["source"], "access_level": raw["access_level"],
                        "distance": raw["distance"], "snippet": snippet})
  
    return {**result, "answer": answer, "sources": sources, "warnings": warnings + out_warnings}

def ask_agent(question: str, user: User, request_id: str) -> dict:
    tm = TokenMap()
    safe_q = tm.redact(question, origin="user")
    log_event("request", request_id=request_id, route="agent", user=user.username,
              role=user.role, allowed_tools=allowed_tools(user.role),
              question=safe_q, dlp=tm.counts())
    _guard_user_input(safe_q, user, request_id)
    try:
        result = run_agent(safe_q, user, request_id, tm)
    except Exception as exc:
        log_event("error", request_id=request_id, stage="agent", error=repr(exc)[:300])
        raise PipelineError(502, f"The agent failed: {exc}")
    final, _ = _deliver(request_id, result, tm, user)
    return {**result, "answer": final}