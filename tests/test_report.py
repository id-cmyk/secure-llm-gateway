"""The usage report."""
import json

from app.observability.report import summarize


def lines(*events):
    return [json.dumps(e) for e in events]


def test_report_counts_everything_and_estimates_savings():
    log = lines(
        {"event": "request", "request_id": "1", "route": "ask"},
        {"event": "cache", "request_id": "1", "outcome": "miss"},
        {"event": "route", "request_id": "1", "tier": "small", "wanted": "small"},
        {"event": "response", "request_id": "1", "model": "m", "prompt_tokens": 90, "completion_tokens": 10},
        {"event": "request", "request_id": "2", "route": "ask"},
        {"event": "cache", "request_id": "2", "outcome": "hit"},
        {"event": "response", "request_id": "2", "model": "cache", "cached": True,
         "prompt_tokens": 0, "completion_tokens": 0},
        {"event": "request", "request_id": "3", "route": "ask"},
        {"event": "route", "request_id": "3", "tier": "small", "wanted": "large",
         "escalated": None, "escalation_wanted": "empty_answer"},
        {"event": "guard", "request_id": "4", "stage": "input", "allowed": False},
        {"event": "guard", "request_id": "5", "stage": "input", "allowed": True, "shadow_flagged": True},
        {"event": "tool_call", "request_id": "6", "status": "quarantined"},
        {"event": "error", "request_id": "7", "stage": "cache"},
        {"event": "cache", "request_id": "8", "outcome": "not_stored",
         "reasons": ["warnings:document_quarantined", "no_usable_documents"]},
        {"event": "cache", "request_id": "9", "outcome": "skipped", "reasons": ["private_data_in_question"]},
        "a json string, not an event",
        [1, 2, 3],
    )
    log.append("this line is not json at all")
    s = summarize(log)
    assert s["requests"]["ask"] == 3
    assert s["cache"]["hit"] == 1 and s["cache_hit_rate"] == 0.5
    assert s["tokens_saved_estimate"] == 100            # one hit x 100 tokens per normal answer
    assert s["wanted_large_but_unavailable"] == 1 and s["escalation_wanted_not_done"] == 1
    assert s["guard_blocks"]["input"] == 1 and s["shadow_flags"] == 1
    assert s["tool_calls"]["quarantined"] == 1 and s["errors"]["cache"] == 1
    assert s["cache_reasons"]["not_stored: no_usable_documents"] == 1
    assert s["cache_reasons"]["skipped: private_data_in_question"] == 1