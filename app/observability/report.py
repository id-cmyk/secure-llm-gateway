"""Summarises logs/requests.jsonl: how many questions, which model answered, how often the
cache helped, what the guards blocked, which tools ran.

Run from the project root:   python -m app.observability.report [path-to-log]
"""
import json
import sys
from collections import Counter, defaultdict

from app import config


def summarize(lines) -> dict:
    route_of: dict[str, str] = {}
    s = {
        "requests": Counter(), "cache": Counter(), "cache_reasons": Counter(), "tiers": Counter(), "escalations": Counter(),
        "tokens": defaultdict(lambda: {"calls": 0, "prompt": 0, "completion": 0}),
        "guard_blocks": Counter(), "shadow_flags": 0, "tool_calls": Counter(), "errors": Counter(),
        "rbac_violations": 0, "wanted_large_but_unavailable": 0, "escalation_wanted_not_done": 0,
        "ask_tokens": 0, "ask_calls": 0,
    }
    for line in lines:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict):      # valid JSON, but not one of our events
            continue
        kind, rid = e.get("event"), e.get("request_id")
        if kind == "request":
            s["requests"][e.get("route", "?")] += 1
            route_of[rid] = e.get("route", "?")
        elif kind == "cache":
            s["cache"][e.get("outcome", "?")] += 1
            for reason in e.get("reasons", []):
                s["cache_reasons"][f"{e.get('outcome', '?')}: {reason}"] += 1
        elif kind == "route":
            s["tiers"][e.get("tier", "?")] += 1
            if e.get("escalated"):
                s["escalations"][e["escalated"]] += 1
            elif e.get("escalation_wanted"):
                s["escalation_wanted_not_done"] += 1
            if e.get("wanted") == "large" and e.get("tier") == "small":
                s["wanted_large_but_unavailable"] += 1
        elif kind == "response":
            used = (e.get("prompt_tokens") or 0) + (e.get("completion_tokens") or 0)
            t = s["tokens"][e.get("model", "?")]
            t["calls"] += 1
            t["prompt"] += e.get("prompt_tokens") or 0
            t["completion"] += e.get("completion_tokens") or 0
            if route_of.get(rid) == "ask" and not e.get("cached"):
                s["ask_tokens"] += used
                s["ask_calls"] += 1
        elif kind == "guard":
            if e.get("allowed") is False:
                s["guard_blocks"][e.get("stage", "?")] += 1
            if e.get("shadow_flagged"):
                s["shadow_flags"] += 1
        elif kind == "tool_call":
            s["tool_calls"][e.get("status", "?")] += 1
        elif kind == "error":
            s["errors"][e.get("stage", "?")] += 1
        elif kind == "rbac_violation_blocked":
            s["rbac_violations"] += 1

    hits, misses = s["cache"]["hit"], s["cache"]["miss"]
    s["cache_hit_rate"] = round(hits / (hits + misses), 2) if hits + misses else None
    avg = s["ask_tokens"] / s["ask_calls"] if s["ask_calls"] else 0
    s["tokens_saved_estimate"] = int(avg * hits)
    return s


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else config.LOG_FILE
    try:
        with open(path, encoding="utf-8") as f:
            s = summarize(f)
    except FileNotFoundError:
        print(f"No log yet at {path}. Ask a few questions first.")
        return 1

    print("QUESTIONS     ", dict(s["requests"]) or "none")
    print("MODEL USED    ", dict(s["tiers"]) or "none",
          "(cache hits are counted separately below)")
    if s["wanted_large_but_unavailable"]:
        print(f"              {s['wanted_large_but_unavailable']} question(s) would have gone to a large "
              "model, but none is configured")
    if s["escalations"] or s["escalation_wanted_not_done"]:
        print("RETRIES       ", dict(s["escalations"]), f"+ {s['escalation_wanted_not_done']} wanted but no large model")
    print("TOKENS        ")
    for model, t in s["tokens"].items():
        print(f"   {model:<28} {t['calls']:>4} answers, {t['prompt']:>7} in, {t['completion']:>6} out")
    print("CACHE         ", dict(s["cache"]) or "none",
          f"hit rate {s['cache_hit_rate']}" if s["cache_hit_rate"] is not None else "")
    print(f"              about {s['tokens_saved_estimate']} tokens saved "
          "(cache hits x average tokens of a normal /ask answer)")
    if s["cache_reasons"]:
        print("CACHE NOT USED BECAUSE")
        for reason, n in s["cache_reasons"].most_common(8):
            print(f"   {n:>5}  {reason}")
    print("BLOCKED       ", dict(s["guard_blocks"]) or "nothing",
          f"| classifier shadow flags: {s['shadow_flags']}")
    print("TOOL CALLS    ", dict(s["tool_calls"]) or "none")
    print("ERRORS        ", dict(s["errors"]) or "none", f"| permission violations caught: {s['rbac_violations']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())