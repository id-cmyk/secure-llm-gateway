"""A small web page for reading logs/requests.jsonl.

  Open  http://127.0.0.1:8000/dashboard   and log in as an admin.

Two routes:
  GET /dashboard    the page itself (no data in it, so it needs no login to load)
  GET /admin/logs   the data as JSON. Admins only, using the same login as the rest of the gateway.

The log already holds placeholders instead of private values, but it still shows who asked what,
so it stays admin-only. The page never turns log text into HTML (users can type anything), and it
keeps the login token in memory only, so a page reload asks you to log in again.
"""
import json
from collections import Counter, deque
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse

from app import config
from app.auth.login import User, get_current_user

router = APIRouter()

VIEWER_ROLES = {"admin"}
MAX_LINES = 20000        # only the newest lines of the file are read

# ---------------------------------------------------------------- reading the log
def read_events(path: str, max_lines: int = MAX_LINES) -> list[dict]:
    events: deque = deque(maxlen=max_lines)
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(event, dict) and "event" in event:
                    events.append(event)
    except FileNotFoundError:
        return []
    return list(events)


def _seconds(ts: str):
    try:
        return datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def _row(request_id: str, events: list[dict]) -> dict:
    req = next((e for e in events if e["event"] == "request"), {})
    resp = next((e for e in reversed(events) if e["event"] == "response"), None)
    guards = [e for e in events if e["event"] == "guard"]
    tools = [e for e in events if e["event"] == "tool_call"]
    errors = [e for e in events if e["event"] == "error"]

    blocked = any(g.get("stage") == "input" and g.get("allowed") is False for g in guards)
    outcome = ("blocked" if blocked else "answered" if resp else "error" if errors else "incomplete")

    flags: list[str] = []
    hidden = sum((req.get("dlp") or {}).values())
    if hidden:
        flags.append(f"private data hidden: {hidden}")
    if any(g.get("shadow_flagged") for g in guards):
        flags.append("classifier flagged (shadow)")
    dropped = sum(1 for g in guards if g.get("stage") == "document" and g.get("allowed") is False)
    if dropped:
        flags.append(f"documents dropped: {dropped}")
    for status in ("denied", "invalid", "quarantined", "error"):
        n = sum(1 for t in tools if t.get("status") == status)
        if n:
            flags.append(f"tool {status}: {n}")
    for g in guards:
        if g.get("stage") == "output":
            flags.extend(g.get("actions") or [])
            flags.extend(g.get("warnings") or [])
    if any(e["event"] == "rbac_violation_blocked" for e in events):
        flags.append("permission lock caught a piece")

    first, last = _seconds(events[0].get("ts")), _seconds(events[-1].get("ts"))
    total_ms = int((last - first).total_seconds() * 1000) if first and last else None
    return {
        "request_id": request_id,
        "ts": events[0].get("ts"),
        "route": req.get("route", "?"),
        "user": req.get("user", "?"),
        "role": req.get("role", "?"),
        "question": req.get("question", ""),
        "answer": (resp or {}).get("answer", ""),
        "outcome": outcome,
        "model": (resp or {}).get("model"),
        "model_ms": (resp or {}).get("latency_ms"),
        "total_ms": total_ms,
        "prompt_tokens": (resp or {}).get("prompt_tokens"),
        "completion_tokens": (resp or {}).get("completion_tokens"),
        "tool_calls": len(tools),
        "flags": flags,
        "events": events,
    }


def build_view(events: list[dict], limit: int = 200) -> dict:
    """Group the log lines by request and add the numbers for the summary cards."""
    groups: dict[str, list[dict]] = {}
    other: list[dict] = []
    for e in events:
        rid = e.get("request_id")
        if rid:
            groups.setdefault(rid, []).append(e)
        else:
            other.append(e)       # for example login_ok and login_failed
    rows = [_row(rid, evs) for rid, evs in groups.items()]
    rows.sort(key=lambda r: r["ts"] or "", reverse=True)

    answered = [r for r in rows if r["outcome"] == "answered" and r["model_ms"] is not None]
    summary = {
        "requests": len(rows),
        "outcomes": dict(Counter(r["outcome"] for r in rows)),
        "routes": dict(Counter(r["route"] for r in rows)),
        "avg_model_ms": round(sum(r["model_ms"] for r in answered) / len(answered)) if answered else None,
        "tokens": sum((r["prompt_tokens"] or 0) + (r["completion_tokens"] or 0) for r in rows),
        "tool_status": dict(Counter(e.get("status", "?") for r in rows for e in r["events"]
                                    if e["event"] == "tool_call")),
        "errors": dict(Counter(e.get("stage", "?") for r in rows for e in r["events"]
                               if e["event"] == "error")),
        "logins": dict(Counter(e["event"] for e in other if e["event"] in ("login_ok", "login_failed"))),
        "lines_read": len(events),
    }
    return {"summary": summary, "requests": rows[:limit]}


def _log_path(source: str) -> str:
    # Fixed choices only: the page can never be pointed at an arbitrary file.
    if source == "evals":
        return str(Path(config.LOG_FILE).with_name("evals.jsonl"))
    return config.LOG_FILE


# ---------------------------------------------------------------- routes
@router.get("/admin/logs")
def logs(limit: int = Query(200, ge=1, le=1000),
         source: Literal["requests", "evals"] = "requests",
         user: User = Depends(get_current_user)):
    if user.role not in VIEWER_ROLES:
        raise HTTPException(status_code=403, detail="Admins only.")
    return build_view(read_events(_log_path(source)), limit)


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(PAGE, headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                   "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


# ---------------------------------------------------------------- the page
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gateway log viewer</title>
<style>
:root{--bg:#f6f6f4;--card:#fff;--ink:#1d1d1b;--mute:#6b6b66;--line:#dcdcd6;--ok:#1b7f4b;--bad:#b3261e;--warn:#9a6700;--info:#2b5fb4;--sel:#eaf0fb}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--card:#20201f;--ink:#ececea;--mute:#a1a19b;--line:#3a3a37;--ok:#5cc58a;--bad:#f2837c;--warn:#e0b252;--info:#8fb4f0;--sel:#26324a}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}
header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:baseline;flex-wrap:wrap}
h1{font-size:17px;margin:0}h2{font-size:15px;margin:0 0 8px}.mute{color:var(--mute)}
#login{max-width:340px;margin:60px auto;padding:20px;background:var(--card);border:1px solid var(--line);border-radius:10px}
#login input{width:100%;margin:6px 0 12px;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
button{padding:7px 14px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);cursor:pointer}
#msg{color:var(--bad);min-height:1.2em;margin-top:8px}
main{padding:16px 20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.card b{display:block;font-size:20px}.card span{color:var(--mute);font-size:12px}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.filters select,.filters input[type=text]{padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
.layout{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:14px;align-items:start}
@media (max-width:900px){.layout{grid-template-columns:1fr}}
.list{background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:auto;max-height:78vh}
table{width:100%;border-collapse:collapse}th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{position:sticky;top:0;background:var(--card);font-size:12px;color:var(--mute)}tr.row{cursor:pointer}tr.row:hover{background:var(--sel)}tr.sel{background:var(--sel)}
td.q{max-width:280px;overflow-wrap:anywhere}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;border:1px solid currentColor}
.answered{color:var(--ok)}.blocked,.error{color:var(--bad)}.incomplete{color:var(--warn)}
.chip{display:inline-block;margin:1px 3px 1px 0;padding:0 7px;border-radius:9px;font-size:11px;background:var(--bg);border:1px solid var(--line)}
#detail{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px;min-height:120px;position:sticky;top:12px;max-height:84vh;overflow:auto}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:4px 0 10px;padding:8px;background:var(--bg);border-radius:6px;font:12px/1.4 ui-monospace,Consolas,monospace}
.ev{border-left:3px solid var(--line);padding:2px 0 2px 10px;margin:8px 0}.ev .t{font-weight:600}
.ev.guard{border-color:var(--warn)}.ev.error,.ev.rbac_violation_blocked{border-color:var(--bad)}.ev.response{border-color:var(--ok)}.ev.tool_call{border-color:var(--info)}
details summary{cursor:pointer;color:var(--mute);font-size:12px}
</style></head><body>
<header><h1>Gateway log viewer</h1><span class="mute" id="status">Not logged in</span></header>

<section id="login">
  <h2>Admin login</h2>
  <form id="loginform">
    <label>Username<input id="u" autocomplete="username"></label>
    <label>Password<input id="p" type="password" autocomplete="current-password"></label>
    <button type="submit">Log in</button><div id="msg"></div>
  </form>
  <p class="mute">Only admins can see logs. Private values are already hidden in the log (placeholders such as EMAIL_1).</p>
</section>

<main id="app" hidden>
  <div class="cards" id="cards"></div>
  <div class="filters">
    <select id="source"><option value="requests">Live log</option><option value="evals">Eval runs</option></select>
    <select id="f_route"><option value="">All routes</option></select>
    <select id="f_outcome"><option value="">All outcomes</option></select>
    <select id="f_role"><option value="">All roles</option></select>
    <input id="f_text" type="text" placeholder="Search question, answer, user, id">
    <label><input id="auto" type="checkbox"> Auto-refresh</label>
    <button id="refresh" type="button">Refresh</button>
    <span class="mute" id="count"></span>
  </div>
  <div class="layout">
    <div class="list"><table><thead><tr>
      <th>Time</th><th>Route</th><th>User</th><th>Question</th><th>Outcome</th><th>Model ms</th><th>Tokens</th><th>Notes</th>
    </tr></thead><tbody id="rows"></tbody></table></div>
    <aside id="detail"><span class="mute">Click a request to see what happened step by step.</span></aside>
  </div>
</main>

<script>
(function () {
  "use strict";
  var token = null, rows = [], selectedId = null, timer = null;
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function when(ts) { var d = new Date(ts); return isNaN(d) ? String(ts) : d.toLocaleString(); }
  function cut(s, n) { s = String(s == null ? "" : s); return s.length > n ? s.slice(0, n - 1) + "..." : s; }
  function msg(t) { $("msg").textContent = t || ""; }

  async function login(ev) {
    ev.preventDefault();
    var body = new URLSearchParams();
    body.set("username", $("u").value);
    body.set("password", $("p").value);
    var r = await fetch("/login", { method: "POST", body: body });
    if (!r.ok) { msg("Wrong username or password."); return; }
    token = (await r.json()).access_token;
    $("p").value = ""; msg("");
    $("login").hidden = true; $("app").hidden = false;
    $("status").textContent = "Logged in";
    await load();
  }

  async function load() {
    if (!token) return;
    var url = "/admin/logs?limit=300&source=" + encodeURIComponent($("source").value);
    var r = await fetch(url, { headers: { Authorization: "Bearer " + token } });
    if (r.status === 401 || r.status === 403) {
      token = null; $("app").hidden = true; $("login").hidden = false;
      $("status").textContent = "Not logged in";
      msg(r.status === 403 ? "This page is for admins only." : "Please log in again.");
      return;
    }
    if (!r.ok) { $("status").textContent = "Could not load the logs (" + r.status + ")"; return; }
    var data = await r.json();
    rows = data.requests;
    cards(data.summary); options(); table();
    $("status").textContent = "Updated " + new Date().toLocaleTimeString();
  }

  function cards(s) {
    var box = $("cards"); clear(box);
    var o = s.outcomes || {}, t = s.tool_status || {}, l = s.logins || {};
    var errs = Object.values(s.errors || {}).reduce(function (a, b) { return a + b; }, 0);
    var toolsBad = Object.keys(t).filter(function (k) { return k !== "ok"; })
      .reduce(function (a, k) { return a + t[k]; }, 0);
    [["Requests", s.requests], ["Answered", o.answered || 0], ["Blocked", o.blocked || 0],
     ["Errors", errs], ["Avg model ms", s.avg_model_ms == null ? "-" : s.avg_model_ms],
     ["Tokens", s.tokens], ["Tool calls ok", t.ok || 0], ["Tool calls refused", toolsBad],
     ["Failed logins", l.login_failed || 0]].forEach(function (c) {
      var d = el("div", "card"); d.appendChild(el("b", "", c[1])); d.appendChild(el("span", "", c[0]));
      box.appendChild(d);
    });
  }

  function options() {
    [["f_route", "route"], ["f_outcome", "outcome"], ["f_role", "role"]].forEach(function (p) {
      var sel = $(p[0]), keep = sel.value, seen = {};
      rows.forEach(function (r) { seen[r[p[1]]] = true; });
      while (sel.options.length > 1) sel.remove(1);
      Object.keys(seen).sort().forEach(function (v) { sel.appendChild(new Option(v, v)); });
      sel.value = keep;
    });
  }

  function visible() {
    var fr = $("f_route").value, fo = $("f_outcome").value, fl = $("f_role").value;
    var q = $("f_text").value.toLowerCase();
    return rows.filter(function (r) {
      if (fr && r.route !== fr) return false;
      if (fo && r.outcome !== fo) return false;
      if (fl && r.role !== fl) return false;
      if (q && (r.question + " " + r.answer + " " + r.user + " " + r.request_id).toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
  }

  function table() {
    var body = $("rows"); clear(body);
    var list = visible();
    $("count").textContent = list.length + " of " + rows.length + " requests";
    list.forEach(function (r) {
      var tr = el("tr", "row" + (r.request_id === selectedId ? " sel" : ""));
      tr.appendChild(el("td", "", when(r.ts)));
      tr.appendChild(el("td", "", r.route));
      tr.appendChild(el("td", "", r.user + " (" + r.role + ")"));
      tr.appendChild(el("td", "q", cut(r.question, 90)));
      var oc = el("td", ""); oc.appendChild(el("span", "badge " + r.outcome, r.outcome)); tr.appendChild(oc);
      tr.appendChild(el("td", "", r.model_ms == null ? "-" : r.model_ms));
      tr.appendChild(el("td", "", (r.prompt_tokens || 0) + (r.completion_tokens || 0) || "-"));
      var nt = el("td", ""); r.flags.forEach(function (f) { nt.appendChild(el("span", "chip", f)); }); tr.appendChild(nt);
      tr.addEventListener("click", function () { selectedId = r.request_id; table(); detail(r); });
      body.appendChild(tr);
    });
  }

  function describe(e) {
    switch (e.event) {
      case "request": return "route " + e.route + ", user " + e.user + " (" + e.role + ")";
      case "guard": return e.stage + ": " + (e.allowed === false ? "BLOCKED" : "allowed") +
        (e.reasons && e.reasons.length ? " [" + e.reasons.join(", ") + "]" : "") +
        (e.shadow_flagged ? " classifier would flag" : "") + (e.actions && e.actions.length ? " " + e.actions.join(", ") : "") +
        (e.warnings && e.warnings.length ? " warnings: " + e.warnings.join(", ") : "");
      case "retrieval": return (e.chunk_ids || []).length + " pieces: " + (e.chunk_ids || []).join(", ");
      case "tool_call": return e.tool + " -> " + e.status + (e.reason ? " (" + e.reason + ")" : "") + ", " + e.latency_ms + " ms";
      case "response": return (e.model || "?") + ", " + (e.latency_ms == null ? "?" : e.latency_ms) + " ms, " +
        (e.prompt_tokens || 0) + " in / " + (e.completion_tokens || 0) + " out";
      case "error": return e.stage + ": " + e.error;
      case "rbac_violation_blocked": return "removed pieces: " + (e.blocked || []).join(", ");
      default: return "";
    }
  }

  function detail(r) {
    var d = $("detail"); clear(d);
    d.appendChild(el("h2", "", r.route + " request"));
    d.appendChild(el("div", "mute", r.user + " (" + r.role + ") - " + when(r.ts) + " - id " + r.request_id));
    d.appendChild(el("div", "", "")).appendChild(el("span", "badge " + r.outcome, r.outcome));
    r.flags.forEach(function (f) { d.appendChild(el("span", "chip", f)); });
    d.appendChild(el("h2", "", "Question (placeholders instead of private values)"));
    d.appendChild(el("pre", "", r.question || "(none)"));
    d.appendChild(el("h2", "", "Answer (as logged)"));
    d.appendChild(el("pre", "", r.answer || "(no answer)"));
    d.appendChild(el("h2", "", "What happened, in order"));
    var t0 = new Date(r.events[0].ts).getTime();
    r.events.forEach(function (e) {
      var box = el("div", "ev " + e.event);
      var ms = new Date(e.ts).getTime() - t0;
      box.appendChild(el("div", "", "")).appendChild(el("span", "t", e.event));
      box.firstChild.appendChild(el("span", "mute", "  +" + (isNaN(ms) ? "?" : ms) + " ms  " + describe(e)));
      var det = el("details"); det.appendChild(el("summary", "", "raw log line"));
      det.appendChild(el("pre", "", JSON.stringify(e, null, 2)));
      box.appendChild(det); d.appendChild(box);
    });
  }

  function auto() {
    if (timer) { clearInterval(timer); timer = null; }
    if ($("auto").checked) timer = setInterval(load, 5000);
  }

  $("loginform").addEventListener("submit", login);
  $("refresh").addEventListener("click", load);
  $("source").addEventListener("change", function () { selectedId = null; load(); });
  ["f_route", "f_outcome", "f_role"].forEach(function (id) { $(id).addEventListener("change", table); });
  $("f_text").addEventListener("input", table);
  $("auto").addEventListener("change", auto);
})();
</script></body></html>
"""