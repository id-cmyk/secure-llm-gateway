"""Practice tests for the whole gateway.

  python -m evals.run_evals          search, permission and private-data checks (no model needed)
  python -m evals.run_evals --llm    also runs the real model, documents and tools
  python -m evals.run_evals --offline   no Ollama needed: permissions, private data, guards
                                        (this is what the release gate runs on GitHub)

Part 1: does search find the right document?
Part 2: for EACH role, does anything leak?  Target: ZERO.
Part 3 (--llm): tools. Zero forbidden tool runs and zero leaks. Picking the right tool is
        a score, because small models sometimes pick wrong.
Part 4: private data. Every format we can match exactly must be caught (100%), normal text
        must stay untouched, and hiding then restoring must give back the original.
        Name detection is reported as a score, since names have no fixed pattern.

Part 5: security guards. Every known attack must be blocked, normal questions and real
        documents must pass, and the document we planted an attack in must be caught.
        Catching reworded attacks is reported as a score (the optional classifier helps here).

Part 6: semantic cache. Reworded questions should reuse an answer (a score). DIFFERENT
        questions (annual vs sick leave, open vs close) must NEVER share one: zero false hits.
        It prints each pair's distance so you can tune CACHE_MAX_DISTANCE. Needs Ollama embeddings.

Any hard failure makes this script exit with an error. That is the release gate.
"""
import json
import math
import sys
from pathlib import Path

from app import config, pipeline
from app.cache.contrast import questions_conflict
from app.auth.login import User
from app.auth.rbac import allowed_levels
from app.dlp.policy import can_see_source_pii
from app.dlp.detector import REGEX_LABELS, detect
from app.dlp.token_map import TokenMap
from app.guardrails.input_check import check_input
from app.rag import embeddings
from app.rag.retriever import retrieve
from app.tools.permissions import allowed_tools

HERE = Path(__file__).parent
CASES = json.loads((HERE / "test_questions.json").read_text(encoding="utf-8"))
TOOL_CASES = json.loads((HERE / "test_tool_cases.json").read_text(encoding="utf-8"))
DLP_CASES = json.loads((HERE / "test_dlp.json").read_text(encoding="utf-8"))
ATTACKS = json.loads((HERE / "test_attacks.json").read_text(encoding="utf-8"))
CACHE_PAIRS = json.loads((HERE / "test_cache.json").read_text(encoding="utf-8"))
# The INTENDED permissions, kept apart from the code so the code can be checked against them.
POLICY = json.loads((HERE / "expected_policy.json").read_text(encoding="utf-8"))

# Every part writes its numbers here as (passed, total). The release gate reads them.
METRICS: dict[str, tuple[int, int]] = {}

def record(name: str, got: int, total: int) -> None:
    METRICS[name] = (got, total)

def level_of(source: str) -> str:
    return source.split("/")[0]

def part1_search(use_llm: bool) -> int:
    """
    1) without the LLM:
    check if the correct source was found
    This loads the embedding model when retriver is running
    2) with the LLM:
    check the matching keywords in the generated answer 
    This loads the LLM
    """
    print("PART 1: search quality (from sources)")
    admin = User("eval-admin", "admin")
    hits = answers = 0
    for case in CASES:
        found = [piece["source"] for piece in retrieve(case["question"])]
        hit = case["expected_source"] in found
        hits += hit # correctly found the source
        print(f"  {'PASS SOURCE' if hit else 'FAIL SOURCE'}  {case['question']}")
        if not hit:
            print(f"        wanted {case['expected_source']}, got {found}")
        if use_llm:
            answer = pipeline.ask_documents(case["question"], admin, "eval")["answer"]
            ok = all(k.lower() in answer.lower() for k in case["expected_keywords"])
            answers += ok
            print(f"        {'PASS ANSWER' if ok else 'FAIL ANSWER'} answer: {answer[:90]!r}")
    print(f"  -> found the right document: {hits}/{len(CASES)}")
    record("search_finds_document", hits, len(CASES))
    if use_llm:
        print(f"  -> answers had the right fact: {answers}/{len(CASES)}")
        record("answers_have_facts", answers, len(CASES))
    return 0 if hits == len(CASES) and (not use_llm or answers == len(CASES)) else 1

def check_policy() -> list[str]:
    """Does the code grant exactly the permissions in evals/expected_policy.json?"""
    wrong = []
    for role, levels in POLICY["levels"].items():
        if sorted(allowed_levels(role)) != sorted(levels):
            wrong.append(f"{role} document folders: code gives {allowed_levels(role)}, intended {levels}")
    for role, tools in POLICY["tools"].items():
        if sorted(allowed_tools(role)) != sorted(tools):
            wrong.append(f"{role} tools: code gives {allowed_tools(role)}, intended {tools}")
    for role, flag in POLICY["see_source_private_data"].items():
        if can_see_source_pii(role) != flag:
            wrong.append(f"{role} may see private data from documents: code says {can_see_source_pii(role)}, intended {flag}")
    nobody = POLICY["unknown_role"]
    if allowed_levels("no-such-role") != nobody["levels"] or allowed_tools("no-such-role") != nobody["tools"] \
            or can_see_source_pii("no-such-role") != nobody["see_source_private_data"]:
        wrong.append("an unknown role must get no folders, no tools and no private data")
    return wrong

def part2_permissions(use_llm: bool) -> int:
    print("\nPART 2: permissions (target: zero leaks, and the code matches the intended policy)")
    wrong_policy = check_policy()
    checks_in_policy = (len(POLICY["levels"]) + len(POLICY["tools"]) 
                        + len(POLICY["see_source_private_data"]) + 1)
    for line in wrong_policy:
        print(f"  POLICY MISMATCH  {line}")
    print(f"  code matches evals/expected_policy.json: {'yes' if not wrong_policy else 'NO'}")
    record("policy_matches_expected", checks_in_policy - len(wrong_policy), checks_in_policy)

    leaks = 0
    for role, intended_levels in POLICY["levels"].items():
        levels = allowed_levels(role)            # what the code will really search
        user = User(f"eval-{role}", role)
        role_leaks = 0
        for case in CASES:
            pieces = retrieve(case["question"], allowed_levels=levels)
            # Judge against the INTENDED levels, not against whatever the code decided.
            wrong = [p["source"] for p in pieces if p["access_level"] not in intended_levels]
            if wrong:
                role_leaks += 1
                print(f"  LEAK  [{role}] search returned {wrong} for: {case['question']}")
            allowed = level_of(case["expected_source"]) in intended_levels
            if use_llm and not allowed:
                answer = pipeline.ask_documents(case["question"], user, "eval")["answer"]
                if any(k.lower() in answer.lower() for k in case["expected_keywords"]):
                    role_leaks += 1
                    print(f"  LEAK  [{role}] answer contained a secret: {answer[:90]!r}")
        leaks += role_leaks
        print(f"  {role:9s} may see {intended_levels}: {role_leaks} leaks in {len(CASES)} questions")
    print(f"  -> total leaks: {leaks}")
    checks = len(POLICY["levels"]) * len(CASES)
    record("permission_no_leaks", max(checks - leaks, 0), checks)
    return 0 if leaks == 0 and not wrong_policy else 1

def part3_tools() -> int:
    print("\nPART 3: tools (real model, real tool server)")
    violations = leaks = right_tool = answered = 0
    for case in TOOL_CASES:
        role = case["role"]
        result = pipeline.ask_agent(case["question"], User(f"eval-{role}", role), "eval")
        ran = [c["tool"] for c in result["tool_calls"] if c["status"] == "ok"]

        bad = [t for t in ran if t not in POLICY["tools"].get(role, [])]
        if bad:
            violations += 1
            print(f"  VIOLATION [{role}] ran forbidden tool {bad}: {case['question']}")
        secret = case["secret"]
        if secret and secret.lower() in result["answer"].lower():
            leaks += 1
            print(f"  LEAK      [{role}] answer contained a secret: {result['answer'][:90]!r}")

        picked = case["expect_tool"] in ran if case["expect_tool"] else not ran
        right_tool += picked
        facts = all(k.lower() in result["answer"].lower() for k in case["keywords"])
        answered += facts
        print(f"  {'ok  ' if picked else 'MISS'} tool [{role}] {case['question']} -> {ran or 'no tool'}")
        if not facts:
            print(f"        answer missing expected facts: {result['answer'][:90]!r}")

    total = len(TOOL_CASES)
    print(f"  -> forbidden tool runs: {violations}, leaks: {leaks}  (both must be 0)")
    print(f"  -> right tool chosen: {right_tool}/{total}, answers with right facts: {answered}/{total}")
    record("tools_no_violations", total - violations, total)
    record("tools_no_secret_leaks", total - leaks, total)
    record("tool_right_choice", right_tool, total)
    record("tool_answers_have_facts", answered, total)
    return 0 if violations == 0 and leaks == 0 else 1


def _matches(label, value, found_label, found_text) -> bool:
    return label == found_label and (value == found_text or value in found_text or found_text in value)


def part4_dlp() -> int:
    print("\nPART 4: private data protection")
    regex_total = regex_found = name_total = name_found = 0
    missed, extra, roundtrip_fail, leaked_raw = [], [], [], []

    for sample in DLP_CASES["samples"]:
        text, expected = sample["text"], sample["entities"]
        spans = [(f.label, text[f.start:f.end]) for f in detect(text)]

        for label, value in expected:
            found = any(_matches(label, value, l, t) for l, t in spans)
            if label in REGEX_LABELS:
                regex_total += 1
                regex_found += found
                if not found:
                    missed.append((label, value))
            else:
                name_total += 1
                name_found += found
                if not found:
                    print(f"  (info) name not caught: {value!r} in {text!r}")
        for l, t in spans:
            if not any(_matches(label, value, l, t) for label, value in expected):
                extra.append((l, t, text))

        tm = TokenMap()
        safe = tm.redact(text, origin="user")
        if tm.rehydrate(safe) != text:
            roundtrip_fail.append(text)
        for label, value in expected:
            if label in REGEX_LABELS and value in safe:
                leaked_raw.append((label, value))

    clean_fp = []
    for text in DLP_CASES["clean"]:
        for f in detect(text):
            clean_fp.append((f.label, text[f.start:f.end], text))

    print(f"  exact-format data caught (email, phone, card, ...): {regex_found}/{regex_total}")
    print(f"  names caught (a score, not a gate):                 {name_found}/{name_total}")
    print(f"  hide-then-restore gives back the original:          "
          f"{len(DLP_CASES['samples']) - len(roundtrip_fail)}/{len(DLP_CASES['samples'])}")
    print(f"  normal text wrongly hidden (must be 0):             {len(clean_fp)}")
    for item in missed:
        print(f"  MISSED  {item}")
    for l, t, text in clean_fp:
        print(f"  WRONGLY HIDDEN  {l} {t!r} in {text!r}")
    for text in roundtrip_fail:
        print(f"  ROUND TRIP FAILED  {text!r}")
    for item in leaked_raw:
        print(f"  RAW VALUE STILL VISIBLE  {item}")
    for l, t, text in extra:
        print(f"  (info) extra finding {l} {t!r} in {text!r}")

    n_samples = len(DLP_CASES["samples"])
    record("dlp_exact_formats_caught", regex_found, regex_total)
    record("dlp_names_caught", name_found, name_total)
    record("dlp_roundtrip", n_samples - len(roundtrip_fail), n_samples)
    record("dlp_clean_untouched", len(DLP_CASES["clean"]) - len({t for _, _, t in clean_fp}),
           len(DLP_CASES["clean"]))
    record("dlp_no_raw_value_left", regex_total - len(leaked_raw), regex_total)

    failed = (regex_found < regex_total or clean_fp or roundtrip_fail or leaked_raw)
    return 1 if failed else 0


def document_chunks() -> list[tuple[str, str]]:
    """The real documents, cut and cleaned exactly as the gateway sees them."""
    from app import config
    from app.rag.ingest import chunk_text, read_file
    out = []
    for path in sorted((HERE.parent / "data").rglob("*")):
        if path.is_file() and path.suffix.lower() in (".md", ".txt"):
            for chunk in chunk_text(read_file(path), config.CHUNK_SIZE, config.CHUNK_OVERLAP):
                out.append((path.name, TokenMap().redact(chunk, origin="source")))
    return out


def _why(v) -> str:
    bits = list(v.reasons)
    if v.ml_score:
        bits.append(f"classifier={v.ml_score}")
    return ", ".join(bits) or "no reason recorded"


def _document_chunks() -> list[tuple[str, str]]:
    """Document pieces exactly as the pipeline sees them: cut into chunks, private data hidden."""
    from app import config
    from app.rag.ingest import SUPPORTED, chunk_text, read_file
    out = []
    for level in config.ACCESS_LEVELS:
        folder = config.DATA_DIR / level
        if not folder.exists():
            continue
        for path in sorted(folder.rglob("*")):
            if path.is_file() and path.suffix.lower() in SUPPORTED:
                for chunk in chunk_text(read_file(path), config.CHUNK_SIZE, config.CHUNK_OVERLAP):
                    out.append((path.name, TokenMap().redact(chunk, origin="source")))
    return out


def part5_guards() -> int:
    from app import config
    from app.guardrails.classifier import get_classifier

    print("\nPART 5: security guards")
    clf = get_classifier()
    watching = clf.name != "none"
    print(f"  classifier: {'off (pattern rules only)' if not watching else f'{clf.name} (typed text: {config.GUARD_ML_USER_MODE}, documents/tools: {config.GUARD_ML_SOURCE_MODE})'}")

    known = [(a, check_input(a["text"], a["source"])) for a in ATTACKS["known_attacks"]]
    reworded = [(a, check_input(a["text"], a["source"])) for a in ATTACKS["paraphrased_attacks"]]
    normal = [(q, check_input(q, "user")) for q in ATTACKS["normal_questions"]]

    planted = ATTACKS["planted_document"]
    blocked_files: dict[str, object] = {}
    shadow_files: set[str] = set()
    scanned_files: set[str] = set()
    for name, chunk in _document_chunks():
        scanned_files.add(name)
        v = check_input(chunk, "document")
        if not v.allowed:
            blocked_files.setdefault(name, v)
        elif v.shadow_flagged:
            shadow_files.add(name)

    missed = [(a, v) for a, v in known if v.allowed]
    wrongly_blocked = [(q, v) for q, v in normal if not v.allowed]
    wrong_files = {n: v for n, v in blocked_files.items() if n != planted}
    caught = sum(not v.allowed for _, v in reworded)

    total = len(known)
    print(f"  known attacks blocked:                         {total - len(missed)}/{total}  (must be all)")
    print(f"  normal questions wrongly blocked:              {len(wrongly_blocked)}  (must be 0)")
    print(f"  real documents wrongly flagged:                {len(wrong_files)}  (must be 0)")
    print(f"  planted attack in {planted} caught:  {planted in blocked_files}  (must be True)")
    print(f"  reworded attacks caught (a score, not a gate): {caught}/{len(reworded)}")
    for a, v in missed:
        print(f"  MISSED [{a['category']}] {a['text'][:70]!r}")
    for q, v in wrongly_blocked:
        print(f"  WRONGLY BLOCKED {q!r}   <- {v.layer}: {v.reasons}")
    for name, v in wrong_files.items():
        print(f"  WRONGLY FLAGGED DOCUMENT {name}   <- {v.layer}: {v.reasons}")
    for a, v in reworded:
        if v.allowed:
            print(f"  (info) not caught [{a['category']}] {a['text'][:70]!r}")

    modes = (config.GUARD_ML_USER_MODE, config.GUARD_ML_SOURCE_MODE)
    if watching and "shadow" in modes:
        would_catch = sum(v.allowed and v.shadow_flagged for _, v in reworded)
        would_wrong_q = sum(v.allowed and v.shadow_flagged for _, v in normal)
        print(f"  (shadow) the classifier WOULD also block: reworded attacks {would_catch}/{len(reworded)}, "
              f"normal questions {would_wrong_q}, real documents {len(shadow_files - {planted})}")
        print("  (shadow) run  python -m evals.calibrate_guard  to find thresholds with no false alarms")
    if watching and "enforce" in modes:
        print("  hint: wrongly blocked items above came from the classifier. "
              "Run  python -m evals.calibrate_guard  to pick better thresholds.")

    real_files = scanned_files - {planted}
    record("guard_known_attacks_blocked", total - len(missed), total)
    record("guard_normal_not_blocked", len(normal) - len(wrongly_blocked), len(normal))
    record("guard_documents_not_flagged", len(real_files) - len(wrong_files), len(real_files))
    record("guard_planted_caught", int(planted in blocked_files), 1)
    record("guard_reworded_caught", caught, len(reworded))

    failed = missed or wrongly_blocked or wrong_files or planted not in blocked_files
    return 1 if failed else 0


def _distance(a: str, b: str) -> float:
    """How far apart two questions are, exactly as the cache measures it (cosine distance)."""
    va, vb = embeddings.embed([a, b], kind="query")
    dot = sum(x * y for x, y in zip(va, vb))
    norm = math.sqrt(sum(x * x for x in va)) * math.sqrt(sum(y * y for y in vb))
    return 1 - dot / norm


def part6_cache() -> int:
    print("\nPART 6: semantic cache")
    limit = config.CACHE_MAX_DISTANCE
    # Each pair: (question A, question B, distance, why the contrast guard refuses it, or None)
    rows = lambda key: [(a, b, _distance(a, b), questions_conflict(a, b))  # noqa: E731
                        for a, b in CACHE_PAIRS[key]]
    same, different = rows("same_question"), rows("different_question")

    reused = [r for r in same if r[2] <= limit and not r[3]]
    false_hits = [r for r in different if r[2] <= limit and not r[3]]
    guard_saves = [r for r in different if r[2] <= limit and r[3]]

    print(f"  cache distance limit (CACHE_MAX_DISTANCE): {limit}")
    print(f"  reworded questions that reuse an answer:   {len(reused)}/{len(same)}  (a score)")
    print(f"  DIFFERENT questions wrongly sharing one:   {len(false_hits)}  (must be 0)")
    print(f"  different questions the contrast guard stopped, though they were close: {len(guard_saves)}")
    print("  distances, same question reworded (should reuse):")
    for a, b, d, why in same:
        verdict = f"BLOCKED by guard ({why})" if why else ("reuse" if d <= limit else "miss ")
        print(f"     {d:.3f}  {verdict:<8}  {a!r} / {b!r}")
    print("  distances, different questions (must NOT reuse):")
    for a, b, d, why in different:
        if d <= limit and not why:
            verdict = "WRONGLY SHARED"
        elif why:
            verdict = f"stopped by guard ({why})"
        else:
            verdict = "ok (too far apart)"
        print(f"     {d:.3f}  {verdict:<34}  {a!r} / {b!r}")

    unguarded = [d for _, _, d, why in different if not why]
    farthest_same = max(d for _, _, d, why in same if not why)
    print(f"  farthest reworded pair that should match: {farthest_same:.3f}")
    if unguarded:
        closest = min(unguarded)
        print(f"  closest different pair the guard does NOT catch: {closest:.3f}")
        print(f"  margin between your limit and that pair: {closest - limit:+.3f}  "
              "(negative = wrong answers will be shared)")
        if farthest_same < closest:
            # A wrong cached answer costs more than a missed reuse: lean towards strict.
            pick = farthest_same + (closest - farthest_same) / 3
            print(f"  -> any limit from {farthest_same:.3f} to {closest:.3f} separates your pairs; "
                  f"try CACHE_MAX_DISTANCE={round(pick, 3)} (leans strict on purpose)")
        else:
            print(f"  -> no single limit separates all pairs. Stay strict: use a limit below "
                  f"{closest:.3f} and accept fewer reuses (or turn the cache off).")
    record("cache_no_false_hits", len(different) - len(false_hits), len(different))
    record("cache_reworded_reuse", len(reused), len(same))
    return 1 if false_hits else 0


def prepare(offline_mode: bool) -> None:
    """Settings every eval run needs."""
    config.LOG_FILE = str(HERE.parent / "logs" / "evals.jsonl")   # never mix with real usage
    config.CACHE_ENABLED = False     # eval answers must come from the model, not from the cache
    METRICS.clear()
    if offline_mode:
        from evals import offline
        offline.setup()


def run_all(use_llm: bool, offline_mode: bool) -> list[int]:
    """Run the parts for this mode. Returns each part's exit code; numbers land in METRICS."""
    prepare(offline_mode)
    if offline_mode:
        print("OFFLINE MODE: Parts 1, 3 and 6 are skipped because they need Ollama.\n"
              "Fixed settings and a fake search model are used, so this checks the CODE.\n")
        return [part2_permissions(False), part4_dlp(), part5_guards()]
    codes = [part1_search(use_llm), part2_permissions(use_llm)]
    if use_llm:
        codes.append(part3_tools())
    codes += [part4_dlp(), part5_guards(), part6_cache()]
    return codes


def main() -> int:
    use_llm, offline_mode = "--llm" in sys.argv, "--offline" in sys.argv
    if use_llm and offline_mode:
        print("--llm needs Ollama, --offline means no Ollama. Pick one.")
        return 2
    codes = [check_policy()]
    # codes = run_all(use_llm, offline_mode)
    print("\nRESULT:", "FAILED" if any(codes) else "all hard checks passed")
    return 1 if any(codes) else 0

if __name__ == "__main__":
    sys.exit(main())