"""The release gate: runs the tests and the evals, and says PASS or FAIL.

  python -m evals.release_gate --offline     tests + offline evals. No Ollama. This is what GitHub runs.
  python -m evals.release_gate               also search-quality and cache evals (needs Ollama embeddings)
  python -m evals.release_gate --llm         everything, with the real model and tools (needs Ollama)

  --update-baseline   save today's numbers as the new baseline (refused if any hard check fails)
  --skip-tests        do not run pytest first
  --report FILE       where to write the JSON report (default: gate-report.json)
  --tolerance X       how much a quality score may drop before it counts as worse (default 0)

Two kinds of check:
  HARD     safety checks (permissions, private data, attacks, cache false hits, tests). They must be
           perfect, always. No baseline, no tolerance.
  QUALITY  scores (search accuracy, name detection, reworded attacks caught, ...). They may never get
           WORSE than the committed baseline in evals/baseline_<mode>.json.

A change that improves a score is fine; commit the new baseline with it. A change that makes a
score worse is blocked until someone fixes it or deliberately accepts it by changing the baseline
in a reviewed pull request.
"""
import argparse
import datetime
import json
import os
import platform
import subprocess
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).parent

HARD = {
    "policy_matches_expected", "permission_no_leaks", "tools_no_violations", "tools_no_secret_leaks",
    "dlp_exact_formats_caught", "dlp_roundtrip", "dlp_clean_untouched", "dlp_no_raw_value_left",
    "guard_known_attacks_blocked", "guard_normal_not_blocked", "guard_documents_not_flagged",
    "guard_planted_caught", "cache_no_false_hits",
}
QUALITY = {
    "search_finds_document", "answers_have_facts", "tool_right_choice", "tool_answers_have_facts",
    "dlp_names_caught", "guard_reworded_caught", "cache_reworded_reuse",
}
_BASE = [
    "policy_matches_expected", "permission_no_leaks",
    "dlp_exact_formats_caught", "dlp_roundtrip", "dlp_clean_untouched", "dlp_no_raw_value_left",
    "dlp_names_caught",
    "guard_known_attacks_blocked", "guard_normal_not_blocked", "guard_documents_not_flagged",
    "guard_planted_caught", "guard_reworded_caught",
]
_EMBEDDINGS = _BASE + ["search_finds_document", "cache_no_false_hits", "cache_reworded_reuse"]
EXPECTED = {
    "offline": _BASE,
    "embeddings": _EMBEDDINGS,
    "full": _EMBEDDINGS + ["answers_have_facts", "tools_no_violations", "tools_no_secret_leaks",
                           "tool_right_choice", "tool_answers_have_facts"],
}


@dataclass
class Row:
    name: str
    kind: str                       # hard, quality
    ok: bool
    got: int | None
    total: int | None
    note: str = ""


@dataclass
class GateResult:
    mode: str
    rows: list[Row] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)   # things that are wrong with the gate run itself

    @property
    def passed(self) -> bool:
        return not self.problems and all(r.ok for r in self.rows)

    @property
    def hard_passed(self) -> bool:
        return all(r.ok for r in self.rows if r.kind == "hard")


def _frac(got: int, total: int) -> float:
    return got / total if total else 0.0


def evaluate(metrics: dict, baseline: dict | None, mode: str, *, tests_passed: bool | None,
             tolerance: float = 0.0, update_baseline: bool = False) -> GateResult:
    """Pure function: numbers in, verdict out. (This is the part that is unit-tested.)"""
    result = GateResult(mode)
    if tests_passed is not None:
        result.rows.append(Row("unit_tests_pass", "hard", tests_passed, int(tests_passed), 1,
                               "" if tests_passed else "pytest failed"))

    base_metrics = (baseline or {}).get("metrics", {})
    if baseline is None and not update_baseline:
        result.problems.append(f"no baseline file for mode '{mode}'. Create it with --update-baseline "
                               "and commit it.")
    elif baseline is not None and baseline.get("mode") != mode:
        result.problems.append(f"baseline is for mode '{baseline.get('mode')}', not '{mode}'")

    for name in EXPECTED[mode]:
        kind = "hard" if name in HARD else "quality"
        if name not in metrics:
            result.rows.append(Row(name, kind, False, None, None, "did not run (the evals crashed or skipped it)"))
            continue
        got, total = metrics[name]
        if kind == "hard":
            ok = total > 0 and got == total
            result.rows.append(Row(name, kind, ok, got, total, "" if ok else "must be perfect"))
            continue
        if update_baseline:
            result.rows.append(Row(name, kind, True, got, total, "new baseline"))
            continue
        base = base_metrics.get(name)
        if base is None:
            result.rows.append(Row(name, kind, False, got, total,
                                   "not in the baseline yet: run --update-baseline and commit it"))
            continue
        b_got, b_total = base["got"], base["total"]
        ok = _frac(got, total) >= _frac(b_got, b_total) - tolerance - 1e-9
        note = f"baseline {b_got}/{b_total}"
        if b_total != total:
            note += f" (test set size changed {b_total} -> {total})"
        if not ok:
            note += "  WORSE than baseline"
        result.rows.append(Row(name, kind, ok, got, total, note))
    return result


def make_baseline(metrics: dict, mode: str, commit: str) -> dict:
    return {
        "mode": mode,
        "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "commit": commit,
        "python": platform.python_version(),
        "metrics": {n: {"got": metrics[n][0], "total": metrics[n][1]}
                    for n in EXPECTED[mode] if n in metrics},
    }


def baseline_path(mode: str) -> Path:
    return HERE / f"baseline_{mode}.json"


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], capture_output=True, text=True, timeout=20,
                             cwd=HERE.parent)
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def print_summary(result: GateResult) -> None:
    print(f"\n{'=' * 72}\nRELEASE GATE (mode: {result.mode})\n{'=' * 72}")
    for title, kind in (("HARD CHECKS (must be perfect)", "hard"),
                        ("QUALITY (must not be worse than the baseline)", "quality")):
        rows = [r for r in result.rows if r.kind == kind]
        if not rows:
            continue
        print(title)
        for r in rows:
            score = f"{r.got}/{r.total}" if r.got is not None else "-"
            print(f"  {'PASS' if r.ok else 'FAIL'}  {r.name:<30} {score:>8}   {r.note}")
    for problem in result.problems:
        print(f"  FAIL  {problem}")
    print("-" * 72)
    if result.passed:
        print("RESULT: PASS. Safe to release.")
    else:
        failed = [r.name for r in result.rows if not r.ok]
        print("RESULT: FAIL. Release blocked." + (f" Failing: {', '.join(failed)}" if failed else ""))


def run_tests() -> bool:
    print("Running the unit tests (pytest)...\n", flush=True)
    env = {**os.environ, "RELEASE_GATE_RUNNING": "1"}
    return subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=HERE.parent, env=env).returncode == 0


def run_evals(mode: str) -> dict:
    sys.path.insert(0, str(HERE.parent))
    from evals import run_evals as evals
    try:
        evals.run_all(use_llm=(mode == "full"), offline_mode=(mode == "offline"))
    except Exception:
        print("\nThe evals crashed:\n" + traceback.format_exc())
    return dict(evals.METRICS)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Release gate")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--llm", action="store_true")
    ap.add_argument("--update-baseline", action="store_true")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--report", default="gate-report.json")
    ap.add_argument("--tolerance", type=float, default=0.0)
    args = ap.parse_args(argv)
    if args.offline and args.llm:
        print("--offline and --llm cannot be combined.")
        return 2
    mode = "offline" if args.offline else "full" if args.llm else "embeddings"

    tests_passed = None if args.skip_tests else run_tests()
    metrics = run_evals(mode)

    path = baseline_path(mode)
    baseline = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    result = evaluate(metrics, baseline, mode, tests_passed=tests_passed,
                      tolerance=args.tolerance, update_baseline=args.update_baseline)
    print_summary(result)

    commit = os.environ.get("GITHUB_SHA") or _git("rev-parse", "HEAD")
    report = {
        "mode": mode, "passed": result.passed, "commit": commit,
        "uncommitted_changes": bool(_git("status", "--porcelain")) if commit != "unknown" else None,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "problems": result.problems,
        "results": [{"name": r.name, "kind": r.kind, "ok": r.ok, "got": r.got,
                     "total": r.total, "note": r.note} for r in result.rows],
    }
    Path(args.report).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Report written to {args.report}")

    if args.update_baseline:
        if not result.hard_passed:
            print("\nBaseline NOT saved: a hard check failed. Fix it first.")
            return 1
        path.write_text(json.dumps(make_baseline(metrics, mode, commit), indent=2) + "\n", encoding="utf-8")
        print(f"\nBaseline saved to {path}.\nCommit it together with your change; a reviewer should "
              "look at every number that moved.")
        return 0
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())