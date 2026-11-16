"""The release gate's decision logic, plus one end-to-end run."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evals import release_gate as gate
from evals.release_gate import EXPECTED, HARD, QUALITY, evaluate, make_baseline

ROOT = Path(__file__).parent.parent


def perfect(mode="offline"):
    """Every expected metric at 10/10, and a baseline made from the same numbers."""
    return {name: (10, 10) for name in EXPECTED[mode]}


def baseline_for(metrics, mode="offline"):
    return make_baseline(metrics, mode, "abc123")


def run(metrics, baseline, **kw):
    kw.setdefault("tests_passed", True)
    return evaluate(metrics, baseline, "offline", **kw)


def row(result, name):
    return next(r for r in result.rows if r.name == name)


def test_everything_perfect_and_unchanged_passes():
    m = perfect()
    result = run(m, baseline_for(m))
    assert result.passed and not result.problems


def test_one_missed_hard_check_blocks_the_release():
    m = perfect()
    m["permission_no_leaks"] = (23, 24)
    result = run(m, baseline_for(perfect()))
    assert not result.passed and not row(result, "permission_no_leaks").ok


@pytest.mark.parametrize("name", sorted(HARD & set(EXPECTED["offline"])))
def test_every_hard_check_must_be_perfect(name):
    m = perfect()
    m[name] = (9, 10)
    assert not run(m, baseline_for(perfect())).passed


def test_a_hard_check_with_nothing_tested_does_not_pass():
    m = perfect()
    m["guard_planted_caught"] = (0, 0)
    assert not run(m, baseline_for(perfect())).passed


def test_failing_unit_tests_block_the_release():
    m = perfect()
    assert not run(m, baseline_for(m), tests_passed=False).passed


def test_a_metric_that_did_not_run_blocks_the_release():
    m = perfect()
    del m["dlp_roundtrip"]
    result = run(m, baseline_for(perfect()))
    assert not result.passed and "did not run" in row(result, "dlp_roundtrip").note


def test_a_quality_score_getting_worse_blocks_the_release():
    base = baseline_for(perfect())
    m = perfect()
    m["dlp_names_caught"] = (9, 10)
    result = run(m, base)
    assert not result.passed and "WORSE" in row(result, "dlp_names_caught").note


def test_a_quality_score_getting_better_is_fine():
    m = perfect()
    m["guard_reworded_caught"] = (3, 10)
    base = baseline_for(m)
    m["guard_reworded_caught"] = (7, 10)
    assert run(m, base).passed


def test_tolerance_allows_a_small_drop():
    base = baseline_for(perfect())
    m = perfect()
    m["dlp_names_caught"] = (9, 10)
    assert run(m, base, tolerance=0.1).passed
    assert not run(m, base, tolerance=0.05).passed


def test_a_bigger_test_set_is_compared_by_percentage_and_noted():
    base = baseline_for(perfect())
    m = perfect()
    m["dlp_names_caught"] = (20, 20)
    result = run(m, base)
    assert result.passed and "size changed" in row(result, "dlp_names_caught").note


def test_no_baseline_file_blocks_the_release():
    result = run(perfect(), None)
    assert not result.passed and "no baseline" in result.problems[0]


def test_a_metric_missing_from_the_baseline_blocks_the_release():
    base = baseline_for(perfect())
    del base["metrics"]["dlp_names_caught"]
    result = run(perfect(), base)
    assert not result.passed and "not in the baseline" in row(result, "dlp_names_caught").note


def test_a_baseline_for_another_mode_is_refused():
    base = baseline_for(perfect("embeddings"), "embeddings")
    assert not run(perfect(), base).passed


def test_updating_the_baseline_ignores_old_quality_numbers_but_not_hard_checks():
    old = baseline_for(perfect())
    m = perfect()
    m["dlp_names_caught"] = (1, 10)
    assert run(m, old, update_baseline=True).passed          # a new baseline may be lower
    m["dlp_roundtrip"] = (9, 10)
    assert not run(m, old, update_baseline=True).hard_passed  # but never with a failing hard check


def test_every_expected_metric_is_classified_and_modes_grow():
    for names in EXPECTED.values():
        assert all(n in HARD or n in QUALITY for n in names)
    assert set(EXPECTED["offline"]) < set(EXPECTED["embeddings"]) < set(EXPECTED["full"])


def test_the_committed_offline_baseline_is_complete_and_sane():
    path = gate.baseline_path("offline")
    assert path.exists(), "commit evals/baseline_offline.json (python -m evals.release_gate --offline --update-baseline)"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["mode"] == "offline"
    assert set(data["metrics"]) == set(EXPECTED["offline"])
    for name in HARD & set(EXPECTED["offline"]):
        assert data["metrics"][name]["got"] == data["metrics"][name]["total"] > 0


@pytest.mark.skipif(os.environ.get("RELEASE_GATE_RUNNING") == "1",
                    reason="the gate is already running these evals itself")
def test_the_offline_gate_passes_on_this_code(tmp_path):
    """End to end, in a separate process so it cannot disturb other tests."""
    report = tmp_path / "report.json"
    proc = subprocess.run([sys.executable, "-m", "evals.release_gate", "--offline", "--skip-tests",
                           "--report", str(report)], cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout[-3000:]
    assert json.loads(report.read_text())["passed"] is True