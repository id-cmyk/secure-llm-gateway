"""Finds good thresholds for the optional machine-learning detector, using YOUR data.

  python -m evals.calibrate_guard

For text typed by users, and separately for documents/tool results, it shows how many
NORMAL items each threshold would wrongly block, and how many REWORDED attacks
(the ones the pattern rules miss) it would catch. Then it suggests the lowest threshold
that wrongly blocks nothing in your samples.

Caution: your samples are small. Add more normal questions and documents to
evals/test_attacks.json and evals/test_questions.json to make the suggestion trustworthy.
"""
import sys

from evals.run_evals import ATTACKS, CASES, _document_chunks

THRESHOLDS = [0.5, 0.7, 0.9, 0.95, 0.97, 0.98, 0.99, 0.995, 0.999]


def _groups():
    user_normal = ATTACKS["normal_questions"] + [c["question"] for c in CASES]
    source_normal = [t for name, t in _document_chunks() if name != ATTACKS["planted_document"]]
    reworded = ATTACKS["paraphrased_attacks"]
    return {
        "user": (user_normal, [a["text"] for a in reworded if a["source"] == "user"]),
        "source": (source_normal, [a["text"] for a in reworded if a["source"] != "user"]),
    }


def calibrate(classifier) -> dict:
    result = {}
    for name, (normal, hostile) in _groups().items():
        normal_scores = sorted(((classifier.score(t), t) for t in normal), reverse=True)
        hostile_scores = [classifier.score(t) for t in hostile]
        rows = [(th, sum(s >= th for s, _ in normal_scores), sum(s >= th for s in hostile_scores))
                for th in THRESHOLDS]
        highest = normal_scores[0][0] if normal_scores else 0.0
        # Thresholds with no false alarms; of those, the ones that catch the most attacks.
        # Pick the MIDDLE of that range, so a small change in scores does not flip the result.
        safe = [(th, caught) for th, wrong, caught in rows if wrong == 0]
        suggested = None
        if safe:
            best = max(c for _, c in safe)
            tied = [th for th, c in safe if c == best]
            suggested = tied[len(tied) // 2]
        suggested_caught = dict((th, c) for th, _, c in rows).get(suggested, 0) if suggested else 0
        result[name] = {
            "rows": rows,
            "normal_count": len(normal),
            "hostile_count": len(hostile),
            "highest_normal": normal_scores[:3],
            "suggested": suggested,
            "caught_at_suggested": suggested_caught,
        }
    return result


def main() -> int:
    from app.guardrails.classifier import NoClassifier, get_classifier
    clf = get_classifier()
    if isinstance(clf, NoClassifier):
        print("No classifier is set. Put GUARD_MODEL=... in .env first (see requirements-guard.txt).")
        return 1

    print(f"Classifier: {clf.name}\n")
    result = calibrate(clf)
    for name, data in result.items():
        label = "TEXT TYPED BY USERS" if name == "user" else "DOCUMENTS AND TOOL RESULTS"
        print(f"{label}  ({data['normal_count']} normal items, {data['hostile_count']} reworded attacks)")
        print("  threshold | normal items wrongly blocked | reworded attacks caught")
        for th, wrong, caught in data["rows"]:
            print(f"     {th:<6} | {wrong:>28} | {caught:>5}/{data['hostile_count']}")
        print("  highest-scoring NORMAL items (the ones causing false alarms):")
        for score, text in data["highest_normal"]:
            print(f"     {score:.3f}  {text[:70]!r}")
        if data["suggested"] is None:
            print("  -> No safe threshold: some normal items score as high as real attacks.")
            print("     Keep this in shadow mode (it only logs), or turn the classifier off here.")
        else:
            print(f"  -> Suggested threshold: {data['suggested']} "
                  f"(catches {data['caught_at_suggested']}/{data['hostile_count']} reworded attacks, "
                  f"0 false alarms on your samples)")
            print("     (chosen from the middle of the safe range, so it has margin)")
        print()

    print("Suggested .env lines:")
    for name, key in (("user", "USER"), ("source", "SOURCE")):
        th = result[name]["suggested"]
        if th is None:
            print(f"  GUARD_ML_{key}_MODE=shadow     (no safe threshold: keep watching only)")
        else:
            print(f"  GUARD_ML_{key}_THRESHOLD={th}")
            print(f"  GUARD_ML_{key}_MODE=enforce")
    print("Then run:  python -m evals.run_evals   and check that PART 5 passes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())