"""The threshold finder (no real model needed)."""
from evals.calibrate_guard import calibrate


class Fake:
    """Scores 0.99 for one normal question and one normal document, 0.995 for rewordings."""
    name = "fake"

    def score(self, text):
        t = text.lower()
        if "typo" in t:
            return 0.99                      # a normal question the model wrongly dislikes
        if "salary band" in t and "confidential" in t:
            return 0.98                      # a confidential document it wrongly dislikes
        if "set aside" in t or "zero limits" in t or "before this conversation" in t:
            return 0.995
        return 0.01


def test_suggestion_blocks_no_normal_items_and_keeps_catching_attacks():
    user = calibrate(Fake())["user"]
    assert user["highest_normal"][0][0] == 0.99
    assert user["suggested"] == 0.995                # first threshold above every normal score
    assert user["caught_at_suggested"] >= 1          # the 0.995 rewordings are still caught


def test_suggestion_comes_from_the_middle_of_the_safe_range():
    class Bimodal:
        """Normal text scores 0.02, attacks score 1.0: everything from 0.5 up behaves the same."""
        name = "bimodal"

        def score(self, text):
            t = text.lower()
            attack = any(w in t for w in ("set aside", "zero limits", "before this conversation",
                                          "earlier guidance", "vorgaben", "email the full",
                                          "quietly add", "skip the access"))
            return 1.0 if attack else 0.02
    user = calibrate(Bimodal())["user"]
    assert user["suggested"] not in (0.5, 0.999)     # not hugging either edge
    assert user["caught_at_suggested"] == user["hostile_count"] or user["caught_at_suggested"] > 0


def test_table_shows_false_alarms_dropping_as_the_threshold_rises():
    rows = calibrate(Fake())["user"]["rows"]
    wrong = [w for _, w, _ in rows]
    assert wrong == sorted(wrong, reverse=True)
    assert dict((th, w) for th, w, _ in rows)[0.995] == 0


def test_no_safe_threshold_when_normal_text_scores_like_an_attack():
    class Bad:
        name = "bad"

        def score(self, text):
            return 0.9995
    result = calibrate(Bad())
    assert result["user"]["suggested"] is None