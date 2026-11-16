"""A safety net for the semantic cache.

Embedding models blur OPPOSITES: "when does the office open" and "when does the office
close" look almost identical to them. A cache that trusts distance alone would hand out the
wrong answer. So before reusing an answer we also compare what the two questions SAY:

  * different numbers            ("up to 500 dollars" vs "up to 2,000 dollars")
  * one has a negation           ("when travelling" vs "when NOT travelling")
  * opposite words               (open/close, before/after, above/below, ...)
  * a different audience         (employees vs managers)

This list is small and written by hand, so it WILL miss some opposites. It is a net under the
distance limit, not a replacement for it. Add word groups when the evals show a miss.
"""
import re

_NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
_WORD = re.compile(r"[a-z]+")

NEGATIONS = {
    "not", "no", "never", "without", "cannot", "cant", "isnt", "arent", "dont", "doesnt", "wont",
    "didnt", "wasnt", "werent", "shouldnt", "couldnt", "wouldnt", "nor", "none", "neither",
    "nobody", "nothing",
}

# Each pair: words on one side, words on the other. Using one side while the other question
# uses the opposite side means the questions disagree.
OPPOSITES = [
    ({"open", "opens", "opening", "opened"}, {"close", "closes", "closing", "closed", "shut"}),
    ({"before", "earlier", "prior", "preceding"}, {"after", "later", "following", "subsequent"}),
    ({"above", "over", "exceeds", "exceeding", "more", "greater", "higher", "maximum", "max", "most", "upper"},
     {"below", "under", "less", "fewer", "lower", "minimum", "min", "least"}),
    ({"allowed", "permitted", "allow", "allows", "permit", "mandatory", "required"},
     {"forbidden", "prohibited", "banned", "disallowed", "optional", "voluntary"}),
    ({"start", "starts", "begin", "begins", "beginning", "starting"},
     {"end", "ends", "finish", "finishes", "ending", "expire", "expires"}),
    ({"increase", "increases", "raise", "raises", "add", "adds", "grow"},
     {"decrease", "decreases", "reduce", "reduces", "remove", "removes", "cut", "cuts", "shrink"}),
    ({"first", "earliest", "initial"}, {"last", "latest", "final"}),
    ({"employee", "employees", "staff"},
     {"manager", "managers", "contractor", "contractors", "intern", "interns", "admin", "admins",
      "visitor", "visitors", "guest", "guests", "customer", "customers", "director", "directors"}),
]


def _words(text: str) -> set[str]:
    text = text.lower().replace("\u2019", "'").replace("n't", "nt")
    return set(_WORD.findall(text))


def _numbers(text: str) -> set[str]:
    return {n.replace(",", "") for n in _NUMBER.findall(text)}


def questions_conflict(a: str, b: str) -> str | None:
    """Return a short reason if the two questions ask for different things, else None."""
    if _numbers(a) != _numbers(b):
        return "numbers_differ"
    wa, wb = _words(a), _words(b)
    if bool(wa & NEGATIONS) != bool(wb & NEGATIONS):
        return "negation_differs"
    for left, right in OPPOSITES:
        a_left, a_right, b_left, b_right = wa & left, wa & right, wb & left, wb & right
        if (a_left and b_right and not a_right and not b_left) or \
           (a_right and b_left and not a_left and not b_right):
            return "opposite_words"
    return None