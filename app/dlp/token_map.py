"""The reversible map: real value <-> placeholder, for ONE request only.

  "Email marcus@x.com"  --redact-->  "Email <EMAIL_1>"   (this is all the model sees)
  "Sent to <EMAIL_1>"   --rehydrate-->  "Sent to marcus@x.com"   (only if allowed)

The map lives in memory for the length of one request and is never saved or logged.
Every entry remembers where the value came from (its origin):
  user   - the person typed it themselves        -> they may always see it again
  source - it came from a document or a tool     -> shown only if their role allows it
  model  - the model produced it on its own      -> never shown (it was not supposed to know it)
"""
import re
from dataclasses import dataclass

from app.dlp.detector import LABELS, detect

_LABEL_NAMES = sorted(set(LABELS.values()))
_TOKEN_RE = re.compile(r"<\s*(" + "|".join(_LABEL_NAMES) + r")_(\d+)\s*>", re.IGNORECASE)


@dataclass
class Entry:
    token: str
    label: str
    value: str
    origin: str


def _neutralize(text: str) -> str:
    """Stop anyone (or any document) from smuggling in fake tokens like <EMAIL_1>."""
    return _TOKEN_RE.sub(lambda m: "\u2039" + m.group(0)[1:-1] + "\u203a", text)


class TokenMap:
    def __init__(self):
        self._by_key: dict[tuple, Entry] = {}
        self._by_token: dict[str, Entry] = {}
        self._counters: dict[str, int] = {}

    def _token_for(self, label: str, value: str, origin: str) -> str:
        key = (label, value.strip().lower())
        entry = self._by_key.get(key)
        if entry is None:
            n = self._counters.get(label, 0) + 1
            self._counters[label] = n
            entry = Entry(f"<{label}_{n}>", label, value, origin)
            self._by_key[key] = entry
            self._by_token[entry.token] = entry
        elif origin == "user" and entry.origin != "user":
            entry.origin = "user"  # the person typed it, so it is theirs to see
        return entry.token

    # ---------- hiding ----------
    def redact(self, text: str, origin: str = "user") -> str:
        """Replace private values with placeholders. Same value = same placeholder."""
        return self.redact_raw(_neutralize(text or ""), origin)

    def mask_output(self, text: str) -> str:
        """Check the model's answer for private data it produced on its own."""
        saved: list[str] = []

        def keep(m):
            saved.append(m.group(0))
            return f"\u27e6{len(saved) - 1}\u27e7"

        protected = _TOKEN_RE.sub(keep, text or "")
        masked = self.redact_raw(protected, origin="model")
        for i, original in enumerate(saved):
            masked = masked.replace(f"\u27e6{i}\u27e7", original)
        return masked

    def redact_raw(self, text: str, origin: str) -> str:
        out = text
        for f in sorted(detect(text), key=lambda f: f.start, reverse=True):
            token = self._token_for(f.label, text[f.start:f.end], origin)
            out = out[: f.start] + token + out[f.end :]
        return out

    # ---------- showing ----------
    def rehydrate(self, text: str, can_see_source: bool = False) -> str:
        """Put real values back, following the origin rules above."""
        def swap(m):
            label, n = m.group(1).upper(), m.group(2)
            entry = self._by_token.get(f"<{label}_{n}>")
            if entry is None:
                return f"[{label} hidden]"
            if entry.origin == "user" or (entry.origin == "source" and can_see_source):
                return entry.value
            return f"[{entry.label} hidden]"

        return _TOKEN_RE.sub(swap, text or "")

    def rehydrate_args(self, obj):
        """Tool arguments: the model writes <PERSON_1>, the tool needs the real name.
        Model-invented values are never restored."""
        if isinstance(obj, str):
            def swap(m):
                entry = self._by_token.get(f"<{m.group(1).upper()}_{m.group(2)}>")
                return entry.value if entry and entry.origin in ("user", "source") else m.group(0)
            return _TOKEN_RE.sub(swap, obj)
        if isinstance(obj, dict):
            return {k: self.rehydrate_args(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.rehydrate_args(v) for v in obj]
        return obj

    def has_origin(self, origin: str) -> bool:
        """Did any private value in this request come from that origin (user, source or model)?"""
        return any(e.origin == origin for e in self._by_token.values())

    def counts(self) -> dict[str, int]:
        """How many of each kind were found. Safe to log (no values)."""
        return dict(self._counters)