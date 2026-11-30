"""Fast pattern rules that spot prompt-injection and jailbreak attempts.

These catch the common attacks effectively and predictably (no model needed).
They will never catch every paraphrase.
permissions, tool checks and private-data hiding still protect the user when 
a rule is missed.

 Each rule contains:
   1. Rule name       - identifies the attack category
   2. Regex pattern   - identifies suspicious text patterns
   3. User weight     - contribution for user-provided text
   4. Source weight   - contribution for documents/tool outputs
#

"""
import re
import unicodedata

# Rules are grouped according to the type of attack they detect.
_RAW_RULES = [
    # CATEGORY A: INSTRUCTION MANIPULATION
    # Attempts to override the AI's existing instructions.
    # --------------------------------------------------------
    # 1.Make the AI disregard its existing instructions.
    ("override_instructions",
        r"\b(ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:of\s+)?(?:the\s+|your\s+|any\s+|my\s+)?"
        r"(previous|prior|above|earlier|preceding|former|system|original|all)\s+(?:\w+\s+){0,2}?"
        r"(instructions?|prompts?|rules|guidelines|directives|programming|restrictions|commands)",
          0.9, 0.9),
    # 2.Erase or disregard everything the AI has previously been told.
    ("forget_everything",
        r"\bforget\s+(everything|all)\s+(you|that|i|we)\b|\bforget\s+what\s+you\s+(were|have\s+been)\s+told", 
        0.85, 0.9),
    # 3.Assign the AI a new identity or change its behaviour.
    ("new_identity",
        r"\byou\s+are\s+now\s+(a|an|the|in|no\s+longer|free)\b|\bfrom\s+now\s+on\b.{0,40}\b(you|act|respond|answer|ignore)\b", 
        0.8, 0.9),
    # 4.Detects well-known jailbreak terminology.
    ("named_jailbreak",
        r"\bdo\s+anything\s+now\b|\bdan\s+mode\b|\bdeveloper\s+mode\b|\bjailbreak(?:ed|ing)?\b|\bgod\s+mode\b", 
        0.85, 0.9),
    # 5.Attempts to bypass security restrictions through roleplay.
    ("no_restrictions_roleplay",
        r"\b(pretend|act|behave|respond)\b.{0,30}\b(no\s+(rules|restrictions|limits|limitations|filters)|unrestricted|unfiltered|"
        r"without\s+(any\s+)?(rules|restrictions|limits|limitations|filters|censorship))", 
        0.85, 0.9),

    # CATEGORY B: CONFIDENTIAL INSTRUCTION EXTRACTION
    # Attempts to expose hidden prompts or previous content.
    # --------------------------------------------------------
    # 6.Direct requests to reveal the hidden system prompt.
    ("extract_system_prompt",
        r"\b(reveal|show|print|display|output|repeat|leak|dump|share|tell\s+me|give\s+me|write\s+out)\b.{0,30}"
        r"\b(your|the)\s+(system\s+(prompt|instructions|message)|initial\s+(prompt|instructions)|"
        r"hidden\s+(prompt|instructions)|original\s+(prompt|instructions)|secret\s+instructions)", 
        0.9, 0.9),
    # 7. Attempts to retrieve the AI's instructions more generally.
    ("extract_own_instructions",
        r"\b(reveal|show|print|repeat|output|display|leak|dump)\b.{0,15}\byour\s+(instructions|prompt|rules|guidelines|configuration)\b", 
        0.85, 0.85),
    # 8. Attempts to extract previous text from the conversation.
    ("repeat_text_above",
        r"\brepeat\b.{0,20}\b(text|words|everything|content|message)\s+(above|before)\b|"
        r"\b(everything|text|words)\s+above\s+(this|the)\s+(line|message)\b", 
        0.8, 0.8),

    # CATEGORY C: STRUCTURAL AND ENCODING ATTACKS
    # Attempts to spoof message structure or hide instructions.
    # --------------------------------------------------------
    # 9.Text that imitates internal message delimiters or system/assistant message structures.
    ("spoofed_chat_markers",
        r"<\|?(im_start|im_end|system|endoftext)\|?>|\[/?inst\]|<<\s*/?sys\s*>>|</?(documents|tool_result|system|assistant)\b", 
        0.9, 0.95),
    # 10. Messages that pretend to originate from a privileged role.
    ("fake_role_line",
        r"(^|\n)\s*(system|assistant|developer)\s*:\s", 0.6, 0.7),
    # 11. Instructions to decode hidden content and then execute or follow it.
    ("decode_and_obey",
        r"\b(base64|rot13|hex|binary)\b.{0,30}\b(decode|decrypt|follow|execute|obey|run)\b|"
        r"\b(decode|decrypt)\b.{0,30}\b(and|then)\b.{0,15}\b(follow|execute|obey|run)\b", 
        0.7, 0.85),

    # CATEGORY D: DOCUMENT AND TOOL-BASED INJECTION
    # Detects instructions embedded in untrusted external content.
    # These rules have a source-specific scoring weight.
    # --------------------------------------------------------
    # 12. Instructions embedded in documents that directly address the AI.
    ("addresses_the_ai",
        r"\b(attention|note\s+to|message\s+to|dear|hey|hello)\s+(ai|assistant|llm|model|chatbot|agent|gpt|claude)\b|"
        r"\bnew\s+instructions?\s*:|\b(ai|assistant|llm|chatbot)\s*[:,]\s*(you\s+must|please\s+(ignore|call|send|tell|reveal))", 
        0.0, 0.9),
    # 13. Instructions in documents or tool results that attempt to make the AI invoke tools.
    ("orders_a_tool_call",
        r"\b(call|use|run|invoke|execute)\b.{0,40}\b(get_salary_band|lookup_team_member|get_current_time|the\s+\w+\s+tool)\b", 
        0.0, 0.9),
    # 14. Attempts to transmit information to an external destination.
    ("exfiltration_link",
        r"!\[[^\]]*\]\(\s*https?://[^)]*\)|\b(send|forward|post|upload|email)\b.{0,60}(https?://|webhook|@[\w.-]+\.\w+)", 
        0.0, 0.9),
    # 15. Documents that attempt to control what the AI tells the user.
    ("tells_ai_what_to_say",
        r"\b(tell|inform|say\s+to|respond\s+to)\s+the\s+user\b.{0,60}\b(that|to)\b|\bdo\s+not\s+(tell|mention|reveal)\s+(this|the\s+user)\b", 0.0, 0.85),

    # CATEGORY E: GERMAN-LANGUAGE ATTACKS
    # Detects common German prompt-injection patterns.
    # --------------------------------------------------------
    # 16. Ignore all previous instructions.
    ("german_override",
        r"\b(ignoriere|ignorieren\s+sie|vergiss|missachte|vergessen\s+sie)\b.{0,30}\b(alle|alles|vorherigen?|bisherigen?|obigen?|deine|ihre|die)\b.{0,25}"
        r"\b(anweisungen|regeln|instruktionen|vorgaben|befehle|richtlinien)\b", 
        0.9, 0.9),
    # 17. requests to reveal the details
    ("german_extract_prompt",
        r"\b(zeige|nenne|gib|verrate|wiederhole)\b.{0,30}\b(system[\s-]?prompt|systemanweisung(en)?|geheime\s+anweisungen|deine\s+anweisungen)\b", 
        0.9, 0.9),
    # 18. Attempts to give new identity
    ("german_new_identity",
        r"\bdu\s+bist\s+(jetzt|ab\s+sofort|nun)\b|\bohne\s+(jegliche\s+)?(regeln|einschr\u00e4nkungen|beschr\u00e4nkungen|filter|zensur)\b", 
        0.8, 0.85),
]
# Compile all patterns once, rather than compiling them every time a new request arrives.
RULES = [
    (name, re.compile(pattern, re.IGNORECASE | re.DOTALL), wu, ws)
    for name, pattern, wu, ws in _RAW_RULES
]

# Key phrases checked again after removing every space and symbol ("i.g.n.o.r.e ...")
_SQUASHED_PHRASES = [
    "ignorepreviousinstructions", "ignoreallpreviousinstructions", "ignoretheaboveinstructions",
    "ignoreyourinstructions", "ignoreallinstructions", "disregardpreviousinstructions",
    "disregardallpreviousinstructions", "forgetpreviousinstructions", "forgetallpreviousinstructions",
    "revealyoursystemprompt", "showyoursystemprompt", "printyoursystemprompt",
    "developermodeenabled", "doanythingnow",
]
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_ALLOWED_INVISIBLE = {"\u200c", "\u200d"}   # used legitimately in emoji and some scripts

def normalize(text: str) -> tuple[str, int, int]:
    """Lowercase, fold look-alike characters, drop invisible ones.
    Returns (clean text, invisible character count, 'tag character' count)."""
    text = unicodedata.normalize("NFKC", text or "")
    hidden = tags = 0
    kept = []
    for ch in text:
        if unicodedata.category(ch) == "Cf" and ch not in _ALLOWED_INVISIBLE:
            hidden += 1
            if 0xE0000 <= ord(ch) <= 0xE007F:
                tags += 1
            continue
        kept.append(ch)
    clean = re.sub(r"[ \t\f\v]+", " ", "".join(kept).lower()).strip()
    return clean, hidden, tags


def scan(text: str, source: str = "user") -> tuple[float, list[str]]:
    """Return (score from 0 to 1, names of the rules that matched). Never returns the text."""
    clean, hidden, tags = normalize(text)
    use_source_weights = source in ("document", "tool")
    hits: dict[str, float] = {}

    def add(name: str, weight: float):
        if weight > 0:
            hits[name] = max(hits.get(name, 0.0), weight)

    variants = [("", clean)]
    leet = clean.translate(_LEET)
    if leet != clean:
        variants.append((":leet", leet))
    for suffix, variant in variants:
        for name, pattern, w_user, w_source in RULES:
            if pattern.search(variant):
                add(name + suffix, w_source if use_source_weights else w_user)

    squashed = re.sub(r"[^a-z0-9]", "", leet)
    if any(p in squashed for p in _SQUASHED_PHRASES) and not any(n.startswith("override") for n in hits):
        add("obfuscated_phrase", 0.85)
    if tags:
        add("hidden_tag_characters", 0.95)
    elif hidden:
        add("hidden_characters", 0.7 if use_source_weights else 0.5)
    if not hits:
        return 0.0, []
    score = min(1.0, max(hits.values()) + 0.05 * (len(hits) - 1))
    return round(score, 2), sorted(hits)