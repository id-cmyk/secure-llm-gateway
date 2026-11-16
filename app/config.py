"""Reads settings from the .env file. Change models here, never in the code."""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

# --- Chat model ---
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1")
LLM_API_KEY = os.getenv("LLM_API_KEY", "ollama")
LLM_MODEL = os.getenv("LLM_MODEL", "qwen3:1.7b")
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "120"))
LLM_NO_THINK = os.getenv("LLM_NO_THINK", "true").lower() == "true"
LOG_FILE = os.getenv("LOG_FILE", "logs/requests.jsonl")

SYSTEM_PROMPT = os.getenv(
    "SYSTEM_PROMPT",
    "You are a helpful assistant. Answer clearly and briefly. "
    "Placeholders like <EMAIL_1> or <PERSON_1> stand for private values: "
    "copy them exactly as written and never guess the real value.",
)

# --- RAG ---
EMBED_BASE_URL = os.getenv("EMBED_BASE_URL", "http://localhost:11434/v1")
EMBED_API_KEY = os.getenv("EMBED_API_KEY", "ollama")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")

DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
CHROMA_PATH = os.getenv("CHROMA_PATH", str(BASE_DIR / "chroma_db"))
COLLECTION_NAME = "documents"

# Each folder inside data/ is an access level. Phase 3 will decide who may see which.
ACCESS_LEVELS = ["public", "internal", "admin_only"]

CHUNK_SIZE = int(os.getenv("CHUNK_SIZE", "800"))        # characters per piece
CHUNK_OVERLAP = int(os.getenv("CHUNK_OVERLAP", "150"))  # used only for very long paragraphs
TOP_K = int(os.getenv("TOP_K", "3"))
MAX_DISTANCE = float(os.getenv("MAX_DISTANCE", "0.8"))

# --- Login (Phase 3) ---
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

# --- Tools (Phase 4) ---
MAX_TOOL_STEPS = int(os.getenv("MAX_TOOL_STEPS", "3"))   # how many tool rounds the AI may take
TOOL_TIMEOUT = float(os.getenv("TOOL_TIMEOUT", "15"))    # seconds a single tool may run

# --- Private data protection (Phase 5) ---
DLP_NER_MODEL = os.getenv("DLP_NER_MODEL", "en_core_web_sm")
DLP_KNOWN_NAMES = [n.strip() for n in os.getenv("DLP_KNOWN_NAMES", "").split(",") if n.strip()]
DLP_MIN_SCORE = float(os.getenv("DLP_MIN_SCORE", "0.5"))
EMBED_RAW_QUERY = os.getenv("EMBED_RAW_QUERY", "true").lower() == "true"
DLP_ALLOWLIST = [w.strip().lower() for w in os.getenv("DLP_ALLOWLIST", "").split(",") if w.strip()]

# --- Security guards (Phase 6) ---
GUARD_MODEL = os.getenv("GUARD_MODEL", "").strip()
GUARD_USER_THRESHOLD = float(os.getenv("GUARD_USER_THRESHOLD", "0.8"))
GUARD_SOURCE_THRESHOLD = float(os.getenv("GUARD_SOURCE_THRESHOLD", "0.6"))
GUARD_ALLOWED_DOMAINS = [d.strip().lower() for d in os.getenv("GUARD_ALLOWED_DOMAINS", "").split(",") if d.strip()]
# The ML detector starts in "shadow" mode: it only LOGS what it would block.
# Switch to "enforce" after python -m evals.calibrate_guard shows it is safe for your data.
GUARD_ML_MODE = os.getenv("GUARD_ML_MODE", "shadow").strip().lower()   # default for both below
# Typed text and documents can behave differently, so each has its own mode.
GUARD_ML_USER_MODE = os.getenv("GUARD_ML_USER_MODE", GUARD_ML_MODE).strip().lower()
GUARD_ML_SOURCE_MODE = os.getenv("GUARD_ML_SOURCE_MODE", GUARD_ML_MODE).strip().lower()
GUARD_ML_USER_THRESHOLD = float(os.getenv("GUARD_ML_USER_THRESHOLD", "0.97"))
GUARD_ML_SOURCE_THRESHOLD = float(os.getenv("GUARD_ML_SOURCE_THRESHOLD", "0.97"))

# --- Model routing (Phase 7) ---
# "small" is your normal model. "large" is an optional stronger one for hard or risky questions.
# If the LLM_LARGE_* settings are empty, "large" is the same as "small" and nothing is rerouted.
MODELS = {
    "small": {"base_url": LLM_BASE_URL, "api_key": LLM_API_KEY, "model": LLM_MODEL},
    "large": {
        "base_url": os.getenv("LLM_LARGE_BASE_URL") or LLM_BASE_URL,
        "api_key": os.getenv("LLM_LARGE_API_KEY") or LLM_API_KEY,
        "model": os.getenv("LLM_LARGE_MODEL") or LLM_MODEL,
    },
}


def large_available() -> bool:
    return MODELS["large"] != MODELS["small"]


LONG_QUESTION_WORDS = int(os.getenv("LONG_QUESTION_WORDS", "60"))
ROUTE_TOOLS_TO_LARGE = os.getenv("ROUTE_TOOLS_TO_LARGE", "true").lower() == "true"
# If the small model says "not found" but a document is at least this close, try the large model.
ESCALATE_NOT_FOUND_DISTANCE = float(os.getenv("ESCALATE_NOT_FOUND_DISTANCE", "0.5"))

# --- Semantic cache (Phase 7) ---
CACHE_ENABLED = os.getenv("CACHE_ENABLED", "true").lower() == "true"
# Questions closer than this (cosine distance) count as "the same question". Smaller = stricter.
CACHE_MAX_DISTANCE = float(os.getenv("CACHE_MAX_DISTANCE", "0.03"))
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "3600"))