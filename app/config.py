"""Reads settings from the .env file."""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent.parent

# Phase 1: Chat model 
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

# Phase 2: RAG 
EMBED_BASE_URL = os.getenv("EMBED_BASE_URL", "http://localhost:11434/v1")
EMBED_API_KEY = os.getenv("EMBED_API_KEY", "ollama")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")

DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
CHROMA_PATH = os.getenv("CHROMA_PATH", str(BASE_DIR / "chroma_db"))
COLLECTION_NAME = "documents"

# Each folder inside data/ is an access level.
ACCESS_LEVELS = ["public", "internal", "admin_only"]

CHUNK_SIZE = int(os.getenv("CHUNK_SIZE", "800"))        # characters per piece
CHUNK_OVERLAP = int(os.getenv("CHUNK_OVERLAP", "150"))  # used only for very long paragraphs
TOP_K = int(os.getenv("TOP_K", "3"))
MAX_DISTANCE = float(os.getenv("MAX_DISTANCE", "0.8"))

# Phase 3: Authentication 
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

# Phase 4: Tools
MAX_TOOL_STEPS = int(os.getenv("MAX_TOOL_STEPS", "3"))   
TOOL_TIMEOUT = float(os.getenv("TOOL_TIMEOUT", "15"))   
MAX_CALLS_PER_STEP = int(os.getenv("MAX_CALLS_PER_STEP", "3")) 
MAX_RESULT_CHARS = int(os.getenv("MAX_RESULT_CHARS", "2000"))

# Phase 5: Private data protection 
DLP_NER_MODEL = os.getenv("DLP_NER_MODEL", "en_core_web_sm")
DLP_KNOWN_NAMES = [n.strip() for n in os.getenv("DLP_KNOWN_NAMES", "").split(",") if n.strip()]
DLP_MIN_SCORE = float(os.getenv("DLP_MIN_SCORE", "0.5"))
EMBED_RAW_QUERY = os.getenv("EMBED_RAW_QUERY", "true").lower() == "true"
DLP_ALLOWLIST = [w.strip().lower() for w in os.getenv("DLP_ALLOWLIST", "").split(",") if w.strip()]

# Phase 6 : Security guards 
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

