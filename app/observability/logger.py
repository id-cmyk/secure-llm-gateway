"""Writes one line of JSON per event to logs/requests.jsonl.
Later (Phase 5) we will log AFTER private data is hidden, never before."""
import json
import os
import uuid
from datetime import datetime, timezone

from app import config


def new_request_id() -> str:
    return uuid.uuid4().hex[:12]


def log_event(event: str, **fields) -> None:
    folder = os.path.dirname(config.LOG_FILE)
    if folder:
        os.makedirs(folder, exist_ok=True)
    record = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **fields}
    with open(config.LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")