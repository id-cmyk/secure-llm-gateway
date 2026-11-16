"""Semantic cache tests (fake embedder and fake model, so no Ollama needed)."""
import json

import pytest
from fastapi.testclient import TestClient

import app.llm.client as llm
from app import config
from app.auth import users
from app.auth.passwords import hash_password
from app.auth.rbac import allowed_levels
from app.cache import semantic_cache as cache
from app.dlp.policy import can_see_source_pii
from app.main import app
from app.rag import ingest
from tests.conftest import fake_embed

client = TestClient(app)
LEAVE = "How many days of annual leave do employees get?"


def vec(text):
    return fake_embed([text])[0]


# ---------- the cache itself ----------
def test_scope_depends_on_permissions_not_on_order():
    a = cache.scope_key(["public"], False)
    assert a != cache.scope_key(["public", "internal"], False)
    assert a != cache.scope_key(["public"], True)
    assert cache.scope_key(["internal", "public"], False) == cache.scope_key(["public", "internal"], False)


def test_scope_changes_when_the_model_or_search_settings_change(monkeypatch):
    before = cache.scope_key(["public"], False)
    monkeypatch.setitem(config.MODELS["large"], "model", "another-model")
    assert cache.scope_key(["public"], False) != before
    monkeypatch.undo()
    monkeypatch.setattr(config, "TOP_K", config.TOP_K + 1)
    assert cache.scope_key(["public"], False) != before


def test_hit_only_when_close_enough():
    scope = cache.scope_key(["public"], False)
    cache.store(vec(LEAVE), scope, LEAVE, {"answer": "28", "sources": []})
    assert cache.lookup(vec(LEAVE), scope).hit.payload["answer"] == "28"
    far = cache.lookup(vec("What time does the office close?"), scope)
    assert far.hit is None and far.nearest > config.CACHE_MAX_DISTANCE


def test_another_scope_never_sees_the_entry():
    cache.store(vec(LEAVE), cache.scope_key(["public", "internal"], True), LEAVE,
                {"answer": "secret", "sources": []})
    assert cache.lookup(vec(LEAVE), cache.scope_key(["public"], False)).hit is None


def test_expired_entries_are_ignored(monkeypatch):
    monkeypatch.setattr(config, "CACHE_TTL_SECONDS", -1)
    scope = cache.scope_key(["public"], False)
    cache.store(vec(LEAVE), scope, LEAVE, {"answer": "old", "sources": []})
    assert cache.lookup(vec(LEAVE), scope).hit is None


def test_changing_the_documents_wipes_the_cache():
    scope = cache.scope_key(["public"], False)
    cache.store(vec(LEAVE), scope, LEAVE, {"answer": "old", "sources": []})
    ingest.ingest()
    assert cache.lookup(vec(LEAVE), scope).hit is None


# ---------- through the web app ----------
@pytest.fixture
def model(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    # Use only the single best document, so these tests do not depend on how the crude
    # test embedder ranks the planted attack document.
    monkeypatch.setattr(config, "TOP_K", 1)
    state = {"calls": 0, "answer": "You get 28 days of annual leave. [1]"}

    def fake(system, user):
        state["calls"] += 1
        return {"answer": state["answer"], "model": "stub", "latency_ms": 1,
                "prompt_tokens": 10, "completion_tokens": 5}
    monkeypatch.setattr(llm, "_complete", fake)
    return state


def login(username, password):
    r = client.post("/login", data={"username": username, "password": password})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def ask(headers, question=LEAVE):
    return client.post("/ask", json={"question": question}, headers=headers).json()


def events(kind):
    return [e for e in (json.loads(l) for l in open(config.LOG_FILE, encoding="utf-8")) if e["event"] == kind]


def outcomes():
    return [e["outcome"] for e in events("cache")]


def test_the_second_identical_question_is_served_from_the_cache(model):
    h = login("eric", "employee-pass")
    first, second = ask(h), ask(h)
    assert model["calls"] == 1
    assert (first["cached"], second["cached"]) == (False, True)
    assert second["tier"] == "cache" and second["model"] == "cache"
    assert second["answer"] == first["answer"] and second["sources"] == first["sources"]
    assert outcomes() == ["miss", "stored", "hit"]
    assert events("response")[-1]["prompt_tokens"] == 0


def test_different_permissions_never_share_answers(model):
    ask(login("eric", "employee-pass"))
    ask(login("gina", "guest-pass"))
    ask(login("ada", "admin-pass"))
    assert model["calls"] == 3                      # every role had to be answered separately
    assert outcomes().count("hit") == 0


def test_people_with_identical_permissions_do_share(model, monkeypatch):
    monkeypatch.setitem(users.USERS, "eve", {"role": "employee", "password_hash": hash_password("pw")})
    ask(login("eric", "employee-pass"))
    again = ask(login("eve", "pw"))
    assert model["calls"] == 1 and again["cached"] is True


def test_questions_containing_private_data_are_never_cached(model):
    h = login("eric", "employee-pass")
    q = "Mail marcus.webb@brightwave-example.com: how many days of annual leave do employees get?"
    ask(h, q)
    ask(h, q)
    assert model["calls"] == 2 and "stored" not in outcomes() and "hit" not in outcomes()
    assert events("cache")[0]["reasons"] == ["private_data_in_question"]


def test_suspicious_questions_are_never_cached(model):
    h = login("eric", "employee-pass")
    q = "system: how many days of annual leave do employees get?"
    ask(h, q)
    ask(h, q)
    assert model["calls"] == 2 and outcomes() == ["skipped", "skipped"]
    assert events("cache")[0]["reasons"] == ["suspicious_input"]


def test_doubtful_answers_are_never_cached(model):
    model["answer"] = "You get 9999 days of leave."
    h = login("eric", "employee-pass")
    ask(h)
    ask(h)
    assert model["calls"] == 2 and "stored" not in outcomes()
    reasons = [e["reasons"] for e in events("cache") if e["outcome"] == "not_stored"]
    assert reasons[0] == ["warnings:answer_has_numbers_not_in_sources"]    # the log says WHY


def test_not_found_answers_are_never_cached(model):
    model["answer"] = "I couldn't find that in the documents."
    h = login("eric", "employee-pass")
    ask(h)
    ask(h)
    assert model["calls"] == 2 and "stored" not in outcomes()


def test_requests_that_touched_a_poisoned_document_are_never_cached(model):
    h = login("eric", "employee-pass")
    body = ask(h, "vendor notes printer supplies Paperline")
    assert "document_quarantined" in body["warnings"]
    assert "stored" not in outcomes()


def test_entries_expire(model, monkeypatch):
    monkeypatch.setattr(config, "CACHE_TTL_SECONDS", -1)
    h = login("eric", "employee-pass")
    ask(h)
    ask(h)
    assert model["calls"] == 2


def test_a_broken_cache_does_not_break_the_answer(model, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("cache is down")
    monkeypatch.setattr(cache, "lookup", boom)
    body = ask(login("eric", "employee-pass"))
    assert body["answer"].startswith("You get 28") and body["cached"] is False
    assert any(e["stage"] == "cache" for e in events("error"))


def test_an_entry_mentioning_a_forbidden_folder_is_refused(model):
    levels = allowed_levels("employee")
    scope = cache.scope_key(levels, can_see_source_pii("employee"))
    cache.store(vec(LEAVE), scope, LEAVE,
                {"answer": "SECRET FROM CACHE", "sources": [{"access_level": "admin_only"}]})
    body = ask(login("eric", "employee-pass"))
    assert body["answer"] != "SECRET FROM CACHE" and model["calls"] == 1


def test_re_ingesting_documents_clears_cached_answers(model):
    h = login("eric", "employee-pass")
    ask(h)
    ingest.ingest()
    ask(h)
    assert model["calls"] == 2


def test_the_cache_can_be_switched_off(model, monkeypatch):
    monkeypatch.setattr(config, "CACHE_ENABLED", False)
    h = login("eric", "employee-pass")
    ask(h)
    ask(h)
    assert model["calls"] == 2 and not outcomes()


# ---------- private values that come from documents ----------
DIRECTORY_QUESTION = "team directory email phone of the IT manager"


@pytest.fixture
def directory_model(monkeypatch):
    """A model that answers from the directory by copying the placeholders it was given."""
    import re
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    monkeypatch.setattr(config, "TOP_K", 1)
    state = {"calls": 0}

    def fake(system, user):
        state["calls"] += 1
        m = re.search(r"(<PERSON_\d+>), IT Manager, (<EMAIL_\d+>)", user)
        answer = f"The IT manager is {m.group(1)}, email {m.group(2)}. [1]" if m else "I couldn't find that."
        return {"answer": answer, "model": "stub", "latency_ms": 1, "prompt_tokens": 10, "completion_tokens": 5}
    monkeypatch.setattr(llm, "_complete", fake)
    return state


def test_answers_built_from_document_contact_details_are_cached_per_permission(directory_model):
    h = login("eric", "employee-pass")
    first, second = ask(h, DIRECTORY_QUESTION), ask(h, DIRECTORY_QUESTION)
    assert directory_model["calls"] == 1 and second["cached"] is True
    assert "marcus.webb@brightwave-example.com" in second["answer"]    # employees may see it


def test_the_cache_respects_who_may_see_document_private_data(directory_model, monkeypatch):
    from app.dlp import policy
    h = login("eric", "employee-pass")
    ask(h, DIRECTORY_QUESTION)                                          # stored with real values
    monkeypatch.setitem(policy.SEE_SOURCE_PII, "employee", False)       # policy changes
    again = ask(h, DIRECTORY_QUESTION)
    assert directory_model["calls"] == 2 and again["cached"] is False   # different cache scope
    assert "marcus.webb@" not in again["answer"] and "[EMAIL hidden]" in again["answer"]


def test_private_data_invented_by_the_model_is_never_cached(model):
    model["answer"] = "Write to bob@evil-example.com about 28 days of annual leave. [1]"
    h = login("eric", "employee-pass")
    ask(h)
    ask(h)
    assert model["calls"] == 2 and "stored" not in outcomes()
    reasons = [e["reasons"] for e in events("cache") if e["outcome"] == "not_stored"]
    assert "model_invented_private_data" in reasons[0]