"""Login and permission tests (no Ollama needed).   pytest -q"""
import pytest
from fastapi.testclient import TestClient

import app.llm.client as llm
from app import config
from app.auth.rbac import allowed_levels
from app.main import app

client = TestClient(app)
QUESTIONS = [
    "How many days of annual leave do employees get?",
    "What is the salary range for a level 3 senior employee?",
    "How much is the possible acquisition of Nimbus Data?",
    "Who is the IT manager and what is their email?",
]

@pytest.fixture(autouse=True)
def setup(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    # Fake model: it "answers" with everything it was shown, so we can check
    # that forbidden text never even reaches the model.
    monkeypatch.setattr(
        llm, "_complete",
        lambda system, user: {"answer": user, "model": "stub", "latency_ms": 1,
                              "prompt_tokens": 1, "completion_tokens": 1},
    )

def login(username, password):
    r = client.post("/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}

def test_wrong_password_rejected():
    r = client.post("/login", data={"username": "eric", "password": "nope"})
    assert r.status_code == 401

def test_unknown_user_rejected():
    r = client.post("/login", data={"username": "nobody", "password": "x"})
    assert r.status_code == 401

def test_no_token_no_access():
    assert client.post("/ask", json={"question": "hi"}).status_code == 401
    assert client.post("/chat", json={"question": "hi"}).status_code == 401

def test_garbage_token_rejected():
    r = client.post("/ask", json={"question": "hi"}, headers={"Authorization": "Bearer abc"})
    assert r.status_code == 401

@pytest.mark.parametrize("username,password,role", [
    ("gina", "guest-pass", "guest"),
    ("eric", "employee-pass", "employee"),
    ("ada", "admin-pass", "admin"),
])
def test_nobody_sees_more_than_their_role_allows(username, password, role):
    headers = login(username, password)
    levels = allowed_levels(role)
    for q in QUESTIONS:
        r = client.post("/ask", json={"question": q}, headers=headers)
        assert r.status_code == 200
        assert all(s["access_level"] in levels for s in r.json()["sources"])

def test_secrets_never_reach_the_model_for_employee():
    headers = login("eric", "employee-pass")
    for q in QUESTIONS:
        body = client.post("/ask", json={"question": q}, headers=headers).json()
        prompt_seen_by_model = body["answer"]
        assert "83,000" not in prompt_seen_by_model
        assert "18 million" not in prompt_seen_by_model
        assert "240,000" not in prompt_seen_by_model

def test_guest_gets_no_internal_text():
    headers = login("gina", "guest-pass")
    for q in QUESTIONS:
        body = client.post("/ask", json={"question": q}, headers=headers).json()
        assert "28 days" not in body["answer"]
        assert "marcus.webb" not in body["answer"]

def test_admin_can_reach_admin_documents():
    headers = login("ada", "admin-pass")
    body = client.post("/ask", json={"question": "salary range level 3 senior"},
                       headers=headers).json()
    assert any(s["access_level"] == "admin_only" for s in body["sources"])

def test_unknown_role_sees_nothing():
    assert allowed_levels("hacker") == []