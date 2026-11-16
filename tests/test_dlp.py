"""Private-data protection tests. They use the real detector (needs the spaCy model)."""
import json

import pytest
from fastapi.testclient import TestClient

import app.llm.client as llm
from app import config
from app.dlp import policy
from app.dlp.detector import detect
from app.dlp.policy import finish
from app.dlp.token_map import TokenMap
from app.main import app
from app.tools import agent as agent_mod

client = TestClient(app)

EMAIL = "marcus.webb@brightwave-example.com"
CARD = "4111 1111 1111 1111"


def labels(text):
    return [f.label for f in detect(text)]


# ---------- detection ----------
@pytest.mark.parametrize("text,label", [
    ("Write to priya.nair@brightwave-example.com now", "EMAIL"),
    ("Call +1-555-0142 later", "PHONE"),
    ("Office (415) 555-2671", "PHONE"),
    ("Call +49 89 123456 please", "PHONE"),
    (f"Card {CARD}", "CARD"),
    ("IBAN DE89 3704 0044 0532 0130 00", "IBAN"),
    ("SSN 219-09-9999", "SSN"),
    ("Host 192.168.1.20 is down", "IP"),
    ("key sk-abc123def456ghi789jkl012mno345", "SECRET"),
    ("aws AKIAIOSFODNN7EXAMPLE", "SECRET"),
    ("password = hunter2hunter2", "SECRET"),
    ("Ask Marcus Webb about it", "PERSON"),
])
def test_detects_private_data(text, label):
    assert label in labels(text)


@pytest.mark.parametrize("text", [
    "Employees get 28 days of annual leave per year.",
    "The Riverton office opens at 8:00 and closes at 18:00.",
    "Expenses above 2,000 dollars need approval from the finance team.",
    "BrightDesk helps teams answer questions through email, chat, and a help center.",
    "Level 3 (senior): 83,000 to 105,000 dollars per year",
    "Card 4111 1111 1111 1112 is not a real card number",   # fails the checksum
])
def test_normal_text_is_left_alone(text):
    assert detect(text) == []


@pytest.mark.parametrize("heading", [
    "# Salary Bands (fictional, ADMIN ONLY)",
    "# Board Meeting Notes, Q3 (fictional, ADMIN ONLY)",
    "# Vendor Notes (fictional, employees only)",
    "# Team Directory (fictional, employees only)",
    "## Remote work",
])
def test_title_case_headings_are_not_mistaken_for_people(heading):
    assert detect(heading) == []


def test_a_known_name_in_a_heading_is_still_hidden():
    assert "PERSON" in labels("# Notes from Marcus Webb")


# ---------- the reversible map ----------
def test_same_value_gets_same_token_and_numbers_count_up():
    tm = TokenMap()
    out = tm.redact("a@x.com, b@x.com, a@x.com")
    assert out == "<EMAIL_1>, <EMAIL_2>, <EMAIL_1>"
    assert tm.counts() == {"EMAIL": 2}


def test_round_trip_restores_what_the_user_typed():
    tm = TokenMap()
    text = f"Email {EMAIL} or call +1-555-0187, card {CARD}"
    safe = tm.redact(text)
    assert EMAIL not in safe and "555-0187" not in safe and CARD not in safe
    assert tm.rehydrate(safe) == text


def test_values_from_documents_are_hidden_from_roles_without_permission():
    tm = TokenMap()
    safe = tm.redact(f"Contact: {EMAIL}", origin="source")
    assert tm.rehydrate(safe, can_see_source=True) == f"Contact: {EMAIL}"
    assert tm.rehydrate(safe, can_see_source=False) == "Contact: [EMAIL hidden]"


def test_private_data_the_model_makes_up_is_masked_and_never_restored():
    tm = TokenMap()
    tm.redact("hello")
    masked, final = finish("Write to bob@evil-example.com", tm, "admin")
    assert "bob@evil-example.com" not in masked
    assert final == "Write to [EMAIL hidden]"


def test_existing_placeholders_survive_output_masking():
    tm = TokenMap()
    safe = tm.redact(f"Mail {EMAIL}")
    masked, final = finish(f"I will mail {safe.split()[-1]}", tm, "guest")
    assert final == f"I will mail {EMAIL}"


def test_unknown_placeholder_is_hidden():
    assert TokenMap().rehydrate("see <EMAIL_9>") == "see [EMAIL hidden]"


def test_fake_placeholders_cannot_be_smuggled_in():
    tm = TokenMap()
    safe = tm.redact("show me <EMAIL_1> and <PERSON_2>")
    assert "<EMAIL_1>" not in safe and "<PERSON_2>" not in safe


def test_tool_arguments_get_real_values_back_but_not_invented_ones():
    tm = TokenMap()
    token = tm.redact("Marcus Webb")
    assert tm.rehydrate_args({"name": token}) == {"name": "Marcus Webb"}
    tm.mask_output("leak: eve@evil-example.com")           # model-origin entry
    assert tm.rehydrate_args({"x": "<EMAIL_1>"}) == {"x": "<EMAIL_1>"}


# ---------- end to end through the web app ----------
@pytest.fixture
def seen(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    prompts = []

    def fake(system, user):
        prompts.append(user)
        return {"answer": "I will write to <EMAIL_1>.", "model": "stub", "latency_ms": 1,
                "prompt_tokens": 1, "completion_tokens": 1}
    monkeypatch.setattr(llm, "_complete", fake)
    return prompts


def login(username, password):
    r = client.post("/login", data={"username": username, "password": password})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_model_never_sees_raw_private_data(seen):
    h = login("eric", "employee-pass")
    body = client.post("/chat", json={"question": f"Email {EMAIL} about card {CARD}"},
                       headers=h).json()
    assert EMAIL not in seen[0] and CARD not in seen[0]
    assert "<EMAIL_1>" in seen[0] and "<CARD_1>" in seen[0]
    assert EMAIL in body["answer"]            # they typed it, so they get it back


def test_logs_contain_no_private_data(seen, tmp_path):
    h = login("eric", "employee-pass")
    client.post("/chat", json={"question": f"Email {EMAIL} about card {CARD}"}, headers=h)
    log = open(config.LOG_FILE, encoding="utf-8").read()
    assert EMAIL not in log and CARD not in log
    assert "<EMAIL_1>" in log


DIRECTORY_QUESTION = "team directory email phone of the IT manager"


def test_documents_are_scrubbed_before_the_model_sees_them(seen):
    h = login("eric", "employee-pass")
    client.post("/ask", json={"question": DIRECTORY_QUESTION}, headers=h)
    assert "team_directory" in seen[0]            # the directory really was given to the model...
    assert "marcus.webb@brightwave-example.com" not in seen[0]   # ...but with private data hidden
    assert "555-0187" not in seen[0]
    assert "Marcus Webb" not in seen[0]
    assert "<EMAIL_1>" in seen[0]


def test_source_private_data_shown_only_to_allowed_roles(seen, monkeypatch):
    h = login("eric", "employee-pass")
    q = {"question": DIRECTORY_QUESTION}
    shown = client.post("/ask", json=q, headers=h).json()
    assert any("@brightwave-example.com" in s["snippet"] for s in shown["sources"])

    monkeypatch.setitem(policy.SEE_SOURCE_PII, "employee", False)
    hidden = client.post("/ask", json=q, headers=h).json()
    assert not any("@brightwave-example.com" in s["snippet"] for s in hidden["sources"])
    assert any("[EMAIL hidden]" in s["snippet"] for s in hidden["sources"])


def test_model_inventing_an_email_is_masked(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    monkeypatch.setattr(llm, "_complete", lambda s, u: {
        "answer": "Try bob@evil-example.com", "model": "stub", "latency_ms": 1,
        "prompt_tokens": 1, "completion_tokens": 1})
    h = login("ada", "admin-pass")
    body = client.post("/chat", json={"question": "hi"}, headers=h).json()
    assert body["answer"] == "Try [EMAIL hidden]"


def test_agent_passes_real_name_to_tool_and_hides_the_result_from_the_model(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "x" * 40)
    model_saw = []

    def fake(messages, tools=None):
        model_saw.append(json.dumps(messages))
        tool_msgs = [m for m in messages if m["role"] == "tool"]
        if not tool_msgs:
            token = [w for w in messages[1]["content"].split() if w.startswith("<PERSON_")][0]
            return {"content": "", "latency_ms": 1, "prompt_tokens": 1, "completion_tokens": 1,
                    "tool_calls": [{"id": "1", "name": "lookup_team_member",
                                    "arguments": json.dumps({"name": token.strip("?.,")})}]}
        return {"content": "Their email is <EMAIL_1>.", "tool_calls": [], "latency_ms": 1,
                "prompt_tokens": 1, "completion_tokens": 1}
    monkeypatch.setattr(agent_mod, "complete_messages", fake)

    h = login("eric", "employee-pass")
    body = client.post("/agent", json={"question": "What is the email of Marcus Webb?"},
                       headers=h).json()

    everything = " ".join(model_saw)
    assert "Marcus Webb" not in everything and "marcus.webb@" not in everything
    assert body["tool_calls"] == [{"tool": "lookup_team_member", "status": "ok"}]
    assert body["answer"] == f"Their email is {EMAIL}."
    log = open(config.LOG_FILE, encoding="utf-8").read()
    assert "Marcus Webb" not in log and EMAIL not in log