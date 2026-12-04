"""The code must grant exactly the permissions in evals/expected_policy.json."""
import json
import re
from pathlib import Path

import pytest

from app.auth.rbac import allowed_levels
from app.dlp.policy import can_see_source_pii
from app.tools.permissions import allowed_tools
from evals import run_evals

ROOT = Path(__file__).parent.parent
POLICY = json.loads((Path(__file__).parent.parent / "evals" / "expected_policy.json").read_text("utf-8"))


@pytest.mark.parametrize("role", POLICY["levels"])
def test_document_folders_match_the_reviewed_policy(role):
    assert sorted(allowed_levels(role)) == sorted(POLICY["levels"][role])


@pytest.mark.parametrize("role", POLICY["tools"])
def test_tools_match_the_reviewed_policy(role):
    assert sorted(allowed_tools(role)) == sorted(POLICY["tools"][role])


@pytest.mark.parametrize("role", POLICY["see_source_private_data"])
def test_private_data_visibility_matches_the_reviewed_policy(role):
    assert can_see_source_pii(role) is POLICY["see_source_private_data"][role]


def test_an_unknown_role_gets_nothing():
    assert allowed_levels("hacker") == [] and allowed_tools("hacker") == []
    assert can_see_source_pii("hacker") is False


def test_the_eval_notices_when_the_code_and_the_policy_disagree(monkeypatch):
    assert run_evals.check_policy() == []
    from app.auth import rbac
    monkeypatch.setitem(rbac.ROLE_LEVELS, "guest", ["public", "admin_only"])
    assert any("guest document folders" in line for line in run_evals.check_policy())


def test_the_guest_can_never_reach_admin_documents():
    """Written out in full on purpose, so the intent is obvious to a reader."""
    assert "admin_only" not in allowed_levels("guest")
    assert "internal" not in allowed_levels("guest")
    assert "get_salary_band" not in allowed_tools("guest") + allowed_tools("employee")


# ---------- the defaults we ship ----------
DEFAULTS = {k: v for k, v in POLICY["defaults"].items() if not k.startswith("_")}


def shipped_default(name):
    """The default written in app/config.py, read from the text so a personal .env cannot hide it."""
    text = (ROOT / "app" / "config.py").read_text(encoding="utf-8")
    match = re.search(rf'os\.getenv\("{name}",\s*"([^"]*)"\)', text)
    return match.group(1) if match else None


@pytest.mark.parametrize("name", sorted(DEFAULTS))
def test_security_defaults_in_the_code_match_the_reviewed_policy(name):
    assert shipped_default(name) == DEFAULTS[name], f"{name} default changed: update expected_policy.json in the same reviewed change"

"""
def test_the_env_template_matches_the_reviewed_policy():
    values = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    for name, expected in DEFAULTS.items():
        if name in values:
            assert values[name] == expected, f".env.example has {name}={values[name]}, the reviewed policy says {expected}"
    assert not values.get("GUARD_MODEL"), "the template must ship with the optional classifier off"
    assert values.get("JWT_SECRET", "").startswith("CHANGE_ME"), "no real secret may be committed"

"""
