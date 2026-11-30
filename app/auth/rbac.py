"""Who may see what. This is the single point that decides.
This can also be replaced by a set of company policies.

Each role gets a list of document folders (access levels).
Anything not listed is denied: unknown role = sees nothing.
"""

ROLE_LEVELS = {
    "guest": ["public"],
    "employee": ["public", "internal"],
    "admin": ["public", "internal", "admin_only"],
}

def allowed_levels(role: str) -> list[str]:
    return list(ROLE_LEVELS.get(role, []))