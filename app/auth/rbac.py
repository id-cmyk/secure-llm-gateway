"""Who may see what. This is the ONE place that decides.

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