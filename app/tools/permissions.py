"""Which role may use which tool, and what arguments are acceptable.

Two checks happen BEFORE any tool runs:
  1. Is this tool allowed for this role?   (deny by default)
  2. Are the arguments exactly what I expect?   (no extra keys, right types, safe values)
"""
import re

ROLE_TOOLS = {
    "guest": ["get_current_time"],
    "employee": ["get_current_time", "lookup_team_member"],
    "admin": ["get_current_time", "lookup_team_member", "get_salary_band"],
}
# get the allowed tools for a given role
def allowed_tools(role: str) -> list[str]:
    return list(ROLE_TOOLS.get(role, []))

# check the argument validity for each tool 
def _offset(v):
    if isinstance(v, bool) or not isinstance(v, int) or not -12 <= v <= 14:
        return "utc_offset_hours must be a whole number from -12 to 14"

def _name(v):
    if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z][A-Za-z '\-]{1,49}", v):
        return "name must be 2-50 letters"

def _level(v):
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 4:
        return "level must be a whole number from 1 to 4"
    
# associate MCP tools with their arguments and the argument validation function
# the functions are not immediately executable.
RULES = {
    "get_current_time": {"utc_offset_hours": _offset},
    "lookup_team_member": {"name": _name},
    "get_salary_band": {"level": _level},
}
# define the mandatory arguments for each tool
# Default offset time is set to 0 in server.py
REQUIRED = {
    "get_current_time": [], 
    "lookup_team_member": ["name"],
    "get_salary_band": ["level"],
}

def validate_args(tool: str, args) -> str | None:
    """Return None if the arguments are valid, otherwise a short reason."""
    if tool not in RULES:
        return "unknown tool"
    if not isinstance(args, dict):
        return "arguments must be an object"
    extra = set(args) - set(RULES[tool])
    if extra:
        return f"unexpected arguments: {sorted(extra)}"
    for key in REQUIRED[tool]:
        if key not in args:
            return f"missing argument: {key}"
    for key, value in args.items():
        problem = RULES[tool][key](value)
        if problem:
            return problem
    return None