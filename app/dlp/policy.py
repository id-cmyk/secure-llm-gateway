"""Who may see real private values that came from documents and tools."""
from app.dlp.token_map import TokenMap

# Values the person typed themselves are always shown back to them.
# Values from documents and tools are shown only to these roles.
SEE_SOURCE_PII = {"guest": False, 
                  "employee": True, 
                  "admin": True}

def can_see_source_pii(role: str) -> bool:
    return SEE_SOURCE_PII.get(role, False)  # unknown role = no

def finish(answer: str, tm: TokenMap, role: str) -> tuple[str, str]:
    """
    Returns (masked, final).
    masked = safe to log (placeholders only).  
    final = what this person is allowed to see.
    """
    masked = tm.mask_output(answer)
    final = tm.rehydrate(masked, can_see_source=can_see_source_pii(role))
    return masked, final