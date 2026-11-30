"""Checks who you are, hands out login tokens, and reads them back."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from app import config
from app.auth.passwords import hash_password, verify_password
from app.auth.users import USERS

# Setup and security helpers
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")
_DUMMY_HASH = hash_password("not-a-real-password")
# Used when the username does not exist, so a wrong username and a wrong password
# take the same time preventing user enumeration attacks. Otherwise attackers could 
# discover which usernames are real.

@dataclass
class User:
    username: str
    role: str

def _secret() -> str:
    secret = config.JWT_SECRET
    if len(secret) < 32 or not secret.strip():
    # Catches short secrets and any secrets that are just spaces
        raise RuntimeError(
            "Set JWT_SECRET in .env. Make one with: "
            'python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return secret

def authenticate(username: str, password: str) -> User | None:
    record = USERS.get(username)
    stored = record["password_hash"] if record else _DUMMY_HASH
    ok = verify_password(password, stored)
    if record and ok:
        return User(username=username, role=record["role"])
    return None

def create_token(user: User) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=config.JWT_EXPIRE_MINUTES)
    return jwt.encode({"sub": user.username, "exp": expires}, _secret(), algorithm="HS256")

def get_current_user(token: str = Depends(oauth2_scheme)) -> User:
    """Used on every protected endpoint. No valid token = no access."""
    error = HTTPException(
        status_code=401,
        detail="Please log in again.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, _secret(), algorithms=["HS256"])
    except jwt.PyJWTError:
        raise error

    # The role is read from my user list each time, not from the token,
    # so changing someone's role takes effect immediately.
    record = USERS.get(payload.get("sub"))
    if not record:
        raise error
    return User(username=payload["sub"], role=record["role"])