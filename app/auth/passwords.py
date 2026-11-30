"""Safe password storage. Never keep the real password, only a scrambled version."""
import hashlib
import hmac
import os

ITERATIONS = 200_000

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS) # key-stretching
    return f"{salt.hex()}${digest.hex()}"

def verify_password(in_password: str, stored: str) -> bool:
    salt_hex, hash_hex = stored.split("$")
    digest = hashlib.pbkdf2_hmac(
        "sha256", in_password.encode(), bytes.fromhex(salt_hex), ITERATIONS 
    )
    return hmac.compare_digest(digest.hex(), hash_hex) # compare the key-stretched values 