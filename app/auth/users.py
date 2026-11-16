"""FAKE users for learning. A real system would use a database or company login (SSO).

Demo logins:
    gina  / guest-pass      (role: guest)
    eric  / employee-pass   (role: employee)
    ada   / admin-pass      (role: admin)
"""
from app.auth.passwords import hash_password

USERS = {
    "gina": {"role": "guest", "password_hash": hash_password("guest-pass")},
    "eric": {"role": "employee", "password_hash": hash_password("employee-pass")},
    "ada": {"role": "admin", "password_hash": hash_password("admin-pass")},
}