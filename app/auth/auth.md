# 01 · User authentication and RBAC

| | |
|---|---|
| **Phase** | 3 (permissions) |
| **Files** | `app/auth/login.py`, `users.py`, `passwords.py`, `rbac.py` |
| **Runs** | First. On every request that needs a user, before any document, tool or model is touched |
| **Uses** | `config.py` (`JWT_SECRET`, `JWT_EXPIRE_MINUTES`) |
| **Used by** | `main.py`, `pipeline.py`, `tools/agent.py` (and by role name only: `tools/permissions.py`, `dlp/policy.py`) |

## Purpose

This section answers two questions for every request: **who is this?** (authentication) and **what may they see?** (role-based access control, RBAC).

Everything after it trusts its answer. The document search, the tool list and the private-data rules all start from the role it returns, so the language model never receives a document the person is not entitled to. If this section were wrong, every later protection would be working from the wrong role.

The rule is enforced in **code**, never in the prompt. Telling the model "don't answer HR questions" is not access control: a clever question can talk a model out of it. Here the forbidden documents are never fetched at all.

## Where it sits

```mermaid
flowchart LR
    C["Client"] -->|"1 username + password"| L["POST /login<br/>main.py"]
    L --> A["authenticate<br/>login.py"]
    A --> U["USERS<br/>users.py"]
    A --> P["verify_password<br/>passwords.py"]
    L -->|"2 signed token"| C
    C -->|"3 every later request:<br/>Authorization Bearer token"| G["get_current_user<br/>login.py"]
    G --> U
    G -->|"User with role"| PL["pipeline.py"]
    PL --> R["allowed_levels<br/>rbac.py"]
    R -->|"list of folders"| D["search filter,<br/>tools, private-data rules"]
```

### Connections

| Direction | With | What is passed | Why |
|---|---|---|---|
| Receives from | Client (`main.py` `/login`) | form fields `username`, `password` | to prove who they are |
| Receives from | Client (every other endpoint) | header `Authorization: Bearer <token>` | to prove it again without sending the password |
| Sends to | `main.py` | `{"access_token": "<jwt>", "token_type": "bearer"}` | so the client can log in once |
| Sends to | `pipeline.py` | `User(username, role)` and `allowed_levels(role)`, e.g. `["public", "internal"]` | the search must only look in these folders |
| Sends to | `tools/agent.py` | the `User` type | the tool loop needs to know the role |
| Reads settings | `config.py` | `JWT_SECRET`, `JWT_EXPIRE_MINUTES` | to sign and expire tokens |
| Linked by role name only | `tools/permissions.py`, `dlp/policy.py`, `evals/expected_policy.json` | the strings `guest`, `employee`, `admin` | each decides its own part: tools, private values, the reviewed policy |

## How it works, step by step

```mermaid
sequenceDiagram
    participant C as Client
    participant M as main.py
    participant L as login.py
    participant U as users.py
    participant P as passwords.py
    participant PL as pipeline.py
    participant R as rbac.py
    Note over C,R: Step 1 - log in (once)
    C->>M: POST /login with username and password
    M->>L: authenticate(username, password)
    L->>U: USERS.get(username)
    U-->>L: role and password_hash, or nothing
    L->>P: verify_password(password, stored_hash)
    P-->>L: True or False
    L-->>M: User(username, role) or None
    M->>L: create_token(user)
    L-->>M: signed JWT with sub and exp
    M-->>C: access_token
    Note over C,R: Step 2 - every later request
    C->>M: POST /ask with Authorization Bearer token
    M->>L: get_current_user(token)
    L->>L: check signature and expiry, HS256 only
    L->>U: USERS.get(sub)
    U-->>L: current role
    L-->>M: User(username, role)
    M->>PL: ask_documents(question, user)
    PL->>R: allowed_levels(user.role)
    R-->>PL: list of folders
    PL->>PL: search only those folders
```

1. **Log in** (`main.py` `/login` → `login.py` · `authenticate()`): the client sends a username and password. The code looks the user up and checks the password. A wrong username and a wrong password give the same answer, `401 Wrong username or password.`
2. **Get a token** (`login.py` · `create_token()`): on success the server signs a short-lived token (default 60 minutes) that says "this is `eric`" and when it expires. The client keeps it.
3. **Send the token** (every other endpoint → `login.py` · `get_current_user()`): the client sends the token instead of the password. The server checks the signature and the expiry, then looks the user up **again** to read the current role.
4. **Turn the role into folders** (`pipeline.py` → `rbac.py` · `allowed_levels()`): the role becomes a list of document folders.
5. **Use the list everywhere it matters**: the document search filter, the log line, and (by role name) the tool list and the private-data rules. See [what the role decides](#what-the-role-decides).

### What the role decides

| Role | Document folders (`rbac.py`) | Tools (`tools/permissions.py`) | May see private values from documents (`dlp/policy.py`) |
|---|---|---|---|
| `guest` | `public` | `get_current_time` | no |
| `employee` | `public`, `internal` | + `lookup_team_member` | yes |
| `admin` | `public`, `internal`, `admin_only` | + `get_salary_band` | yes |
| anything else | none | none | no |

## File by file

Files are listed in the order a login and a request meet them.

### `login.py`

**Why this file exists:** it is the single front door. Every protected endpoint asks it the same question, "who is this?", so there is exactly one place to get it right.

| Function | Why it exists | Input | Output | Fails how |
|---|---|---|---|---|
| `authenticate(username, password)` | Decide whether a login is genuine | `username: str`, `password: str` | `User(username, role)` or `None` | never raises for a bad login; returns `None` |
| `create_token(user)` | Give the client a signed ticket so it does not resend the password | `User` | JWT string with `sub` (username) and `exp` (expiry), signed HS256 | `RuntimeError` if the secret is weak |
| `get_current_user(token)` | The single check used by every protected endpoint | `Authorization: Bearer <jwt>` (read by FastAPI) | `User(username, role)` | `401 Please log in again.` for a bad, expired or unknown token |
| `_secret()` | Refuse to run with a missing or weak signing key | none (reads `config.JWT_SECRET`) | the secret string | `RuntimeError` if shorter than 32 characters or still starting with `CHANGE_ME` |

Supporting pieces: `User` (a small record: `username`, `role`), `oauth2_scheme` (tells FastAPI and the `/docs` page where to log in and how to read the token), and `_DUMMY_HASH` (explained under [design decisions](#design-decisions)).

### `users.py`

**Why this file exists:** it holds the people. It is a stand-in for a real user database.

`USERS` is a dictionary:

```python
USERS = {
    "eric": {"role": "employee", "password_hash": "<salt>$<hash>"},
    ...
}
```

| Demo login | Password | Role |
|---|---|---|
| `gina` | `guest-pass` | `guest` |
| `eric` | `employee-pass` | `employee` |
| `ada` | `admin-pass` | `admin` |

These are **fake** and live in code on purpose, so the demo runs with no database. The hashes are computed when the file loads.

### `passwords.py`

**Why this file exists:** a password must never be stored, only a scrambled version of it, so a stolen file does not reveal anyone's password.

| Function | Why it exists | Input | Output | Fails how |
|---|---|---|---|---|
| `hash_password(password, salt=None)` | Turn a password into something safe to store | `password: str`, optional `salt: bytes` | `str` shaped `"<salt hex>$<hash hex>"` | none |
| `verify_password(password, stored)` | Check a typed password against the stored value | `password: str`, `stored: str` | `bool` | `ValueError` if `stored` is not in the `salt$hash` shape |

How the scrambling works: a random 16-byte **salt** is added so two people with the same password get different hashes. Then PBKDF2-HMAC-SHA256 runs 200,000 times (key stretching), which makes each guess slow for an attacker. `verify_password` repeats the same steps with the stored salt and compares the results with `hmac.compare_digest`, which takes the same time whether the first or the last character differs.

### `rbac.py`

**Why this file exists:** it is the one place that decides which role sees which folder. Nothing else in the project hard-codes that.

| Function | Why it exists | Input | Output | Fails how |
|---|---|---|---|---|
| `allowed_levels(role)` | Turn a role into the folders it may search | `role: str` | `list[str]`, e.g. `["public", "internal"]`; a new list each time | never raises; an unknown role returns `[]` |

## Design decisions

| Decision | Why | What we did not do |
|---|---|---|
| The role is looked up in `USERS` on **every** request, not stored in the token | A role change or a removed user takes effect immediately; a token can never carry a stale role | Put the role in the token: simpler, but wrong for up to 60 minutes |
| `authenticate` always hashes, using a dummy hash for unknown usernames | A wrong username and a wrong password take the same time, so an attacker cannot learn which usernames exist | Return early on an unknown name: faster, but it leaks that the name is not real |
| Tokens are decoded with `algorithms=["HS256"]` fixed in code | The token cannot choose its own, weaker, signing method | Trust the algorithm named inside the token |
| `_secret()` refuses a short or placeholder secret | A forgotten placeholder would let anyone forge a token | Fall back to a default secret |
| An unknown role gets no folders | A typo or a new role never accidentally sees anything | Default to `public` |
| Password hashing uses Python's standard library (PBKDF2) | No extra package for the demo | bcrypt or argon2: stronger, but need a dependency |
| `allowed_levels` is judged against a separate reviewed file, `evals/expected_policy.json` | A code check that agrees with itself proves nothing | Test the code only against its own table (an early version did this and missed a real hole) |

## What it guarantees, and how that is checked

| Promise | Checked by |
|---|---|
| No token, or a garbage token, gets `401` | `tests/test_auth.py` |
| A wrong password and an unknown user get the same `401` | `tests/test_auth.py` |
| A person never gets sources outside their role's folders | `tests/test_auth.py`, `python -m evals.run_evals` (Part 2) |
| An unknown role sees nothing | `tests/test_auth.py`, `tests/test_policy.py` |
| The code grants exactly the permissions in `evals/expected_policy.json` | `tests/test_policy.py`, `python -m evals.run_evals` (Part 2 policy check) |
| A weak or placeholder `JWT_SECRET` is refused | `tests/test_auth.py`, `tests/test_policy.py` (the `.env.example` must hold a placeholder) |

## Settings

| Setting (`.env`) | Default | Effect |
|---|---|---|
| `JWT_SECRET` | none (required) | Signs tokens. At least 32 characters. Make one with `python -c "import secrets; print(secrets.token_hex(32))"` |
| `JWT_EXPIRE_MINUTES` | `60` | How long a token stays valid |

## Known limits

- **The users are demo data in code**, with their passwords visible in `users.py`. Real use needs a database or company single sign-on.
- **No limit on wrong guesses.** Someone can try passwords as fast as the server answers.
- **Tokens cannot be revoked** before they expire. Removing a user does stop their token at once (the lookup fails), but there is no "log out everywhere" for a user who stays.
- **One shared secret signs every token** (HS256). Anyone who gets `JWT_SECRET` can forge any login, and changing it logs everyone out.
- **Use HTTPS outside your laptop.** Over plain HTTP the token can be read on the network.
- **200,000 PBKDF2 rounds** was fine for a demo. Check current guidance before storing real passwords; recommended counts have risen over time.

## Changing it safely

**Add a role.** The role name appears in four places, and they must agree:

1. `app/auth/rbac.py` (folders)
2. `app/tools/permissions.py` (tools)
3. `app/dlp/policy.py` (private values)
4. `evals/expected_policy.json` (the reviewed copy)

Then add a user in `users.py`, run `pytest -q` and `python -m evals.run_evals`. Both fail if the code and `expected_policy.json` disagree, which is the point: permission changes are always deliberate and visible.

**Replace the demo users.** Keep the signature `authenticate(username, password) -> User | None` and replace the `USERS` lookups. Nothing else needs to change.

**Change token lifetime.** Set `JWT_EXPIRE_MINUTES` in `.env`.

## Try it

```powershell
# 1. log in (use curl.exe: plain curl in PowerShell is a different command)
curl.exe -X POST http://127.0.0.1:8000/login -d "username=eric&password=employee-pass"
# -> {"access_token":"<long text>","token_type":"bearer"}

# 2. use the token
curl.exe http://127.0.0.1:8000/me -H "Authorization: Bearer <paste the token here>"
# -> {"username":"eric","role":"employee","levels":["public","internal"]}

# 3. no token
curl.exe http://127.0.0.1:8000/me
# -> 401 Not authenticated
```

Or open `http://127.0.0.1:8000/docs`, click **Authorize**, and log in as `gina`, `eric` or `ada` to compare what each role can do.

## Related sections

- Next: [02 · Private data](02-private-data.md): the question is scrubbed right after the role is known.
- The role also feeds: [04 · Document search](04-search.md) (the folder filter) and [05 · Tools](05-tools.md) (the tool list).