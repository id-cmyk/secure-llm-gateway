# 01 · User Authentication & RBAC

## Purpose
Answers two questions for every request: **who is this?** (authentication)
and **what are they allowed to see?** (role-based access control, RBAC).
Every later section relies on this answer, because the LLM must never
receive documents the user is not entitled to.

1. passwords.py
two functions work together
by taking the password hash it and compare values to verify the password
- hash_password
hash the password with an additional salt 
- verify_password
verify the password by comparing the key-stretched values 

2. rbac.py
define document access levels for each role. for each role accessible documents are different
one function 
- allowed_levels
for a given role return the list of accessible document level / folder 

3. users.py
dictionary of example users {name: {role:..., password_hash:....}}This give access to the role and the hashed_password of each user 

4. login.py
four functions work together
by taking the username and password verify the user.finally return the username and the role. 
- _secret: 
get the JWT secret from the configuration file and check if it is valid
- authenticate: 
verify the password for a username using the password.py imports and user data from users.py, and return the username and the role. if not use a dummy password
- create_token: 
for a given user create JWT with the JWT secret, username and expiry detail 
- get_current_user
get the user name and the role of the person who send the request




