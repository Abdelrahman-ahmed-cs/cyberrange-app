# Issue: F01 SQL injection in the login handler

**Title:** [Critical] F01: SQL injection in the login handler
**Labels:** security, critical, F01

## Summary
The identifier is pasted into the SQL string, the injected UNION row supplies the attacker's own password hash, check_password_hash passes and a session for user 1 is created.

## Where
`POST /login, login()` (app.py:142-143 on main)

## Attacker and preconditions
Anonymous visitor. None. The login form is public.

## Steps to reproduce (local app only)
1. Start the app on main (python app.py).
2. POST /login with identity = `nobody' UNION SELECT 1,'a','b','<scrypt hash of a password you choose>','admin' -- ` and password = the password you hashed.
3. GET /dashboard. It returns 200 and the session belongs to user id 1 (admin).

## Expected
A crafted identifier is treated as text, matches no user and the login fails.

## Impact
Full authentication bypass for any account, including admin. No credentials needed.

**Assets:** User accounts, sessions, admin functions
**STRIDE:** Spoofing (primary), Elevation of privilege
**Severity:** Critical. Network reachable, no authentication, no user interaction, trivial to reproduce, and it ends in admin access to every function and all data.

## Plan
Bound parameters: `WHERE username = ? OR email = ?` with `(identity, identity)`.

Fix branch: `fix/F01-login-sqli`. Regression test: tests/test_F01_login_sqli.py::test_crafted_identifier_does_not_log_in (plus a positive test that username and email logins still work).
