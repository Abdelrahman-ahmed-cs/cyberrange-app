# Pull request: F01 SQL injection in the login handler

**Title:** F01: SQL injection in the login handler
**Base:** `main` (merge order is in the README). **Compare:** `fix/F01-login-sqli`
**Closes:** #ISSUE

## What changed
Bound parameters: `WHERE username = ? OR email = ?` with `(identity, identity)`.

## Why
The identifier is pasted into the SQL string, the injected UNION row supplies the attacker's own password hash, check_password_hash passes and a session for user 1 is created. Impact: Full authentication bypass for any account, including admin. No credentials needed.

## How it was checked
- New test file: tests/test_F01_login_sqli.py::test_crafted_identifier_does_not_log_in (plus a positive test that username and email logins still work).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F01 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Parameter binding is the right fix here. I tried the UNION payload from the issue and it no longer logs in; username and email logins still work. One note for later: the failed-login message is generic, which is good, and we should keep it that way.
