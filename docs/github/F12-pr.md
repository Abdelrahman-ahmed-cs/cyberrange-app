# Pull request: F12 Hard-coded session secret and debug mode on

**Title:** F12: Hard-coded session secret and debug mode on
**Base:** `main` (merge order is in the README). **Compare:** `fix/F12-secret-and-debug`
**Closes:** #ISSUE

## What changed
Key from SECRET_KEY, else a random per-process key; HttpOnly and SameSite=Lax cookies; debug only when FLASK_DEBUG=1.

## Why
The key is a published default and app.run(debug=True) enables the Werkzeug debugger. Impact: Forge a session for any user id without a password. The debugger allows code execution if the port is ever exposed.

## How it was checked
- New test file: tests/test_F12_secret_and_debug.py (forged cookie rejected, key differs from default, cookie flags, no debug=True in source).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F12 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
No default key left in the source, and the forged cookie from the issue is now rejected. A random per-process key logs everyone out on restart and breaks multi-worker setups, so production must set SECRET_KEY. That is stated in the README.
