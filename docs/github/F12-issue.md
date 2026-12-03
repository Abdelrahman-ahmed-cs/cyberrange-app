# Issue: F12 Hard-coded session secret and debug mode on

**Title:** [High] F12: Hard-coded session secret and debug mode on
**Labels:** security, high, F12

## Summary
The key is a published default and app.run(debug=True) enables the Werkzeug debugger.

## Where
`app configuration (app.py) and app.run()` (app.py:7, 320 on main)

## Attacker and preconditions
Anyone who has read the source (the repo is public in a class setting). Source access. No account.

## Steps to reproduce (local app only)
1. Sign a session cookie {"user_id": 1} with the key cyberrange-dev-secret-change-me (itsdangerous, salt cookie-session).
2. GET /manage with that cookie: 200, admin area.

## Expected
The key is secret and unique per deployment; debug mode is off by default.

## Impact
Forge a session for any user id without a password. The debugger allows code execution if the port is ever exposed.

**Assets:** Session integrity, every account, the debugger console
**STRIDE:** Spoofing, Elevation of privilege, Information disclosure
**Severity:** High. Full impersonation without any account, but only when the default key is left unchanged and the source is known. The debugger risk is limited because the server binds to 127.0.0.1.

## Plan
Key from SECRET_KEY, else a random per-process key; HttpOnly and SameSite=Lax cookies; debug only when FLASK_DEBUG=1.

Fix branch: `fix/F12-secret-and-debug`. Regression test: tests/test_F12_secret_and_debug.py (forged cookie rejected, key differs from default, cookie flags, no debug=True in source).
