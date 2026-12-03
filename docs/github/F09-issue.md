# Issue: F09 Unescaped output: stored XSS and server-side template injection

**Title:** [Critical] F09: Unescaped output: stored XSS and server-side template injection
**Labels:** security, critical, F09

## Summary
Pages are built with f-strings and then run through render_template_string again, and descriptions use `|safe`.

## Where
`page(); GET /dashboard, /competition/<id>, /challenge/<id>, /leaderboard/<id>, /team/<id>, /search, /manage` (app.py:28-29, 164-166, 175-177, 186, 216, 224, 260, 267 on main)

## Attacker and preconditions
Any registered player (search term); author or admin (announcements, challenge text). A normal account for the reflected case; author role for stored content.

## Steps to reproduce (local app only)
1. Sign in as maya and open /search?q={{config.SECRET_KEY}}. The page shows the secret key.
2. Sign in as sara, post an announcement titled {{7*7}} with body <script>alert(1)</script>.
3. Open /dashboard as anyone: the title shows 49 and the script is live markup.

## Expected
User text is shown as text. Nothing a user types is run as HTML or as a template.

## Impact
Template injection reaches Flask config (the signing key, see F12) and can lead to code execution; stored XSS runs in other users' browsers.

**Assets:** Sessions of other users, SECRET_KEY, the server process
**STRIDE:** Tampering, Information disclosure, Elevation of privilege
**Severity:** Critical. The reflected variant needs only an account and exposes the session signing key, which gives admin access (F12). The stored variants need author rights and hit every visitor.

## Plan
Build bodies with `Markup(...).format(...)` (escapes arguments), do not render Markup a second time, and remove `|safe` from the challenge description.

Fix branch: `fix/F09-output-escaping`. Regression test: tests/test_F09_output_escaping.py (announcement, challenge description, search term as script, search term as template).
