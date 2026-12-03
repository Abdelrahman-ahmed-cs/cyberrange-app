# Issue: F11 No CSRF protection on state-changing requests

**Title:** [Medium] F11: No CSRF protection on state-changing requests
**Labels:** security, medium, F11

## Summary
The server accepts any POST carrying the session cookie.

## Where
`Every POST route: /login, /register, /submit/<id>, /team/join, /profile, /manage/new, /manage/announcement` (app.py:116, 136, 191, 226, 235, 270, 290 (no token anywhere) on main)

## Attacker and preconditions
Any web page the victim visits while signed in. Victim is signed in; attacker can make the victim's browser send a POST.

## Steps to reproduce (local app only)
1. Sign in as maya.
2. Send POST /profile with email=csrf-victim@evil.test and no token (a hidden form on another site does the same).
3. The server answers 302 and the email changes.

## Expected
A POST without the session's token is refused (400).

## Impact
An attacker's page can change a victim's email, submit flags as the victim, or, for an author, publish content.

**Assets:** Profile data, submissions, announcements, challenge creation
**STRIDE:** Tampering, Spoofing (acting as the user)
**Severity:** Medium. Needs the victim to visit a hostile page, and the SameSite=Lax cookie setting in F12 already blocks most cross-site POSTs. Defence in depth is still required.

## Plan
Per-session random token, checked on every POST (form field or X-CSRF-Token header, constant-time compare). An after_request hook inserts the hidden field into every POST form.

Fix branch: `fix/F11-csrf`. Regression test: tests/test_F11_csrf.py (no token, wrong token, and a form-supplied token works).
