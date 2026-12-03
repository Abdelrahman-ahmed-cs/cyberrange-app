# Pull request: F11 No CSRF protection on state-changing requests

**Title:** F11: No CSRF protection on state-changing requests
**Base:** `main` (merge order is in the README). **Compare:** `fix/F11-csrf`
**Closes:** #ISSUE

## What changed
Per-session random token, checked on every POST (form field or X-CSRF-Token header, constant-time compare). An after_request hook inserts the hidden field into every POST form.

## Why
The server accepts any POST carrying the session cookie. Impact: An attacker's page can change a victim's email, submit flags as the victim, or, for an author, publish content.

## How it was checked
- New test file: tests/test_F11_csrf.py (no token, wrong token, and a form-supplied token works).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F11 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Good choice to inject the token in one after_request hook, so existing templates stay untouched. Token-less and wrong-token POSTs get 400; forms from the page work. Logout is still a GET and is left as is.
