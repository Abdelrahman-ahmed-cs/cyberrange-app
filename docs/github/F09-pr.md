# Pull request: F09 Unescaped output: stored XSS and server-side template injection

**Title:** F09: Unescaped output: stored XSS and server-side template injection
**Base:** `main` (merge order is in the README). **Compare:** `fix/F09-output-escaping`
**Closes:** #ISSUE

## What changed
Build bodies with `Markup(...).format(...)` (escapes arguments), do not render Markup a second time, and remove `|safe` from the challenge description.

## Why
Pages are built with f-strings and then run through render_template_string again, and descriptions use `|safe`. Impact: Template injection reaches Flask config (the signing key, see F12) and can lead to code execution; stored XSS runs in other users' browsers.

## How it was checked
- New test file: tests/test_F09_output_escaping.py (announcement, challenge description, search term as script, search term as template).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F09 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Markup.format escaping and removing the second render fixes the whole class instead of one field. {{config.SECRET_KEY}} in the search box now shows as text. Please keep new pages on the same helper.
