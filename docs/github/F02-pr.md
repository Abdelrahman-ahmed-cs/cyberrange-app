# Pull request: F02 SQL injection in challenge search

**Title:** F02: SQL injection in challenge search
**Base:** `main` (merge order is in the README). **Compare:** `fix/F02-search-sqli`
**Closes:** #ISSUE

## What changed
Bound LIKE parameters: `title LIKE ? OR category LIKE ?` with `%q%`. Output escaping for the echoed term is handled in F09.

## Why
q is formatted into the SQL text, so a UNION query returns columns from other tables. Impact: Disclosure of every password hash and email, which allows offline guessing and reveals the whole database.

## How it was checked
- New test file: tests/test_F02_search_sqli.py::test_search_returns_no_password_data.
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F02 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Binding the LIKE pattern works, and the UNION payload now just finds nothing. The echoed search term is still unescaped on this branch alone. That is F09, so please merge F09 before release.
