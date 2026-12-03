# Pull request: F05 Challenge API returns every column, including flag_hash

**Title:** F05: Challenge API returns every column, including flag_hash
**Base:** `main` (merge order is in the README). **Compare:** `fix/F05-api-challenge-leak`
**Closes:** #ISSUE

## What changed
Select an explicit column list: id, title, category, description, points, file_name.

## Why
`SELECT *` then `jsonify(dict(row))` exposes internal columns. Impact: The flag hash can be attacked offline (flags here are short, guessable words), and internal state leaks.

## How it was checked
- New test file: tests/test_F05_api_challenge_fields.py::test_challenge_api_omits_flag_hash.
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F05 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
The explicit column list is the safer choice than deleting keys from the dict, because new columns stay private by default. Confirmed no flag_hash, hint or is_published in the response.
