# Pull request: F08 Unpublished challenges are listed, readable and solvable

**Title:** F08: Unpublished challenges are listed, readable and solvable
**Base:** `main` (merge order is in the README). **Compare:** `fix/F08-unpublished-challenges`
**Closes:** #ISSUE

## What changed
Helper `pub_filter()` appends `AND is_published=1` for everyone except admin and author; used in every challenge query.

## Why
No route checks is_published. Impact: Unreleased content leaks and drafts can be solved before the organisers are ready.

## How it was checked
- New test file: tests/test_F08_unpublished.py (list, direct fetch, API, search, submit, and staff still see drafts).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F08 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
The helper keeps the rule in one place. I checked list, direct URL, search, API and submit as a player, and staff still see drafts. After merging with F02 and F05 the combined queries still bind parameters.
