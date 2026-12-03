# Pull request: F06 Team activity API open to any user and returns submitted flags

**Title:** F06: Team activity API open to any user and returns submitted flags
**Base:** `main` (merge order is in the README). **Compare:** `fix/F06-team-activity-idor`
**Closes:** #ISSUE

## What changed
Require a members row for (tid, current user), else 403; remove submitted_flag from the SELECT.

## Why
No ownership check; submitted_flag is in the SELECT. Impact: Cheating: read the other team's correct flags. Privacy leak of team behaviour.

## How it was checked
- New test file: tests/test_F06_team_activity.py (outsider gets 403; member response has no submitted_flag or flag text).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F06 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Membership check plus dropping submitted_flag covers both parts of the issue. Checked as omar against team 1 (403) and as maya against team 1 (200, no flag text). Admins cannot read other teams yet; that is fine for now.
