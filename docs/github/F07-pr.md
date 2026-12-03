# Pull request: F07 Repeating a correct flag adds points every time

**Title:** F07: Repeating a correct flag adds points every time
**Base:** `main` (merge order is in the README). **Compare:** `fix/F07-score-replay`
**Closes:** #ISSUE

## What changed
UNIQUE index on solves(team_id, challenge_id) and `INSERT OR IGNORE`; the message tells the user nothing was added. The database constraint also stops concurrent requests (the 'simultaneous requests' hint on The Scorekeeper challenge).

## Why
Each correct submission inserts a new solves row. Impact: Unlimited score inflation; the leaderboard cannot be trusted.

## How it was checked
- New test file: tests/test_F07_replay_score.py::test_repeating_correct_flag_does_not_add_points (plus first solve still scores).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F07 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
I like that the guard is a UNIQUE index, not an if-check, because concurrent requests are covered. Three identical correct submits leave the score at 100. Existing databases with duplicate rows would need a clean-up before the index can be created.
