# Issue: F07 Repeating a correct flag adds points every time

**Title:** [High] F07: Repeating a correct flag adds points every time
**Labels:** security, high, F07

## Summary
Each correct submission inserts a new solves row.

## Where
`POST /submit/<challenge_id>, submit()` (app.py:202-205 on main)

## Attacker and preconditions
Any registered player in a team. A team and one correct flag (or a team-mate who solved it).

## Steps to reproduce (local app only)
1. Sign in as maya and submit flag{cookie_crumbs} on challenge 1 three times.
2. The leaderboard shows NullPointers with 300 points instead of 100.

## Expected
A team scores a challenge once. Repeats and parallel requests add nothing.

## Impact
Unlimited score inflation; the leaderboard cannot be trusted.

**Assets:** Leaderboard integrity, solves table
**STRIDE:** Tampering (score data), Repudiation (no record of which solve was valid)
**Severity:** High. No special access beyond a team, one extra request per point, and it defeats the product's main purpose. Not Critical: no data or account compromise.

## Plan
UNIQUE index on solves(team_id, challenge_id) and `INSERT OR IGNORE`; the message tells the user nothing was added. The database constraint also stops concurrent requests (the 'simultaneous requests' hint on The Scorekeeper challenge).

Fix branch: `fix/F07-score-replay`. Regression test: tests/test_F07_replay_score.py::test_repeating_correct_flag_does_not_add_points (plus first solve still scores).
