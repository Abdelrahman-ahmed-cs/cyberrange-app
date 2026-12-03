# Issue: F06 Team activity API open to any user and returns submitted flags

**Title:** [High] F06: Team activity API open to any user and returns submitted flags
**Labels:** security, high, F06

## Summary
No ownership check; submitted_flag is in the SELECT.

## Where
`GET /api/team/<tid>/activity, api_team_activity()` (app.py:310-316 on main)

## Attacker and preconditions
Any registered player on another team. A normal account and a team id (ids are 1, 2, ...).

## Steps to reproduce (local app only)
1. maya (team 1) submits a flag.
2. Sign in as omar (team 2) and GET /api/team/1/activity.
3. 200 with every submission, the submitted_flag text and who sent it.

## Expected
Only members of a team see its activity, and raw flag text is never returned.

## Impact
Cheating: read the other team's correct flags. Privacy leak of team behaviour.

**Assets:** Other teams' submissions, including correct flag text
**STRIDE:** Information disclosure
**Severity:** High. Breaks the competition's central rule (flags stay secret). Trivial: iterate over ids. It is an insecure direct object reference.

## Plan
Require a members row for (tid, current user), else 403; remove submitted_flag from the SELECT.

Fix branch: `fix/F06-team-activity-idor`. Regression test: tests/test_F06_team_activity.py (outsider gets 403; member response has no submitted_flag or flag text).
