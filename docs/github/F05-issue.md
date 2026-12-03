# Issue: F05 Challenge API returns every column, including flag_hash

**Title:** [Medium] F05: Challenge API returns every column, including flag_hash
**Labels:** security, medium, F05

## Summary
`SELECT *` then `jsonify(dict(row))` exposes internal columns.

## Where
`GET /api/challenge/<id>, api_challenge()` (app.py:306-308 on main)

## Attacker and preconditions
Any registered player. A normal account.

## Steps to reproduce (local app only)
1. Sign in as maya.
2. GET /api/challenge/1
3. The JSON has flag_hash, hint, is_published and competition_id.

## Expected
The API returns only the fields a player may see.

## Impact
The flag hash can be attacked offline (flags here are short, guessable words), and internal state leaks.

**Assets:** Flag hashes, unpublished status, competition ids
**STRIDE:** Information disclosure
**Severity:** Medium. Offline guessing is realistic for weak flags, but the attacker still has to guess; no direct score or access gain.

## Plan
Select an explicit column list: id, title, category, description, points, file_name.

Fix branch: `fix/F05-api-challenge-leak`. Regression test: tests/test_F05_api_challenge_fields.py::test_challenge_api_omits_flag_hash.
