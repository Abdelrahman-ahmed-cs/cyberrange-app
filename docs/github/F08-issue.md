# Issue: F08 Unpublished challenges are listed, readable and solvable

**Title:** [Medium] F08: Unpublished challenges are listed, readable and solvable
**Labels:** security, medium, F08

## Summary
No route checks is_published.

## Where
`GET /competition/<cid>, /challenge/<id>, /search, /api/challenge/<id>, POST /submit/<id>` (app.py:174, 183, 194, 258, 306 on main)

## Attacker and preconditions
Any registered player. A normal account.

## Steps to reproduce (local app only)
1. Sign in as maya.
2. GET /competition/1: 'Team Spirit' and 'The Scorekeeper' (is_published=0) are listed.
3. GET /challenge/3 returns 200 and POST /submit/3 can be solved.

## Expected
Only published challenges are visible to players. Admin and author still see drafts.

## Impact
Unreleased content leaks and drafts can be solved before the organisers are ready.

**Assets:** Unreleased challenge content, flags, scoring
**STRIDE:** Information disclosure, Elevation of privilege (access to content outside the player's grant)
**Severity:** Medium. Needs an account; impact is confined to unreleased challenges.

## Plan
Helper `pub_filter()` appends `AND is_published=1` for everyone except admin and author; used in every challenge query.

Fix branch: `fix/F08-unpublished-challenges`. Regression test: tests/test_F08_unpublished.py (list, direct fetch, API, search, submit, and staff still see drafts).
