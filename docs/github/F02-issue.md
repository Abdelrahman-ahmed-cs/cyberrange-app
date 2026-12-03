# Issue: F02 SQL injection in challenge search

**Title:** [High] F02: SQL injection in challenge search
**Labels:** security, high, F02

## Summary
q is formatted into the SQL text, so a UNION query returns columns from other tables.

## Where
`GET /search?q=, search()` (app.py:258-259 on main)

## Attacker and preconditions
Any registered player. A normal account (self-registration is open).

## Steps to reproduce (local app only)
1. Sign in as maya.
2. Open /search?q=zzz%25' UNION SELECT id,password_hash,email,0 FROM users --
3. The result list shows each user's password hash as a link title.

## Expected
The search term is only ever matched against title and category.

## Impact
Disclosure of every password hash and email, which allows offline guessing and reveals the whole database.

**Assets:** users.password_hash, emails, any table in the database
**STRIDE:** Information disclosure (primary), Tampering
**Severity:** High. Needs an account, but accounts are free. Whole-database read. Not Critical because it is read-only in SQLite's single-statement execute.

## Plan
Bound LIKE parameters: `title LIKE ? OR category LIKE ?` with `%q%`. Output escaping for the echoed term is handled in F09.

Fix branch: `fix/F02-search-sqli`. Regression test: tests/test_F02_search_sqli.py::test_search_returns_no_password_data.
