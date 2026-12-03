# Issue: F03 Players can change their own role (mass assignment)

**Title:** [Critical] F03: Players can change their own role (mass assignment)
**Labels:** security, critical, F03

## Summary
The handler writes any submitted role value into users.role, and the profile page even renders a role input.

## Where
`POST /profile, profile()` (app.py:239-241, 244-245 on main)

## Attacker and preconditions
Any registered player. A normal account.

## Steps to reproduce (local app only)
1. Sign in as omar (player).
2. POST /profile with email=omar@cyberrange.local and role=admin.
3. GET /manage returns 200. Before the post it returned 403.

## Expected
A player cannot change role. Role is set only by an administrator.

## Impact
Vertical privilege escalation to admin or author: create and publish challenges, post announcements, upload files.

**Assets:** Role model, challenge management, announcements
**STRIDE:** Elevation of privilege
**Severity:** Critical. One request, any account, gives the highest role. The server trusted a client-supplied field.

## Plan
Stop reading `role` from the form, show it as read-only text, and update only the email.

Fix branch: `fix/F03-role-escalation`. Regression test: tests/test_F03_role_change.py (role unchanged, /manage stays 403, no role input on the page, email update still works).
