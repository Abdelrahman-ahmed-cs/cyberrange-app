# Pull request: F03 Players can change their own role (mass assignment)

**Title:** F03: Players can change their own role (mass assignment)
**Base:** `main` (merge order is in the README). **Compare:** `fix/F03-role-escalation`
**Closes:** #ISSUE

## What changed
Stop reading `role` from the form, show it as read-only text, and update only the email.

## Why
The handler writes any submitted role value into users.role, and the profile page even renders a role input. Impact: Vertical privilege escalation to admin or author: create and publish challenges, post announcements, upload files.

## How it was checked
- New test file: tests/test_F03_role_change.py (role unchanged, /manage stays 403, no role input on the page, email update still works).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F03 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
The server no longer reads `role` at all, which is better than checking its value. I confirmed omar's POST with role=admin leaves him a player and /manage stays 403. Role changes will need an admin-only route later.
