# Validation evidence

The eight screenshot pairs below are the original captures referenced by the [findings catalog](../02-findings.md). The table distinguishes screenshot pairs from findings documented with code and recorded test output.

| Finding | Control reviewed | Evidence in this folder |
| --- | --- | --- |
| F01 | Login query parameterization | Before/after screenshots |
| F02 | Search query parameterization | Before/after screenshots |
| F03 | Profile role and management permissions | Before/after screenshots and hardened previews below |
| F04 | Download path containment | Code and recorded test output |
| F05 | Challenge API field allowlist | Before/after screenshots |
| F06 | Team activity authorization | Before/after screenshots |
| F07 | One scoring solve per team and challenge | Before/after screenshots |
| F08 | Draft challenge visibility | Code and recorded test output |
| F09 | Output and template escaping | Before/after screenshots |
| F10 | Upload filename handling | Code and recorded test output |
| F11 | CSRF token enforcement | Code and recorded test output |
| F12 | Session signing and debug configuration | Before/after screenshots |

The [starter test transcript](pytest-main.txt) was captured when `main` pointed to the starter. The [hardened test transcript](pytest-v1.1-hardening.txt) is from the integrated hardening branch. The latest verified GitHub run on the hardened `main` reported [31 passing tests](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986); the suite has since grown to 64 (19 tests for the follow-up fixes and 14 for the review agent), and the latest run on `main` is [#153](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/48078692931). A local run of all 64 on today's `main` is in [pytest-main-latest.txt](pytest-main-latest.txt), and the twelve exploit replays on today's `main` are in [exploits-on-main-latest.txt](exploits-on-main-latest.txt).

## Hardened profile and staff access

| Profile shows the player's role as read-only text | Management page denies access to a player |
| --- | --- |
| [![Hardened profile shows an email field and a read-only player role](after-02-profile-no-role-control.png)](after-02-profile-no-role-control.png) | [![Hardened management page displays a Forbidden response](after-01-admin-area-refused-for-player.png)](after-01-admin-area-refused-for-player.png) |

## Manual validation record

The brief asks for at least five findings validated by hand and for every finding to be validated locally. Fill one row per finding once someone has actually run the check. A row with no name means nobody has signed for it yet. The steps for the browser checks are in section 3 of the [validation guide](../04-validation-guide.md). The same requests replayed by `scripts/manual_checks.py` are saved in [manual-checks-starter.txt](manual-checks-starter.txt) and [manual-checks-main.txt](manual-checks-main.txt) to compare with.

| Finding | Validated by | Date | What they ran |
| --- | --- | --- | --- |
| F01 | | | |
| F02 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, `/search` with the UNION query. Starter lists 4 password hashes, fixed code lists none |
| F03 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, post `role=admin` on Profile, open `/manage`. Starter opens it, fixed code has no role box and gives 403 |
| F04 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, open `/challenge-file/..%2fcyberrange.sqlite`. Starter downloads the database, fixed code gives 404 |
| F05 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, open `/api/challenge/1`. Starter JSON has `flag_hash`, fixed code does not |
| F06 | Abdelrahman Ahmed | 2026-12-13 | Browser: as omar, open `/api/team/1/activity` after maya's submits. Starter shows `flag{cookie_crumbs}`, fixed code gives 403 |
| F07 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, submit `flag{cookie_crumbs}` three times, open `/leaderboard/1`. Starter 300 points, fixed code 100 |
| F08 | Abdelrahman Ahmed | 2026-12-13 | Browser: as maya, open `/challenge/3`. Starter shows it, fixed code gives 404 |
| F09 | | | |
| F10 | | | |
| F11 | | | |
| F12 | | | |
