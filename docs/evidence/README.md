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

The [starter test transcript](pytest-main.txt) was captured when `main` pointed to the starter. The [hardened test transcript](pytest-v1.1-hardening.txt) is from the integrated hardening branch. The latest verified GitHub run on the hardened `main` reported [31 passing tests](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986); the suite has since grown to 44 with the review agent's 13, and the latest run on `main` is [#153](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/48078692931).

## Hardened profile and staff access

| Profile shows the player's role as read-only text | Management page denies access to a player |
| --- | --- |
| [![Hardened profile shows an email field and a read-only player role](after-02-profile-no-role-control.png)](after-02-profile-no-role-control.png) | [![Hardened management page displays a Forbidden response](after-01-admin-area-refused-for-player.png)](after-01-admin-area-refused-for-player.png) |

## Before submission

For F04, F08, F10 and F11, point the grader to the specific manual before-and-after records if the team has them. A local test transcript can show the response or state change where a screenshot would add little. Record which student performed each manual check.

## Manual validation record

The brief asks for at least five findings validated by hand and for every finding to be validated locally. Fill one row per finding once someone has actually run the check. A blank row means the check has not been recorded yet.

| Finding | Validated by | Date | What they ran |
| --- | --- | --- | --- |
| F01 | | | |
| F02 | | | |
| F03 | | | |
| F04 | | | |
| F05 | | | |
| F06 | | | |
| F07 | | | |
| F08 | | | |
| F09 | | | |
| F10 | | | |
| F11 | | | |
| F12 | | | |
