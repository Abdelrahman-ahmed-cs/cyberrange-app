# Assignment requirements (restated from the assignment PDF, "CyberRange Product Security Review")

`PROJECT_BRIEF.md` is referenced by the starter README but was not supplied. This file restates the requirements from the assignment PDF, which is the brief we worked to.

## Team rules
1. Teams of 5 or 6 students only. Fewer or more loses the discussion mark.
2. One submission per team, from one designated member. More than one submitter is penalised.
3. Every member takes part and understands the whole implementation, assessment and remediation.
4. Each member has a clear responsibility and can explain and demonstrate it.
5. Any member may be asked about any part of the project.

## Product
A CTF platform: players register, join teams, solve challenges, submit flags, earn points and see leaderboards. Authors publish content and files. Administrators manage the competition.

## Required work and where it is in this repo
| Requirement | Where |
|---|---|
| Threat model with a Level 1 DFD: assets, entry points, processes, data stores, data flows, trust boundaries | `docs/01-threat-model.md`, `docs/diagrams/` |
| Manual code review, at least 8 findings, at least 4 not directly covered in class | `docs/02-findings.md` (12 findings; F05, F06, F07, F08, F10, F12 are design or logic flaws) |
| Model in Microsoft Threat Modeling Tool; review generated threats, reject irrelevant ones with reasons, find missing threats | `docs/03-microsoft-tmt.md` (the `.tm7` must be made on Windows by the student) |
| Validate at least 5 findings locally with reproducible evidence | `docs/04-validation-guide.md`, `scripts/demo_exploits.py`, `docs/evidence/` (all 12) |
| Prioritise findings; attacker role, preconditions, impact, affected assets | `docs/02-findings.md` |
| Fix with separate branches, GitHub Issues, Pull Requests, review comments, meaningful commits | branches `fix/F01-*` to `fix/F12-*`, `docs/github/`, `docs/05-github-workflow.md` |
| Regression tests | `tests/` |
| GitHub Actions on push and pull request | `.github/workflows/tests.yml` |
| Complete the Secure Code Review Agent challenge in AGENT_CHALLENGE.md | `AGENT_CHALLENGE.md` (see `docs/07-agent-challenge-status.md`) |

## Every finding must have
ID, title, affected route or function, reproduction steps, expected versus actual behaviour, impact, STRIDE mapping, severity rationale, remediation, before and after evidence, regression test.

Scanner output alone is not accepted: every finding is validated by hand.
