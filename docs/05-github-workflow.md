# 05 GitHub workflow

The private GitHub repository contains 12 closed issues and 12 merged fix pull requests. Issue numbers match the finding numbers (F01 is issue #1). Fixes are PRs #13–#24 and the docs/CI integration is PR #25. PR #26 merged the submission polish: the README evidence index, the reworked Level 1 DFD with its generator, and the docs/05, docs/06, docs/evidence and docs/github updates.

## Branch model

- `main`: the fixed application. The fixes went through the twelve pull requests (#13 to #24) and were collected on `v1.1-hardening`; `main` now holds that fixed code. The original vulnerable starter is the tag `starter-vulnerable` on the first commit `06e5fdb`, so the vulnerable version stays reproducible.
- `fix/F01-login-sqli` to `fix/F12-secret-and-debug`: one branch per finding, each from `main`, each with one commit that holds the code fix, its test file and the shared `tests/conftest.py`. F09 has a second commit that adds one more test.
- `v1.1-hardening`: all twelve fixes merged in order, then the docs, evidence, CI and README.

## Issues, pull requests and reviews

| Finding | Issue | Merged fix |
| --- | --- | --- |
| F01 | [#1](https://github.com/ahmedsaad64844/cyberrange-app/issues/1) | [#13](https://github.com/ahmedsaad64844/cyberrange-app/pull/13) |
| F02 | [#2](https://github.com/ahmedsaad64844/cyberrange-app/issues/2) | [#14](https://github.com/ahmedsaad64844/cyberrange-app/pull/14) |
| F03 | [#3](https://github.com/ahmedsaad64844/cyberrange-app/issues/3) | [#15](https://github.com/ahmedsaad64844/cyberrange-app/pull/15) |
| F04 | [#4](https://github.com/ahmedsaad64844/cyberrange-app/issues/4) | [#16](https://github.com/ahmedsaad64844/cyberrange-app/pull/16) |
| F05 | [#5](https://github.com/ahmedsaad64844/cyberrange-app/issues/5) | [#17](https://github.com/ahmedsaad64844/cyberrange-app/pull/17) |
| F06 | [#6](https://github.com/ahmedsaad64844/cyberrange-app/issues/6) | [#18](https://github.com/ahmedsaad64844/cyberrange-app/pull/18) |
| F07 | [#7](https://github.com/ahmedsaad64844/cyberrange-app/issues/7) | [#19](https://github.com/ahmedsaad64844/cyberrange-app/pull/19) |
| F08 | [#8](https://github.com/ahmedsaad64844/cyberrange-app/issues/8) | [#20](https://github.com/ahmedsaad64844/cyberrange-app/pull/20) |
| F09 | [#9](https://github.com/ahmedsaad64844/cyberrange-app/issues/9) | [#21](https://github.com/ahmedsaad64844/cyberrange-app/pull/21) |
| F10 | [#10](https://github.com/ahmedsaad64844/cyberrange-app/issues/10) | [#22](https://github.com/ahmedsaad64844/cyberrange-app/pull/22) |
| F11 | [#11](https://github.com/ahmedsaad64844/cyberrange-app/issues/11) | [#23](https://github.com/ahmedsaad64844/cyberrange-app/pull/23) |
| F12 | [#12](https://github.com/ahmedsaad64844/cyberrange-app/issues/12) | [#24](https://github.com/ahmedsaad64844/cyberrange-app/pull/24) |

Each fix PR has a discussion comment by the PR author. GitHub showed zero submitted reviews on these PRs. The team can add genuine, dated follow-up reviews and link them here if the TA expects independent review. The [docs/github](github/README.md) files contain the write-ups used for issues and PRs.

## Merge order and why

F01, F02, F03, F04, F05, F06, F07, F08, F09, F10, F11, F12.

1. **F01 to F04** first: injection, role escalation and file read are the worst ways in and touch separate lines, so they merge without conflicts.
2. **F05, F06, F07** next: API data, object-level access and scoring. Independent of each other.
3. **F08** after F02 and F05, because it edits the same two queries (`/search`, `/api/challenge`). Those conflicts were resolved by keeping the bound parameters and the explicit column list and adding the published filter.
4. **F09** after F08, because it rewrites the same page bodies. Conflicts in the import line, `/competition` and `/search` were resolved by keeping the filter and the escaped output.
5. **F10, F11** next: upload names and CSRF. The CSRF hook is written so templates are not edited, so it does not collide with F09.
6. **F12** last: configuration. It conflicted only in the first import line (`re` from F11 and `secrets` from F12; both kept).

All merges are `--no-ff` merge commits so the history shows each fix. Conflict notes are in the merge commit messages.

## CI

The current [workflow](../.github/workflows/tests.yml) runs `python -m pytest -q` on push and pull request with Python 3.12.

- The [verified push on main](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986) reported 31 passing tests at the time. The suite is now 64: those 31, plus 19 for the follow-up hardening fixes and 14 for the review agent. The latest run on `main`, [#153](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/48078692931), is green.
- The [docs and CI pull request run](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47126883529) passed. The historical fix PR checks failed under the earlier workflow. The module invocation in the current workflow puts the repository root on the Python import path.
