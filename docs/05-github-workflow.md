# 05 GitHub workflow

Nothing has been pushed. The repository name is `cyberrange-app` (private). Point the local repo at it when you push.

## Branch model

- `main`: the starter project, at the code of the first commit `06e5fdb`. The fixes went through pull requests and were collected on `v1.1-hardening`; `main` was then put back on the starter code in a single commit, so the vulnerable version stays reproducible.
- `fix/F01-login-sqli` to `fix/F12-secret-and-debug`: one branch per finding, each from `main`, each with one commit that holds the code fix, its test file and the shared `tests/conftest.py`. F09 has a second commit that adds one more test.
- `v1.1-hardening`: all twelve fixes merged in order, then the docs, evidence, CI and README.

## Steps for each finding

1. Open the issue with the text in `docs/github/Fxx-issue.md`.
2. Push the branch `fix/Fxx-...`.
3. Open a pull request against `main` with `docs/github/Fxx-pr.md`; replace `#ISSUE` with the issue number so the merge closes it. The review and the checks happen on that pull request.
4. Leave the review comment from the same file. A teammate other than the author reviews and approves.
5. Merge the same branch into `v1.1-hardening` in the order below; that branch is where the twelve fixes are collected together.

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

`.github/workflows/tests.yml` runs the test suite on every push and pull request (Python 3.12, dependencies from `requirements.txt`).

The starter workflow called `pytest -q` directly. Run that way the repository root is not on `sys.path`, so `tests/conftest.py` stops with `ModuleNotFoundError: No module named 'app'` before any test runs. That is why the checks on the twelve pull requests are red: those branches inherit the starter workflow. The workflow in this tree calls `python -m pytest`, which puts the repository root on `sys.path`, so `v1.1-hardening` and every pull request run green (31 passed). Pushes to `main` run the compile check only: `main` is the vulnerable starter and the suite is written for the fixed code, so the tests run on every other branch and on every pull request, and never on `main`.

## Pushing later

Create the private repository `cyberrange-app` on GitHub, add it as the `origin` remote of your clone, then push `main`, `v1.1-hardening` and the `fix/*` branches. To start from the bundle instead: `git clone cyberrange-app.bundle cyberrange-app`, then set the remote the same way.
