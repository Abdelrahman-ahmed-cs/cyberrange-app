# CyberRange: hardened build (main)

A small Flask and SQLite platform for running CTF competitions: players register, join teams, solve challenges and see a leaderboard; authors publish challenges and files; administrators manage the competition. This branch (main) holds the fixed application: the twelve weaknesses found in the supplied starter are fixed, with regression tests, CI, and documentation. The original vulnerable starter is kept as the tag `starter-vulnerable` (commit `06e5fdb`). The twelve fixes remain on the `fix/F01-...` to `fix/F12-...` branches and on `v1.1-hardening`, with pull requests #13 to #25.

**Run locally only.** Use localhost or an isolated VM.

## Setup

Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. The SQLite database is created on first request.

Configuration: set `SECRET_KEY` in the environment. If it is not set, a random key is generated at every start, which signs everyone out on restart and does not work with several worker processes. Debug mode is off unless `FLASK_DEBUG=1`.

## Demo accounts

| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Tests

```bash
python -m pytest -v
```

31 tests, one file per weakness (`tests/test_F01_...` to `tests/test_F12_...`) plus the starter smoke test. `tests/conftest.py` gives every test its own database and upload folder. The suite passes on `main` and on `v1.1-hardening`. The saved runs below were captured while `main` still held the starter, so the first one is the failing run against it:

- `docs/evidence/pytest-main.txt`
- `docs/evidence/pytest-v1.1-hardening.txt`

## What is in the repo

| Path | Content |
|---|---|
| `app.py` | The application (fixed; the vulnerable starter is the tag `starter-vulnerable`) |
| `tests/` | Regression suite |
| `.github/workflows/tests.yml` | Runs pytest on every push and pull request |
| `docs/01-threat-model.md` | Threat model with the Level 1 DFD (`docs/diagrams/`) |
| `docs/02-findings.md` | The 12 findings |
| `docs/03-microsoft-tmt.md` | Threat Modeling Tool content and decisions (the reviewed `.tm7` and its exported report are in `docs/diagrams/`) |
| `docs/04-validation-guide.md` | How to reproduce and verify |
| `docs/05-github-workflow.md` | Branches, issues, pull requests, merge order |
| `docs/06-team-roles.md` | Roles and who owns each |
| `docs/07-agent-challenge-status.md` | Status of the agent challenge file |
| `docs/github/` | Issue and pull request text and a review comment for each fix |
| `docs/evidence/` | pytest runs, exploit replays, review-check output, screenshots |
| `scripts/` | `demo_exploits.py`, `review_checks.py`, `capture_screenshots.py` |
| `AGENT_CHALLENGE.md` | The review challenge and our answer |
| `requirements.md` | The assignment requirements, restated from the PDF |

Note: the starter README refers to `PROJECT_BRIEF.md`. That file was not supplied, so it is not in this repo. `requirements.md` restates the assignment from the PDF instead. `AGENT_CHALLENGE.md` was also missing from the supplied ZIP; ours is a reconstruction (see `docs/07-agent-challenge-status.md`).

## Findings

| ID | Weakness | Severity | Branch |
|---|---|---|---|
| F01 | SQL injection in login | Critical | `fix/F01-login-sqli` |
| F02 | SQL injection in search | High | `fix/F02-search-sqli` |
| F03 | Players can set their own role | Critical | `fix/F03-role-escalation` |
| F04 | Path traversal in file download | High | `fix/F04-file-path-traversal` |
| F05 | Challenge API leaks `flag_hash` | Medium | `fix/F05-api-challenge-leak` |
| F06 | Team activity API open to anyone, shows flag text | High | `fix/F06-team-activity-idor` |
| F07 | Repeated correct flag adds points | High | `fix/F07-score-replay` |
| F08 | Unpublished challenges visible and solvable | Medium | `fix/F08-unpublished-challenges` |
| F09 | Unescaped output: XSS and template injection | Critical | `fix/F09-output-escaping` |
| F10 | Upload file name written as given | High | `fix/F10-upload-filename` |
| F11 | No CSRF protection | Medium | `fix/F11-csrf` |
| F12 | Hard-coded secret key and debug mode | High | `fix/F12-secret-and-debug` |

## Branches and merge order

- `main`: the fixed application.
- `starter-vulnerable`: tag on the first commit `06e5fdb`, the starter exactly as supplied.
- `fix/F01-...` to `fix/F12-...`: one fix each, from `main`, with its test.
- `v1.1-hardening`: the fixes merged in the order F01 to F12, then CI, docs, evidence and this README.

Order and reasons: injection, privilege and file-read fixes (F01 to F04) go first because they are the worst and do not overlap. F05 to F07 are independent. F08 follows F02 and F05 since it edits the same two queries, and F09 follows F08 since it rewrites the same page bodies. F10 and F11 are next; the CSRF hook does not touch templates. F12 is last because it is configuration and only touches the import line. Conflicts (F08 with F02 and F05, F09 with F08, F12 with F11) were resolved by keeping every fix; details are in `docs/05-github-workflow.md` and the merge commit messages.

## Known limits

No rate limiting on login or flag submission, no audit log, `/logout` is a GET, uploaded files with the same name overwrite each other, and the login page still prints the demo accounts. These are listed in `docs/01-threat-model.md` as accepted for a classroom build.
