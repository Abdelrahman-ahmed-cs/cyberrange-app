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

## Security review agent

`security_agent/` reviews a pull request and writes a report. It looks only at the files and lines the change touches, runs bandit, semgrep (a bundled ruleset plus the registry pack when the network allows it) and pip-audit, folds their output into one finding format, merges the findings that describe the same line, checks each one against the code around it, maps it to STRIDE with the reason, and writes `security_reports/<label>.md` and `security_reports/<label>.json`.

It never edits code. Every finding is a proposal and stays open until a reviewer records a decision.

### Setup

```bash
python -m pip install bandit semgrep pip-audit
```

The agent itself uses the standard library only. The three scanners are separate programs it calls, and it reports which of them did not run instead of failing silently.

### Run it

Against a branch range:

```bash
python -m security_agent --base origin/main --head HEAD --out security_reports --label pr-check
```

Inside GitHub Actions the range comes from the event payload:

```bash
python -m security_agent --event "$GITHUB_EVENT_PATH" --out security_reports
```

Other options: `--diff-file` reviews a saved patch, `--no-semgrep-registry` keeps semgrep offline, `--fail-on high` turns the report into a gate (off by default, because a finding needs a person first), and `--comment` posts the summary on the pull request.

`.github/workflows/security-review.yml` runs the agent on every pull request and on pushes to `main`, writes the report into the job summary and uploads `security_reports/` as an artifact. The job only reads: it needs `contents: read` and `pull-requests: write`, and it never pushes.

### False positives

A false positive is closed by a record in `security_agent/config/false_positives.json`: the rule, the path pattern, the code fingerprint, the reviewer's name and the date. The agent only writes proposals to `security_reports/false_positive_candidates.json`. Because a record is tied to the fingerprint of the flagged line, editing that line brings the finding back.

### Limitations

- Only the changed lines are reviewed. A weakness on an unchanged line of the same file is out of scope by design.
- Coverage is what the rules cover. A clean report means these three tools found nothing on those lines, not that the change is safe.
- The contextual check is pattern based: it looks for request data, route decorators and known controls in the enclosing block. "Likely false positive" is a proposal, never a decision.
- pip-audit reports advisories without a severity, so those findings start at Medium.
- The agent does not edit, commit, merge or close anything by itself.

### How a reviewer uses the report

1. Start with the summary and the scanner status. A scanner that failed means that check did not happen on this change.
2. Read each open finding. The location, the evidence, the STRIDE reason, the impact and the remediation are on the finding.
3. Decide accept, reject as a false positive, or defer, and record the decision on the pull request.
4. An accepted finding becomes an issue or a fix branch and is reviewed like any other change.
5. A rejection becomes a record in `security_agent/config/false_positives.json` with your name and the date.

The saved runs in `security_reports/` show what the output looks like, and `AGENT_CHALLENGE.md` maps each requirement of the challenge to where it is met.

## What is in the repo

| Path | Content |
|---|---|
| `app.py` | The application (fixed; the vulnerable starter is the tag `starter-vulnerable`) |
| `tests/` | Regression suite |
| `.github/workflows/tests.yml` | Runs pytest on every push and pull request |
| `.github/workflows/security-review.yml` | Runs the review agent on every pull request and on pushes to `main`, and uploads the report as an artifact |
| `security_agent/` | The review agent: change detection, scanners, correlation, contextual validation, STRIDE mapping, reports |
| `security_reports/` | Saved reports from two runs, and the false-positive candidates from the second |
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

Note: the starter README refers to `PROJECT_BRIEF.md`. That file was not supplied, so it is not in this repo. `requirements.md` restates the assignment from the PDF instead. `AGENT_CHALLENGE.md` was not in the supplied ZIP either; the instructor published the original in the course folder on 6 December 2026, and that text is now the file in this repo with our answers below it (see `docs/07-agent-challenge-status.md`).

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
