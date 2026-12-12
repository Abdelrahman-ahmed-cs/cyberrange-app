# CyberRange

CyberRange is a Flask and SQLite capture-the-flag platform. This repository documents the product security review of the TA-provided starter and contains the hardened classroom build on `main`.

[Assignment checklist](requirements.md) · [Threat model](docs/01-threat-model.md) · [Findings](docs/02-findings.md) · [Evidence index](docs/evidence/README.md) · [GitHub workflow](docs/05-github-workflow.md)

[![Level 1 data flow diagram showing the browser actors, Flask processes, data stores, and two trust boundaries](docs/diagrams/dfd-level1.svg)](docs/01-threat-model.md#level-1-data-flow-diagram)

## Review at a glance

| Deliverable | Where to look |
| --- | --- |
| Threat model | [Assets, entry points and data flows](docs/01-threat-model.md) · [Microsoft TMT review](docs/03-microsoft-tmt.md) |
| Security findings | [12 prioritized findings and fixes](docs/02-findings.md) · [Before-and-after evidence](docs/evidence/README.md) |
| Regression tests and CI | [Test suite](tests/) · [GitHub Actions](.github/workflows/tests.yml) · [Verified run on main](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986) |
| Team and submission | [Team responsibilities](docs/06-team-roles.md) · [Agent challenge status](docs/07-agent-challenge-status.md) |

## Run locally

Use Python 3.10 or newer and open [http://127.0.0.1:5000](http://127.0.0.1:5000). The app shows the seeded classroom accounts on its login page. SQLite is initialized on the first request.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

**macOS or Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Use the same environment to run `python -m pytest -q` against the hardened build. The suite has 64 tests: 31 for the twelve fixes and the smoke test, 19 for the follow-up hardening fixes and 14 for the review agent. Set `SECRET_KEY` in the environment if sessions need to survive restarts. Use localhost or an isolated classroom VM.

## Repository history

`main` contains the hardened application. The original starter is archived as the `starter-vulnerable` tag (`06e5fdb`). The twelve fix branches and the integrated `v1.1-hardening` branch are documented in the [GitHub workflow](docs/05-github-workflow.md). PR #25 merged the documentation, CI and validation evidence, and PR #26 merged the submission polish: the README evidence index, the reworked Level 1 DFD with its generator, and the issue and pull request archive in `docs/github/`. The [threat model](docs/01-threat-model.md#threats-by-boundary-and-the-findings-they-produced) records the accepted classroom limitations.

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

Note: the starter README refers to `PROJECT_BRIEF.md`. That file was not supplied, so it is not in this repo. `requirements.md` restates the assignment from the PDF instead. `AGENT_CHALLENGE.md` was not in the supplied ZIP either; the instructor published the original in the course folder on 6 December 2026, and that text is now the file in this repo with our answers below it (see `docs/07-agent-challenge-status.md`).
