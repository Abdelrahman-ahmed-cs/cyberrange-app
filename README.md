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

Use the same environment to run `python -m pytest -q` against the hardened build. Set `SECRET_KEY` in the environment if sessions need to survive restarts. Use localhost or an isolated classroom VM.

## Repository history

`main` contains the hardened application. The original starter is archived as the `starter-vulnerable` tag (`06e5fdb`). The twelve fix branches and the integrated `v1.1-hardening` branch are documented in the [GitHub workflow](docs/05-github-workflow.md). The [threat model](docs/01-threat-model.md#threats-by-boundary-and-the-findings-they-produced) records the accepted classroom limitations.
