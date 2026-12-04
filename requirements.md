# Assignment checklist

Checked against *CyberRange Product Security Review*, pages 1–2 of the supplied `Sample Questions.pdf`.

| TA requirement | Status | Evidence or remaining work |
| --- | --- | --- |
| Five or six students, assigned responsibilities, one designated submitter | Roster and ownership documented | [Team roles](docs/06-team-roles.md) lists five distinct students and assigns one submission owner. The team must confirm the submission and be ready for individual questions. |
| Level 1 threat model covering assets, entry points, processes, stores, flows and trust boundaries | Present | [Threat model](docs/01-threat-model.md) and [DFD](docs/diagrams/dfd-level1.svg). |
| Manual review with at least eight findings, including four beyond classroom material | Count met, course coverage unverified | [Findings](docs/02-findings.md) records 12. Compare F05 (API field exposure), F06 (team authorization), F07 (score integrity), F08 (draft visibility), F10 (upload names) and F12 (configuration) with the actual lessons and select four the course did not directly cover. |
| Microsoft TMT model, review decisions, justified exclusions and missed threats | Model and decisions present | [TMT review](docs/03-microsoft-tmt.md) links the source model and export. There are 111 entries marked Needs Investigation. Check their dispositions and confirm custom threats in the native tool before submission. |
| Validate at least five findings locally, with reproducible evidence. Manually validate every finding. | Evidence present, manual provenance incomplete | The [evidence index](docs/evidence/README.md) lists eight screenshot pairs. F04, F08, F10 and F11 use recorded code/test evidence. Record who manually verified each finding and which saved output shows the result. |
| Prioritize findings and record attacker role, preconditions, effect, and assets | Present | [Prioritized findings](docs/02-findings.md) and [asset inventory](docs/01-threat-model.md#assets). |
| Separate branches, GitHub issues, pull requests, meaningful commits and review comments | Branches, issues, PRs and comments present | All 12 fix PRs were merged and each has a discussion comment by the PR author. Independent review is unverified. [GitHub workflow](docs/05-github-workflow.md) |
| Regression tests for the fixes | Present, 31 passed on GitHub | [Test suite](tests/) and [main run](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986). |
| GitHub Actions on pushes and pull requests | Verified | [Current workflow](.github/workflows/tests.yml), [successful push](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986), [successful PR](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47126883529). The historical fix PR checks were red. |
| Complete the Secure Code Review Agent challenge | Official prompt missing | [Challenge status](docs/07-agent-challenge-status.md). The team wrote a reconstruction. Ask the TA for the official file or confirmation that the reconstruction is acceptable. |

## Per-finding documentation

The TA asks for an ID, title, affected route or function, reproduction steps, expected and actual behavior, impact, STRIDE mapping, severity rationale, remediation, before-and-after evidence, and a regression test for every finding. The [findings catalog](docs/02-findings.md) uses these fields. The [evidence index](docs/evidence/README.md) shows the available evidence formats and identifies the four entries where the team should identify manual before-and-after records.

## Product demo checks

The `/team/join` endpoint exists, but the app templates provide no join form or navigation to it. The seeded “Hidden in Plain Sight” challenge tells players to download a file, but its database row has no attachment filename. Link the existing team-join flow from the UI and attach the demo file before presenting these features. The leaderboard also ignores its competition ID and totals scores globally, which matters when adding a second competition.
