# Assignment checklist

Checked against *CyberRange Product Security Review*, pages 1–2 of `SecureSoftware-FinalProject.pdf`.

| TA requirement | Status | Evidence or remaining work |
| --- | --- | --- |
| Five or six students, assigned responsibilities, one designated submitter | Roster and ownership documented | [Team roles](docs/06-team-roles.md) lists five distinct students and assigns one submission owner. The team must confirm the submission and be ready for individual questions. |
| Level 1 threat model covering assets, entry points, processes, stores, flows and trust boundaries | Present | [Threat model](docs/01-threat-model.md) and [DFD](docs/diagrams/dfd-level1.svg). |
| Manual review with at least eight findings, including four beyond classroom material | Count met, course coverage unverified | [Findings](docs/02-findings.md) records 12. Compare F05 (API field exposure), F06 (team authorization), F07 (score integrity), F08 (draft visibility), F10 (upload names) and F12 (configuration) with the actual lessons and select four the course did not directly cover. |
| Microsoft TMT model, review decisions, justified exclusions and missed threats | Model and decisions present | [TMT review](docs/03-microsoft-tmt.md) links the source model and export and records a decision for all 32 generated threat types, 152 instances kept and 130 rejected. The 111 entries the tool still marks Needs Investigation, and the seven threats found by hand, can only be changed in the tool on Windows; docs/03 lists what to change there. |
| Validate at least five findings locally, with reproducible evidence. Manually validate every finding. | Evidence present, manual provenance incomplete | The [evidence index](docs/evidence/README.md) lists eight screenshot pairs, and F04, F08, F10 and F11 use recorded code and test evidence. Seven browser checks have written steps and saved replays on the starter and on `main`. Each one still needs the name of the student who did it in the browser. |
| Prioritize findings and record attacker role, preconditions, effect, and assets | Present | [Prioritized findings](docs/02-findings.md) and [asset inventory](docs/01-threat-model.md#assets). |
| Separate branches, GitHub issues, pull requests, meaningful commits and review comments | Branches, issues, PRs and comments present | All 12 fix PRs were merged and each has a discussion comment by the PR author. Independent review is unverified. [GitHub workflow](docs/05-github-workflow.md) |
| Regression tests for the fixes | Present, 64 passed | [Test suite](tests/), [main run](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986) and [local run of all 64](docs/evidence/pytest-main-latest.txt). |
| GitHub Actions on pushes and pull requests | Verified | [Current workflow](.github/workflows/tests.yml), [successful push](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47361122986), [successful PR](https://github.com/ahmedsaad64844/cyberrange-app/actions/runs/47126883529). The historical fix PR checks were red. |
| Complete the Secure Code Review Agent challenge | Present | [Challenge status](docs/07-agent-challenge-status.md). The instructor published the original `AGENT_CHALLENGE.md` on 6 December 2026, and that text is in the repo verbatim apart from whitespace, with the team's answer to each requirement below it. |

## Findings beyond the class material

The brief asks for at least four findings the course did not cover directly. The course's own list was never available to the team, so this is the team's comparison against the input-handling classes the course teaches (injection, cross-site scripting, cross-site request forgery, path traversal). On that reading these four sit outside it:

- **F05 Challenge API returns every column, including `flag_hash`.** The weakness is the shape of the response rather than the input: a query that selects every column hands back a field the page never needed.
- **F06 Team activity API open to any user.** Authorization is decided per object instead of per role, so a signed-in player reads another team's record by changing an id.
- **F07 Repeating a correct flag adds points every time.** A business-logic flaw: every request is well formed and every check passes, yet the score is wrong.
- **F08 Unpublished challenges are listed, readable and solvable.** The control that is missing concerns the state of the content, not the identity of the reader.

F10 (upload file names) and F12 (hard-coded secret and debug mode) also sit outside those four classes, but F10 overlaps the path-traversal material and a hard-coded key is the usual configuration example, so neither is claimed here.

## Per-finding documentation

The TA asks for an ID, title, affected route or function, reproduction steps, expected and actual behavior, impact, STRIDE mapping, severity rationale, remediation, before-and-after evidence, and a regression test for every finding. The [findings catalog](docs/02-findings.md) uses these fields. The [evidence index](docs/evidence/README.md) shows the available evidence formats and identifies the four entries where the team should identify manual before-and-after records.

## Product demo checks

The `/team/join` endpoint exists, but the app templates provide no join form or navigation to it. The seeded “Hidden in Plain Sight” challenge tells players to download a file, but its database row has no attachment filename. Link the existing team-join flow from the UI and attach the demo file before presenting these features.

