# CyberRange - Security Review Agent

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`
- GitHub Actions workflow under `.github/workflows/security-review.yml`
- Generated reports under `security_reports/`
- Completed `AGENT_CHALLENGE.md`
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

---

# How this repository meets the challenge

The text above is the instructor's file as published in the course folder on 6 December 2026. Everything below is our answer to it.

## Where each requirement is met

| Requirement | Where it is met |
|---|---|
| Review only the files and lines the PR changed | `security_agent/changes.py` reads the range from the Actions event payload (`--event`), from an explicit `--base`/`--head` pair, or from a saved patch (`--diff-file`), and keeps the added line numbers from the unified diff. `security_agent/scanners.py` drops any scanner result outside those lines and the report says how many it dropped. |
| At least two scanners | Three: bandit, semgrep and pip-audit, in `security_agent/scanners.py`. Semgrep runs a bundled ruleset written for this application (`security_agent/rules/semgrep-cyberrange.yml`) plus the registry pack `p/python` when the network allows it. pip-audit runs only when a dependency manifest changed. |
| Normalise and correlate | Every scanner result becomes a `RawFinding` (`security_agent/models.py`). `correlate()` in `security_agent/analysis.py` merges results that point at the same lines with the same category or CWE, keeps every source on the merged finding, and raises confidence when two tools agree. |
| Validate with code context | `validate()` in `security_agent/analysis.py` reads the enclosing block, then checks three things: whether request data reaches it, whether the function is a route handler, and whether a control for that weakness is already on the line or elsewhere in the block. It returns `actionable`, `needs review` or `likely false positive`, with the reasons printed on the finding. |
| STRIDE mapping with reasoning | `CWE_STRIDE` and `stride_for()` in `security_agent/models.py` hold the mapping, and each entry carries the reason the category applies. The report prints every category with its reason rather than only a letter. |
| Severity and confidence with evidence | `adjust_severity()` and `adjust_confidence()` in `security_agent/analysis.py`: reachable request data on a route raises severity, a test file or an existing control lowers it, a second agreeing scanner raises confidence. The evidence block shows the flagged lines with line numbers and every scanner message. |
| False-positive records, human approved and scoped | `security_agent/config/false_positives.json`. A record names the rule, the path pattern, the fingerprint of the flagged code, the approving reviewer and the date. The agent never writes a record: it writes proposals to `security_reports/false_positive_candidates.json`. Editing the flagged line changes its fingerprint, so the record stops matching and the finding comes back. |
| Handle scanner errors gracefully | Every scanner returns a `ScannerOutcome` with a status of `ok`, `partial` or `failed`, the error text, and the files it did not cover. The report has a Scanner status table and a Not scanned section, and the limitations list repeats any scanner that did not run. |
| Markdown and JSON reports | `security_agent/report.py` writes `<label>.md` and `<label>.json` (schema version 1.0, with the same findings in both). |
| GitHub Actions on PR events with an artifact | `.github/workflows/security-review.yml` runs on `pull_request`, on pushes to `main` and on `workflow_dispatch`, writes the report into the job summary, uploads `security_reports/` with `actions/upload-artifact`, and posts one summary comment on pull requests. |
| Human review, no automatic changes | The agent has no write path to the repository: no edit, no commit, no merge, no issue creation. `--fail-on` exists but is off by default, so a finding never blocks a merge until the team chooses that. Every finding carries a review status and stays open until a person records a decision. |

## What a finding looks like

Each finding in the report carries: the finding id and title, the file and line range, severity and confidence, the category and CWE, the STRIDE categories with the reason for each, the evidence (the flagged lines plus every scanner message), the explanation of why the agent kept it, the potential impact, the recommended remediation, the agent's verdict, and the human review status.

## Saved runs

`security_reports/` holds two runs:

- `pr16-f04-file-path-traversal.md` and `.json`: pull request #16 in this repository (`fix/F04-file-path-traversal`). The report records the range it reviewed as `explicit`, `HEAD~1` to `HEAD`, one file and three lines, which on that branch is the pull request's only commit; it does not record commit SHAs. The change is small and correct, and the report shows the clean case: both scanners ran over the changed lines and found nothing.
- `starter-application.md` and `.json`: the supplied starter application (`starter-vulnerable`) reviewed as a newly added file, so every line is in scope. The report records the range as `explicit`, `HEAD~1` to `HEAD`, three files, with `app.py` added and 321 lines reviewed; it does not record commit SHAs. This run shows detection, correlation and STRIDE mapping on real vulnerable code: SQL injection in `login()` and `search()`, server-side template injection in `page()`, cross-site scripting in `search()`, the hardcoded session key, debug mode in the entry point, seven dependency advisories from pip-audit, and one likely false positive proposed for a reviewer.
- `false_positive_candidates.json`: the proposals from that run. None is approved, so nothing is suppressed yet.

## What the agent does not do

It does not fix anything, and it is not a substitute for reading the change. It reviews the changed lines only, it reasons from patterns rather than running the application, and its scanner coverage is the coverage of the three tools it calls. A clean report means those tools found nothing on those lines.
