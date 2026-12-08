# Security review - commit range

Generated 2026-12-08T13:25:56Z by `security_agent` 1.0.0.

- Mode: `explicit`
- Base: `HEAD~1`
- Head: `HEAD`

> This report proposes findings. The agent does not change code, commit or merge. Every finding stays open until a human reviewer records a decision.

## Summary

| Metric | Value |
|---|---|
| Files changed | 1 |
| Files reviewed | 1 |
| Files skipped | 0 |
| Raw scanner findings | 0 |
| Correlated findings | 0 |
| Actionable | 0 |
| Needs review | 0 |
| Likely false positives | 0 |
| Suppressed by approved records | 0 |
| Open by severity | none |

## What was reviewed

| File | Status | Lines added | Reviewed |
|---|---|---|---|
| `app.py` | modified | 3 | yes |

## Scanner status

| Scanner | Version | Status | Findings | Notes |
|---|---|---|---|---|
| bandit | 1.9.4 | ok | 0 | 3 bandit findings were outside the changed lines and were not reported |
| semgrep | 1.188.0 | ok | 0 | 14 semgrep findings were outside the changed lines and were not reported |
| pip-audit | unknown | skipped | 0 | no dependency manifest changed, so pip-audit was not needed |

## Findings

No open findings on the changed lines.

## Likely false positives (not suppressed)

None on this change.

## Approved false positives (suppressed)

No approved record matched this change.

## Not scanned

Every changed file was reviewed by every applicable scanner.

## How a reviewer uses this report

1. Read the summary and the scanner status. A failed scanner means that check did not happen on this change.
2. For each open finding, decide: accept, reject as a false positive, or defer.
3. An accepted finding goes to an issue or a fix branch and is reviewed like any other change. The agent does not write the fix.
4. A rejection is recorded in `security_agent/config/false_positives.json` with your name, the date and the code fingerprint, so the same line is not raised again and a later edit of that line is raised again.
5. Record the decision in the pull request review so the trail shows who approved it.

## Limitations

- The agent reads only the files and lines the change touches; a weakness on an unchanged line of the same file is out of scope by design.
- Scanner coverage is bounded by the rules the tools carry. A clean report means these scanners found nothing on the changed lines, not that the change is safe.
- Contextual validation is pattern based: it looks for request data, route decorators and known controls in the enclosing block. A verdict of likely false positive is a proposal for a reviewer, never a decision.
- pip-audit reports advisories without a severity, so those findings start at Medium until a reviewer checks the advisory.
- The agent does not edit, commit, merge or resolve anything. Every finding stays open until a human reviewer records a decision.
