# security_reports

Output of the review agent (`python -m security_agent`). In GitHub Actions the workflow writes a fresh report here on every run and uploads the folder as the `security-review-<run number>` artifact. The files kept in this folder are saved runs, so the output can be read without running anything.

| File | What it is |
|---|---|
| `pr16-f04-file-path-traversal.md` / `.json` | The agent run against the one-commit change in pull request #16 (`fix/F04-file-path-traversal`). The report records the range it reviewed as `explicit`, `HEAD~1` to `HEAD`, 1 file and 3 lines, which on that branch is the pull request's only commit; it does not record commit SHAs. The change replaces `send_file(os.path.join(...))` with `send_from_directory`. The report shows the clean case: the scanners ran over the changed lines and found nothing. |
| `starter-application.md` / `.json` | The agent run against the supplied starter application, reviewed as a newly added file so every line is in scope. The report records the range as `explicit`, `HEAD~1` to `HEAD`, 3 files, with `app.py` added and 321 lines reviewed; it does not record commit SHAs. This is the run that shows detection, correlation, STRIDE mapping and the false-positive proposal. |
| `false_positive_candidates.json` | Proposals for false-positive records from that run. Nothing is suppressed until a reviewer approves a record in `security_agent/config/false_positives.json`. |

Both runs used bandit 1.9.4, semgrep 1.188.0 (bundled rules plus `p/python`) and pip-audit 2.10.1, on 8 December 2026. The scanner status table in each report is the record of what actually ran; the dates and versions above are read from those tables.

The Markdown file is what a reviewer reads. The JSON file carries the same content for a script or a dashboard, with `schema_version` 1.0 and the full change set, scanner status, findings, candidates and limitations.
