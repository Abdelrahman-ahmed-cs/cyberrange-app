# security_reports

Output of the review agent (`python -m security_agent`). In GitHub Actions the workflow writes a fresh report here on every run and uploads the folder as the `security-review-<run number>` artifact. The files kept in this folder are saved runs, so the output can be read without running anything.

| File | What it is |
|---|---|
| `pr16-f04-file-path-traversal.md` / `.json` | The agent run against a real pull request in this repository: #16 (`fix/F04-file-path-traversal`), base `06e5fdb`, head `99a456a`. The change replaces `send_file(os.path.join(...))` with `send_from_directory`. The report shows the clean case: the scanners ran over the changed lines and found nothing. |
| `starter-application.md` / `.json` | The agent run against the supplied starter application (`starter-vulnerable`, `06e5fdb`), reviewed as a newly added file so every line is in scope. This is the run that shows detection, correlation, STRIDE mapping and the false-positive proposal. |
| `false_positive_candidates.json` | Proposals for false-positive records from that run. The single proposal, the bandit `B101` assert in `tests/conftest.py`, was approved by Ahmed Mohamed Saad on 2026-12-08 and is now record `FP-016` in `security_agent/config/false_positives.json`. |
| `starter-application-after-approved-record.md` / `.json` | The same starter application reviewed again with `FP-016` in place. The assert finding is suppressed by the approved record, the "likely false positives" count drops to zero, and no new proposal is written. |

Both runs used bandit 1.9.4, semgrep 1.188.0 (bundled rules plus `p/python`) and pip-audit 2.10.1, on 8 December 2026.

The Markdown file is what a reviewer reads. The JSON file carries the same content for a script or a dashboard, with `schema_version` 1.0 and the full change set, scanner status, findings, candidates and limitations.

## Open finding on the fixed code: SEC-001 in `page()`

Running the agent on today's `main` (`starter-vulnerable..main`, 13 December 2026) still reports one High finding: "Server-side template injection in `page()`" (semgrep `cyberrange.template-from-request`, `app.py` line 36, fingerprint `7a65d7286a1ac9cc`). The agent marks it "needs review", not a false positive, because it can't prove where the template text comes from.

We checked it by hand. `page()` only runs `render_template_string` on a plain string, and every caller that passes a plain string passes a fixed template written in `app.py` (register, login, challenge, profile and new-challenge pages). User values go in as template variables, so Jinja escapes them. Every page that builds HTML from database or request values passes a `Markup` object, which skips the template engine. Test `test_search_term_is_not_evaluated_as_a_template` checks this on the search page. So nothing is exploitable today.

We did not add it to `false_positives.json`. The pattern is still risky: if someone later passes request text to `page()` as a plain string, it becomes real. Keeping the finding open means the agent keeps pointing at it.

| Decision | Reviewed by | Date |
| --- | --- | --- |
| Not exploitable now, keep open as a reminder, no code change | Abdelrahman Ahmed | 2026-12-13 |
