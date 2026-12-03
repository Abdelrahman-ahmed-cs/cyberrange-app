# Issue: F04 Path traversal in the challenge file route

**Title:** [High] F04: Path traversal in the challenge file route
**Labels:** security, high, F04

## Summary
os.path.join(UPLOAD_FOLDER, filename) is used without checking where the result points, so ../ leaves the folder.

## Where
`GET /challenge-file/<path:filename>, challenge_file()` (app.py:250-252 on main)

## Attacker and preconditions
Any registered player. A normal account.

## Steps to reproduce (local app only)
1. Sign in as maya.
2. GET /challenge-file/..%2fcyberrange.sqlite
3. The response is the SQLite database file (starts with `SQLite format 3`).

## Expected
Only files inside instance/uploads can be downloaded.

## Impact
Reads the whole database (hashes, flags' hashes, submissions) and application files.

**Assets:** SQLite database, source code, any file readable by the process
**STRIDE:** Information disclosure
**Severity:** High. Needs an account; reads any file the process can read. Impact is the same as F02 plus source and config.

## Plan
`send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)`, which joins safely and returns 404 outside the folder.

Fix branch: `fix/F04-file-path-traversal`. Regression test: tests/test_F04_file_path.py::test_file_route_refuses_paths_outside_upload_dir (three encodings) and a positive download test.
