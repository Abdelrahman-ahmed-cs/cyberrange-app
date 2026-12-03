# Pull request: F04 Path traversal in the challenge file route

**Title:** F04: Path traversal in the challenge file route
**Base:** `main` (merge order is in the README). **Compare:** `fix/F04-file-path-traversal`
**Closes:** #ISSUE

## What changed
`send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)`, which joins safely and returns 404 outside the folder.

## Why
os.path.join(UPLOAD_FOLDER, filename) is used without checking where the result points, so ../ leaves the folder. Impact: Reads the whole database (hashes, flags' hashes, submissions) and application files.

## How it was checked
- New test file: tests/test_F04_file_path.py::test_file_route_refuses_paths_outside_upload_dir (three encodings) and a positive download test.
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F04 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
Using send_from_directory instead of a hand-rolled check is good. I tried ../, %2e%2e and %2f forms and all return 404, and a real upload still downloads.
