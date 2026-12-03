# Pull request: F10 Upload file name is trusted (arbitrary file write)

**Title:** F10: Upload file name is trusted (arbitrary file write)
**Base:** `main` (merge order is in the README). **Compare:** `fix/F10-upload-filename`
**Closes:** #ISSUE

## What changed
`secure_filename(f.filename)`; reject the request with 400 if the cleaned name is empty.

## Why
`f.filename` goes straight into os.path.join and f.save. Impact: Writes or overwrites files outside the upload folder, for example the database or app.py.

## How it was checked
- New test file: tests/test_F10_upload_name.py (traversal blocked, normal upload still saved).
- The test fails on `main` and passes on this branch.
- `python scripts/demo_exploits.py` reports F10 as VULNERABLE on main and SAFE after the fix.

## Notes for the reviewer
Only this fix is in the branch. The shared `tests/conftest.py` is identical on every fix branch, so it merges cleanly.

---

## Review comment to leave on this PR
secure_filename plus the 400 on an empty name works; ../escaped.txt is saved as escaped.txt inside uploads. Two uploads with the same name still overwrite each other. That is a smaller issue and can follow.
