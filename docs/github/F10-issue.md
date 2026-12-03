# Issue: F10 Upload file name is trusted (arbitrary file write)

**Title:** [High] F10: Upload file name is trusted (arbitrary file write)
**Labels:** security, high, F10

## Summary
`f.filename` goes straight into os.path.join and f.save.

## Where
`POST /manage/new, new_challenge()` (app.py:276-277 on main)

## Attacker and preconditions
Author (or a player who got the role through F03). Author or admin role.

## Steps to reproduce (local app only)
1. Sign in as sara and POST /manage/new with a file named ../escaped_by_upload.txt.
2. The file appears in instance/, one level above uploads/.

## Expected
Uploads always land inside instance/uploads under a safe name.

## Impact
Writes or overwrites files outside the upload folder, for example the database or app.py.

**Assets:** Application files, database, uploads folder
**STRIDE:** Tampering, Elevation of privilege
**Severity:** High. Requires a privileged role, but that role can be gained through F03, and overwriting application code means code execution.

## Plan
`secure_filename(f.filename)`; reject the request with 400 if the cleaned name is empty.

Fix branch: `fix/F10-upload-filename`. Regression test: tests/test_F10_upload_name.py (traversal blocked, normal upload still saved).
