# 02 Findings

All twelve findings were found by reading the code, then reproduced by hand against the unmodified starter (tag `starter-vulnerable`, commit `06e5fdb`) and re-tested on the fixed code, which is now `main`. Line numbers are for `app.py` as given (before) and on `v1.1-hardening` (after). Scanner-style output was not used as evidence: `scripts/review_checks.py` only points at lines, and each hit was confirmed or rejected by reading the code (see `AGENT_CHALLENGE.md`).

Replay all of them: `python scripts/demo_exploits.py http://127.0.0.1:PORT /path/to/app/dir`. Saved runs: `docs/evidence/exploits-on-main.txt` (all VULNERABLE) and `docs/evidence/exploits-on-v1.1-hardening.txt` (all SAFE). The files in `docs/evidence/` with `main` in the name were captured while `main` still held the starter, so they are the before evidence; the before screenshots come from that starter, and the after screenshots and the `v1.1-hardening` files come from the fixed code.

## Summary and priority order

| Priority | ID | Title | Severity | STRIDE | Fix branch |
|---|---|---|---|---|---|
| 1 | F01 | SQL injection in the login handler | Critical | Spoofing | `fix/F01-login-sqli` |
| 2 | F03 | Players can change their own role (mass assignment) | Critical | Elevation of privilege | `fix/F03-role-escalation` |
| 3 | F09 | Unescaped output: stored XSS and server-side template injection | Critical | Tampering, Information disclosure, Elevation of privilege | `fix/F09-output-escaping` |
| 4 | F02 | SQL injection in challenge search | High | Information disclosure | `fix/F02-search-sqli` |
| 5 | F04 | Path traversal in the challenge file route | High | Information disclosure | `fix/F04-file-path-traversal` |
| 6 | F06 | Team activity API open to any user and returns submitted flags | High | Information disclosure | `fix/F06-team-activity-idor` |
| 7 | F07 | Repeating a correct flag adds points every time | High | Tampering | `fix/F07-score-replay` |
| 8 | F10 | Upload file name is trusted (arbitrary file write) | High | Tampering, Elevation of privilege | `fix/F10-upload-filename` |
| 9 | F12 | Hard-coded session secret and debug mode on | High | Spoofing, Elevation of privilege, Information disclosure | `fix/F12-secret-and-debug` |
| 10 | F05 | Challenge API returns every column, including flag_hash | Medium | Information disclosure | `fix/F05-api-challenge-leak` |
| 11 | F08 | Unpublished challenges are listed, readable and solvable | Medium | Information disclosure, Elevation of privilege | `fix/F08-unpublished-challenges` |
| 12 | F11 | No CSRF protection on state-changing requests | Medium | Tampering, Spoofing | `fix/F11-csrf` |

Severity scale: Critical = unauthenticated or one-request path to admin or code execution. High = whole-data read, or integrity of the competition broken, with a normal account. Medium = limited data or needs a victim action. Priority is severity first, then ease of exploitation.

Findings that go beyond the usual injection and XSS topics (design, logic and access-control flaws): F05, F06, F07, F08, F10, F12. The class list was not available to the team, so the split is our own judgement.


---

## F01: SQL injection in the login handler

- **Affected route / function:** `POST /login, login()`
- **Line (before, in the starter):** app.py:142-143
- **Line (after, on v1.1-hardening):** app.py:178
- **Attacker role:** Anonymous visitor
- **Preconditions:** None. The login form is public.
- **Affected assets:** User accounts, sessions, admin functions
- **Category note:** Covered in class (SQL injection)

**Reproduction steps (local app only)**

1. Start the app on the starter tag (python app.py).
2. POST /login with identity = `nobody' UNION SELECT 1,'a','b','<scrypt hash of a password you choose>','admin' -- ` and password = the password you hashed.
3. GET /dashboard. It returns 200 and the session belongs to user id 1 (admin).

**Expected behaviour:** A crafted identifier is treated as text, matches no user and the login fails.

**Actual behaviour in the starter:** The identifier is pasted into the SQL string, the injected UNION row supplies the attacker's own password hash, check_password_hash passes and a session for user 1 is created.

**Impact:** Full authentication bypass for any account, including admin. No credentials needed.

**STRIDE:** Spoofing (primary), Elevation of privilege

**Severity: Critical.** Network reachable, no authentication, no user interaction, trivial to reproduce, and it ends in admin access to every function and all data.

**Remediation:** Bound parameters: `WHERE username = ? OR email = ?` with `(identity, identity)`.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F01` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F01` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F01-BEFORE.jpeg) `docs/evidence/F01-BEFORE.jpeg`, [after](evidence/F01-After.jpeg) `docs/evidence/F01-After.jpeg`

**Regression test:** tests/test_F01_login_sqli.py::test_crafted_identifier_does_not_log_in (plus a positive test that username and email logins still work)

**Branch:** `fix/F01-login-sqli`. Issue and PR text: `docs/github/F01-issue.md`, `docs/github/F01-pr.md`.

---

## F02: SQL injection in challenge search

- **Affected route / function:** `GET /search?q=, search()`
- **Line (before, in the starter):** app.py:258-259
- **Line (after, on v1.1-hardening):** app.py:290-292
- **Attacker role:** Any registered player
- **Preconditions:** A normal account (self-registration is open).
- **Affected assets:** users.password_hash, emails, any table in the database
- **Category note:** Covered in class (SQL injection)

**Reproduction steps (local app only)**

1. Sign in as maya.
2. Open /search?q=zzz%25' UNION SELECT id,password_hash,email,0 FROM users --
3. The result list shows each user's password hash as a link title.

**Expected behaviour:** The search term is only ever matched against title and category.

**Actual behaviour in the starter:** q is formatted into the SQL text, so a UNION query returns columns from other tables.

**Impact:** Disclosure of every password hash and email, which allows offline guessing and reveals the whole database.

**STRIDE:** Information disclosure (primary), Tampering

**Severity: High.** Needs an account, but accounts are free. Whole-database read. Not Critical because it is read-only in SQLite's single-statement execute.

**Remediation:** Bound LIKE parameters: `title LIKE ? OR category LIKE ?` with `%q%`. Output escaping for the echoed term is handled in F09.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F02` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F02` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F02-Before.jpeg) `docs/evidence/F02-Before.jpeg`, [after](evidence/F02-After.jpeg) `docs/evidence/F02-After.jpeg`
- Screenshot after the fix: `docs/evidence/after-03-search-no-password-data.png`

**Regression test:** tests/test_F02_search_sqli.py::test_search_returns_no_password_data

**Branch:** `fix/F02-search-sqli`. Issue and PR text: `docs/github/F02-issue.md`, `docs/github/F02-pr.md`.

---

## F03: Players can change their own role (mass assignment)

- **Affected route / function:** `POST /profile, profile()`
- **Line (before, in the starter):** app.py:239-241, 244-245
- **Line (after, on v1.1-hardening):** app.py:274-276, 279
- **Attacker role:** Any registered player
- **Preconditions:** A normal account.
- **Affected assets:** Role model, challenge management, announcements
- **Category note:** Access control, partly covered in class

**Reproduction steps (local app only)**

1. Sign in as omar (player).
2. POST /profile with email=omar@cyberrange.local and role=admin.
3. GET /manage returns 200. Before the post it returned 403.

**Expected behaviour:** A player cannot change role. No request path sets a role: the admin and author accounts come from the demo seed in `setup()`, and the fixed `/profile` handler writes only the email.

**Actual behaviour in the starter:** The handler writes any submitted role value into users.role, and the profile page even renders a role input.

**Impact:** Vertical privilege escalation to admin or author: create and publish challenges, post announcements, upload files.

**STRIDE:** Elevation of privilege

**Severity: Critical.** One request, any account, gives the highest role. The server trusted a client-supplied field.

**Remediation:** Stop reading `role` from the form, show it as read-only text, and update only the email.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F03` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F03` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F03-Before.jpeg) `docs/evidence/F03-Before.jpeg`, [after](evidence/F03-AFTER.jpeg) `docs/evidence/F03-AFTER.jpeg`
- Screenshot after the fix: `docs/evidence/after-02-profile-no-role-control.png`
- Screenshot after the fix: `docs/evidence/after-01-admin-area-refused-for-player.png` (a player is refused on /manage)

**Regression test:** tests/test_F03_role_change.py (role unchanged, /manage stays 403, no role input on the page, email update still works)

**Branch:** `fix/F03-role-escalation`. Issue and PR text: `docs/github/F03-issue.md`, `docs/github/F03-pr.md`.

---

## F04: Path traversal in the challenge file route

- **Affected route / function:** `GET /challenge-file/<path:filename>, challenge_file()`
- **Line (before, in the starter):** app.py:250-252
- **Line (after, on v1.1-hardening):** app.py:283-285
- **Attacker role:** Any registered player
- **Preconditions:** A normal account.
- **Affected assets:** SQLite database, source code, any file readable by the process
- **Category note:** Covered in class (path traversal)

**Reproduction steps (local app only)**

1. Sign in as maya.
2. GET /challenge-file/..%2fcyberrange.sqlite
3. The response is the SQLite database file (starts with `SQLite format 3`).

**Expected behaviour:** Only files inside instance/uploads can be downloaded.

**Actual behaviour in the starter:** os.path.join(UPLOAD_FOLDER, filename) is used without checking where the result points, so ../ leaves the folder.

**Impact:** Reads the whole database (hashes, flags' hashes, submissions) and application files.

**STRIDE:** Information disclosure

**Severity: High.** Needs an account; reads any file the process can read. Impact is the same as F02 plus source and config.

**Remediation:** `send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)`, which joins safely and returns 404 outside the folder.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F04` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F04` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.

- Evidence type: code evidence only. This finding has no browser state to screenshot, so the proof is the exploit line and the regression test output above.

**Regression test:** tests/test_F04_file_path.py::test_file_route_refuses_paths_outside_upload_dir (three encodings) and a positive download test

**Branch:** `fix/F04-file-path-traversal`. Issue and PR text: `docs/github/F04-issue.md`, `docs/github/F04-pr.md`.

---

## F05: Challenge API returns every column, including flag_hash

- **Affected route / function:** `GET /api/challenge/<id>, api_challenge()`
- **Line (before, in the starter):** app.py:306-308
- **Line (after, on v1.1-hardening):** app.py:340-342
- **Attacker role:** Any registered player
- **Preconditions:** A normal account.
- **Affected assets:** Flag hashes, unpublished status, competition ids
- **Category note:** Not directly covered in class (excessive data exposure)

**Reproduction steps (local app only)**

1. Sign in as maya.
2. GET /api/challenge/1
3. The JSON has flag_hash, hint, is_published and competition_id.

**Expected behaviour:** The API returns only the fields a player may see.

**Actual behaviour in the starter:** `SELECT *` then `jsonify(dict(row))` exposes internal columns.

**Impact:** The flag hash can be attacked offline (flags here are short, guessable words), and internal state leaks.

**STRIDE:** Information disclosure

**Severity: Medium.** Offline guessing is realistic for weak flags, but the attacker still has to guess; no direct score or access gain.

**Remediation:** Select an explicit column list: id, title, category, description, points, file_name.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F05` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F05` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F05-BEFORE.jpeg) `docs/evidence/F05-BEFORE.jpeg`, [after](evidence/F05-AFTER.jpeg) `docs/evidence/F05-AFTER.jpeg`
- Screenshot after the fix: `docs/evidence/after-04-api-challenge-no-flag-hash.png`

**Regression test:** tests/test_F05_api_challenge_fields.py::test_challenge_api_omits_flag_hash

**Branch:** `fix/F05-api-challenge-leak`. Issue and PR text: `docs/github/F05-issue.md`, `docs/github/F05-pr.md`.

---

## F06: Team activity API open to any user and returns submitted flags

- **Affected route / function:** `GET /api/team/<tid>/activity, api_team_activity()`
- **Line (before, in the starter):** app.py:310-316
- **Line (after, on v1.1-hardening):** app.py:346-353
- **Attacker role:** Any registered player on another team
- **Preconditions:** A normal account and a team id (ids are 1, 2, ...).
- **Affected assets:** Other teams' submissions, including correct flag text
- **Category note:** Not directly covered in class (IDOR / broken object-level authorisation)

**Reproduction steps (local app only)**

1. maya (team 1) submits a flag.
2. Sign in as omar (team 2) and GET /api/team/1/activity.
3. 200 with every submission, the submitted_flag text and who sent it.

**Expected behaviour:** Only members of a team see its activity, and raw flag text is never returned.

**Actual behaviour in the starter:** No ownership check; submitted_flag is in the SELECT.

**Impact:** Cheating: read the other team's correct flags. Privacy leak of team behaviour.

**STRIDE:** Information disclosure

**Severity: High.** Breaks the competition's central rule (flags stay secret). Trivial: iterate over ids. It is an insecure direct object reference.

**Remediation:** Require a members row for (tid, current user), else 403; remove submitted_flag from the SELECT.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F06` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F06` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F06-BEFORE.jpeg) `docs/evidence/F06-BEFORE.jpeg`, [after](evidence/F06-AFTER.jpeg) `docs/evidence/F06-AFTER.jpeg`
- Screenshot after the fix: `docs/evidence/after-05-api-team-activity-outsider-refused.png`

**Regression test:** tests/test_F06_team_activity.py (outsider gets 403; member response has no submitted_flag or flag text)

**Branch:** `fix/F06-team-activity-idor`. Issue and PR text: `docs/github/F06-issue.md`, `docs/github/F06-pr.md`.

---

## F07: Repeating a correct flag adds points every time

- **Affected route / function:** `POST /submit/<challenge_id>, submit()`
- **Line (before, in the starter):** app.py:202-205
- **Line (after, on v1.1-hardening):** app.py:236-239 and schema line 53
- **Attacker role:** Any registered player in a team
- **Preconditions:** A team and one correct flag (or a team-mate who solved it).
- **Affected assets:** Leaderboard integrity, solves table
- **Category note:** Not directly covered in class (business-logic / race)

**Reproduction steps (local app only)**

1. Sign in as maya and submit flag{cookie_crumbs} on challenge 1 three times.
2. The leaderboard shows NullPointers with 300 points instead of 100.

**Expected behaviour:** A team scores a challenge once. Repeats and parallel requests add nothing.

**Actual behaviour in the starter:** Each correct submission inserts a new solves row.

**Impact:** Unlimited score inflation; the leaderboard cannot be trusted.

**STRIDE:** Tampering (score data), Repudiation (no record of which solve was valid)

**Severity: High.** No special access beyond a team, one extra request per point, and it defeats the product's main purpose. Not Critical: no data or account compromise.

**Remediation:** UNIQUE index on solves(team_id, challenge_id) and `INSERT OR IGNORE`; the message tells the user nothing was added. The database constraint also stops concurrent requests (the 'simultaneous requests' hint on The Scorekeeper challenge).

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F07` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F07` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F07-BEFORE.jpeg) `docs/evidence/F07-BEFORE.jpeg`, [after](evidence/F07-AFTER.jpeg) `docs/evidence/F07-AFTER.jpeg`

**Regression test:** tests/test_F07_replay_score.py::test_repeating_correct_flag_does_not_add_points (plus first solve still scores)

**Branch:** `fix/F07-score-replay`. Issue and PR text: `docs/github/F07-issue.md`, `docs/github/F07-pr.md`.

---

## F08: Unpublished challenges are listed, readable and solvable

- **Affected route / function:** `GET /competition/<cid>, /challenge/<id>, /search, /api/challenge/<id>, POST /submit/<id>`
- **Line (before, in the starter):** app.py:174, 183, 194, 258, 306
- **Line (after, on v1.1-hardening):** app.py:116-119, 200-215, 218, 292, 340
- **Attacker role:** Any registered player
- **Preconditions:** A normal account.
- **Affected assets:** Unreleased challenge content, flags, scoring
- **Category note:** Not directly covered in class (missing authorisation on state)

**Reproduction steps (local app only)**

1. Sign in as maya.
2. GET /competition/1: 'Team Spirit' and 'The Scorekeeper' (is_published=0) are listed.
3. GET /challenge/3 returns 200 and POST /submit/3 can be solved.

**Expected behaviour:** Only published challenges are visible to players. Admin and author still see drafts.

**Actual behaviour in the starter:** No route checks is_published.

**Impact:** Unreleased content leaks and drafts can be solved before the organisers are ready.

**STRIDE:** Information disclosure, Elevation of privilege (access to content outside the player's grant)

**Severity: Medium.** Needs an account; impact is confined to unreleased challenges.

**Remediation:** Helper `pub_filter()` appends `AND is_published=1` for everyone except admin and author; used in every challenge query.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F08` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F08` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.

- Evidence type: code evidence only. This finding has no browser state to screenshot, so the proof is the exploit line and the regression test output above.
- Screenshot after the fix: none. No screenshot in `docs/evidence/` shows this fix; the SAFE line and the regression tests above are the evidence.

**Regression test:** tests/test_F08_unpublished.py (list, direct fetch, API, search, submit, and staff still see drafts)

**Branch:** `fix/F08-unpublished-challenges`. Issue and PR text: `docs/github/F08-issue.md`, `docs/github/F08-pr.md`.

---

## F09: Unescaped output: stored XSS and server-side template injection

- **Affected route / function:** `page(); GET /dashboard, /competition/<id>, /challenge/<id>, /leaderboard/<id>, /team/<id>, /search, /manage`
- **Line (before, in the starter):** app.py:28-29, 164-166, 175-177, 186, 216, 224, 260, 267
- **Line (after, on v1.1-hardening):** app.py:33-36, 199-201, plus the Markup calls in each route
- **Attacker role:** Any registered player (search term); author or admin (announcements, challenge text)
- **Preconditions:** A normal account for the reflected case; author role for stored content.
- **Affected assets:** Sessions of other users, SECRET_KEY, the server process
- **Category note:** Partly covered in class (XSS); template injection not directly covered

**Reproduction steps (local app only)**

1. Sign in as maya and open /search?q={{config.SECRET_KEY}}. The page shows the secret key.
2. Sign in as sara, post an announcement titled {{7*7}} with body <script>alert(1)</script>.
3. Open /dashboard as anyone: the title shows 49 and the script is live markup.

**Expected behaviour:** User text is shown as text. Nothing a user types is run as HTML or as a template.

**Actual behaviour in the starter:** Pages are built with f-strings and then run through render_template_string again, and descriptions use `|safe`.

**Impact:** Template injection reaches Flask config (the signing key, see F12) and can lead to code execution; stored XSS runs in other users' browsers.

**STRIDE:** Tampering, Information disclosure, Elevation of privilege

**Severity: Critical.** The reflected variant needs only an account and exposes the session signing key, which gives admin access (F12). The stored variants need author rights and hit every visitor.

**Remediation:** Build bodies with `Markup(...).format(...)` (escapes arguments), do not render Markup a second time, and remove `|safe` from the challenge description.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F09` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F09` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F09-BEFORE.jpeg) `docs/evidence/F09-BEFORE.jpeg`, [after](evidence/F09-AFTER.jpeg) `docs/evidence/F09-AFTER.jpeg`

**Regression test:** tests/test_F09_output_escaping.py (announcement, challenge description, search term as script, search term as template)

**Branch:** `fix/F09-output-escaping`. Issue and PR text: `docs/github/F09-issue.md`, `docs/github/F09-pr.md`.

---

## F10: Upload file name is trusted (arbitrary file write)

- **Affected route / function:** `POST /manage/new, new_challenge()`
- **Line (before, in the starter):** app.py:276-277
- **Line (after, on v1.1-hardening):** app.py:308-311
- **Attacker role:** Author (or a player who got the role through F03)
- **Preconditions:** Author or admin role.
- **Affected assets:** Application files, database, uploads folder
- **Category note:** Not directly covered in class (unsafe file upload)

**Reproduction steps (local app only)**

1. Sign in as sara and POST /manage/new with a file named ../escaped_by_upload.txt.
2. The file appears in instance/, one level above uploads/.

**Expected behaviour:** Uploads always land inside instance/uploads under a safe name.

**Actual behaviour in the starter:** `f.filename` goes straight into os.path.join and f.save.

**Impact:** Writes or overwrites files outside the upload folder, for example the database or app.py.

**STRIDE:** Tampering, Elevation of privilege

**Severity: High.** Requires a privileged role, but that role can be gained through F03, and overwriting application code means code execution.

**Remediation:** `secure_filename(f.filename)`; reject the request with 400 if the cleaned name is empty.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F10` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F10` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.

- Evidence type: code evidence only. This finding has no browser state to screenshot, so the proof is the exploit line and the regression test output above.
- Screenshot after the fix: none. No screenshot in `docs/evidence/` shows this fix; the SAFE line and the regression tests above are the evidence.

**Regression test:** tests/test_F10_upload_name.py (traversal blocked, normal upload still saved)

**Branch:** `fix/F10-upload-filename`. Issue and PR text: `docs/github/F10-issue.md`, `docs/github/F10-pr.md`.

---

## F11: No CSRF protection on state-changing requests

- **Affected route / function:** `Every POST route: /login, /register, /submit/<id>, /team/join, /profile, /manage/new, /manage/announcement`
- **Line (before, in the starter):** app.py:116, 136, 191, 226, 235, 270, 290 (no token anywhere)
- **Line (after, on v1.1-hardening):** app.py:125-147
- **Attacker role:** Any web page the victim visits while signed in
- **Preconditions:** Victim is signed in; attacker can make the victim's browser send a POST.
- **Affected assets:** Profile data, submissions, announcements, challenge creation
- **Category note:** Partly covered in class (CSRF)

**Reproduction steps (local app only)**

1. Sign in as maya.
2. Send POST /profile with email=csrf-victim@evil.test and no token (a hidden form on another site does the same).
3. The server answers 302 and the email changes.

**Expected behaviour:** A POST without the session's token is refused (400).

**Actual behaviour in the starter:** The server accepts any POST carrying the session cookie.

**Impact:** An attacker's page can change a victim's email, submit flags as the victim, or, for an author, publish content.

**STRIDE:** Tampering, Spoofing (acting as the user)

**Severity: Medium.** Needs the victim to visit a hostile page, and the SameSite=Lax cookie setting in F12 already blocks most cross-site POSTs. Defence in depth is still required.

**Remediation:** Per-session random token, checked on every POST (form field or X-CSRF-Token header, constant-time compare). An after_request hook inserts the hidden field into every POST form.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F11` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F11` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.

- Evidence type: code evidence only. This finding has no browser state to screenshot, so the proof is the exploit line and the regression test output above.

**Regression test:** tests/test_F11_csrf.py (no token, wrong token, and a form-supplied token works)

**Branch:** `fix/F11-csrf`. Issue and PR text: `docs/github/F11-issue.md`, `docs/github/F11-pr.md`.

---

## F12: Hard-coded session secret and debug mode on

- **Affected route / function:** `app configuration (app.py) and app.run()`
- **Line (before, in the starter):** app.py:7, 320
- **Line (after, on v1.1-hardening):** app.py:9-11, 356
- **Attacker role:** Anyone who has read the source (the repo is public in a class setting)
- **Preconditions:** Source access. No account.
- **Affected assets:** Session integrity, every account, the debugger console
- **Category note:** Not directly covered in class (secrets and configuration)

**Reproduction steps (local app only)**

1. Sign a session cookie {"user_id": 1} with the key cyberrange-dev-secret-change-me (itsdangerous, salt cookie-session).
2. GET /manage with that cookie: 200, admin area.

**Expected behaviour:** The key is secret and unique per deployment; debug mode is off by default.

**Actual behaviour in the starter:** The key is a published default and app.run(debug=True) enables the Werkzeug debugger.

**Impact:** Forge a session for any user id without a password. The debugger allows code execution if the port is ever exposed.

**STRIDE:** Spoofing, Elevation of privilege, Information disclosure

**Severity: High.** Full impersonation without any account, but only when the default key is left unchanged and the source is known. The debugger risk is limited because the server binds to 127.0.0.1.

**Remediation:** Key from SECRET_KEY, else a random per-process key; HttpOnly and SameSite=Lax cookies; debug only when FLASK_DEBUG=1.

**Before / after evidence**

- Before: `docs/evidence/exploits-on-main.txt`, line `F12` (VULNERABLE). Test run: `docs/evidence/pytest-main.txt`.
- After: `docs/evidence/exploits-on-v1.1-hardening.txt`, line `F12` (SAFE). Test run: `docs/evidence/pytest-v1.1-hardening.txt`.
- Screenshots (browser state, before and after): [before](evidence/F12-BEFORE.jpeg) `docs/evidence/F12-BEFORE.jpeg`, [after](evidence/F12-AFTER.jpeg) `docs/evidence/F12-AFTER.jpeg`

**Regression test:** tests/test_F12_secret_and_debug.py (forged cookie rejected, key differs from default, cookie flags, no debug=True in source)

**Branch:** `fix/F12-secret-and-debug`. Issue and PR text: `docs/github/F12-issue.md`, `docs/github/F12-pr.md`.

