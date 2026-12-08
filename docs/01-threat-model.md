# 01 Threat model

System: CyberRange, a Flask and SQLite platform where players register, join teams, solve challenges and see a leaderboard. Authors publish challenges and files. Administrators run the competition. Scope is the code in `app.py` as supplied in the original starter (tag `starter-vulnerable`, commit `06e5fdb`).

## Level 1 data flow diagram

![Level 1 data flow diagram with browser actors, Flask processes, and local data stores](diagrams/dfd-level1.svg)

Solid arrows show the numbered flows. Dotted arrows show the supplemental flows listed below. The dashed borders mark TB1 and TB2. Each row shows one Flask process. Repeated actor names and store IDs identify the same actor or data store.

[Editable SVG](diagrams/dfd-level1.svg) · [Diagram generator](diagrams/render-dfd.mjs) · [Graphviz flow reference](diagrams/dfd-level1.dot)

From the repository root, regenerate the export with `node docs/diagrams/render-dfd.mjs`.

## Assets

| ID | Asset | Why it matters | Where |
|---|---|---|---|
| A1 | User credentials (password hashes) | Account takeover | D1 users |
| A2 | Session cookie and signing key | Impersonation of any user | Browser, `SECRET_KEY` |
| A3 | Role (player, author, admin) | Decides who can manage the competition | D1 users.role |
| A4 | Flags and their hashes | Core secret of every challenge | D3 challenges.flag_hash |
| A5 | Unpublished challenge content | Unreleased material | D3 is_published = 0 |
| A6 | Scores and solves | Fairness of the competition | D4 solves |
| A7 | Submissions (including guessed flag text) | Cheating and privacy | D4 submissions |
| A8 | Team invite codes | Team membership control | D2 teams.invite_code |
| A9 | Uploaded challenge files | Content and a write path into the server | D6 instance/uploads |
| A10 | Application code and database file | Integrity of the whole system | Server disk |

Role is the one asset the application never grants. In the starter the `/profile` handler writes whatever role is submitted (flow 16, F03); in the fixed code no route writes `users.role` at all. The admin and author accounts come from the demo seed in `setup()`, so a role is set out of band, not assigned through the application.

## Entry points

| ID | Entry point | Caller | Auth needed |
|---|---|---|---|
| E1 | `/register`, `/login` (POST forms) | Anyone | None |
| E2 | `/profile` (POST) | Signed-in user | Login |
| E3 | `/team/join` (POST, invite code) | Signed-in user | Login |
| E4 | `/search?q=` | Signed-in user | Login |
| E5 | `/challenge/<id>`, `/competition/<id>`, `/leaderboard/<id>`, `/team/<id>`, `/dashboard` | Signed-in user | Login |
| E6 | `/submit/<id>` (POST flag) | Signed-in user | Login, team |
| E7 | `/challenge-file/<path>` | Signed-in user | Login |
| E8 | `/manage`, `/manage/new` (file upload), `/manage/announcement` | Author, admin | Role |
| E9 | `/api/me`, `/api/challenge/<id>`, `/api/team/<id>/activity` | Signed-in user | Login |
| E10 | Session cookie | Any browser | Signature only |

## Processes

P1 Authentication and session (E1, E10). P2 Profile and teams (E2, E3). P3 Browse and search (E4, E5). P4 Flag submission and scoring (E6). P5 Content management (E8). P6 File delivery (E7). P7 JSON API (E9).

## Data stores

D1 users. D2 teams and members. D3 challenges. D4 submissions and solves. D5 announcements. D6 `instance/uploads` folder. D1 to D5 are tables in one SQLite file, `instance/cyberrange.sqlite`.

## Data flows

| # | From | To | Data |
|---|---|---|---|
| 1 | Player | P1 | identity, password |
| 2 | P1 | D1 | user lookup, hash check |
| 3 | Player | P2 | email, invite code |
| 4 | P2 | D2 | membership |
| 5 | Player | P3 | page and search requests |
| 6 | P3 | D3 | challenge rows |
| 7 | P3 | D4 | scores |
| 8 | Player | P4 | flag guess |
| 9 | P4 | D3 | flag hash check |
| 10 | P4 | D4 | submission, solve |
| 11a | Challenge author | P5 | challenge, flag, file, announcement |
| 11b | Administrator | P5 | challenge, flag, file, announcement |
| 12 | P5 | D6 | uploaded file |
| 13 | Player | P6 | file name |
| 14 | D6 | P6 | file bytes |
| 15 | Player | P7 | API calls |
| 16 | P2 | D1 | profile update |
| 17 | P3 | D5 | announcements read |
| 18 | P5 | D3 | challenge write |
| 19 | P5 | D5 | announcement write |
| 20 | P7 | D1 | user data read |
| 21 | P7 | D3 | challenge data read |
| 22 | P7 | D4 | submission data read |
| 23 | P1 | Player | session cookie (signed) |

Flows 1 to 15 are the request flows. Flows 16 to 23 are the reads and writes the same routes make on the stores, plus the signed cookie the server sends back. They are the eight dotted flows in the picture, and they complete the 24 flow entries in the saved Microsoft TMT model. Flow 11 is drawn twice, as 11a for the author and 11b for the administrator, because the two reach P5 with different privileges.

The DFD and TMT model focus on security-relevant paths. The application also reads the SQLite `competitions` table for the dashboard and competition page.

## Trust boundaries

The Flask process enforces role and object-level authorization at its endpoints. P5 and P7 annotate those checks on the DFD.

| ID | Boundary | What crosses it | Main risks |
| --- | --- | --- | --- |
| TB1 | Browser to Flask process | Requests, cookies and uploads (flows 1, 3, 5, 8, 11a, 11b, 13, 15) and the signed session cookie (flow 23) | Spoofing, injection, CSRF, forged cookies |
| TB2 | Flask process to local data tier | SQL and file operations (flows 2, 4, 6, 7, 9, 10, 12, 14, 16, 17, 18, 19, 20, 21, 22) | SQL injection, path traversal, overbroad queries and missing access checks |

## Threats by boundary and the findings they produced

| Boundary / flow | STRIDE threat | Finding |
|---|---|---|
| TB1, flow 1 | Spoofing via SQL injection in login | F01 |
| TB1, E10 | Spoofing via forged cookie (published key) | F12 |
| TB1, flows 3, 8, 11 | Tampering via cross-site requests | F11 |
| TB1 to P3, P5 | Tampering, disclosure via unescaped output and templates | F09 |
| TB2, flow 6 | Information disclosure via SQL injection in search | F02 |
| TB1 flow 13, TB2 flow 14 | Information disclosure via path traversal | F04 |
| TB2, flow 12 | Tampering via upload file name | F10 |
| TB2 (role), flow 16 (/profile) | Elevation of privilege via role field | F03 |
| TB2 (role), flows 5, 6, 9, 21 | Information disclosure of drafts | F08 |
| TB2 (role), flows 21, 22 | Information disclosure of columns and other teams' data | F05, F06 |
| Flow 10 | Tampering with score | F07 |

Risks noted but not fixed (accepted for a classroom build): no rate limiting on login or flag guessing, the demo passwords printed on the login page, `/logout` as a GET, no password reset, no audit log (Repudiation), and SQLite file permissions. See `03-microsoft-tmt.md` for the decisions.
