# 04 Validation guide

How to reproduce every finding on the starter and confirm every fix. Run everything locally only.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 1. Run the regression suite on both versions

```bash
# fixed code (main)
git checkout main
python -m pytest -v                       # expect 64 passed

# original vulnerable starter (tag starter-vulnerable, commit 06e5fdb), with the same tests
git checkout starter-vulnerable
git checkout main -- tests                # bring the suite onto the starter
python -m pytest -v                       # expect failures in every F01 to F12 file
git clean -fd tests                       # remove the copied test files
```

Saved outputs: `docs/evidence/pytest-main.txt` and `docs/evidence/pytest-v1.1-hardening.txt`. Read the names carefully. `pytest-main.txt` was captured while `main` still held the starter, so it is the starter run: 22 failed, 9 passed, from before the review agent's tests existed. `pytest-v1.1-hardening.txt` is the same suite on the fixed code: 31 passed. The suite is now 64 tests: those 31, plus 19 for the follow-up fixes and 14 for the review agent. All 64 pass on `main`, see `docs/evidence/pytest-main-latest.txt` (run on 13 Dec 2026). Each test uses its own database and upload folder (`tests/conftest.py`).

## 2. Replay the attacks against a running server

```bash
git checkout starter-vulnerable
python -c "import app; app.app.run(port=5001)" &
python scripts/demo_exploits.py http://127.0.0.1:5001 "$(pwd)"
```

`scripts/` is not in the starter, so copy it out from `main` first (`git checkout main -- scripts`). Expected on the starter: twelve lines ending VULNERABLE. Stop the server, delete `instance/cyberrange.sqlite` and `instance/escaped_by_upload.txt`, then repeat on `v1.1-hardening`: twelve lines ending SAFE. Saved outputs: `docs/evidence/exploits-on-main.txt`, which is the starter run, captured while `main` still held the starter, `docs/evidence/exploits-on-v1.1-hardening.txt`, the fixed code, and `docs/evidence/exploits-on-main-latest.txt`, today's `main` with all twelve SAFE.

## 3. Manual checks in a browser (at least five findings)

Demo accounts are in the README. Use a private window.

| Finding | Do this on the starter | Expect on the starter | Expect on the fixed code |
|---|---|---|---|
| F03 | Sign in as maya, open Profile, type `admin` into the role box, Save, open `/manage` | Challenge management opens | No role box. `/manage` shows 403 |
| F02 | As maya open `/search?q=zzz%25' UNION SELECT id,password_hash,email,0 FROM users --` | Hashes listed | Empty result list |
| F05 | As maya open `/api/challenge/1` | JSON has `flag_hash` | No `flag_hash` |
| F06 | As omar open `/api/team/1/activity` | Maya's submissions with flag text | 403 |
| F07 | As maya submit `flag{cookie_crumbs}` on challenge 1 three times, open `/leaderboard/1` | 300 points | 100 points |
| F08 | As maya open `/challenge/3` | Page loads | 404 |
| F04 | As maya open `/challenge-file/..%2fcyberrange.sqlite` | Database downloads | 404 |

Do F07 before F06 so team 1 has submissions for omar to see. `scripts/manual_checks.py` sends the same requests as this table and prints what came back, so you can compare it with what the browser shows. Its output on the starter and on `main` is saved as `docs/evidence/manual-checks-starter.txt` and `docs/evidence/manual-checks-main.txt`. Whoever does the browser check adds their name and the date to the table in `docs/evidence/README.md`.

## 4. Screenshots of the hardened app

```bash
git checkout v1.1-hardening
python scripts/capture_screenshots.py     # needs google-chrome, requests, websocket-client
```

It starts the app on a scratch copy and saves six PNGs to `docs/evidence/`: the admin area refusing a player, the profile page with no role control, the search page with no password data, `/api/challenge/1` without `flag_hash`, `/api/team/1/activity` refused for an outsider, and `/api/me`. The pages are real responses from the running app, loaded by Chrome with a signed-in player's session cookie.

## 5. Lead finder

`python scripts/review_checks.py app.py` lists risky lines (see `docs/evidence/review-checks-main.txt` and `review-checks-v1.1-hardening.txt`). Hits are leads to read, not findings.
