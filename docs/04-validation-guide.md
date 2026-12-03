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
# hardened code
git checkout v1.1-hardening
python -m pytest -v                       # expect all tests to pass (31)

# starter code with the same tests
git checkout main
git checkout v1.1-hardening -- tests      # bring the suite onto main
python -m pytest -v                       # expect failures in every F01 to F12 file
git checkout main -- tests                # restore the starter tests
git clean -fd tests                       # remove the copied test files
```

Saved outputs: `docs/evidence/pytest-main.txt` and `docs/evidence/pytest-v1.1-hardening.txt`. Each test uses its own database and upload folder (`tests/conftest.py`).

## 2. Replay the attacks against a running server

```bash
git checkout main
python -c "import app; app.app.run(port=5001)" &
python scripts/demo_exploits.py http://127.0.0.1:5001 "$(pwd)"
```

`scripts/` exists only on `v1.1-hardening`, so copy it out first (`git checkout v1.1-hardening -- scripts`). Expected on `main`: twelve lines ending VULNERABLE. Stop the server, delete `instance/cyberrange.sqlite` and `instance/escaped_by_upload.txt`, then repeat on `v1.1-hardening`: twelve lines ending SAFE. Saved outputs: `docs/evidence/exploits-on-main.txt`, `docs/evidence/exploits-on-v1.1-hardening.txt`.

## 3. Manual checks in a browser (at least five findings)

Demo accounts are in the README. Use a private window.

| Finding | Do this on main | Expect on main | Expect on v1.1-hardening |
|---|---|---|---|
| F03 | Sign in as maya, open Profile, type `admin` into the role box, Save, open `/manage` | Challenge management opens | No role box. `/manage` shows 403 |
| F02 | As maya open `/search?q=zzz%25' UNION SELECT id,password_hash,email,0 FROM users --` | Hashes listed | Empty result list |
| F05 | As maya open `/api/challenge/1` | JSON has `flag_hash` | No `flag_hash` |
| F06 | As omar open `/api/team/1/activity` | Maya's submissions with flag text | 403 |
| F07 | As maya submit `flag{cookie_crumbs}` on challenge 1 three times, open `/leaderboard/1` | 300 points | 100 points |
| F08 | As maya open `/challenge/3` | Page loads | 404 |
| F04 | As maya open `/challenge-file/..%2fcyberrange.sqlite` | Database downloads | 404 |

## 4. Screenshots of the hardened app

```bash
git checkout v1.1-hardening
python scripts/capture_screenshots.py     # needs google-chrome, requests, websocket-client
```

It starts the app on a scratch copy and saves six PNGs to `docs/evidence/`: the admin area refusing a player, the profile page with no role control, the search page with no password data, `/api/challenge/1` without `flag_hash`, `/api/team/1/activity` refused for an outsider, and `/api/me`. The pages are real responses from the running app, loaded by Chrome with a signed-in player's session cookie.

## 5. Lead finder

`python scripts/review_checks.py app.py` lists risky lines (see `docs/evidence/review-checks-main.txt` and `review-checks-v1.1-hardening.txt`). Hits are leads to read, not findings.
