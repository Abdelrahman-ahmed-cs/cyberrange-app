# Secure Code Review Agent challenge

> The instructor's `AGENT_CHALLENGE.md` was not in the ZIP we received (see `docs/07-agent-challenge-status.md`). The assignment only says "Complete the Secure Code Review Agent challenge". This file states the challenge as we read it and completes it. If the original file is provided, its task text replaces Part 1 and the rest stays as our answer.

## Part 1. The challenge as we understood it

Run an automated review pass over the CyberRange code, then act as the human reviewer: decide for every lead whether it is a real weakness, a false alarm or an accepted risk, and show the evidence. The automated pass can miss things and can flag safe code, so the review is not finished until each lead has a decision and the gaps are filled by reading the code.

Success means: every lead has a decision with a reason; every confirmed lead is a finding with a reproduction; weaknesses the pass cannot see are added by hand; the fixes have regression tests.

## Part 2. Review pass

Tool: `scripts/review_checks.py`, a rule-based reviewer written for this project (14 rules: SQL built from variables, `|safe`, client-controlled paths, debug mode, literal secret defaults, `SELECT *` in JSON, role read from the request, unprotected solve inserts, HTML in f-strings, client file names, flag text in results, `is_published` use, POST routes without a CSRF check, routes without a login or role decorator).

```bash
python scripts/review_checks.py app.py
```

Output on the starter: `docs/evidence/review-checks-main.txt` (38 leads). Output on the hardened code: `docs/evidence/review-checks-v1.1-hardening.txt` (14 leads).

## Part 3. Triage of the leads on the starter

| Leads (app.py line, rule) | Decision | Finding / reason |
|---|---|---|
| 142 R01 | Confirmed | F01, login SQL injection, reproduced |
| 258 R01 | Confirmed | F02, search SQL injection, reproduced |
| 239 R07 | Confirmed | F03, role from the form, reproduced |
| 250 R03 | Confirmed | F04, path traversal on read, reproduced |
| 275, 276, 277 R10, R03 | Confirmed | F10, upload file name written to disk, reproduced |
| 306 R06 | Confirmed | F05, `SELECT *` leaks `flag_hash` |
| 313 R11 | Confirmed | F06, flag text returned to any signed-in user |
| 43, 200 R11 | Rejected | 43 is the schema; 200 stores the player's own guess in `submit`. Storing guesses is needed, the leak is only in the API (313) |
| 203 R08 | Confirmed | F07, score replay, reproduced |
| 41, 84, 278 R12 | Led to a finding | 41 is the schema and 84 and 278 are inserts. The lead made us check every read of `challenges`, which turned up F08 on lines 174, 183, 194, 258 and 306 |
| 165, 166, 175, 177, 216, 224, 261, 268 R09 | Confirmed | F09, HTML built from data |
| 186 R02 | Confirmed | F09, `c.description|safe` |
| 24 R02 | Accepted | `{{ body|safe }}` in the layout is how the page body is inserted. It is dangerous only while bodies are unescaped, which F09 fixes. It stays in the hardened code on purpose |
| 7 R05 | Confirmed | F12, literal secret default |
| 320 R04 | Confirmed | F12, debug on |
| 116, 136, 191, 226, 235, 270, 290 R13 | Confirmed | F11, one lead per POST route |
| 113, 116, 136, 154 R14 | Rejected | `/`, `/register`, `/login`, `/logout` are meant to be reachable without a session |

## Part 4. What the pass could not see

Found by reading the code, then reproduced:

- F06 as an object-level access problem: the rule saw the flag text column but not that any user can ask for any team id.
- F07 as a logic and race problem: the rule flagged the insert but cannot know that duplicates matter. The unique index was the fix.
- The reflected template injection on `/search?q=` (part of F09): the rule saw f-strings, but the second `render_template_string` call is what turns text into code. It makes `{{config.SECRET_KEY}}` print the signing key, which links F09 to F12.

## Part 5. Result on the hardened code

14 leads remain (`docs/evidence/review-checks-v1.1-hardening.txt`). Each was read:

- The `|safe` in the layout: safe because bodies are `Markup` built with escaping.
- `is_published`, flag text and file-name leads: the queries go through `pub_filter()`, the activity query no longer selects flag text and `secure_filename` is applied.
- `R14` on `/`, `/register`, `/login`, `/logout`: public by design.

The test suite (`tests/`) covers every confirmed finding. See `docs/evidence/pytest-main.txt` (the failing run on the starter) and `docs/evidence/pytest-v1.1-hardening.txt` (all pass).

## Part 6. What we would still improve

Rate limiting on login and flag submission, an audit log, a way for an admin to change roles, unique names for uploads, a CSP header, and HTTPS in any real deployment.
