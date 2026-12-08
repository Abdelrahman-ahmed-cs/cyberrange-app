# Tests

One file per finding, plus a smoke test and the review agent's tests.

| File | Covers |
|---|---|
| `test_F01_login_sqli.py` to `test_F12_secret_and_debug.py` | The regression tests for the twelve fixes, in finding order |
| `test_smoke.py` | The application starts and serves the login page |
| `test_security_agent.py` | The review agent: change detection, scanner normalisation, correlation, contextual validation, STRIDE mapping, report writing and the false-positive rules |

Run it from the repository root:

```bash
python -m pytest -q
```

Expect `44 passed`. Every test gets its own database and upload folder from `tests/conftest.py`, so a run does not touch `instance/`.

The same suite on the `starter-vulnerable` tag is expected to fail: the tests assert the fixed behaviour, so every `test_F01` to `test_F12` file fails there. `docs/04-validation-guide.md` covers that run, the exploit replay and the manual browser checks.

Transcripts from earlier runs are in `docs/evidence/`: `pytest-main.txt` is the starter tree and `pytest-v1.1-hardening.txt` is the fixed code, and each file says which tree it was captured on.
