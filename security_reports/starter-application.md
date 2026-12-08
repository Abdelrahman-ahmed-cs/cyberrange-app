# Security review - commit range

Generated 2026-12-08T13:26:07Z by `security_agent` 1.0.0.

- Mode: `explicit`
- Base: `HEAD~1`
- Head: `HEAD`

> This report proposes findings. The agent does not change code, commit or merge. Every finding stays open until a human reviewer records a decision.

## Summary

| Metric | Value |
|---|---|
| Files changed | 3 |
| Files reviewed | 3 |
| Files skipped | 0 |
| Raw scanner findings | 31 |
| Correlated findings | 16 |
| Actionable | 10 |
| Needs review | 5 |
| Likely false positives | 1 |
| Suppressed by approved records | 0 |
| Open by severity | Critical 2, High 2, Medium 11, Informational 1 |

## What was reviewed

| File | Status | Lines added | Reviewed |
|---|---|---|---|
| `app.py` | added | 321 | yes |
| `requirements.txt` | added | 4 | yes |
| `tests/conftest.py` | added | 63 | yes |

## Scanner status

| Scanner | Version | Status | Findings | Notes |
|---|---|---|---|---|
| bandit | 1.9.4 | ok | 4 | - |
| semgrep | 1.188.0 | ok | 14 | - |
| pip-audit | 2.10.1 | ok | 13 | pip-audit does not report severity; findings start at Medium until reviewed |

## Findings

### SEC-001 - SQL injection in login() (Critical severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 142-143 |
| Category | SQL injection |
| Agent verdict | actionable |
| CWE | CWE-704, CWE-89 |
| STRIDE | T Tampering (attacker-supplied SQL changes the query the server runs); I Information Disclosure (the same injection reads rows the caller may not see); E Elevation of Privilege (a crafted statement can authenticate as another user) |
| Review status | Open - awaiting human review |

**Evidence**

```
  142 |         sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
  143 |         user=db().execute(sql).fetchone()

Reported by:
- bandit B608: Possible SQL injection vector through string-based query construction.
- semgrep cyberrange.sql-string-format: SQL statement built with string formatting or concatenation. A caller who controls the value changes the query; pass the value as a bound parameter instead.
- semgrep python.flask.security.injection.tainted-sql-string.tainted-sql-string: Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using an object-relational mapper (ORM) such as SQLAlchemy which will protect your queries.
```

**Why this is here.** The value comes from request data (request.form, session[). The enclosing function is a request handler, so a caller reaches it. bandit and semgrep both flagged this code, which is why the finding is correlated.

**Potential impact.** An attacker who controls the value can rewrite the query: read other rows, log in as another account, or change stored data.

**Recommended remediation.** Pass values as bound parameters (a placeholder in the statement plus a tuple of values) instead of building the statement with string formatting.

### SEC-002 - SQL injection in search() (Critical severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 257-259 |
| Category | SQL injection |
| Agent verdict | actionable |
| CWE | CWE-704, CWE-89 |
| STRIDE | T Tampering (attacker-supplied SQL changes the query the server runs); I Information Disclosure (the same injection reads rows the caller may not see); E Elevation of Privilege (a crafted statement can authenticate as another user) |
| Review status | Open - awaiting human review |

**Evidence**

```
  257 |     q=request.args.get("q","")
  258 |     sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
  259 |     rows=db().execute(sql).fetchall()

Reported by:
- semgrep python.django.security.injection.sql.sql-injection-using-db-cursor-execute.sql-injection-db-cursor-execute: User-controlled data from a request is passed to 'execute()'. This could lead to a SQL injection and therefore protected information could be leaked. Instead, use django's QuerySets, which are built with query parameterization and therefore not vulnerable to sql injection. For example, you could use `Entry.objects.filter(date=2006)`.
- bandit B608: Possible SQL injection vector through string-based query construction.
- semgrep cyberrange.sql-string-format: SQL statement built with string formatting or concatenation. A caller who controls the value changes the query; pass the value as a bound parameter instead.
- semgrep python.flask.security.injection.tainted-sql-string.tainted-sql-string: Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using an object-relational mapper (ORM) such as SQLAlchemy which will protect your queries.
```

**Why this is here.** The value comes from request data (request.args). The enclosing function is a request handler, so a caller reaches it. bandit and semgrep both flagged this code, which is why the finding is correlated.

**Potential impact.** An attacker who controls the value can rewrite the query: read other rows, log in as another account, or change stored data.

**Recommended remediation.** Pass values as bound parameters (a placeholder in the statement plus a tuple of values) instead of building the statement with string formatting.

### SEC-003 - Server-side template injection in page() (High severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 29-29 |
| Category | Server-side template injection |
| Agent verdict | needs review |
| CWE | CWE-94 |
| STRIDE | T Tampering (supplied text is executed as code or template source); E Elevation of Privilege (executed code runs with the server's privileges) |
| Review status | Open - awaiting human review |

**Evidence**

```
   29 |     return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))

Reported by:
- semgrep cyberrange.template-from-request: Template source is built from a request value, which allows server-side template injection.
```

**Why this is here.** The value is used in page(), and no request data reaches it in that block.

**Potential impact.** Supplied text is rendered as template source, so the attacker can read server objects or run code in the server process.

**Recommended remediation.** Render fixed template files with data passed as variables; never build template source from request values.

### SEC-004 - Cross-site scripting in search() (High severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 260-261 |
| Category | Cross-site scripting |
| Agent verdict | actionable |
| CWE | CWE-79 |
| STRIDE | T Tampering (script from the response runs in another user's session); I Information Disclosure (the script reads the victim's page and session data) |
| Review status | Open - awaiting human review |

**Evidence**

```
  260 |     return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
  261 |                 "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")

Reported by:
- semgrep python.django.security.injection.raw-html-format.raw-html-format: Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`django.shortcuts.render`) which will safely render HTML instead.
- semgrep python.flask.security.injection.raw-html-concat.raw-html-format: Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.
```

**Why this is here.** The value comes from request data (request.args). The enclosing function is a request handler, so a caller reaches it.

**Potential impact.** Script runs in another user's browser with their session, so the attacker can act as them or read what the page shows.

**Recommended remediation.** Escape output for the context it lands in, and keep autoescaping on for templates.

### SEC-005 - Hardcoded secret in app.py (Medium severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 7-7 |
| Category | Hardcoded secret |
| Agent verdict | needs review |
| CWE | CWE-798 |
| STRIDE | S Spoofing (a shared known secret lets anyone sign as the application); E Elevation of Privilege (the same secret signs sessions and forges roles) |
| Review status | Open - awaiting human review |

**Evidence**

```
    7 | app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")

Reported by:
- semgrep cyberrange.secret-default-in-source: A secret key falls back to a value written in the source. Anyone with the code can sign sessions with it.
```

**Why this is here.** The environment can override the value, but a working default is still in the source.

**Potential impact.** Anyone with the source can sign sessions or cookies with the same key and impersonate users, including administrators.

**Recommended remediation.** Read the key from the environment or a secret store and fail closed when it is missing, so no working default ships in the source.

### SEC-006 - Cross-site scripting in competition() (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 175-177 |
| Category | Cross-site scripting |
| Agent verdict | needs review |
| CWE | CWE-79 |
| STRIDE | T Tampering (script from the response runs in another user's session); I Information Disclosure (the script reads the victim's page and session data) |
| Review status | Open - awaiting human review |

**Evidence**

```
  175 |     body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"
  176 |     for c in rows:
  177 |         body+=f"<div class=card><h3>{c['title']}</h3><p>{c['category']} · {c['points']} points</p><p>{c['description']}</p><a href=/challenge/{c['id']}>Open challenge</a></div>"

Reported by:
- semgrep python.flask.security.injection.raw-html-concat.raw-html-format: Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.
- semgrep python.flask.security.injection.raw-html-concat.raw-html-format: Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.
```

**Why this is here.** The value is used in competition(), and no request data reaches it in that block.

**Potential impact.** Script runs in another user's browser with their session, so the attacker can act as them or read what the page shows.

**Recommended remediation.** Escape output for the context it lands in, and keep autoescaping on for templates.

### SEC-007 - Cross-site scripting in team_detail() (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 224-224 |
| Category | Cross-site scripting |
| Agent verdict | needs review |
| CWE | CWE-79 |
| STRIDE | T Tampering (script from the response runs in another user's session); I Information Disclosure (the script reads the victim's page and session data) |
| Review status | Open - awaiting human review |

**Evidence**

```
  224 |     return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")

Reported by:
- semgrep python.flask.security.injection.raw-html-concat.raw-html-format: Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.
```

**Why this is here.** The value is used in team_detail(), and no request data reaches it in that block.

**Potential impact.** Script runs in another user's browser with their session, so the attacker can act as them or read what the page shows.

**Recommended remediation.** Escape output for the context it lands in, and keep autoescaping on for templates.

### SEC-008 - Debug mode reachable in app.py (Medium severity, High confidence)

| Field | Value |
|---|---|
| Location | `app.py` lines 320-320 |
| Category | Debug mode reachable |
| Agent verdict | needs review |
| CWE | CWE-489, CWE-94 |
| STRIDE | I Information Disclosure (debug output and tracebacks expose internals); E Elevation of Privilege (the interactive debugger can execute code); T Tampering (supplied text is executed as code or template source) |
| Review status | Open - awaiting human review |

**Evidence**

```
  320 |     app.run(host="127.0.0.1",port=5000,debug=True)

Reported by:
- bandit B201: A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.
- semgrep cyberrange.flask-debug-run: The development server runs with debug enabled. The interactive debugger can execute code and exposes tracebacks.
- semgrep python.flask.security.audit.debug-enabled.debug-enabled: Detected Flask app with debug=True. Do not deploy to production with this flag enabled as it will leak sensitive information. Instead, consider using Flask configuration variables or setting 'debug' using system environment variables.
```

**Why this is here.** Debug mode is switched on in the application entry point. The server binds to loopback, so exposure is limited to the local machine. It only runs when the file is executed directly, not under a WSGI server. bandit and semgrep both flagged this code, which is why the finding is correlated.

**Potential impact.** Tracebacks and the interactive debugger expose source, configuration and a way to run code if the service is reachable.

**Recommended remediation.** Run with debug off outside a developer machine and keep the bind address on loopback.

### SEC-009 - Vulnerable dependency: flask 3.1.0 (PYSEC-2026-1377) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-1377: In Flask 3.1.0, the way fallback key configuration was handled resulted in the last fallback key being used for signing, rather than the current signing key.  Signing is provided by the `itsdangerous` library. A list of keys can be passed, and it expects the last (top) key in the list to be the most recent key, and uses that for signing. Flask was incorrectly constructing that list in reverse, passing the signing key first.  Sites that have opted-in to use key rotation by setting `SECRET_KEY_FAL
- pip-audit PYSEC-2026-1377: In Flask 3.1.0, the way fallback key configuration was handled resulted in the last fallback key being used for signing, rather than the current signing key.  Signing is provided by the `itsdangerous` library. A list of keys can be passed, and it expects the last (top) key in the list to be the most recent key, and uses that for signing. Flask was incorrectly constructing that list in reverse, passing the signing key first.  Sites that have opted-in to use key rotation by setting `SECRET_KEY_FAL
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-010 - Vulnerable dependency: flask 3.1.0 (PYSEC-2026-2151) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-2151: When the `session` object is accessed, Flask should set the `Vary: Cookie` header. This instructs caches not to cache the response, as it may contain information specific to a logged in user. This is handled in most cases, but some forms of access such as the Python `in` operator were overlooked.  The severity depends on the application's use of the session, and the cache's behavior regarding cookies. The risk depends on all these conditions being met.  1. The application must be hosted behind a
- pip-audit PYSEC-2026-2151: Flask is a web server gateway interface (WSGI) web application framework. In versions 3.1.2 and below, when the session object is accessed, Flask should set the Vary: Cookie header., resulting in a Use of Cache Containing Sensitive Information vulnerability. The logic instructs caches not to cache the response, as it may contain information specific to a logged in user. This is handled in most cases, but some forms of access such as the Python in operator were overlooked. The severity and risk d
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-011 - Vulnerable dependency: werkzeug 3.1.3 (PYSEC-2026-2046) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-2046: Werkzeug's `safe_join` function allows path segments with Windows device names. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under a directory. If the application is running on Windows, and the requested path ends with a special device name, the file will be opened successfully, but reading will hang indefinitely.
- pip-audit PYSEC-2026-2046: Werkzeug's `safe_join` function allows path segments with Windows device names. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under a directory. If the application is running on Windows, and the requested path ends with a special device name, the file will be opened successfully, but reading will hang indefinitely.
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-012 - Vulnerable dependency: werkzeug 3.1.3 (PYSEC-2026-2044) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-2044: Werkzeug's `safe_join` function allows path segments with Windows device names that have file extensions or trailing spaces. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. Windows still accepts them with any file extension, such as `CON.txt`, or trailing spaces such as `CON `.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the fix failed to account
- pip-audit PYSEC-2026-2044: Werkzeug's `safe_join` function allows path segments with Windows device names that have file extensions or trailing spaces. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. Windows still accepts them with any file extension, such as `CON.txt`, or trailing spaces such as `CON `.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the fix failed to account
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-013 - Vulnerable dependency: werkzeug 3.1.3 (PYSEC-2026-2320) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-2320: Werkzeug's `safe_join` function allows Windows device names as filenames if when preceded by other path segments.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the added filtering failed to account for the fact that `safe_join` accepts paths with multiple segments, such as `example/NUL`.  `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under a directory. If the application is running on Windo
- pip-audit PYSEC-2026-2320: Werkzeug is a comprehensive WSGI web application library. Versions 3.1.5 and below, the safe_join function allows Windows device names as filenames if preceded by other path segments. This was previously reported as GHSA-hgf8-39gv-g3f2, but the added filtering failed to account for the fact that safe_join accepts paths with multiple segments, such as example/NUL. The function send_from_directory uses safe_join to safely serve files at user-specified paths under a directory. If the application is
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-014 - Vulnerable dependency: werkzeug 3.1.3 (PYSEC-2026-4312) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-4312: Werkzeug's `safe_join` function allows Windows device names as filenames when they have an empty ADS marker on NTFS.  This was previously reported as https://github.com/pallets/werkzeug/security/advisories/GHSA-hgf8-39gv-g3f2, but the added filtering failed to account for the fact Windows allows special device names with an empty ADS marker, such as `NUL:`.  `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under a directory. If the application is running on Wi
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-015 - Vulnerable dependency: pytest 8.3.4 (PYSEC-2026-1845) (Medium severity, Medium confidence)

| Field | Value |
|---|---|
| Location | `requirements.txt` lines 1-1 |
| Category | Vulnerable dependency |
| Agent verdict | actionable |
| CWE | CWE-1104 |
| STRIDE | T Tampering (a known-vulnerable component can be exploited through the application); I Information Disclosure (the published advisory describes how to read data); E Elevation of Privilege (the advisory may allow code execution) |
| Review status | Open - awaiting human review |

**Evidence**

```
    1 | Flask==3.1.0

Reported by:
- pip-audit PYSEC-2026-1845: pytest through 9.0.2 on UNIX relies on directories with the `/tmp/pytest-of-{user}` name pattern, which allows local users to cause a denial of service or possibly gain privileges.
- pip-audit PYSEC-2026-1845: pytest through 9.0.2 on UNIX relies on directories with the `/tmp/pytest-of-{user}` name pattern, which allows local users to cause a denial of service or possibly gain privileges.
```

**Why this is here.** The manifest pins a version that has a published advisory, so the weakness is installed rather than theoretical.

**Potential impact.** A dependency version with a published advisory is installed, so the described weakness is reachable through the application.

**Recommended remediation.** Upgrade to a fixed version and pin it in the manifest.

### SEC-016 - Unclassified weakness in _login() (Informational severity, Low confidence)

| Field | Value |
|---|---|
| Location | `tests/conftest.py` lines 47-47 |
| Category | Unclassified weakness |
| Agent verdict | likely false positive |
| CWE | CWE-703 |
| STRIDE | T Tampering (the flagged value can change what the code does if a caller controls it) |
| Review status | Open - awaiting human review |

**Evidence**

```
   47 |         assert r.status_code == 302

Reported by:
- bandit B101: Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
```

**Why this is here.** The line is in a test file and the scanner rated it low.

**Potential impact.** The scanner flagged this line; the impact depends on how the value is used.

**Recommended remediation.** Review the line and decide whether the value can be influenced by a caller.

## Likely false positives (not suppressed)

These findings look benign from the code around them. They stay in the report until a reviewer approves a record; the agent does not close them itself.

| Finding | Rule | Path | Reason |
|---|---|---|---|
| SEC-016 | B101 | `tests/conftest.py` | the line is in a test file and the scanner rated it low |

To accept one, copy it from `false_positive_candidates.json` into `security_agent/config/false_positives.json`, fill `approved_by` and `approved_at`, and set `enabled` to true.

## Approved false positives (suppressed)

No approved record matched this change.

## Not scanned

Every changed file was reviewed by every applicable scanner.

## How a reviewer uses this report

1. Read the summary and the scanner status. A failed scanner means that check did not happen on this change.
2. For each open finding, decide: accept, reject as a false positive, or defer.
3. An accepted finding goes to an issue or a fix branch and is reviewed like any other change. The agent does not write the fix.
4. A rejection is recorded in `security_agent/config/false_positives.json` with your name, the date and the code fingerprint, so the same line is not raised again and a later edit of that line is raised again.
5. Record the decision in the pull request review so the trail shows who approved it.

## Limitations

- The agent reads only the files and lines the change touches; a weakness on an unchanged line of the same file is out of scope by design.
- Scanner coverage is bounded by the rules the tools carry. A clean report means these scanners found nothing on the changed lines, not that the change is safe.
- Contextual validation is pattern based: it looks for request data, route decorators and known controls in the enclosing block. A verdict of likely false positive is a proposal for a reviewer, never a decision.
- pip-audit reports advisories without a severity, so those findings start at Medium until a reviewer checks the advisory.
- The agent does not edit, commit, merge or resolve anything. Every finding stays open until a human reviewer records a decision.
