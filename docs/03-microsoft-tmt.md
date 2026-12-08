# 03 Microsoft Threat Modeling Tool

## Saved model and report

The [Microsoft TMT model](diagrams/CyberRange.tm7) contains one diagram with 24 flows and 282 threat instances. The [exported report](diagrams/CyberRange-tmt-report.htm) records what the tool generated.

| Model state, as exported | Threat instances |
| --- | ---: |
| Mitigation Implemented | 99 |
| Not Applicable | 72 |
| Needs Investigation | 111 |
| **Total** | **282** |

The export carries no written justification: all 282 instances show "no mitigation provided" in the Justification field, and each one repeats the tool's built-in possible mitigations, which are written for ASP.NET. The review below is therefore the team's own record of why each group of threats was kept or rejected. The .tm7 and the exported report were not edited, because the tool runs only on Windows and the export is the evidence of what it produced.

## Model contents

The saved model follows the [Level 1 DFD](diagrams/dfd-level1.svg).

- External interactors: Player, Challenge author, Administrator (browser).
- Processes: P1 Authentication and session, P2 Profile and teams, P3 Browse and search, P4 Flag submission and scoring, P5 Content management, P6 File delivery, P7 JSON API.
- Data stores: D1 users, D2 teams and members, D3 challenges, D4 submissions and solves, D5 announcements, D6 uploads folder.
- Trust boundaries: TB1 (browser to Flask process), TB2 (Flask process to data tier). The role boundary is a note on P5 and P7.
- Flows: the 24 flow entries documented in the [threat model](01-threat-model.md#data-flows), including separate content-management flows for authors and administrators. Flows 16 to 23 are the dotted flows in the picture.
- Names in the picture: the drawing labels TB1 as "Flask application", TB2 as "Local data tier" and D6 as "Challenge files". Those are short labels for the elements above. The model keeps the longer names, so the `.tm7` and its exported report still read "TB1 Browser and network to the Flask process", "TB2 Flask process to the data tier" and "D6 uploads folder".

## The review of all 282 instances

The tool generates one threat per STRIDE category for every element and every flow, so the same threat type repeats wherever the diagram repeats a shape. The 282 instances fall into 32 threat types, and each row below is one type with every instance it covers.

**Keep** means the threat is real for this system and is either tracked by a finding or accepted as a classroom risk. **Reject** means it does not apply to this design, and the reason says why.

| # | Threat type, as the tool titles it | STRIDE | Instances | Generated for | Tool state | Decision | Reason |
| ---: | --- | --- | ---: | --- | --- | --- | --- |
| 1 | Adversary gains unauthorised access to the database through missing network access protection | Elevation of privilege | 13 | each of the 13 flows that read or write a data store | Not Applicable 13 | Reject | SQLite is a file on the same host, opened by the Flask process itself. There is no listener, no port and no connection string for a network attacker to reach. |
| 2 | Adversary gains unauthorised access to the database through loose authorisation rules | Elevation of privilege | 13 | the 13 data-store flows | Mitigation Implemented 13 | Keep | This is the access-control class we fixed: F03 for the role field, F06 for another team's activity, F08 for unpublished drafts. Every route now checks the role or the object owner. |
| 3 | Adversary reads database traffic by sniffing | Information disclosure | 13 | the 13 data-store flows | Not Applicable 13 | Reject | There is no traffic to sniff. The queries run in the same process against a local file. |
| 4 | Adversary reads personal or health data held in the database | Information disclosure | 13 | the 13 data-store flows | Needs Investigation 11, Not Applicable 2 | Keep | The database holds usernames, emails, password hashes and flag hashes, so the disclosure risk is real even though this is not a regulated health or payment system. The paths are F02, F04 and F05, all fixed. The two instances marked Not Applicable are the flows whose store holds no personal data. |
| 5 | Adversary reads sensitive data by SQL injection | Information disclosure | 13 | the 13 data-store flows | Mitigation Implemented 13 | Keep | F01 and F02. Reproduced by hand on the starter, fixed with bound parameters, covered by regression tests. |
| 6 | Adversary denies actions on the database because there is no audit trail | Repudiation | 13 | the 13 data-store flows | Needs Investigation 13 | Keep, accepted risk | No audit log exists. It is listed as accepted in [01-threat-model.md](01-threat-model.md), and the brief asks for no logging requirement. |
| 7 | Adversary tampers with database securables | Tampering | 13 | the 13 data-store flows | Not Applicable 13 | Reject | SQLite has no logins, roles or securables to tamper with. Who may open the file is decided by operating-system file permissions, which is a different threat. |
| 8 | Adversary abuses the absence of monitoring to send anomalous traffic to the database | Tampering | 13 | the 13 data-store flows | Needs Investigation 13 | Reject | There is no database traffic to monitor and no monitoring in this build. The residual risk that is real, the missing audit trail, is row 6. |
| 9 | Adversary reverses weakly encrypted or hashed content | Information disclosure | 9 | each of the 9 flows that cross TB1 | Mitigation Implemented 8, Not Applicable 1 | Reject | Nothing is reversibly encrypted. Passwords and flags are stored with Werkzeug's `generate_password_hash` (salted scrypt) and the session cookie is signed, not encrypted for secrecy. There is no cipher to reverse. |
| 10 | Adversary reads sensitive data from log files | Information disclosure | 9 | the 9 TB1 flows | Not Applicable 9 | Reject | The application writes no log of its own. Flask's default access log records the method, path and status and never a request body, so no credential, flag or personal data reaches it. |
| 11 | Adversary reads sensitive information from error messages | Information disclosure | 9 | the 9 TB1 flows | Mitigation Implemented 9 | Keep | F12. Debug mode was on in the starter, which turns any error into a traceback and a console. It is off unless `FLASK_DEBUG=1`, and an unhandled error returns the generic page. |
| 12 | Attacker denies the act and removes the traces | Repudiation | 9 | the 9 TB1 flows | Needs Investigation 9 | Keep, accepted risk | The same gap as row 6 seen from the browser side: no audit log and no request correlation. Accepted for this release. |
| 13 | Adversary spoofs the application through a misconfigured TLS certificate | Spoofing | 9 | the 9 TB1 flows | Needs Investigation 8, Not Applicable 1 | Reject | The application is served over plain HTTP on 127.0.0.1 and never exposed. There is no certificate to misconfigure. A deployment that binds a network interface has to add TLS; that is recorded as a deployment note in the threat model, not as a finding. |
| 14 | Adversary steals credentials on the network | Spoofing | 9 | the 9 TB1 flows | Needs Investigation 8, Not Applicable 1 | Reject | Credentials cross only the loopback interface in this build. The credential risks that do apply are in the code: SQL injection in login (F01) and the published signing key (F12). |
| 15 | Adversary builds a fake site and phishes for credentials | Spoofing | 9 | the 9 TB1 flows | Needs Investigation 8, Not Applicable 1 | Reject | There is no public domain or branded login page to imitate, and the demo accounts are printed on the login page on purpose. A real deployment would need a domain and user awareness, which is outside a code review. |
| 16 | Adversary reads data by SQL injection through the web application | Tampering | 9 | the 9 TB1 flows | Mitigation Implemented 8, Not Applicable 1 | Keep | The same defect as row 5, seen from the browser side: F01 and F02. The one instance marked Not Applicable is the file-bytes flow, which carries no query. |
| 17 | Adversary reads secrets from the application's configuration files | Tampering | 9 | the 9 TB1 flows | Needs Investigation 9 | Keep | F12. The signing key was hard-coded in `app.py`. It now comes from `SECRET_KEY` in the environment, with a random per-process key as the fallback. |
| 18 | Adversary performs actions as another user through missing cross-site request controls | Denial of service | 8 | the 8 process-facing flows | Mitigation Implemented 8 | Keep | F11. Every state-changing request now needs the session's token, compared in constant time. The tool files this under denial of service, which is the wrong category; see "What the tool got wrong". |
| 19 | Adversary bypasses steps or acts as another user through improper validation | Elevation of privilege | 8 | the 8 process-facing flows | Mitigation Implemented 8 | Keep | F03, a player writing their own role, and F07, a correct flag scoring again on every repeat. Both were reproduced on the starter and are fixed. |
| 20 | Adversary reads unmasked sensitive data such as card numbers | Information disclosure | 8 | the 8 process-facing flows | Not Applicable 8 | Reject | The schema has no card number, no payment field and no billing flow. The platform never handles payment data. |
| 21 | Adversary gains access to certain pages or the whole site | Information disclosure | 8 | the 8 process-facing flows | Mitigation Implemented 8 | Keep | F03, F06 and F08. The management area, another team's activity and unpublished drafts are now refused to a player. |
| 22 | Adversary reads web traffic by sniffing | Information disclosure | 8 | the 8 process-facing flows | Needs Investigation 8 | Reject | Loopback only, for the reasons in rows 13 to 15. |
| 23 | Adversary reads sensitive data left in the browser cache | Information disclosure | 8 | the 8 process-facing flows | Not Applicable 8 | Reject | The tool's scenario is a shared or kiosk machine. This build runs on the student's own machine, carries no payment or health data, and shows the signed-in user their own account. |
| 24 | Adversary takes over a session through weak logout or a missing timeout | Spoofing | 8 | the 8 process-facing flows | Needs Investigation 8 | Keep, accepted risk | Both are true and both are listed in the threat model: `/logout` is a GET and there is no idle timeout. Accepted for a classroom build. |
| 25 | Adversary takes over a session through insecure coding practice | Spoofing | 8 | the 8 process-facing flows | Mitigation Implemented 8 | Keep | F12. The starter shipped a published default signing key and debug mode on, which is enough to forge an administrator session. Both are gone. |
| 26 | Adversary steals session cookies through weak cookie attributes | Spoofing | 8 | the 8 process-facing flows | Needs Investigation 8 | Keep | F12 sets HttpOnly and SameSite=Lax. Secure is not set, because the build is served over plain HTTP on loopback, where a Secure cookie would never be sent; a deployment with TLS has to add it. |
| 27 | Adversary defaces the site with injected code or a dangerous upload | Tampering | 8 | the 8 process-facing flows | Mitigation Implemented 8 | Keep | F09, stored XSS and template injection through the page body, and F10, a file name that escapes the upload folder. Both were reproduced. |
| 28 | Attacker replays captured messages to steal a session | Tampering | 8 | the 8 process-facing flows | Needs Investigation 8 | Reject | Nothing is replayed over a network here. The session risks that do apply are rows 25 and 26. The replay that mattered in this application is F07, a business-logic defect the tool cannot see. |
| 29 | Adversary spoofs the Player | Spoofing | 6 | the 6 flows the Player starts | Mitigation Implemented 6 | Keep | F01, login SQL injection, and F12, a forged cookie. A player can no longer become another user. |
| 30 | Adversary spoofs the Administrator | Spoofing | 1 | the administrator's content-management flow | Mitigation Implemented 1 | Keep | F03 and F12: the role could be written by the player and the key could be forged. |
| 31 | Adversary spoofs the Challenge author | Spoofing | 1 | the challenge author's content-management flow | Mitigation Implemented 1 | Keep | F03 and F10: the same role write, and an author could write a file outside the upload folder. |
| 32 | Adversary spoofs the D6 uploads folder | Spoofing | 1 | the file-bytes flow | Not Applicable 1 | Reject | The tool treats a data store as an external interactor that can start a request. A folder cannot initiate anything; that flow is the server reading its own file. |

Totals: 282 instances, 152 kept and 130 rejected. Of the kept, 91 are already recorded as Mitigation Implemented in the export, 58 are open risks we accept, and 3 are instances the tool marked Not Applicable on flows that do carry the risk.

## What the tool got wrong

- **Cross-site request forgery is filed under denial of service** (row 18). In STRIDE this is tampering, with spoofing as the effect. The denial-of-service label sends a reader looking for availability work that does not exist in this code.
- **The built-in mitigations are written for ASP.NET.** The CSRF instance, for example, points at UI-redressing configuration for authenticated ASP.NET pages. None of that text applies to a Flask application; the control we use is the per-session token in F11.
- **Every database threat assumes a database server.** Network access protection, securables and traffic monitoring (rows 1, 3, 7 and 8) describe a networked database product. SQLite is a file opened in-process, so four threat types across thirteen flows each do not exist here.
- **The uploads folder is modelled as an external interactor** (row 32), which is why the tool generates a spoofing threat for a directory.
- **Two threat types need a feature this application does not have:** payment-card data (row 20) and a shared machine with a reusable browser cache (row 23).

## Threats the tool does not produce (found by manual review)

The tool works from the shapes in the diagram. It cannot see these:

- **Business logic:** a correct flag scoring again on every repeat (F07).
- **Object-level access:** one team reading another team's activity by changing an id (F06).
- **Content state:** unpublished challenges reachable by id (F08).
- **Server-side template injection:** user text re-rendered as a template (F09). The tool would say XSS at best.
- **Hard-coded secret in source** and debug mode on (F12).
- **Over-sharing in API responses:** `SELECT *` in JSON (F05).
- **Mass assignment:** a form field that writes a privileged column (F03).

## What still needs the tool on Windows

The model and the export were left exactly as the tool produced them. The review above implies three changes that can only be made in the tool:

1. **61 instances should become Not Applicable, each with a one-line justification:** the 53 that the tool left at Needs Investigation in the rows marked Reject, and the 8 in row 9 that it marked Mitigation Implemented.
2. **The 58 instances kept open should carry a justification** that names the accepted risk and the finding that tracks it, so the open count has a reason against each entry.
3. **The seven manually found threats should be added as custom threats**, so the model and this document agree.
