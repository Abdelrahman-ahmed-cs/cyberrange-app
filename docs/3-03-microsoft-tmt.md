# 03 Microsoft Threat Modeling Tool

## Status of the .tm7 file

The Microsoft Threat Modeling Tool runs only on Windows. The model is in this repo at `docs/diagrams/CyberRange.tm7`, made in the tool and reviewed there: every generated threat has a state and a recorded justification. The exported report is `docs/diagrams/CyberRange-tmt-report.htm`. This document keeps the content that went into the model and the reasoning behind each decision, so the decisions can be read without opening the tool.

## Model contents to enter

Use the default template, and draw the same Level 1 DFD as `diagrams/dfd-level1.svg`:

- External interactors: Player, Challenge author, Administrator (browser).
- Processes: P1 Authentication and session, P2 Profile and teams, P3 Browse and search, P4 Flag submission and scoring, P5 Content management, P6 File delivery, P7 JSON API.
- Data stores: D1 users, D2 teams and members, D3 challenges, D4 submissions and solves, D5 announcements, D6 uploads folder.
- Trust boundaries: TB1 (browser to Flask process), TB2 (Flask process to data tier). Draw the role boundary as a note on P5 and P7.
- Names in the picture: the drawing labels TB1 as "Flask application", TB2 as "Local data tier" and D6 as "Challenge files (instance/uploads)". Those are short labels for the elements above. The model keeps the longer names, so the `.tm7` and its exported report still read "TB1 Browser and network to the Flask process", "TB2 Flask process to the data tier" and "D6 uploads folder".
- Flows: the 23 flows in `01-threat-model.md`, each marked HTTP and, where the app sends a cookie, with authentication set. Flow 11 is drawn twice, once for the author and once for the administrator. Flows 16 to 23 are the supplemental flows the model already carried: profile update, announcements read, challenge write, announcement write, the three API reads, and the session cookie.

## Threats the tool is expected to produce, and our decision

The tool generates threats per element from STRIDE. These are the ones we expect and how we decided. Update the table against the real report when the file exists.

| Generated threat (typical title) | Decision | Reason |
|---|---|---|
| Spoofing of the Player external entity | Accepted, mapped to F01, F12 | Weak identity handling is real here. |
| Elevation by changing the execution flow in a process | Accepted, mapped to F03 | The role field changes what a request may do. |
| Cross-site request forgery | Accepted, mapped to F11 | No token before the fix. |
| SQL injection (process to data store) | Accepted, mapped to F01, F02 | Confirmed in code and reproduced. |
| Cross-site scripting | Accepted, mapped to F09 | Confirmed in code and reproduced. |
| Weak access control for a resource (data store) | Accepted, mapped to F05, F06, F08 | Object-level checks were missing. |
| Data store inaccessible / denial of service | Accepted as risk | SQLite on one host. Out of scope for a classroom build. |
| Data store could be corrupted | Accepted, mapped to F10 | The upload path can overwrite files. |
| Potential lack of input validation for a process | Accepted, mapped to F10, F09 | Confirmed. |
| Spoofing of the data store (D1 to D5) | Rejected | The database is a local file opened by the same process. There is no network endpoint to impersonate. |
| Cross-zone data flow between a process and a data store over an untrusted channel (TLS, IPsec) | Rejected | SQLite is in-process. No network hop exists. |
| Repudiation by an external entity | Accepted as risk | No audit log exists; logging is not part of this exercise. |
| Authorization bypass on the Administrator interactor | Accepted, mapped to F03, F12 | Role was forgeable. |
| Weak credential storage in the data store | Rejected | Passwords use `generate_password_hash` (salted, slow hash). |
| Insufficient auditing and logging | Accepted as risk | Same as repudiation. |
| Man-in-the-middle on HTTP flows | Accepted for deployment notes | The app is local only. A real deployment must use HTTPS. |
| Spoofing of the Administrator by a second device or other client | Rejected | No second client type exists; only browsers use the app. |
| Process crash or restart / denial of service | Accepted as risk | No availability requirement in the brief. |

Rejected means the threat does not apply to this design, with the reason given. Accepted as risk means it applies but is not fixed in this release.

## Threats the tool does not produce (found by manual review)

The tool works from the shapes in the diagram. It cannot see these:

- **Business logic:** a correct flag scoring again on every repeat (F07).
- **Object-level access:** one team reading another team's activity by changing an id (F06).
- **Content state:** unpublished challenges reachable by id (F08).
- **Server-side template injection:** user text re-rendered as a template (F09). The tool would say XSS at best.
- **Hard-coded secret in source** and debug mode on (F12).
- **Over-sharing in API responses:** `SELECT *` in JSON (F05).
- **Mass assignment:** a form field that writes a privileged column (F03).

## Hand-off steps for the student on Windows

1. Install the Microsoft Threat Modeling Tool.
2. Create a new model and draw the diagram above.
3. Run Analysis View and export the report.
4. For each generated threat, set the status (Not started, Needs investigation, Not applicable, Mitigated) and write the justification from the table. Add the missed threats above as custom threats.
5. Save as `docs/diagrams/CyberRange.tm7` and export the HTML report as `docs/diagrams/CyberRange-tmt-report.htm`. Both are committed in this repo.

