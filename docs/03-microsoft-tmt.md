# 03 Microsoft Threat Modeling Tool

## Saved model and report

The [Microsoft TMT model](diagrams/CyberRange.tm7) contains one diagram with 24 flows and 282 threat instances. The [exported report](diagrams/CyberRange-tmt-report.htm) records the threat analysis.

| Model state | Threat instances |
| --- | ---: |
| Mitigated | 99 |
| Not Applicable | 72 |
| Needs Investigation | 111 |

All 282 entries have justification text in the saved model. Review the 111 open dispositions in the tool and confirm whether the manually identified threats are represented as custom threats. The table below summarizes the team's threat decisions by theme.

## Model contents

The saved model follows the [Level 1 DFD](diagrams/dfd-level1.svg).

- External interactors: Player, Challenge author, Administrator (browser).
- Processes: P1 Authentication and session, P2 Profile and teams, P3 Browse and search, P4 Flag submission and scoring, P5 Content management, P6 File delivery, P7 JSON API.
- Data stores: D1 users, D2 teams and members, D3 challenges, D4 submissions and solves, D5 announcements, D6 uploads folder.
- Trust boundaries: TB1 (browser to Flask process), TB2 (Flask process to data tier). Draw the role boundary as a note on P5 and P7.
- Flows: the 24 flow entries documented in the [threat model](01-threat-model.md#data-flows), including separate content-management flows for authors and administrators. Flows 16 to 23 are the dotted flows in the picture.
- Names in the picture: the drawing labels TB1 as "Flask application", TB2 as "Local data tier" and D6 as "Challenge files". Those are short labels for the elements above. The model keeps the longer names, so the `.tm7` and its exported report still read "TB1 Browser and network to the Flask process", "TB2 Flask process to the data tier" and "D6 uploads folder".

## Threat decisions by theme

The table groups generated STRIDE threat types and records the project reasoning. See the exported report for individual instances.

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
