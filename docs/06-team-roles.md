# 06 Team roles

The brief requires teams of 5 or 6, one submission per team, a clear responsibility for each member, and every member able to explain the whole project. Only one member submits.

| Role | Name | Owns | Findings they lead | Must be able to demonstrate |
|---|---|---|---|---|
| 1. Threat modeller | Youssef mohamed abdallah elsayed | `01-threat-model.md`, DFD, `03-microsoft-tmt.md` and the `.tm7` on Windows | | Walk through the DFD and boundaries; explain accepted and rejected tool threats |
| 2. Injection and data-exposure lead | Ahmed Mohamed Saad Mohamed | `02-findings.md` entries | F01, F02, F05 | Run the SQL injection and API leak on the starter (tag starter-vulnerable), then the fixed code on main |
| 3. Access-control lead | Ahmed Mohamed Saad Mohamed | Role and object-level checks | F03, F06, F08 | Show the role escalation and the team activity leak and the fixes |
| 4. Logic, file and session lead | Abdelrahman Ahmed Abdelhamid | Scoring, uploads, files, secrets | F04, F07, F10, F12 | Replay a flag, traverse a path, forge a cookie |
| 5. Test and CI lead | Ahmed Mahmoud Ragab | `tests/`, `.github/workflows/tests.yml`, evidence | F09, F11 | Run both pytest runs; explain `conftest.py` |
| 6. Project and submission lead (optional sixth member, or shared) | Ahmed Atef Mohamed Mosaad elwakeel | Git branches, issues, PRs, docs 04 and 05, the single submission | | Explain merge order; make the one submission |

Team members:

| Name | Student ID |
|---|---|
| Ahmed Mohamed Saad Mohamed | 2406249613 |
| Abdelrahman Ahmed Abdelhamid | 2406244856 |
| Ahmed Mahmoud Ragab | 2406243603 |
| Ahmed Atef Mohamed Mosaad elwakeel | 2406243529 |
| Youssef mohamed abdallah elsayed | 2406246278 |

Rules the team follows: each finding has an author and a different reviewer on its pull request; every member runs the validation guide once; questions in the discussion can go to any member, so everyone reads `02-findings.md` in full.

