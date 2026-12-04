# 06 Team roles

The brief requires teams of 5 or 6, one submission per team, a clear responsibility for each member, and every member able to explain the whole project. Names are left blank for the team to fill in. Only one member submits.

| Role | Name | Owns | Findings they lead | Must be able to demonstrate |
|---|---|---|---|---|
| 1. Threat modeller | | `01-threat-model.md`, DFD, `03-microsoft-tmt.md` and the `.tm7` on Windows | | Walk through the DFD and boundaries; explain accepted and rejected tool threats |
| 2. Injection and data-exposure lead | | `02-findings.md` entries | F01, F02, F05 | Run the SQL injection and API leak on main, then the fixed version |
| 3. Access-control lead | | Role and object-level checks | F03, F06, F08 | Show the role escalation and the team activity leak and the fixes |
| 4. Logic, file and session lead | | Scoring, uploads, files, secrets | F04, F07, F10, F12 | Replay a flag, traverse a path, forge a cookie |
| 5. Test and CI lead | | `tests/`, `.github/workflows/tests.yml`, evidence | F09, F11 | Run both pytest runs; explain `conftest.py` |
| 6. Project and submission lead (optional sixth member, or shared) | | Git branches, issues, PRs, docs 04 and 05, the single submission | | Explain merge order; make the one submission |

Team members (role assignments are not decided yet, so the Name column above is still blank):

| Name | Student ID |
|---|---|
| Ahmed Mohamed Saad Mohamed | 2406249613 |
| Abdelrahman Ahmed Abdelhamid | 2406244856 |
| Ahmed Mahmoud Ragab | 2406243603 |
| Ahmed Atef Mohamed Mosaad elwakeel | 2406243529 |
| Youssef mohamed abdallah elsayed | 2406246278 |

Rules the team follows: each finding has an author and a different reviewer on its pull request; every member runs the validation guide once; questions in the discussion can go to any member, so everyone reads `02-findings.md` in full.
