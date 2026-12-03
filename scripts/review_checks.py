"""Rule-based review pass over app.py. It lists spots that need a human decision.

Usage: python scripts/review_checks.py [path/to/app.py]
Each hit is a lead, not a verdict: the team triages every line by reading the code
(see AGENT_CHALLENGE.md and docs/02-findings.md).
"""
import re, sys

path = sys.argv[1] if len(sys.argv) > 1 else "app.py"
lines = open(path, encoding="utf-8").read().splitlines()
text = "\n".join(lines)

RULES = [
    ("R01", r"""(sql\s*=\s*f?["'].*(%s|\{).*)|(execute\(\s*f["'])""", "SQL text built from variables"),
    ("R02", r"\|safe", "template output marked safe"),
    ("R03", r"os\.path\.join\(app\.config\[.UPLOAD_FOLDER.\],\s*filename\)", "path joined from a client-supplied name"),
    ("R04", r"debug\s*=\s*True", "debug mode switched on"),
    ("R05", r"SECRET_KEY.*get\(.SECRET_KEY.\s*,\s*[\"']", "secret key with a literal default"),
    ("R06", r"SELECT \* FROM challenges WHERE id=\?\",\(cid,\)", "SELECT * returned to JSON"),
    ("R07", r"request\.form\.get\(.role.\)", "role read from the request"),
    ("R08", r"INSERT INTO solves", "solves insert: check for duplicate protection"),
    ("R09", r"\bf[\"']<", "HTML built with an f-string"),
    ("R10", r"f\.filename", "client file name used"),
    ("R11", r"submitted_flag", "flag text in a query result"),
    ("R12", r"is_published", "published flag: check every query that reads challenges"),
]
hits = 0
for no, line in enumerate(lines, 1):
    for rid, rx, msg in RULES:
        if re.search(rx, line):
            print(f"{path}:{no}: {rid} {msg}")
            hits += 1

# Route-level checks: POST routes with no token check, routes with no auth decorator.
has_csrf = "csrf" in text.lower()
for i, line in enumerate(lines):
    m = re.match(r'@app\.route\((.+)\)', line)
    if not m:
        continue
    deco = lines[i + 1] if i + 1 < len(lines) else ""
    if "POST" in m.group(1) and not has_csrf:
        print(f"{path}:{i+1}: R13 POST route and no CSRF token check anywhere in the file")
        hits += 1
    if not deco.startswith(("@login_required", "@role_required")):
        print(f"{path}:{i+1}: R14 route without login_required or role_required: {m.group(1)}")
        hits += 1
print(f"{hits} leads")
