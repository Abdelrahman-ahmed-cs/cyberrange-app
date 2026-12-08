"""Shared data structures and the security knowledge the agent reasons with.

No scanner runs from this module. It holds the finding model, the severity
and confidence scales, the CWE to STRIDE mapping with the reasoning behind
each entry, and the remediation text used in the report.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

AGENT_NAME = "security_agent"
SCHEMA_VERSION = "1.0"

SEVERITY_ORDER = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
CONFIDENCE_ORDER = {"Low": 0, "Medium": 1, "High": 2}

STRIDE_LETTER = {
    "Spoofing": "S",
    "Tampering": "T",
    "Repudiation": "R",
    "Information Disclosure": "I",
    "Denial of Service": "D",
    "Elevation of Privilege": "E",
}

# CWE -> the STRIDE categories that weakness can break, with the reason.
# The reason is what makes the mapping explainable in the report: it says what
# an attacker gains, not just which letter applies.
CWE_STRIDE = {
    "CWE-89": [
        ("Tampering", "attacker-supplied SQL changes the query the server runs"),
        ("Information Disclosure", "the same injection reads rows the caller may not see"),
        ("Elevation of Privilege", "a crafted statement can authenticate as another user"),
    ],
    "CWE-79": [
        ("Tampering", "script from the response runs in another user's session"),
        ("Information Disclosure", "the script reads the victim's page and session data"),
    ],
    "CWE-94": [
        ("Tampering", "supplied text is executed as code or template source"),
        ("Elevation of Privilege", "executed code runs with the server's privileges"),
    ],
    "CWE-95": [
        ("Tampering", "supplied text is evaluated as code"),
        ("Elevation of Privilege", "evaluated code runs with the server's privileges"),
    ],
    "CWE-22": [
        ("Information Disclosure", "the path leaves the intended folder and returns other files"),
        ("Tampering", "a writable path lets an attacker place files the server will use"),
    ],
    "CWE-434": [
        ("Tampering", "the uploaded file is stored where the server trusts it"),
        ("Elevation of Privilege", "a stored executable turns into code execution"),
    ],
    "CWE-798": [
        ("Spoofing", "a shared known secret lets anyone sign as the application"),
        ("Elevation of Privilege", "the same secret signs sessions and forges roles"),
    ],
    "CWE-489": [
        ("Information Disclosure", "debug output and tracebacks expose internals"),
        ("Elevation of Privilege", "the interactive debugger can execute code"),
    ],
    "CWE-327": [
        ("Information Disclosure", "a weak digest lets stored values be recovered"),
        ("Tampering", "weak hashes make silent modification of data practical"),
    ],
    "CWE-502": [
        ("Tampering", "the payload chooses the objects the server builds"),
        ("Elevation of Privilege", "deserialisation gadgets run code in the server process"),
    ],
    "CWE-78": [
        ("Tampering", "supplied text becomes part of the shell command"),
        ("Elevation of Privilege", "the command runs with the server's privileges"),
        ("Information Disclosure", "command output is returned to the caller"),
    ],
    "CWE-352": [
        ("Spoofing", "the browser sends the request with the victim's credentials"),
        ("Tampering", "state changes are made without the user's intent"),
    ],
    "CWE-639": [
        ("Information Disclosure", "the object id selects another user's record"),
        ("Elevation of Privilege", "acting on another user's object exceeds the caller's rights"),
    ],
    "CWE-306": [
        ("Spoofing", "the action runs without proving who asked"),
        ("Elevation of Privilege", "an anonymous caller reaches a privileged action"),
    ],
    "CWE-200": [
        ("Information Disclosure", "the response carries data the caller should not receive"),
    ],
    "CWE-918": [
        ("Information Disclosure", "the server fetches an internal target and returns it"),
        ("Tampering", "the request reaches services the caller cannot reach directly"),
    ],
    "CWE-601": [
        ("Spoofing", "the redirect lands the user on an attacker-controlled page"),
    ],
    "CWE-1104": [
        ("Tampering", "a known-vulnerable component can be exploited through the application"),
        ("Information Disclosure", "the published advisory describes how to read data"),
        ("Elevation of Privilege", "the advisory may allow code execution"),
    ],
    "CWE-937": [
        ("Tampering", "a known-vulnerable component can be exploited through the application"),
        ("Information Disclosure", "the published advisory describes how to read data"),
        ("Elevation of Privilege", "the advisory may allow code execution"),
    ],
    "CWE-1035": [
        ("Tampering", "a known-vulnerable component can be exploited through the application"),
        ("Information Disclosure", "the published advisory describes how to read data"),
        ("Elevation of Privilege", "the advisory may allow code execution"),
    ],
}

# Rule id -> category, for the checks the agent knows by name. Anything else
# falls back to the CWE, then to "unclassified" and stays visible for a human.
RULE_CATEGORY = {
    "B608": "sql-injection",
    "B610": "sql-injection",
    "B611": "sql-injection",
    "B701": "template-injection",
    "B702": "template-injection",
    "B307": "code-injection",
    "B102": "code-injection",
    "B602": "command-injection",
    "B603": "command-injection",
    "B604": "command-injection",
    "B605": "command-injection",
    "B607": "command-injection",
    "B201": "debug-mode",
    "B105": "hardcoded-secret",
    "B106": "hardcoded-secret",
    "B107": "hardcoded-secret",
    "B324": "weak-crypto",
    "B303": "weak-crypto",
    "B506": "unsafe-deserialisation",
    "B301": "unsafe-deserialisation",
    "B615": "unsafe-deserialisation",
    "B310": "ssrf",
    "B108": "insecure-file-permissions",
    "B202": "archive-extraction",
}

CATEGORY_STRIDE = {
    "sql-injection": "CWE-89",
    "cross-site-scripting": "CWE-79",
    "template-injection": "CWE-94",
    "code-injection": "CWE-95",
    "path-traversal": "CWE-22",
    "unrestricted-upload": "CWE-434",
    "hardcoded-secret": "CWE-798",
    "debug-mode": "CWE-489",
    "weak-crypto": "CWE-327",
    "unsafe-deserialisation": "CWE-502",
    "command-injection": "CWE-78",
    "csrf": "CWE-352",
    "access-control": "CWE-639",
    "missing-authentication": "CWE-306",
    "information-exposure": "CWE-200",
    "ssrf": "CWE-918",
    "open-redirect": "CWE-601",
    "vulnerable-dependency": "CWE-1104",
}

CATEGORY_TITLE = {
    "sql-injection": "SQL injection",
    "cross-site-scripting": "Cross-site scripting",
    "template-injection": "Server-side template injection",
    "code-injection": "Code injection",
    "path-traversal": "Path traversal",
    "unrestricted-upload": "Unrestricted file upload",
    "hardcoded-secret": "Hardcoded secret",
    "debug-mode": "Debug mode reachable",
    "weak-crypto": "Weak cryptography",
    "unsafe-deserialisation": "Unsafe deserialisation",
    "command-injection": "OS command injection",
    "csrf": "Cross-site request forgery",
    "access-control": "Broken access control",
    "missing-authentication": "Missing authentication",
    "information-exposure": "Information exposure",
    "ssrf": "Server-side request forgery",
    "open-redirect": "Open redirect",
    "vulnerable-dependency": "Vulnerable dependency",
    "unclassified": "Unclassified weakness",
}

CATEGORY_IMPACT = {
    "sql-injection": (
        "An attacker who controls the value can rewrite the query: read other rows, log in as "
        "another account, or change stored data."
    ),
    "cross-site-scripting": (
        "Script runs in another user's browser with their session, so the attacker can act as "
        "them or read what the page shows."
    ),
    "template-injection": (
        "Supplied text is rendered as template source, so the attacker can read server objects "
        "or run code in the server process."
    ),
    "code-injection": (
        "Supplied text is executed by the server, which usually means full control of the "
        "process and everything it can reach."
    ),
    "path-traversal": (
        "A crafted path reaches files outside the intended folder, including configuration and "
        "the database file."
    ),
    "unrestricted-upload": (
        "The stored file is written where the server reads it back, which can end in code "
        "execution or overwritten data."
    ),
    "hardcoded-secret": (
        "Anyone with the source can sign sessions or cookies with the same key and impersonate "
        "users, including administrators."
    ),
    "debug-mode": (
        "Tracebacks and the interactive debugger expose source, configuration and a way to run "
        "code if the service is reachable."
    ),
    "weak-crypto": (
        "Stored digests can be recovered or forged, which weakens password and integrity checks."
    ),
    "unsafe-deserialisation": (
        "The payload decides which objects the server builds, which commonly ends in code "
        "execution."
    ),
    "command-injection": (
        "The attacker chooses part of a shell command and runs it with the server's privileges."
    ),
    "csrf": (
        "Another site can make a signed-in user's browser perform a state change they did not "
        "intend."
    ),
    "access-control": (
        "A caller reaches data or actions that belong to another user or to a higher role."
    ),
    "missing-authentication": "An unauthenticated caller reaches an action that should be protected.",
    "information-exposure": "The response carries data the caller should not receive.",
    "ssrf": "The server is used as a proxy to reach internal services and return their answers.",
    "open-redirect": "A crafted link sends the user to an attacker-controlled page from a trusted host.",
    "vulnerable-dependency": (
        "A dependency version with a published advisory is installed, so the described weakness "
        "is reachable through the application."
    ),
    "unclassified": "The scanner flagged this line; the impact depends on how the value is used.",
}

CATEGORY_REMEDIATION = {
    "sql-injection": (
        "Pass values as bound parameters (a placeholder in the statement plus a tuple of values) "
        "instead of building the statement with string formatting."
    ),
    "cross-site-scripting": (
        "Escape output for the context it lands in, and keep autoescaping on for templates."
    ),
    "template-injection": (
        "Render fixed template files with data passed as variables; never build template source "
        "from request values."
    ),
    "code-injection": "Remove eval/exec on request data and use an explicit parser for the input.",
    "path-traversal": (
        "Join with a safe helper such as send_from_directory or secure_filename, resolve the "
        "final path and reject it unless it stays inside the upload folder."
    ),
    "unrestricted-upload": (
        "Store under a generated name, check the extension against an allowlist, and keep the "
        "folder outside the import path."
    ),
    "hardcoded-secret": (
        "Read the key from the environment or a secret store and fail closed when it is missing, "
        "so no working default ships in the source."
    ),
    "debug-mode": "Run with debug off outside a developer machine and keep the bind address on loopback.",
    "weak-crypto": "Use a current digest (sha256 or better) and a password hash such as scrypt or pbkdf2.",
    "unsafe-deserialisation": "Use a data-only format (JSON) and never load objects from untrusted input.",
    "command-injection": (
        "Call the program with an argument list and shell=False, and validate the arguments "
        "against an allowlist."
    ),
    "csrf": "Require a per-session token on state-changing requests and check it before acting.",
    "access-control": (
        "Scope the query to the caller's identity (or role) in the statement itself, and check "
        "ownership before returning data."
    ),
    "missing-authentication": "Put the route behind the login decorator and check the role it needs.",
    "information-exposure": "Return only the columns the caller needs and drop secrets from responses.",
    "ssrf": "Allowlist the destinations and resolve the host before the request.",
    "open-redirect": "Accept only relative paths or an allowlist of hosts for the redirect target.",
    "vulnerable-dependency": "Upgrade to a fixed version and pin it in the manifest.",
    "unclassified": "Review the line and decide whether the value can be influenced by a caller.",
}


def stride_for(cwes, category):
    """Return the STRIDE categories for a finding, with the reason for each."""
    keys = []
    if category in CATEGORY_STRIDE:
        keys.append(CATEGORY_STRIDE[category])
    keys.extend(cwes)
    seen = set()
    out = []
    for key in keys:
        for name, reason in CWE_STRIDE.get(key, []):
            if name in seen:
                continue
            seen.add(name)
            out.append({"letter": STRIDE_LETTER[name], "name": name, "reason": reason})
    if not out:
        out.append(
            {
                "letter": "T",
                "name": "Tampering",
                "reason": "the flagged value can change what the code does if a caller controls it",
            }
        )
    return out


# Registry rules carry long ids and sometimes a loose CWE. These keywords map a
# rule to the category the agent reasons about, so a registry hit lands in the
# same bucket as the bundled rule that describes the same weakness.
RULE_KEYWORDS = [
    ("sql", "sql-injection"),
    ("raw-html", "cross-site-scripting"),
    ("xss", "cross-site-scripting"),
    ("path-traversal", "path-traversal"),
    ("command-injection", "command-injection"),
    ("subprocess", "command-injection"),
    ("hardcoded", "hardcoded-secret"),
    ("debug", "debug-mode"),
    ("template", "template-injection"),
    ("deserial", "unsafe-deserialisation"),
    ("weak-hash", "weak-crypto"),
    ("ssrf", "ssrf"),
    ("csrf", "csrf"),
]


def category_for(rule_id, cwes):
    if rule_id in RULE_CATEGORY:
        return RULE_CATEGORY[rule_id]
    lowered = (rule_id or "").lower()
    for keyword, category in RULE_KEYWORDS:
        if keyword in lowered:
            return category
    for cwe in cwes:
        for category, mapped in CATEGORY_STRIDE.items():
            if mapped == cwe:
                return category
    return "unclassified"


def fingerprint(path, rule_family, code):
    """Stable hash of the flagged code, used to scope a false-positive record.

    A record only suppresses the same rule on the same path with the same
    code text, so editing the line invalidates the record automatically.
    """
    normalised = " ".join((code or "").split())
    payload = "|".join([path, rule_family, normalised])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def bump_severity(severity, steps):
    order = sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s])
    index = order.index(severity) if severity in order else order.index("Medium")
    index = max(0, min(len(order) - 1, index + steps))
    return order[index]


def worst_severity(values):
    if not values:
        return "Medium"
    return max(values, key=lambda v: SEVERITY_ORDER.get(v, 2))


@dataclass
class RawFinding:
    """One scanner result, before correlation and validation."""

    scanner: str
    rule_id: str
    title: str
    path: str
    start_line: int
    end_line: int
    message: str
    severity: str = "Medium"
    confidence: str = "Medium"
    cwes: list = field(default_factory=list)
    snippet: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def category(self):
        return category_for(self.rule_id, self.cwes)

    def source(self):
        return {"scanner": self.scanner, "rule_id": self.rule_id, "message": self.message}


@dataclass
class Finding:
    """A correlated, validated finding as it appears in the report."""

    id: str = ""
    title: str = ""
    path: str = ""
    start_line: int = 0
    end_line: int = 0
    severity: str = "Medium"
    confidence: str = "Medium"
    cwes: list = field(default_factory=list)
    category: str = "unclassified"
    stride: list = field(default_factory=list)
    evidence: str = ""
    explanation: str = ""
    impact: str = ""
    remediation: str = ""
    review_status: str = "Open - awaiting human review"
    sources: list = field(default_factory=list)
    validation: dict = field(default_factory=dict)
    fingerprint: str = ""
    suppressed_by: str = ""

    def to_dict(self):
        return asdict(self)


def cwe_list(value):
    """Normalise the several shapes scanners use for CWE metadata."""
    if not value:
        return []
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        text = str(item).strip()
        match = re.search(r"(\d+)", text)
        if match:
            out.append("CWE-%s" % match.group(1))
    return out
