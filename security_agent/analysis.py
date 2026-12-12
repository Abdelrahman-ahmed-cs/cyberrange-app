"""Correlation, contextual validation and false-positive handling.

Scanners report single lines. This module decides which of those lines are
the same issue, reads the code around each one to see whether a caller can
actually reach it, and applies human-approved false-positive records so an
accepted decision is not raised again.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re

from .models import (
    CATEGORY_IMPACT,
    CATEGORY_REMEDIATION,
    CATEGORY_TITLE,
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    Finding,
    bump_severity,
    fingerprint,
    stride_for,
    worst_severity,
)

USER_INPUT_PATTERNS = [
    r"request\.(?:args|form|values|json|files|data|cookies|headers|get_json)",
    r"session\s*\[",
    r"sys\.argv",
]

ROUTE_PATTERN = r"@[\w.]+\.(?:route|get|post|put|delete|patch)\("

# Controls that make a flagged line much less likely to be exploitable. Each
# entry is (pattern, how the report names it). A control never suppresses a
# finding on its own: the finding keeps its place and only its verdict,
# severity and confidence change.
CATEGORY_SANITISERS = {
    "sql-injection": [
        (r"""["'][^"']*\?[^"']*["']""", "a placeholder in the SQL string"),
        (r"execute\([^)]*,\s*\(", "a value tuple passed to execute()"),
        (r"executemany\([^)]*,\s*\(", "a value tuple passed to executemany()"),
    ],
    "path-traversal": [
        (r"send_from_directory\(", "send_from_directory()"),
        (r"secure_filename\(", "secure_filename()"),
        (r"is_relative_to\(", "a containment check with is_relative_to()"),
        (r"startswith\(\s*(?:os\.path\.)?(?:realpath|abspath)", "a resolved-path containment check"),
    ],
    "cross-site-scripting": [
        (r"\bescape\(", "escape()"),
        (r"\|e\b", "the |e filter"),
        (r"autoescape", "autoescaping"),
        (r"bleach\.", "bleach"),
        (r"Markup\([^;]*?\)\.format\(", "Markup(...).format(), which escapes its arguments"),
    ],
    "template-injection": [
        (r"render_template\(\s*['\"]", "render_template() with a fixed template name"),
        (r"autoescape", "autoescaping"),
    ],
    "command-injection": [
        (r"shlex\.quote", "shlex.quote()"),
        (r"shell\s*=\s*False", "shell=False"),
    ],
    "hardcoded-secret": [
        (r"os\.environ", "an environment variable"),
        (r"os\.getenv", "an environment variable"),
        (r"secrets\.", "the secrets module"),
        (r"keyring", "the keyring store"),
    ],
    "weak-crypto": [
        (r"sha256|pbkdf2|scrypt|bcrypt|argon2", "a current digest or password hash"),
    ],
    "unsafe-deserialisation": [
        (r"json\.loads", "json.loads()"),
        (r"yaml\.safe_load", "yaml.safe_load()"),
        (r"SafeLoader", "SafeLoader"),
    ],
    "debug-mode": [
        (r"FLASK_DEBUG", "the FLASK_DEBUG switch"),
        (r"debug\s*=\s*False", "debug=False"),
    ],
}

TEST_PATH_PATTERN = re.compile(r"(^|/)tests?/|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$")

DEFAULT_RECORD_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "config", "false_positives.json"
)


def read_lines(root, path, cache):
    if path in cache:
        return cache[path]
    try:
        with open(os.path.join(root, path), "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        lines = []
    cache[path] = lines
    return lines


def function_bounds(lines, line_number):
    """Return (first line, last line, name) of the block around a line."""
    if not lines:
        return None, None, ""
    start = None
    name = ""
    for index in range(min(line_number, len(lines)) - 1, -1, -1):
        match = re.match(r"\s*(?:async\s+)?def\s+(\w+)", lines[index])
        if match:
            start = index
            name = match.group(1)
            break
    if start is None:
        return None, None, ""
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index][:1] not in ("", " ", "\t", "#", ")", "]", "}"):
            end = index
            break
    if line_number > end:
        # The line sits after the block ended, so it is module-level code.
        return None, None, ""
    first = start
    while first - 1 >= 0 and lines[first - 1].strip().startswith("@"):
        first -= 1
    return first, end, name


def validate(finding, root, cache):
    """Read the code around a finding and judge how reachable it is."""
    lines = read_lines(root, finding.path, cache)
    if not lines:
        return {
            "verdict": "needs review",
            "reasons": ["the file could not be read at the head revision"],
            "signals": {},
            "function": "",
            "excerpt": "",
        }
    start = max(1, finding.start_line - 8)
    end = min(len(lines), max(finding.end_line, finding.start_line) + 8)
    excerpt_lines = lines[start - 1 : end]
    first, last, name = function_bounds(lines, finding.start_line)
    body_lines = lines[first:last] if first is not None else excerpt_lines
    body = "\n".join(body_lines)

    flagged_start = max(0, finding.start_line - 1)
    flagged_end = max(finding.end_line, finding.start_line)
    flagged_text = "\n".join(lines[flagged_start:flagged_end])

    controls = CATEGORY_SANITISERS.get(finding.category, [])
    signals = {
        "route": bool(re.search(ROUTE_PATTERN, body)),
        "user_input": sorted(
            {m.group(0) for pattern in USER_INPUT_PATTERNS for m in [re.search(pattern, body)] if m}
        ),
        "sanitisers": [label for pattern, label in controls if re.search(pattern, body)],
        "sanitiser_on_line": [label for pattern, label in controls if re.search(pattern, flagged_text)],
        "test_file": bool(TEST_PATH_PATTERN.search(finding.path)),
        "main_guard": "__main__" in body,
        "loopback": bool(re.search(r"127\.0\.0\.1|localhost", body)),
        "environment_override": bool(re.search(r"(?:environ\.get|getenv)\([^)]*,", body)),
    }

    reasons = []
    category = finding.category

    if category == "vulnerable-dependency":
        verdict = "actionable"
        reasons.append(
            "the manifest pins a version that has a published advisory, so the weakness is "
            "installed rather than theoretical"
        )
    elif category == "debug-mode":
        verdict = "needs review"
        reasons.append("debug mode is switched on in the application entry point")
        if signals["loopback"]:
            reasons.append("the server binds to loopback, so exposure is limited to the local machine")
        if signals["main_guard"]:
            reasons.append("it only runs when the file is executed directly, not under a WSGI server")
    elif category == "hardcoded-secret" and signals["environment_override"]:
        verdict = "needs review"
        reasons.append("the environment can override the value, but a working default is still in the source")
    elif signals["test_file"] and category in (
        "sql-injection", "hardcoded-secret", "command-injection", "weak-crypto", "code-injection",
    ):
        verdict = "likely false positive"
        reasons.append("the line is in a test file, where sample values and assertions are expected")
    elif signals["sanitiser_on_line"]:
        verdict = "likely false positive"
        reasons.append(
            "the flagged line already applies %s, so the value does not reach the sink unescaped"
            % " and ".join(signals["sanitiser_on_line"])
        )
    elif signals["test_file"] and SEVERITY_ORDER.get(finding.severity, 2) <= SEVERITY_ORDER["Low"]:
        verdict = "likely false positive"
        reasons.append(
            "the line is in a test file and the scanner rated it %s" % finding.severity.lower()
        )
    elif signals["sanitisers"] and not signals["user_input"]:
        verdict = "likely false positive"
        reasons.append(
            "the enclosing block already applies %s" % " and ".join(signals["sanitisers"])
        )
        if not signals["route"]:
            reasons.append("the flagged code is not inside a request handler")
    elif signals["user_input"] and not signals["sanitisers"]:
        verdict = "actionable"
        reasons.append("the value comes from request data (%s)" % ", ".join(signals["user_input"]))
        if signals["route"]:
            reasons.append("the enclosing function is a request handler, so a caller reaches it")
    elif signals["user_input"] and signals["sanitisers"]:
        verdict = "needs review"
        reasons.append(
            "a control is present elsewhere in the block (%s) but the flagged line itself does not "
            "use it" % ", ".join(signals["sanitisers"])
        )
    else:
        verdict = "needs review"
        if name:
            reasons.append("the value is used in %s(), and no request data reaches it in that block" % name)
        else:
            reasons.append("no request data reaches the flagged line in the code around it")

    return {
        "verdict": verdict,
        "reasons": reasons,
        "signals": signals,
        "function": name,
        "excerpt": "\n".join(
            "%5d | %s" % (start + offset, line) for offset, line in enumerate(excerpt_lines)
        ),
    }


def correlate(raw_findings):
    """Group scanner results that describe the same issue."""
    clusters = []
    for item in sorted(raw_findings, key=lambda r: (r.path, r.start_line, r.scanner)):
        for cluster in clusters:
            if same_issue(cluster, item):
                cluster.append(item)
                break
        else:
            clusters.append([item])
    return clusters


def same_issue(cluster, item):
    for member in cluster:
        if member.path != item.path:
            continue
        if abs(member.start_line - item.start_line) > 3:
            continue
        if member.scanner == item.scanner == "pip-audit" and member.rule_id != item.rule_id:
            # Each advisory for a dependency is its own issue, even though the
            # manifest line is the same for all of them.
            continue
        if member.category == item.category or set(member.cwes) & set(item.cwes):
            return True
        if member.rule_id == item.rule_id:
            return True
    return False


def bump_confidence(confidence, steps):
    order = sorted(CONFIDENCE_ORDER, key=lambda c: CONFIDENCE_ORDER[c])
    index = order.index(confidence) if confidence in order else order.index("Medium")
    index = max(0, min(len(order) - 1, index + steps))
    return order[index]


def adjust_severity(severity, verdict, signals, category):
    if verdict == "actionable" and signals.get("route"):
        severity = bump_severity(severity, 1)
    if verdict == "likely false positive":
        severity = bump_severity(severity, -1)
    if signals.get("sanitisers") and verdict != "actionable":
        severity = bump_severity(severity, -1)
    if signals.get("test_file"):
        severity = bump_severity(severity, -1)
    if category == "debug-mode" and signals.get("loopback"):
        severity = bump_severity(severity, -1)
    return severity


def adjust_confidence(confidence, verdict, signals, sources):
    if len({source["scanner"] for source in sources}) > 1:
        confidence = bump_confidence(confidence, 1)
    if verdict == "actionable" and signals.get("user_input"):
        confidence = bump_confidence(confidence, 1)
    if verdict == "likely false positive":
        confidence = "Low"
    return confidence


def evidence_block(lines, finding):
    start = max(1, finding.start_line)
    end = min(len(lines), max(finding.end_line, start))
    if not lines:
        return "the flagged lines could not be read"
    body = "\n".join("%5d | %s" % (number, lines[number - 1]) for number in range(start, end + 1))
    reported = "\n".join(
        "- %s %s: %s" % (source["scanner"], source["rule_id"], source["message"])
        for source in finding.sources
    )
    return "%s\n\nReported by:\n%s" % (body, reported)


def build_findings(raw_findings, root, records=None, cache=None):
    """Turn raw scanner results into validated, correlated findings."""
    cache = cache if cache is not None else {}
    records = records or []
    findings = []
    for cluster in correlate(raw_findings):
        primary = sorted(cluster, key=lambda r: (-SEVERITY_ORDER.get(r.severity, 2), r.scanner))[0]
        category = primary.category
        cwes = sorted({cwe for item in cluster for cwe in item.cwes})
        sources = [item.source() for item in cluster]
        start = min(item.start_line for item in cluster)
        end = max(item.end_line for item in cluster)

        finding = Finding(
            path=primary.path,
            start_line=start,
            end_line=end,
            category=category,
            cwes=cwes,
            sources=sources,
            severity=worst_severity([item.severity for item in cluster]),
            confidence=max(
                (item.confidence for item in cluster), key=lambda c: CONFIDENCE_ORDER.get(c, 1)
            ),
            stride=stride_for(cwes, category),
        )

        lines = read_lines(root, finding.path, cache)
        code_text = "\n".join(lines[max(0, start - 1) : end]) if lines else ""
        finding.fingerprint = fingerprint(finding.path, category, code_text)

        validation = validate(finding, root, cache)
        finding.validation = validation
        finding.severity = adjust_severity(
            finding.severity, validation["verdict"], validation["signals"], category
        )
        finding.confidence = adjust_confidence(
            finding.confidence, validation["verdict"], validation["signals"], sources
        )
        finding.evidence = evidence_block(lines, finding)

        if category == "vulnerable-dependency":
            finding.title = "%s (%s)" % (primary.title, primary.rule_id)
        else:
            place = (
                "%s()" % validation["function"]
                if validation["function"]
                else os.path.basename(finding.path)
            )
            finding.title = "%s in %s" % (CATEGORY_TITLE.get(category, category), place)
        finding.impact = CATEGORY_IMPACT.get(category, CATEGORY_IMPACT["unclassified"])
        finding.remediation = CATEGORY_REMEDIATION.get(category, CATEGORY_REMEDIATION["unclassified"])
        tool_names = sorted({source["scanner"] for source in sources})
        reasons = [reason[0].upper() + reason[1:] for reason in validation["reasons"] if reason]
        finding.explanation = ". ".join(reasons) + "." if reasons else ""
        if len(tool_names) > 1:
            finding.explanation += " %s both flagged this code, which is why the finding is correlated." % (
                " and ".join(tool_names)
            )

        record = match_record(finding, records)
        if record:
            finding.suppressed_by = record.get("id", "unnamed record")
            finding.review_status = "Closed - false positive approved by %s on %s (record %s)" % (
                record.get("approved_by", "unknown reviewer"),
                record.get("approved_at", "unknown date"),
                record.get("id", "unnamed record"),
            )
        findings.append(finding)

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 2), f.path, f.start_line))
    for index, finding in enumerate(findings, start=1):
        finding.id = "SEC-%03d" % index
    return findings


def load_false_positive_records(path=None):
    """Load approved false-positive records. A broken file never stops a review."""
    path = path or DEFAULT_RECORD_PATH
    if not os.path.exists(path):
        return [], "no false-positive record file at %s" % path
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        return [], "the false-positive record file could not be read: %s" % error
    records = payload.get("records", []) if isinstance(payload, dict) else payload
    if not isinstance(records, list):
        return [], "the false-positive record file has no list of records"
    return records, ""


def match_record(finding, records):
    """Return the approved record that covers this finding, if any."""
    primary_rule = finding.sources[0]["rule_id"] if finding.sources else ""
    for record in records:
        if not record.get("enabled", True):
            continue
        if record.get("approved_by") in (None, "", "pending"):
            continue
        if record.get("rule_id") and record["rule_id"] not in (primary_rule, finding.category):
            continue
        if record.get("category") and record["category"] != finding.category:
            continue
        if record.get("path") and not fnmatch.fnmatch(finding.path, record["path"]):
            continue
        if record.get("fingerprint") and record["fingerprint"] != finding.fingerprint:
            continue
        return record
    return None


def propose_records(findings):
    """Build pending records for the findings a reviewer should confirm as false positives."""
    proposals = []
    for finding in findings:
        if finding.validation.get("verdict") != "likely false positive" or finding.suppressed_by:
            continue
        proposals.append(
            {
                "id": "FP-%s" % finding.id.replace("SEC-", ""),
                "status": "pending human approval",
                "rule_id": finding.sources[0]["rule_id"] if finding.sources else finding.category,
                "category": finding.category,
                "path": finding.path,
                "fingerprint": finding.fingerprint,
                "finding": finding.id,
                "reason_from_agent": " ".join(finding.validation.get("reasons", [])),
                "approved_by": None,
                "approved_at": None,
                "enabled": False,
                "how_to_approve": (
                    "A reviewer who agrees with the reason copies this entry into "
                    "security_agent/config/false_positives.json, fills approved_by and approved_at "
                    "(YYYY-MM-DD) and sets enabled to true."
                ),
            }
        )
    return proposals
