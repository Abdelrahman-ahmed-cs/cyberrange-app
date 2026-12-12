"""Tests for the review agent's own logic.

They use fixed inputs instead of running the scanners, so they pass in any
environment and run as part of the project's normal test suite.
"""

import json
import os
import tempfile

from security_agent import analysis, changes, report
from security_agent.models import Finding, RawFinding, stride_for

SAMPLE_DIFF = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -10,0 +11,2 @@ def login():
+    sql = "SELECT * FROM users WHERE name = '%s'" % name
+    user = db().execute(sql).fetchone()
diff --git a/docs/notes.md b/docs/notes.md
index 3333333..4444444 100644
--- a/docs/notes.md
+++ b/docs/notes.md
@@ -1,0 +2 @@
+another paragraph
diff --git a/tests/conftest.py b/tests/conftest.py
new file mode 100644
--- /dev/null
+++ b/tests/conftest.py
@@ -0,0 +1,2 @@
+import pytest
+print("fixture")
"""

VULNERABLE_APP = '''import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    identity = request.form.get("identity", "")
    sql = "SELECT * FROM users WHERE name = '%s'" % identity
    return str(db().execute(sql).fetchone())

@app.route("/safe")
def safe():
    identity = request.args.get("identity", "")
    return str(db().execute("SELECT * FROM users WHERE name = ?", (identity,)).fetchone())

def helper():
    sql = "SELECT 1"
    return sql
'''


def _write(root, path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full) or root, exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)


def test_parse_diff_finds_added_lines():
    parsed = changes.parse_unified_diff(SAMPLE_DIFF)
    assert parsed["app.py"]["added"] == [11, 12]
    assert parsed["tests/conftest.py"]["new"] is True
    assert parsed["tests/conftest.py"]["added"] == [1, 2]


def test_classify_skips_documents_and_reviews_code():
    assert changes.classify("app.py")[0] is True
    assert changes.classify("requirements.txt")[0] is True
    assert changes.classify("docs/notes.md")[0] is False
    assert changes.classify("security_reports/pr1.md")[0] is False
    assert changes.classify("node_modules/pkg/index.js")[0] is False


def test_manifest_detection():
    assert changes.is_manifest("requirements.txt") is True
    assert changes.is_manifest("service/requirements-dev.txt") is True
    assert changes.is_manifest("app.py") is False


def test_correlation_merges_two_scanners_on_the_same_line():
    first = RawFinding("bandit", "B608", "sql", "app.py", 11, 11, "possible sql injection", cwes=["CWE-89"])
    second = RawFinding("semgrep", "cyberrange.sql-string-format", "sql", "app.py", 11, 11, "sql built", cwes=["CWE-89"])
    other = RawFinding("bandit", "B105", "secret", "app.py", 40, 40, "hardcoded", cwes=["CWE-798"])
    clusters = analysis.correlate([first, second, other])
    assert len(clusters) == 2
    assert len(clusters[0]) == 2


def test_correlation_keeps_distant_lines_apart():
    first = RawFinding("bandit", "B608", "sql", "app.py", 11, 11, "one", cwes=["CWE-89"])
    second = RawFinding("bandit", "B608", "sql", "app.py", 90, 90, "two", cwes=["CWE-89"])
    assert len(analysis.correlate([first, second])) == 2


def test_validation_marks_request_data_without_control_actionable():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        finding = Finding(path="app.py", start_line=8, end_line=8, category="sql-injection", cwes=["CWE-89"])
        result = analysis.validate(finding, root, {})
    assert result["verdict"] == "actionable"
    assert result["signals"]["user_input"]
    assert result["function"] == "login"


def test_validation_marks_parameterised_query_likely_false_positive():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        finding = Finding(path="app.py", start_line=14, end_line=14, category="sql-injection", cwes=["CWE-89"])
        result = analysis.validate(finding, root, {})
    assert result["verdict"] == "likely false positive"
    assert result["signals"]["sanitisers"]


def test_build_findings_raises_severity_for_reachable_route():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        raw = [RawFinding("bandit", "B608", "sql", "app.py", 8, 8, "possible sql injection",
                          severity="Medium", cwes=["CWE-89"])]
        findings = analysis.build_findings(raw, root)
    assert len(findings) == 1
    assert findings[0].id == "SEC-001"
    assert findings[0].severity == "High"
    assert findings[0].confidence == "High"
    assert findings[0].stride[0]["letter"] == "T"
    assert findings[0].fingerprint


def test_false_positive_record_needs_matching_fingerprint():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        raw = [RawFinding("bandit", "B608", "sql", "app.py", 8, 8, "possible sql injection", cwes=["CWE-89"])]
        findings = analysis.build_findings(raw, root)
        finding = findings[0]
        matching = [{
            "id": "FP-1", "rule_id": "B608", "path": "app.py", "fingerprint": finding.fingerprint,
            "approved_by": "reviewer", "approved_at": "2026-12-08", "enabled": True,
        }]
        stale = [dict(matching[0], fingerprint="0000000000000000")]
        unapproved = [dict(matching[0], approved_by=None, enabled=False)]
        suppressed = analysis.build_findings(raw, root, matching)
        stale_result = analysis.build_findings(raw, root, stale)
        unapproved_result = analysis.build_findings(raw, root, unapproved)
    assert suppressed[0].suppressed_by == "FP-1"
    assert suppressed[0].review_status.startswith("Closed")
    assert stale_result[0].suppressed_by == ""
    assert unapproved_result[0].suppressed_by == ""


def test_proposals_only_for_likely_false_positives():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        raw = [
            RawFinding("bandit", "B608", "sql", "app.py", 8, 8, "sql", cwes=["CWE-89"]),
            RawFinding("bandit", "B608", "sql", "app.py", 14, 14, "sql", cwes=["CWE-89"]),
        ]
        findings = analysis.build_findings(raw, root)
        proposals = analysis.propose_records(findings)
    assert len(proposals) == 1
    assert proposals[0]["enabled"] is False
    assert proposals[0]["approved_by"] is None


def test_stride_mapping_explains_itself():
    mapping = stride_for(["CWE-89"], "sql-injection")
    letters = [item["letter"] for item in mapping]
    assert letters[0] == "T"
    assert all(item["reason"] for item in mapping)


def test_report_contains_every_required_field():
    with tempfile.TemporaryDirectory() as root:
        _write(root, "app.py", VULNERABLE_APP)
        change_set = changes.ChangeSet(base="aaa", head="bbb", mode="explicit")
        change_set.files = [changes.FileChange(path="app.py", status="modified", added_lines=[8], reviewable=True)]
        raw = [RawFinding("bandit", "B608", "sql", "app.py", 8, 8, "possible sql injection", cwes=["CWE-89"])]
        findings = analysis.build_findings(raw, root)
        payload = report.build_payload(change_set, [], findings, [], version="test")
        markdown = report.render_markdown(payload)
        directory = os.path.join(root, "security_reports")
        markdown_path, json_path, _ = report.write_reports(directory, "run", payload)
        with open(json_path, encoding="utf-8") as handle:
            stored = json.load(handle)
        markdown_exists = os.path.exists(markdown_path)

    for heading in ("## Summary", "## What was reviewed", "## Scanner status", "## Findings",
                    "## Likely false positives", "## Approved false positives", "## Not scanned",
                    "## How a reviewer uses this report", "## Limitations"):
        assert heading in markdown
    for field in ("Evidence", "Why this is here", "Potential impact", "Recommended remediation",
                  "STRIDE", "Review status"):
        assert field in markdown
    assert stored["findings"][0]["id"] == "SEC-001"
    assert stored["human_review_required"] is True
    assert markdown_exists


def test_report_handles_a_clean_change():
    change_set = changes.ChangeSet(base="aaa", head="bbb", mode="explicit")
    change_set.files = [changes.FileChange(path="docs/a.md", status="modified", added_lines=[1],
                                           reviewable=False, skip_reason="not a code file")]
    payload = report.build_payload(change_set, [], [], [], version="test")
    markdown = report.render_markdown(payload)
    assert "No open findings" in markdown
    assert "docs/a.md" in markdown


def test_search_page_markup_format_is_not_actionable_xss():
    """search() builds its HTML with Markup(...).format(), which escapes the query."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "app.py"), encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    line = next(number for number, text in enumerate(lines, 1) if 'Markup("<h1>Search</h1>' in text)

    finding = Finding(path="app.py", start_line=line, end_line=line,
                      category="cross-site-scripting", cwes=["CWE-79"])
    result = analysis.validate(finding, root, {})
    assert result["verdict"] == "likely false positive"
    assert "Markup(...).format()" in " ".join(result["reasons"])

    raw = [RawFinding("semgrep", "cyberrange.raw-html-response", "raw html", "app.py", line, line,
                      "html built from request data", severity="High", cwes=["CWE-79"])]
    findings = analysis.build_findings(raw, root)
    assert len(findings) == 1
    assert findings[0].validation["verdict"] != "actionable"
    assert findings[0].severity != "High"
