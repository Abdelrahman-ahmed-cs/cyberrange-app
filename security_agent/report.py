"""Markdown and JSON report writers, and the optional pull request comment."""

from __future__ import annotations

import datetime
import json
import os
import urllib.error
import urllib.request

from .models import AGENT_NAME, CATEGORY_TITLE, SCHEMA_VERSION, SEVERITY_ORDER

SEVERITY_ICON = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Info",
}

LIMITATIONS = [
    "The agent reads only the files and lines the change touches; a weakness on an unchanged "
    "line of the same file is out of scope by design.",
    "Scanner coverage is bounded by the rules the tools carry. A clean report means these "
    "scanners found nothing on the changed lines, not that the change is safe.",
    "Contextual validation is pattern based: it looks for request data, route decorators and "
    "known controls in the enclosing block. A verdict of likely false positive is a proposal "
    "for a reviewer, never a decision.",
    "pip-audit reports advisories without a severity, so those findings start at Medium until a "
    "reviewer checks the advisory.",
    "The agent does not edit, commit, merge or resolve anything. Every finding stays open until "
    "a human reviewer records a decision.",
]


def _count(findings, field, value):
    return len([f for f in findings if getattr(f, field) == value])


def build_payload(change_set, outcomes, findings, proposals, record_note="", version="", extra_limitations=None):
    """Assemble the machine-readable report."""
    open_findings = [f for f in findings if not f.suppressed_by]
    summary = {
        "files_changed": len(change_set.files),
        "files_reviewed": len(change_set.reviewable),
        "files_skipped": len(change_set.skipped),
        "raw_scanner_findings": sum(len(o.findings) for o in outcomes),
        "findings_total": len(findings),
        "findings_open": len(open_findings),
        "findings_suppressed": len(findings) - len(open_findings),
        "actionable": len(
            [f for f in findings if f.validation.get("verdict") == "actionable" and not f.suppressed_by]
        ),
        "likely_false_positives": len(
            [f for f in findings if f.validation.get("verdict") == "likely false positive" and not f.suppressed_by]
        ),
        "needs_review": len(
            [f for f in findings if f.validation.get("verdict") == "needs review" and not f.suppressed_by]
        ),
        "by_severity": {
            severity: len([f for f in open_findings if f.severity == severity])
            for severity in sorted(SEVERITY_ORDER, key=lambda s: -SEVERITY_ORDER[s])
        },
        "scanners_ok": len([o for o in outcomes if o.status == "ok"]),
        "scanners_failed": len([o for o in outcomes if o.status == "failed"]),
    }
    limitations = list(LIMITATIONS)
    for outcome in outcomes:
        if outcome.status == "failed":
            limitations.append("%s did not run: %s" % (outcome.name, outcome.error or "unknown error"))
        elif outcome.status == "partial":
            limitations.append("%s finished with errors: %s" % (outcome.name, outcome.error or "see notes"))
    if record_note:
        limitations.append(record_note)
    if extra_limitations:
        limitations.extend(extra_limitations)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": AGENT_NAME, "version": version},
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": change_set.to_dict(),
        "summary": summary,
        "scanners": [outcome.to_dict() for outcome in outcomes],
        "findings": [finding.to_dict() for finding in findings],
        "false_positive_candidates": proposals,
        "limitations": limitations,
        "human_review_required": True,
    }


def _finding_section(finding):
    lines = []
    lines.append("### %s - %s (%s severity, %s confidence)" % (
        finding["id"], finding["title"], finding["severity"], finding["confidence"]))
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    lines.append("| Location | `%s` lines %s-%s |" % (
        finding["path"], finding["start_line"], finding["end_line"]))
    lines.append("| Category | %s |" % CATEGORY_TITLE.get(finding["category"], finding["category"]))
    lines.append("| Agent verdict | %s |" % finding["validation"].get("verdict", "needs review"))
    lines.append("| CWE | %s |" % (", ".join(finding["cwes"]) if finding["cwes"] else "not reported by the scanner"))
    stride = "; ".join("%s %s (%s)" % (item["letter"], item["name"], item["reason"]) for item in finding["stride"])
    lines.append("| STRIDE | %s |" % stride)
    lines.append("| Review status | %s |" % finding["review_status"])
    lines.append("")
    lines.append("**Evidence**")
    lines.append("")
    lines.append("```")
    lines.append(finding["evidence"])
    lines.append("```")
    lines.append("")
    lines.append("**Why this is here.** %s" % finding["explanation"])
    lines.append("")
    lines.append("**Potential impact.** %s" % finding["impact"])
    lines.append("")
    lines.append("**Recommended remediation.** %s" % finding["remediation"])
    lines.append("")
    return "\n".join(lines)


def render_markdown(payload):
    target = payload["target"]
    summary = payload["summary"]
    findings = payload["findings"]
    open_findings = [f for f in findings if not f.get("suppressed_by")]
    suppressed = [f for f in findings if f.get("suppressed_by")]

    title_target = "pull request #%s" % target["pr_number"] if target.get("pr_number") else "commit range"
    out = []
    out.append("# Security review - %s" % title_target)
    out.append("")
    out.append("Generated %s by `%s` %s." % (
        payload["generated_at"], payload["tool"]["name"], payload["tool"]["version"]))
    out.append("")
    out.append("- Mode: `%s`" % target["mode"])
    out.append("- Base: `%s`" % (target["base"] or "n/a"))
    out.append("- Head: `%s`" % (target["head"] or "n/a"))
    if target.get("pr_title"):
        out.append("- Change: %s" % target["pr_title"])
    if target.get("pr_url"):
        out.append("- Pull request: %s" % target["pr_url"])
    out.append("")
    out.append("> This report proposes findings. The agent does not change code, commit or merge. "
               "Every finding stays open until a human reviewer records a decision.")
    out.append("")

    out.append("## Summary")
    out.append("")
    out.append("| Metric | Value |")
    out.append("|---|---|")
    out.append("| Files changed | %s |" % summary["files_changed"])
    out.append("| Files reviewed | %s |" % summary["files_reviewed"])
    out.append("| Files skipped | %s |" % summary["files_skipped"])
    out.append("| Raw scanner findings | %s |" % summary["raw_scanner_findings"])
    out.append("| Correlated findings | %s |" % summary["findings_total"])
    out.append("| Actionable | %s |" % summary["actionable"])
    out.append("| Needs review | %s |" % summary["needs_review"])
    out.append("| Likely false positives | %s |" % summary["likely_false_positives"])
    out.append("| Suppressed by approved records | %s |" % summary["findings_suppressed"])
    by_severity = ", ".join(
        "%s %s" % (severity, count) for severity, count in summary["by_severity"].items() if count
    )
    out.append("| Open by severity | %s |" % (by_severity or "none"))
    out.append("")

    out.append("## What was reviewed")
    out.append("")
    if target["files"]:
        out.append("| File | Status | Lines added | Reviewed |")
        out.append("|---|---|---|---|")
        for change in target["files"]:
            out.append("| `%s` | %s | %s | %s |" % (
                change["path"], change["status"], change["added_lines"],
                "yes" if change["reviewable"] else "no (%s)" % (change["skip_reason"] or "out of scope")))
    else:
        out.append("No file changed in this range.")
    out.append("")

    out.append("## Scanner status")
    out.append("")
    out.append("| Scanner | Version | Status | Findings | Notes |")
    out.append("|---|---|---|---|---|")
    for scanner in payload["scanners"]:
        notes = "; ".join(scanner["notes"]) if scanner["notes"] else "-"
        if scanner["error"]:
            notes = (notes + "; " if notes != "-" else "") + scanner["error"]
        out.append("| %s | %s | %s | %s | %s |" % (
            scanner["name"], scanner["version"] or "unknown", scanner["status"],
            scanner["findings"], notes.replace("|", "/")))
    out.append("")

    out.append("## Findings")
    out.append("")
    if open_findings:
        for finding in open_findings:
            out.append(_finding_section(finding))
    else:
        out.append("No open findings on the changed lines.")
        out.append("")

    candidates = payload["false_positive_candidates"]
    out.append("## Likely false positives (not suppressed)")
    out.append("")
    if candidates:
        out.append("These findings look benign from the code around them. They stay in the report "
                   "until a reviewer approves a record; the agent does not close them itself.")
        out.append("")
        out.append("| Finding | Rule | Path | Reason |")
        out.append("|---|---|---|---|")
        for candidate in candidates:
            out.append("| %s | %s | `%s` | %s |" % (
                candidate["finding"], candidate["rule_id"], candidate["path"],
                candidate["reason_from_agent"].replace("|", "/")))
        out.append("")
        out.append("To accept one, copy it from `false_positive_candidates.json` into "
                   "`security_agent/config/false_positives.json`, fill `approved_by` and "
                   "`approved_at`, and set `enabled` to true.")
    else:
        out.append("None on this change.")
    out.append("")

    out.append("## Approved false positives (suppressed)")
    out.append("")
    if suppressed:
        out.append("| Finding | Rule | Path | Record | Approved by |")
        out.append("|---|---|---|---|---|")
        for finding in suppressed:
            out.append("| %s | %s | `%s` | %s | %s |" % (
                finding["id"], finding["sources"][0]["rule_id"] if finding["sources"] else "",
                finding["path"], finding["suppressed_by"], finding["review_status"]))
    else:
        out.append("No approved record matched this change.")
    out.append("")

    out.append("## Not scanned")
    out.append("")
    not_scanned = []
    for scanner in payload["scanners"]:
        for path in scanner["not_scanned"]:
            not_scanned.append("`%s` by %s" % (path, scanner["name"]))
    for change in target["files"]:
        if not change["reviewable"]:
            not_scanned.append("`%s` (%s)" % (change["path"], change["skip_reason"] or "out of scope"))
    if not_scanned:
        for item in sorted(set(not_scanned)):
            out.append("- %s" % item)
    else:
        out.append("Every changed file was reviewed by every applicable scanner.")
    out.append("")

    out.append("## How a reviewer uses this report")
    out.append("")
    out.append("1. Read the summary and the scanner status. A failed scanner means that check did "
               "not happen on this change.")
    out.append("2. For each open finding, decide: accept, reject as a false positive, or defer.")
    out.append("3. An accepted finding goes to an issue or a fix branch and is reviewed like any "
               "other change. The agent does not write the fix.")
    out.append("4. A rejection is recorded in `security_agent/config/false_positives.json` with "
               "your name, the date and the code fingerprint, so the same line is not raised again "
               "and a later edit of that line is raised again.")
    out.append("5. Record the decision in the pull request review so the trail shows who approved it.")
    out.append("")

    out.append("## Limitations")
    out.append("")
    for limitation in payload["limitations"]:
        out.append("- %s" % limitation)
    out.append("")
    return "\n".join(out)


def write_reports(out_dir, label, payload):
    """Write the Markdown and JSON reports and the false-positive candidates."""
    os.makedirs(out_dir, exist_ok=True)
    markdown_path = os.path.join(out_dir, "%s.md" % label)
    json_path = os.path.join(out_dir, "%s.json" % label)
    with open(markdown_path, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(payload))
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    candidates_path = ""
    if payload["false_positive_candidates"]:
        candidates_path = os.path.join(out_dir, "false_positive_candidates.json")
        with open(candidates_path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "note": "Proposals only. A reviewer approves a record before it suppresses anything.",
                    "candidates": payload["false_positive_candidates"],
                },
                handle,
                indent=2,
            )
            handle.write("\n")
    return markdown_path, json_path, candidates_path


def comment_body(payload, limit=6):
    """A short pull request comment: the counts plus the highest findings."""
    summary = payload["summary"]
    open_findings = [f for f in payload["findings"] if not f.get("suppressed_by")]
    lines = ["## Security review", ""]
    lines.append("%s file(s) reviewed, %s raw scanner result(s), %s correlated finding(s)." % (
        summary["files_reviewed"], summary["raw_scanner_findings"], summary["findings_total"]))
    lines.append("")
    if open_findings:
        lines.append("| Finding | Severity | Confidence | Location | Title |")
        lines.append("|---|---|---|---|---|")
        for finding in open_findings[:limit]:
            lines.append("| %s | %s | %s | `%s:%s` | %s |" % (
                finding["id"], finding["severity"], finding["confidence"],
                finding["path"], finding["start_line"], finding["title"]))
        if len(open_findings) > limit:
            lines.append("")
            lines.append("%d more in the full report artifact." % (len(open_findings) - limit))
    else:
        lines.append("No open findings on the changed lines.")
    failed = [s for s in payload["scanners"] if s["status"] == "failed"]
    if failed:
        lines.append("")
        lines.append("Not run: %s." % ", ".join(s["name"] for s in failed))
    lines.append("")
    lines.append("_Proposals only: the agent does not change code. A human reviewer decides on "
                 "each finding, and the full Markdown and JSON reports are attached to this run._")
    return "\n".join(lines)


def post_pr_comment(repository, pr_number, body, token):
    """Post the summary as a pull request comment. Returns (ok, message)."""
    if not repository or not pr_number:
        return False, "no repository or pull request number available"
    if not token:
        return False, "GITHUB_TOKEN is not set"
    url = "https://api.github.com/repos/%s/issues/%s/comments" % (repository, pr_number)
    data = json.dumps({"body": body}).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": "Bearer %s" % token,
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "security-review-agent",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return True, "comment posted (HTTP %s)" % response.status
    except urllib.error.HTTPError as error:
        return False, "GitHub answered HTTP %s" % error.code
    except urllib.error.URLError as error:
        return False, "could not reach GitHub: %s" % error.reason
