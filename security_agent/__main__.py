"""Command line entry point.

    python -m security_agent --event "$GITHUB_EVENT_PATH" --out security_reports
    python -m security_agent --base main --head HEAD --out security_reports --label pr-check

Exit codes: 0 when the report was written (findings are advisory), 2 when the
review could not run, 1 only when --fail-on is set and a finding reaches that
severity.
"""

from __future__ import annotations

import argparse
import datetime
import os
import sys

from . import __version__
from . import analysis, changes as change_module, report, scanners
from .models import SEVERITY_ORDER


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m security_agent",
        description="Review the files and lines a change touches and write a security report.",
    )
    parser.add_argument("--repo-root", default=".", help="repository to review (default: .)")
    parser.add_argument("--base", help="base revision (commit, branch or tag)")
    parser.add_argument("--head", default=None, help="head revision (default: HEAD)")
    parser.add_argument("--event", help="GitHub Actions event payload to read the range from")
    parser.add_argument("--diff-file", help="review a saved unified diff instead of git history")
    parser.add_argument("--out", default="security_reports", help="directory for the reports")
    parser.add_argument("--label", help="file name for the report (default: derived from the change)")
    parser.add_argument("--false-positives", help="path to the approved false-positive records")
    parser.add_argument("--no-semgrep-registry", action="store_true",
                        help="use only the bundled semgrep rules, skip the registry pack")
    parser.add_argument("--comment", action="store_true",
                        help="post a summary comment on the pull request (needs GITHUB_TOKEN)")
    parser.add_argument("--fail-on", choices=["none", "high", "critical"], default="none",
                        help="exit 1 when an open finding reaches this severity (default: none)")
    parser.add_argument("--quiet", action="store_true", help="print only the report paths")
    return parser.parse_args(argv)


def default_label(change_set):
    if change_set.pr_number:
        return "pr%s-%s" % (change_set.pr_number, datetime.date.today().isoformat())
    head = (change_set.head or "head")[:7]
    return "%s-%s" % (head, datetime.date.today().isoformat())


def main(argv=None):
    args = parse_args(argv)
    root = os.path.abspath(args.repo_root)

    try:
        change_set = change_module.collect(
            root, base=args.base, head=args.head, event=args.event, diff_file=args.diff_file
        )
    except (RuntimeError, OSError) as error:
        print("error: could not read the change set: %s" % error, file=sys.stderr)
        return 2

    if not args.quiet:
        print("change set: %s -> %s (%s)" % (change_set.base or "n/a", change_set.head, change_set.mode))
        print("%d file(s) changed, %d in scope, %d skipped" % (
            len(change_set.files), len(change_set.reviewable), len(change_set.skipped)))

    outcomes = scanners.run_all(root, change_set, registry=not args.no_semgrep_registry)
    raw_findings = [finding for outcome in outcomes for finding in outcome.findings]
    if not args.quiet:
        for outcome in outcomes:
            print("  %-10s %-8s %d finding(s)%s" % (
                outcome.name, outcome.status, len(outcome.findings),
                " - %s" % outcome.error if outcome.error else ""))

    records, record_note = analysis.load_false_positive_records(args.false_positives)
    findings = analysis.build_findings(raw_findings, root, records)
    proposals = analysis.propose_records(findings)

    payload = report.build_payload(
        change_set, outcomes, findings, proposals, record_note=record_note, version=__version__
    )
    label = args.label or default_label(change_set)
    markdown_path, json_path, candidates_path = report.write_reports(args.out, label, payload)

    if args.comment:
        token = os.environ.get("GITHUB_TOKEN", "")
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        ok, message = report.post_pr_comment(
            repository, change_set.pr_number, report.comment_body(payload), token
        )
        print("pull request comment: %s" % message)
        payload["comment"] = {"posted": ok, "message": message}

    summary = payload["summary"]
    print("report: %s" % markdown_path)
    print("report: %s" % json_path)
    if candidates_path:
        print("candidates: %s" % candidates_path)
    print("%d finding(s) open, %d suppressed, %d likely false positive, %d needing review" % (
        summary["findings_open"], summary["findings_suppressed"],
        summary["likely_false_positives"], summary["needs_review"]))
    for severity, count in summary["by_severity"].items():
        if count:
            print("  %s: %d" % (severity, count))

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER["High"] if args.fail_on == "high" else SEVERITY_ORDER["Critical"]
        blocking = [
            finding for finding in findings
            if not finding.suppressed_by and SEVERITY_ORDER.get(finding.severity, 0) >= threshold
        ]
        if blocking:
            print("fail-on %s: %d finding(s) at or above the threshold" % (args.fail_on, len(blocking)))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
