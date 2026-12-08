"""Work out which files and lines a pull request changed.

The agent reviews only what the pull request touches, so this module turns
either a GitHub event payload or an explicit base/head pair into the changed
files with the line numbers that were added.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field

# Extensions the agent reviews. Documents, images and lock files are skipped
# and listed in the report as not reviewed, so nothing is dropped silently.
CODE_EXTENSIONS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".sql", ".html", ".htm", ".jinja",
    ".j2", ".sh", ".bash", ".yml", ".yaml", ".json", ".cfg", ".ini", ".toml", ".go",
    ".rb", ".php", ".java", ".tf",
}

MANIFEST_NAMES = {
    "requirements.txt", "requirements-dev.txt", "requirements.in", "pyproject.toml",
    "pipfile", "setup.py", "setup.cfg", "poetry.lock", "constraints.txt",
}

SKIP_DIRS = {
    "node_modules", "vendor", ".venv", "venv", "site-packages", "dist", "build",
    ".git", "__pycache__",
}

# The agent's own output is not reviewed, otherwise a run would review the
# report of the previous run.
SKIP_PREFIXES = ("security_reports/",)


@dataclass
class FileChange:
    path: str
    status: str = "modified"
    added_lines: list = field(default_factory=list)
    is_new: bool = False
    is_manifest: bool = False
    reviewable: bool = False
    skip_reason: str = ""

    def to_dict(self):
        return {
            "path": self.path,
            "status": self.status,
            "added_lines": len(self.added_lines),
            "reviewable": self.reviewable,
            "skip_reason": self.skip_reason,
        }


@dataclass
class ChangeSet:
    base: str = ""
    head: str = ""
    mode: str = "explicit"
    merge_base: str = ""
    files: list = field(default_factory=list)
    pr_number: int = 0
    pr_title: str = ""
    pr_url: str = ""
    warnings: list = field(default_factory=list)

    @property
    def reviewable(self):
        return [f for f in self.files if f.reviewable]

    @property
    def skipped(self):
        return [f for f in self.files if not f.reviewable]

    @property
    def manifests(self):
        return [f.path for f in self.files if f.is_manifest and f.status != "removed"]

    def lines_for(self, path):
        """Return the added line numbers for a path, or None for the whole file."""
        for change in self.files:
            if change.path == path:
                if change.is_new:
                    return None
                return set(change.added_lines)
        return set()

    def to_dict(self):
        return {
            "mode": self.mode,
            "base": self.base,
            "head": self.head,
            "merge_base": self.merge_base,
            "pr_number": self.pr_number,
            "pr_title": self.pr_title,
            "pr_url": self.pr_url,
            "files": [f.to_dict() for f in self.files],
            "warnings": list(self.warnings),
        }


def _git(root, *args, check=True):
    result = subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, timeout=300
    )
    if check and result.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), result.stderr.strip()[:400]))
    return result.stdout


def is_manifest(path):
    name = os.path.basename(path).lower()
    return name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))


def classify(path):
    """Return (reviewable, skip_reason) for a repository path."""
    parts = path.split("/")
    if any(part in SKIP_DIRS for part in parts[:-1]):
        return False, "vendored or generated directory"
    if path.startswith(SKIP_PREFIXES):
        return False, "the agent's own reports"
    extension = os.path.splitext(path)[1].lower()
    if is_manifest(path):
        return True, ""
    if extension in CODE_EXTENSIONS:
        return True, ""
    if not extension:
        return False, "no code extension"
    return False, "not a code file (%s)" % extension


def parse_unified_diff(text):
    """Parse a unified diff into {path: {added: [line numbers], new: bool}}."""
    files = {}
    lines = text.splitlines()
    index = 0
    current = None
    while index < len(lines):
        line = lines[index]
        if line.startswith("--- "):
            old_path = line[4:].strip()
            if index + 1 < len(lines) and lines[index + 1].startswith("+++ "):
                new_path = lines[index + 1][4:].strip()
                index += 2
                if new_path == "/dev/null":
                    current = None
                    continue
                path = new_path[2:] if new_path.startswith("b/") else new_path
                entry = files.setdefault(path, {"added": [], "new": old_path == "/dev/null"})
                current = entry
                continue
        elif line.startswith("@@ ") and current is not None:
            match = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not match:
                index += 1
                continue
            old_count = int(match.group(2) or 1)
            new_line = int(match.group(3))
            new_count = int(match.group(4) or 1)
            index += 1
            seen_old = 0
            seen_new = 0
            while index < len(lines) and (seen_old < old_count or seen_new < new_count):
                body = lines[index]
                if body.startswith("+"):
                    current["added"].append(new_line)
                    new_line += 1
                    seen_new += 1
                elif body.startswith("-"):
                    seen_old += 1
                elif body.startswith("\\"):
                    pass
                else:
                    new_line += 1
                    seen_old += 1
                    seen_new += 1
                index += 1
            continue
        index += 1
    return files


def from_event(event_path):
    """Read a GitHub Actions event payload into review metadata."""
    with open(event_path, "r", encoding="utf-8") as handle:
        event = json.load(handle)
    if "pull_request" in event:
        pull = event["pull_request"]
        return {
            "mode": "pull_request",
            "base": pull["base"]["sha"],
            "head": pull["head"]["sha"],
            "pr_number": pull.get("number", 0),
            "pr_title": pull.get("title", ""),
            "pr_url": pull.get("html_url", ""),
        }
    before = str(event.get("before", ""))
    after = str(event.get("after") or event.get("sha") or "")
    base = before if before and set(before) != {"0"} else "HEAD~1"
    return {
        "mode": "push",
        "base": base,
        "head": after or "HEAD",
        "pr_number": 0,
        "pr_title": (str(event.get("head_commit", {}).get("message", "")).splitlines() or [""])[0],
        "pr_url": "",
    }


def collect(root, base=None, head=None, event=None, diff_file=None):
    """Build the ChangeSet for this review."""
    meta = {}
    if event:
        meta = from_event(event)
    mode = meta.get("mode", "explicit")
    base = base or meta.get("base") or ""
    head = head or meta.get("head") or "HEAD"
    changes = ChangeSet(
        base=base,
        head=head,
        mode=mode,
        pr_number=int(meta.get("pr_number") or 0),
        pr_title=meta.get("pr_title") or "",
        pr_url=meta.get("pr_url") or "",
    )

    if diff_file:
        with open(diff_file, "r", encoding="utf-8") as handle:
            diff_text = handle.read()
        parsed = parse_unified_diff(diff_text)
        statuses = {}
        changes.mode = changes.mode if changes.mode != "explicit" else "patch"
    else:
        if not base:
            raise SystemExit("No base revision: pass --base, --event or --diff-file.")
        if mode == "pull_request":
            changes.merge_base = _git(root, "merge-base", base, head).strip()
        else:
            changes.merge_base = base
        diff_text = _git(root, "diff", "-M", "--unified=0", changes.merge_base, head, "--")
        parsed = parse_unified_diff(diff_text)
        statuses = {}
        for line in _git(root, "diff", "--name-status", "-M", changes.merge_base, head, "--").splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                statuses[parts[-1]] = parts[0][:1]

    for path, entry in parsed.items():
        reviewable, reason = classify(path)
        status = statuses.get(path, "A" if entry["new"] else "M")
        if status == "D":
            reviewable = False
            reason = "deleted in this change"
        change = FileChange(
            path=path,
            status={"A": "added", "M": "modified", "D": "removed", "R": "renamed"}.get(status, "modified"),
            added_lines=sorted(set(entry["added"])),
            is_new=entry["new"] or status == "A",
            is_manifest=is_manifest(path),
            reviewable=reviewable,
            skip_reason=reason,
        )
        changes.files.append(change)

    changes.files.sort(key=lambda f: f.path)
    if not changes.files:
        changes.warnings.append("the change set is empty: nothing to review in this range")
    return changes
