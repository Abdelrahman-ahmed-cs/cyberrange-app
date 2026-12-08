"""External scanner integration.

Every scanner is optional. One that is missing, crashes or returns output the
agent cannot read produces an outcome with status "failed" plus the files it
did not cover, so the report can say what was not scanned instead of quietly
reporting nothing.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

from .models import RawFinding, cwe_list

BANDIT_SEVERITY = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "UNDEFINED": "Informational"}
BANDIT_CONFIDENCE = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "UNDEFINED": "Low"}
SEMGREP_CONFIDENCE = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


@dataclass
class ScannerOutcome:
    name: str
    status: str = "skipped"
    version: str = ""
    command: str = ""
    duration_s: float = 0.0
    findings: list = field(default_factory=list)
    error: str = ""
    notes: list = field(default_factory=list)
    not_scanned: list = field(default_factory=list)

    def to_dict(self):
        return {
            "name": self.name,
            "status": self.status,
            "version": self.version,
            "command": self.command,
            "duration_s": round(self.duration_s, 1),
            "findings": len(self.findings),
            "error": self.error,
            "notes": list(self.notes),
            "not_scanned": list(self.not_scanned),
        }


def module_available(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def module_version(name):
    try:
        from importlib import metadata

        return metadata.version(name)
    except Exception:
        return ""


def tool_command(module, script=None):
    """Resolve a scanner to its console script, falling back to python -m.

    Some tools refuse to run through `python -m` (semgrep warns and exits on
    recent versions), so the console script is preferred when it exists.
    """
    name = script or module
    found = shutil.which(name)
    if found:
        return [found]
    for candidate in (
        os.path.join(os.path.dirname(sys.executable), name),
        os.path.expanduser(os.path.join("~", ".local", "bin", name)),
    ):
        if os.path.exists(candidate):
            return [candidate]
    return [sys.executable, "-m", module]


def _run(command, cwd, timeout=900):
    started = time.time()
    environment = os.environ.copy()
    if os.path.isabs(command[0]):
        # Console scripts that call a helper by name (semgrep runs pysemgrep)
        # need their own directory on PATH.
        environment["PATH"] = os.path.dirname(command[0]) + os.pathsep + environment.get("PATH", "")
    try:
        result = subprocess.run(
            command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=environment
        )
        return result.returncode, result.stdout, result.stderr, time.time() - started
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %s seconds" % timeout, time.time() - started
    except OSError as error:
        return 127, "", str(error), time.time() - started


def in_scope(changes, path, line):
    lines = changes.lines_for(path)
    if lines is None:
        return True
    return line in lines


def run_bandit(root, changes):
    """Run bandit over the changed Python files."""
    outcome = ScannerOutcome(name="bandit")
    files = [f.path for f in changes.reviewable if f.path.endswith(".py")]
    if not files:
        outcome.notes.append("no Python file changed, so bandit had nothing to scan")
        return outcome
    if not module_available("bandit"):
        outcome.status = "failed"
        outcome.error = "bandit is not installed in this environment"
        outcome.not_scanned = files
        return outcome
    outcome.version = module_version("bandit")
    command = tool_command("bandit") + ["-f", "json", "-q", "-r", *files]
    outcome.command = " ".join(command)
    code, stdout, stderr, duration = _run(command, root)
    outcome.duration_s = duration
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        outcome.status = "failed"
        outcome.error = (stderr or stdout or "bandit returned no JSON").strip()[:600]
        outcome.not_scanned = files
        return outcome

    dropped = 0
    for item in payload.get("results", []):
        path = item.get("filename", "")
        if path.startswith(root):
            path = os.path.relpath(path, root)
        path = path.lstrip("./")
        line = int(item.get("line_number") or 0)
        if not in_scope(changes, path, line):
            dropped += 1
            continue
        outcome.findings.append(
            RawFinding(
                scanner="bandit",
                rule_id=str(item.get("test_id") or ""),
                title=str(item.get("test_name") or "bandit finding").replace("_", " "),
                path=path,
                start_line=line,
                end_line=line,
                message=str(item.get("issue_text") or "").strip(),
                severity=BANDIT_SEVERITY.get(str(item.get("issue_severity", "")).upper(), "Medium"),
                confidence=BANDIT_CONFIDENCE.get(str(item.get("issue_confidence", "")).upper(), "Medium"),
                cwes=cwe_list((item.get("issue_cwe") or {}).get("id")),
                snippet=str(item.get("code") or "").strip(),
                extra={"link": (item.get("issue_cwe") or {}).get("link", "")},
            )
        )
    if dropped:
        outcome.notes.append(
            "%d bandit findings were outside the changed lines and were not reported" % dropped
        )
    for error in payload.get("errors", []):
        outcome.notes.append("bandit could not scan %s: %s" % (error.get("filename"), error.get("reason")))
        outcome.not_scanned.append(str(error.get("filename")))
    outcome.status = "ok" if code in (0, 1) else "partial"
    if code not in (0, 1):
        outcome.error = (stderr or "").strip()[:400]
    return outcome


def run_semgrep(root, changes, registry=True):
    """Run semgrep with the bundled ruleset, plus the registry pack when reachable."""
    outcome = ScannerOutcome(name="semgrep")
    files = [f.path for f in changes.reviewable if f.path.endswith((".py", ".js", ".ts", ".yml", ".yaml"))]
    if not files:
        outcome.notes.append("no supported file changed, so semgrep had nothing to scan")
        return outcome
    if not module_available("semgrep"):
        outcome.status = "failed"
        outcome.error = "semgrep is not installed in this environment"
        outcome.not_scanned = files
        return outcome
    outcome.version = module_version("semgrep")

    local_rules = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "semgrep-cyberrange.yml")
    configs = [local_rules] if os.path.exists(local_rules) else []
    if registry:
        configs.append("p/python")
    if not configs:
        outcome.status = "failed"
        outcome.error = "no semgrep ruleset available"
        outcome.not_scanned = files
        return outcome

    def invoke(config_list):
        command = tool_command("semgrep") + [
            "--json", "--quiet", "--metrics=off",
            "--disable-version-check", "--timeout", "120", "--max-target-bytes", "2000000",
        ]
        for config in config_list:
            command.extend(["--config", config])
        command.extend(files)
        return command, _run(command, root)

    command, (code, stdout, stderr, duration) = invoke(configs)
    outcome.duration_s = duration
    payload = None
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        payload = None

    if payload is None and registry:
        # The registry pack needs the network. Fall back to the bundled rules
        # and say so, rather than losing the whole scanner.
        outcome.notes.append("the semgrep registry pack was unreachable; the bundled ruleset ran alone")
        configs = configs[:-1]
        if not configs:
            outcome.status = "failed"
            outcome.error = (stderr or "semgrep returned no JSON").strip()[:600]
            outcome.not_scanned = files
            return outcome
        command, (code, stdout, stderr, duration) = invoke(configs)
        outcome.duration_s += duration
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None

    outcome.command = " ".join(command)
    if payload is None:
        outcome.status = "failed"
        outcome.error = (stderr or stdout or "semgrep returned no JSON").strip()[:600]
        outcome.not_scanned = files
        return outcome

    dropped = 0
    for item in payload.get("results", []):
        path = str(item.get("path", ""))
        if path.startswith(root):
            path = os.path.relpath(path, root)
        path = path.lstrip("./")
        start = int((item.get("start") or {}).get("line") or 0)
        end = int((item.get("end") or {}).get("line") or start)
        if not in_scope(changes, path, start):
            dropped += 1
            continue
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        rule_id = str(item.get("check_id") or "")
        if ".cyberrange." in rule_id:
            # semgrep prefixes a local ruleset's ids with the ruleset path.
            rule_id = "cyberrange." + rule_id.split(".cyberrange.")[-1]
        outcome.findings.append(
            RawFinding(
                scanner="semgrep",
                rule_id=rule_id,
                title=str(metadata.get("shortDescription") or item.get("check_id") or "semgrep finding"),
                path=path,
                start_line=start,
                end_line=end,
                message=str(extra.get("message") or "").strip(),
                severity=str(metadata.get("impact") or "Medium").capitalize(),
                confidence=SEMGREP_CONFIDENCE.get(str(metadata.get("confidence", "")).upper(), "Medium"),
                cwes=cwe_list(metadata.get("cwe")),
                snippet=str(extra.get("lines") or "").strip(),
                extra={"category": metadata.get("category", ""), "owasp": metadata.get("owasp", "")},
            )
        )
    if dropped:
        outcome.notes.append(
            "%d semgrep findings were outside the changed lines and were not reported" % dropped
        )
    for error in payload.get("errors", []):
        message = str(error.get("message") or "")[:200]
        outcome.notes.append("semgrep reported an error: %s" % message)
    outcome.status = "ok" if code in (0, 1) else "partial"
    if code not in (0, 1):
        outcome.error = (stderr or "").strip()[:400]
    return outcome


def run_pip_audit(root, changes):
    """Audit dependency manifests that the change touched."""
    outcome = ScannerOutcome(name="pip-audit")
    manifests = changes.manifests
    if not manifests:
        outcome.notes.append("no dependency manifest changed, so pip-audit was not needed")
        return outcome
    if not module_available("pip_audit"):
        outcome.status = "failed"
        outcome.error = "pip-audit is not installed in this environment"
        outcome.not_scanned = manifests
        return outcome
    outcome.version = module_version("pip-audit")
    findings = []
    errors = []
    duration = 0.0
    for manifest in manifests:
        if not os.path.exists(os.path.join(root, manifest)):
            outcome.not_scanned.append(manifest)
            continue
        command = tool_command("pip_audit", "pip-audit") + [
            "-r", manifest, "-f", "json", "--progress-spinner", "off",
        ]
        code, stdout, stderr, took = _run(command, root, timeout=600)
        duration += took
        outcome.command = " ".join(command)
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            errors.append("%s: %s" % (manifest, (stderr or "no JSON returned").strip()[:300]))
            outcome.not_scanned.append(manifest)
            continue
        for dependency in payload.get("dependencies", []):
            for vuln in dependency.get("vulns", []) or []:
                findings.append(
                    RawFinding(
                        scanner="pip-audit",
                        rule_id=str(vuln.get("id") or ""),
                        title="Vulnerable dependency: %s %s" % (dependency.get("name"), dependency.get("version")),
                        path=manifest,
                        start_line=1,
                        end_line=1,
                        message=str(vuln.get("description") or "").strip()[:500],
                        severity="Medium",
                        confidence="Medium",
                        cwes=["CWE-1104"],
                        snippet="%s==%s" % (dependency.get("name"), dependency.get("version")),
                        extra={"fix_versions": vuln.get("fix_versions") or [], "aliases": vuln.get("aliases") or []},
                    )
                )
    outcome.duration_s = duration
    outcome.findings = findings
    if errors:
        outcome.status = "partial"
        outcome.error = "; ".join(errors)[:600]
    else:
        outcome.status = "ok"
    outcome.notes.append("pip-audit does not report severity; findings start at Medium until reviewed")
    return outcome


def run_all(root, changes, registry=True):
    """Run every scanner that applies to this change set."""
    outcomes = [run_bandit(root, changes), run_semgrep(root, changes, registry=registry), run_pip_audit(root, changes)]
    for outcome in outcomes:
        if outcome.status == "failed":
            outcome.notes.append("this scanner contributed no findings to the report")
    return outcomes
