"""Wraps gitleaks to catch secrets in git history (or in the files of a
folder without .git). NEVER_READ_PATTERNS in scanner.py only protects the
present working tree; git remembers forever, so a token committed once and
later removed from the tree is still readable by anyone who clones the repo
until the history itself is purged. A folder without .git is scanned as
plain files with "gitleaks dir".

Deterministic findings only, same reasoning as scanner.py: a hardcoded
credential doesn't need an LLM to explain why it's risky, so this skips
triage.py entirely and fills explanation/exploitability/suggested_fix
directly, same as business_logic.py does for its own findings.
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

FINDING_TYPE = "secret_leak"


def _gitleaks_executable() -> str | None:
    """Resolve the gitleaks binary on PATH. None if not installed -- callers
    must raise RuntimeError so the scan records a scanner-failed finding
    instead of treating the scan as clean.
    """
    return shutil.which("gitleaks")


def run_gitleaks_scan(
    repo_path: str,
    commit_range: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Scan repo_path for secrets.

    A git repository is scanned with "gitleaks git" (its history, optionally
    limited by commit_range via --log-opts). A folder without ".git" is
    scanned with "gitleaks dir", which reads the files themselves and takes
    no --log-opts. Raises RuntimeError when gitleaks is not installed so the
    caller records a scanner-failed finding instead of treating the scan as
    clean.
    """
    exe = _gitleaks_executable()
    if exe is None:
        raise RuntimeError("gitleaks is not installed, so secrets were not checked")

    is_git = (Path(repo_path) / ".git").exists()

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    try:
        cmd = [
            exe, "git" if is_git else "dir",
            "--report-format", "json",
            "--report-path", report_path,
            "--redact",
            "--exit-code", "0",
        ]

        if is_git and commit_range:
            cmd += ["--log-opts", commit_range]

        cmd.append(repo_path)

        try:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise RuntimeError("gitleaks scan exceeded the 120s timeout")

        if result.returncode != 0:
            raise RuntimeError(f"gitleaks failed: {result.stderr[:2000]}")

        report_file = Path(report_path)
        if not report_file.exists() or report_file.stat().st_size == 0:
            return []
        payload = json.loads(report_file.read_text(encoding="utf-8"))
        if not payload:
            return []
    finally:
        Path(report_path).unlink(missing_ok=True)

    return [_to_finding(item, repo_path, is_git=is_git) for item in payload]


def _to_finding(item: Dict[str, Any], repo_path: str, is_git: bool = True) -> Dict[str, Any]:
    path = str((Path(repo_path) / item.get("File", "unknown")).resolve())
    commit = item.get("Commit") or ""
    author = item.get("Author", "unknown")
    date = item.get("Date", "an unknown date")
    rule_id = item.get("RuleID", "unknown-rule")
    file_name = item.get("File", "unknown")

    if is_git:
        commit_display = commit or "unknown"
        explanation = (
            f"A secret matching gitleaks rule '{rule_id}' was committed to git "
            f"history in commit {commit_display[:12]} by {author} on {date}. Removing it from "
            f"the current working tree does not remove it from git's object history -- "
            f"it stays retrievable by anyone who clones or has already cloned this repo, "
            f"until the history itself is rewritten and force-pushed."
        )
        suggested_fix = (
            "Rotate or revoke this credential immediately if it may still be valid -- "
            "assume it's compromised. Then purge it from git history (e.g. `git filter-repo` "
            "or BFG Repo-Cleaner) and force-push, since deleting the file alone leaves it in "
            "every prior commit."
        )
    else:
        explanation = (
            f"A secret matching gitleaks rule '{rule_id}' was found in the file "
            f"{file_name}. The secret stands in the file, not in the history: this "
            f"folder has no .git, so there are no commits to search. Removing it from "
            f"the file is enough once the credential has been rotated."
        )
        suggested_fix = (
            "Rotate or revoke this credential immediately if it may still be valid -- "
            "assume it's compromised. Then remove it from the file and commit the change."
        )

    return {
        "rule_id": f"gitleaks.{rule_id}",
        "path": path,
        "start_line": item["StartLine"],
        "end_line": item["EndLine"],
        "message": item["Description"],
        "severity": "HIGH",
        "cwe": "CWE-798",
        "owasp": None,
        "snippet": item["Match"],
        "matched_code": item["Secret"],
        "explanation": explanation,
        "exploitability": "high",
        "suggested_fix": suggested_fix,
        "finding_type": FINDING_TYPE,
        "commit": commit,
    }
