"""Single source of truth for 'which scanners does vuln-hunter run.'

Both main.py (REST API) and mcp_server.py (Claude Code's MCP tools) call the
two functions here instead of each independently listing out scanner calls.

This exists because gitleaks and pip-audit were added to main.py on
2026-07-24 -- one day after mcp_server.py was first created -- and never
mirrored into it. Two files each holding their own scanner list drifted
apart with nothing forcing them back in sync, so every scan_repo/scan_diff
call through Claude Code silently skipped secret-scanning and dependency-CVE
checks that the REST API already had. A new scanner (trivy, or whatever's
next) now only needs adding here, once -- both callers automatically
pick it up.
"""

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import business_logic
from dep_scan import run_pip_audit_scan
from mcp_config_check import check_mcp_config
from gitleaks import run_gitleaks_scan
from scanner import run_scan
from trivy_scan import TRIVY_LOCKFILE_NAMES, run_trivy_scan
from triage import triage_all

OnProgress = Callable[[str, int, int], None]


FULL_SCAN_SCANNERS = ["semgrep", "gitleaks", "pip-audit", "trivy", "package-names", "mcp-config"]


def diff_scanners_invoked(changed_files: List[str]) -> List[str]:
    """Which scanners run_diff_scan will actually invoke for this changed_files
    set -- semgrep always, pip-audit/trivy conditionally, gitleaks always (see
    run_diff_scan's docstring). Exposed separately so telemetry instrumentation
    doesn't have to duplicate this condition."""
    changed_names = {Path(f).name for f in changed_files}
    scanners = ["semgrep", "gitleaks"]
    if "requirements.txt" in changed_names:
        scanners.append("pip-audit")
    if changed_names & TRIVY_LOCKFILE_NAMES:
        scanners.append("trivy")
    return scanners


def _run_all(repo_path: str, steps, after: Optional[Callable[[str, int], None]] = None) -> List[Dict[str, Any]]:
    """Run each (name, scan) step. A step that raises becomes a HIGH finding of
    its own instead of killing the rest: one pip conflict must not cost the other
    scanners' results, and a scanner that did not run must never look clean.
    Raises only when every step failed (card 1510).
    """
    findings: List[Dict[str, Any]] = []
    errors: Dict[str, str] = {}
    for step, (name, scan) in enumerate(steps, 1):
        try:
            findings += scan()
        except Exception as exc:
            errors[name] = str(exc) or type(exc).__name__
            findings.append(_failed_scanner_finding(repo_path, name, errors[name]))
        if after:
            after(name, step)
    if len(errors) == len(steps) and len(steps) > 0:
        raise RuntimeError("every scanner failed: " + "; ".join(f"{n}: {e}" for n, e in errors.items()))
    return findings


def _failed_scanner_finding(repo_path: str, name: str, error: str) -> Dict[str, Any]:
    return {
        "rule_id": f"scanner-failed.{name}",
        "path": str(Path(repo_path).resolve()),
        "start_line": 1,
        "end_line": 1,
        "message": f"{name} did not finish, so this scan is NOT complete.",
        "severity": "HIGH",
        "cwe": None,
        "owasp": None,
        "snippet": name,
        "matched_code": name,
        "explanation": error,
        "exploitability": "unknown",
        "suggested_fix": f"Fix what stopped {name} and scan again.",
        "finding_type": "scanner_failed",
    }


def run_full_scan(repo_path: str, on_progress: Optional[OnProgress] = None) -> List[Dict[str, Any]]:
    """Everything, for a first pass on a whole repo: semgrep+Claude-triage
    (rule_confirmed/ai_reasoning) plus the deterministic scanners (gitleaks
    secrets, pip-audit + trivy dependency CVEs) that skip triage entirely.

    on_progress(scanner_name, step, total), called after each scanner
    finishes -- optional so callers that don't care about progress (main.py's
    REST route, existing tests) don't have to pass anything."""
    total = len(FULL_SCAN_SCANNERS)

    def _report(scanner_name: str, step: int) -> None:
        if on_progress:
            on_progress(scanner_name, step, total)

    return _run_all(repo_path, [
        ("semgrep", lambda: triage_all(run_scan(repo_path))),
        ("gitleaks", lambda: run_gitleaks_scan(repo_path)),
        ("pip-audit", lambda: run_pip_audit_scan(repo_path)),
        ("trivy", lambda: run_trivy_scan(repo_path)),
        ("package-names", lambda: _run_package_names_scan(repo_path)),
        ("mcp-config", lambda: check_mcp_config(repo_path)),
    ], _report)



def _run_package_names_scan(repo_path: str) -> List[Dict[str, Any]]:
    """Scan repo_path for package names using read_package_names."""
    from backend.package_names import read_package_names
    try:
        names = read_package_names(repo_path)
    except Exception:
        return []
    findings = []
    for entry in names:
        findings.append({
            "rule_id": f"package-names.{entry['ecosystem']}.{entry['name']}",
            "path": entry['path'],
            "start_line": entry['line'],
            "end_line": entry['line'],
            "message": f"Package {entry['name']} found in {entry['ecosystem']}",
            "severity": "INFO",
            "cwe": None,
            "owasp": None,
            "explanation": f"{entry['name']} is listed as a dependency.",
            "exploitability": "low",
            "suggested_fix": ".",
            "finding_type": "dependency_cve",
        })
    return findings

def run_diff_scan(repo_path: str, changed_files: List[str], deep_review: bool = False, base_ref: str = "HEAD") -> List[Dict[str, Any]]:
    """Just-changed-files scan. Takes an already-resolved changed_files list
    rather than (repo_path, base_ref) -- each caller resolves that itself via
    scanner.get_changed_files() first, since main.py and mcp_server.py want
    different things to happen on a bad ref (HTTP 400 vs. an early-return
    string, before mcp_server.py's stall-watchdog even starts). That's a
    caller-specific concern, not part of "which scanners run".

    Gitleaks now runs with commit-range scoping via --log-opts so it only
    examines secrets in the commit range that produced the diff, not the
    entire git history. An old secret from 5 commits back will only be found
    if it's within the scanned range.

    The CVE scanners (pip-audit, trivy) DO run, but only when a lockfile they
    actually read is among the changed files -- no point re-checking CVEs for
    packages that didn't change.
    """
    # Commit range derived from the caller's base_ref so gitleaks scans only
    # the commits between base_ref and HEAD.
    # With the default HEAD that range is empty, so look at the last commit,
    # the same fallback get_changed_files() uses.
    commit_range = "-1 HEAD" if base_ref == "HEAD" else f"{base_ref}..HEAD"

    steps = [("semgrep", lambda: triage_all(run_scan(repo_path, files=changed_files)))]
    if deep_review:
        steps.append(("deep-review", lambda: business_logic.review_files(changed_files)))

    # Add pip-audit first (before gitleaks), then gitleaks with commit-range scoping
    invoked = diff_scanners_invoked(changed_files)
    if "pip-audit" in invoked:
        steps.append(("pip-audit", lambda: run_pip_audit_scan(repo_path)))
    if "trivy" in invoked:
        steps.append(("trivy", lambda: run_trivy_scan(repo_path)))

    # Add gitleaks with commit-range scoping
    steps.append(("gitleaks", lambda: run_gitleaks_scan(repo_path, commit_range=commit_range)))

    return _run_all(repo_path, steps)
