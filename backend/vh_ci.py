"""Basic CI scan for GitHub Actions -- no LLM key required.

Runs semgrep on changed (or explicitly listed) files, produces a SARIF 2.1.0
file, and exits 1 if any finding is at or above the --fail-on SARIF level.

Exit codes:
  0 - no findings at or above the threshold
  1 - one or more findings at or above the threshold
  2 - scan error (semgrep not found, git failed, etc.)
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List

# When run as `python3 backend/vh_ci.py`, Python adds backend/ to sys.path,
# so these imports work without extra sys.path manipulation.
import scanner
from scanner import get_changed_files, run_scan
from sarif import to_sarif

# Semgrep's own severity (ERROR/WARNING/INFO) and other scanners' (HIGH/...)
# mapped to the exploitability field to_sarif() turns into a SARIF level.
_SEVERITY_TO_EXPLOITABILITY = {
    "ERROR": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "WARNING": "medium",
    "LOW": "low",
    "INFO": "low",
}

# Higher index = more severe.
_SARIF_LEVEL_RANK = {"note": 0, "warning": 1, "error": 2}


def _map_severity_to_exploitability(findings):
    """For a non-triaged (basic) scan, map the scanner's own severity to the
    exploitability field that to_sarif() uses to pick the SARIF level.
    Without this, every basic-scan finding would get exploitability='unknown'
    -> SARIF level 'note', and --fail-on warning/error would never fail."""
    for f in findings:
        if f.get("exploitability"):
            continue
        raw = str(f.get("severity") or "UNKNOWN").upper()
        f["exploitability"] = _SEVERITY_TO_EXPLOITABILITY.get(raw, "unknown")
        f.setdefault("explanation", "")
        f.setdefault("suggested_fix", "")


def main():
    p = argparse.ArgumentParser(prog="vh_ci")
    p.add_argument("--repo-path", required=True, help="Root of the repo to scan")
    p.add_argument("--base-ref", default="",
                   help="Git ref (branch/SHA) to diff against; empty = full scan")
    p.add_argument("--files", nargs="*", default=[],
                   help="Explicit file list (relative to --repo-path or absolute); "
                        "takes priority over --base-ref when non-empty")
    p.add_argument("--fail-on", choices=["note", "warning", "error"], default="warning",
                   help="Minimum SARIF level that causes exit code 1 (default: warning)")
    p.add_argument("--sarif-out", default="results.sarif",
                   help="Path to write the SARIF 2.1.0 file (default: results.sarif)")
    args = p.parse_args()

    repo_path = str(Path(args.repo_path).resolve())

    semgrep_bin = os.environ.get("VH_SEMGREP_BIN")
    if semgrep_bin:
        scanner._semgrep_executable = lambda: semgrep_bin

    # Resolve the file list
    if args.files:
        # Files may be relative to repo_path
        resolved = [str(Path(repo_path) / f) if not Path(f).is_absolute() else f
                    for f in args.files]
        scan_files: List[str] = resolved
    elif args.base_ref:
        try:
            scan_files = get_changed_files(repo_path, args.base_ref)
        except RuntimeError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            sys.exit(2)
    else:
        scan_files = None  # full scan of repo_path

    if scan_files is not None and not scan_files:
        print("No changed files to scan; nothing to do.")

    try:
        findings = run_scan(repo_path, files=scan_files)
    except FileNotFoundError as e:
        print(f"ERROR: semgrep binary not found: {e}", file=sys.stderr)
        sys.exit(2)
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)

    _map_severity_to_exploitability(findings)
    # GitHub only pins a finding to the pull request when the path is relative to the repo.
    for f in findings:
        try:
            f["path"] = Path(f["path"]).resolve().relative_to(repo_path).as_posix()
        except (KeyError, ValueError, TypeError):
            pass

    sarif_doc = to_sarif(findings, repo_root=repo_path)
    out_path = Path(args.sarif_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif_doc, indent=2))
    print(f"SARIF written to {out_path} ({len(sarif_doc['runs'][0]['results'])} result(s))")

    if any(f.get("finding_type") == "scanner_failed" or str(f.get("rule_id", "")).startswith(("scanner-failed.", "scanner-incomplete.")) for f in findings):
        print("SCAN NOT COMPLETE: one or more scanners did not finish", file=sys.stderr)
        sys.exit(2)

    threshold = _SARIF_LEVEL_RANK[args.fail_on]
    results = sarif_doc["runs"][0]["results"]
    failing = [r for r in results if _SARIF_LEVEL_RANK.get(r.get("level", "note"), 0) >= threshold]

    if failing:
        print(f"FAIL: {len(failing)} finding(s) at or above '{args.fail_on}':")
        for r in failing:
            loc = r["locations"][0]["physicalLocation"]
            uri = loc["artifactLocation"]["uri"]
            line = loc["region"]["startLine"]
            print(f"  [{r.get('level','note')}] {r['ruleId']}  {uri}:{line}")
        sys.exit(1)
    else:
        print(f"PASS: no findings at or above '{args.fail_on}' threshold.")
        sys.exit(0)


if __name__ == "__main__":
    main()