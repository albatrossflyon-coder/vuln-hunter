"""Plain CLI entrypoint over the same all_scanners.py functions main.py
(REST) and mcp_server.py (MCP tools) already call -- a third thin adapter,
not a fourth scanning implementation.

Exists specifically to sidestep a class of bug the MCP path has: a
subprocess spawned from mcp_server.py inherits the MCP server's stdin (the
JSON-RPC pipe to Claude Code, which never sees EOF for the life of the
session) unless explicitly redirected. A CLI invocation has no such pipe to
inherit in the first place -- every run is a fresh, isolated process.

# ponytail: stdlib argparse, JSON or plain text out. scan/diff run the
# scanners; ignore/list-ignored/unignore manage the per-repo suppression
# list so an agent driving this over the CLI has the same surface the MCP
# tools expose (plus unignore, which nothing else could call). No
# SARIF/HTML/PDF export, no plugin system, no `doctor`/`update` -- add if a
# real need shows up.
"""

import argparse
import json
import sys
import datetime as _dt
from pathlib import Path

from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")

import ignore_store
from all_scanners import run_diff_scan, run_full_scan
from scanner import get_changed_files
import telemetry
from report import write_report


def _print_findings(findings, as_json: bool) -> None:
    if as_json:
        print(json.dumps(findings, indent=2))
        return
    if not findings:
        print("No findings.")
        return
    print(f"{len(findings)} finding(s):\n")
    for f in findings:
        print(f"[{f.get('severity', '?')}] {f.get('rule_id', '?')} -- {f.get('path', '?')}:{f.get('start_line', '?')}")
        print(f"  {f.get('message', '')}\n")


def _format_scan_time(value) -> str:
    """Format a scan row's end_time (epoch seconds) for the report."""
    if value in (None, ""):
        return "date not recorded"
    try:
        return _dt.datetime.fromtimestamp(
            float(value), _dt.timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value)


def _handle_report(args) -> None:
    after = telemetry.get_scan(args.after_scan_id)
    if after is None:
        print(f"Error: scan {args.after_scan_id} not found.", file=sys.stderr)
        sys.exit(1)

    # Guard against missing repo_path
    repo = after.get("repo_path")
    if not repo:
        print(f"Error: scan {args.after_scan_id} has no repo_path.", file=sys.stderr)
        sys.exit(1)

    # Issue 3: Check that both scans are of the same repository
    if args.before_scan_id:
        before = telemetry.get_scan(args.before_scan_id)
        if before is not None and before.get("repo_path") != repo:
            print(f"Error: before and after scans must belong to the same repository.", file=sys.stderr)
            sys.exit(1)

    # Issue 4: Use end_time from scan row for date, 'commit not recorded' if not provided
    after_commit = args.commit
    if after_commit:
        after_commit = after_commit[:12]  # trim to 12 chars
    else:
        after_commit = "commit not recorded"

    # The date comes from the scan row, never from today's clock.
    after_date = args.date if args.date else _format_scan_time(after.get("end_time"))

    # Check that the after scan is COMPLETED
    after_status = after.get("status", "")
    if after_status != "COMPLETED":
        print(f"Error: cannot generate report for scan with status '{after_status}'; only COMPLETED scans are supported.", file=sys.stderr)
        sys.exit(1)

    before_findings = []
    if args.before_scan_id:
        before_findings = telemetry.get_findings_by_scan_id(args.before_scan_id)
    after_findings = telemetry.get_findings_by_scan_id(args.after_scan_id)

    scanners_ran = telemetry.get_scanners_for_scan(args.after_scan_id)
    not_checked = args.not_checked

    path = write_report(
        before_findings,
        after_findings,
        repo_path=repo,
        after_scan_id=args.after_scan_id,
        after_commit=after_commit,
        after_date=after_date,
        scanners_ran=scanners_ran,
        out_path=args.out,
        not_checked=not_checked,
        after_scan_status=after_status,
    )
    print(f"Report written to {path}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="vuln-hunter")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Full scan: semgrep + gitleaks + pip-audit + trivy")
    scan.add_argument("repo_path")
    scan.add_argument("--json", action="store_true")

    diff = sub.add_parser("diff", help="Scan only files changed vs. base_ref")
    diff.add_argument("repo_path")
    diff.add_argument("--base-ref", default="HEAD")
    diff.add_argument("--deep-review", action="store_true")
    diff.add_argument("--json", action="store_true")

    ign = sub.add_parser("ignore", help="Mark a finding (by fingerprint) safe so it stops resurfacing")
    ign.add_argument("repo_path")
    ign.add_argument("fingerprint")
    ign.add_argument("--rule-id", default="")
    ign.add_argument("--path", default="")
    ign.add_argument("--reason", default="")

    unign = sub.add_parser("unignore", help="Remove a fingerprint from the ignore list")
    unign.add_argument("repo_path")
    unign.add_argument("fingerprint")

    lsign = sub.add_parser("list-ignored", help="Show findings currently marked safe for this repo")
    lsign.add_argument("repo_path")
    lsign.add_argument("--json", action="store_true")

    scr = sub.add_parser("score", help="Score findings against a CSV of expected tests")
    scr.add_argument("--csv", required=True, help="CSV text in OWASP Benchmark format")
    scr.add_argument("--findings", required=True, help="JSON array of findings with 'path' and 'cwe'")

    rep = sub.add_parser("report", help="Write a self-contained HTML customer report for a saved scan")
    rep.add_argument("after_scan_id", help="The finished/second scan (from telemetry)")
    rep.add_argument("--before", default="", dest="before_scan_id",
                     help="Earlier scan; findings it had that this scan no longer has are shown as fixed")
    rep.add_argument("--commit", default="", help="Commit the second scan ran at (default: commit not recorded)")
    rep.add_argument("--date", default="", help="Date shown in the report (default: the scan row's end_time)")
    rep.add_argument("--out", required=True, help="Where to write the .html report")
    rep.add_argument("--not-checked", action="append", default=None,
                     help="What was NOT checked (repeatable); default: scanners that did not run")

    args = parser.parse_args()

    # Every subcommand except report and score has repo_path as a positional argument.
    if args.command not in ("report", "score"):
        repo_path = str(Path(args.repo_path).resolve())

    try:
        if args.command == "scan":
            findings = run_full_scan(repo_path)
            _print_findings(findings, args.json)
        elif args.command == "diff":
            changed_files = get_changed_files(repo_path, args.base_ref)
            findings = run_diff_scan(repo_path, changed_files, deep_review=args.deep_review, base_ref=args.base_ref)
            _print_findings(findings, args.json)
        elif args.command == "ignore":
            ignore_store.add_ignore(repo_path, args.fingerprint, args.rule_id, args.path, args.reason)
            print(f"Ignored {args.fingerprint}.")
        elif args.command == "unignore":
            if ignore_store.remove_ignore(repo_path, args.fingerprint):
                print(f"Removed {args.fingerprint}.")
            else:
                print(f"{args.fingerprint} was not in the ignore list.", file=sys.stderr)
                sys.exit(1)
        elif args.command == "list-ignored":
            ignored = ignore_store.load_ignored(repo_path)
            if args.json:
                print(json.dumps(ignored, indent=2))
            elif not ignored:
                print("No ignored findings for this repo.")
            else:
                for fp, info in ignored.items():
                    print(f"{fp}: {info['rule_id']} @ {info['path']} -- {info.get('reason') or '(no reason given)'}")
        elif args.command == "score":
            from backend.benchmark_score import score
            csv_text = args.csv
            findings = json.loads(args.findings)
            result = score(csv_text, findings)
            print(f"tp={result['tp']} fp={result['fp']} fn={result['fn']} tn={result['tn']}")
            print(f"tpr={result['tpr']:.3f} fpr={result['fpr']:.3f} score={result['score']:.3f}")
            print(f"by_category: {json.dumps(result['by_category'], indent=2)}")
        elif args.command == "report":
            _handle_report(args)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
