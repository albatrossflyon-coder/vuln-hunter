"""One command for a customer checkup.

``python checkup.py PROJECT_FOLDER --out CUSTOMER_FOLDER`` runs the full
local scan, writes the customer report and a masked findings file under a
dated folder, and compares that run with the newest earlier saved run.
Nothing is cloned and nothing is written inside the project folder.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

import all_scanners
from compare_reports import compare_findings, write_compare_report
from report import mask_secrets, write_report

_DATE_DIR_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:-(\d+))?$")


def _mask_value(value: Any) -> Any:
    """Mask every text in a saved value, keeping the JSON shape."""
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, dict):
        masked: dict[str, Any] = {}
        for key, item in value.items():
            masked_key = mask_secrets(str(key))
            unique_key = masked_key
            suffix = 2
            while unique_key in masked:
                unique_key = f"{masked_key}#{suffix}"
                suffix += 1
            masked[unique_key] = _mask_value(item)
        return masked
    if isinstance(value, (list, tuple)):
        return [_mask_value(item) for item in value]
    return value


def mask_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the findings with mask_secrets applied to every text in them."""
    return [_mask_value(finding) for finding in findings]


def run_full_scan(project_folder: str) -> list[dict[str, Any]]:
    """Run the configured scanners, kept as a small seam for tests."""
    return all_scanners.run_full_scan(project_folder)


def scanners_that_ran(findings: Iterable[dict[str, Any]]) -> list[str]:
    """The configured scanners minus any that reported a scanner-failed or
    scanner-incomplete finding.

    all_scanners.run_full_scan turns a scanner exception into a finding whose
    rule_id starts with ``scanner-failed.``. That scanner did not finish, so it
    must not be passed to the comparison as if it had checked the project.
    scanner-incomplete findings also indicate a scanner that did not finish.
    """
    failed: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule_id = str(finding.get("rule_id", "") or "")
        if rule_id.lower().startswith("scanner-failed.") or rule_id.lower().startswith("scanner-incomplete."):
            name = rule_id.split(".", 1)[1].strip().lower()
            if name:
                failed.add(name)
    return [
        name for name in all_scanners.FULL_SCAN_SCANNERS
        if name.strip().lower() not in failed
    ]


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _resolve_folders(project_folder: str, out_folder: str) -> tuple[Path, Path]:
    if not project_folder:
        raise ValueError("project folder is required")
    if not out_folder:
        raise ValueError("output folder is required")
    project = Path(str(project_folder)).expanduser().resolve()
    if not project.is_dir():
        raise ValueError(f"project folder not found or not a folder: {project}")

    customer = Path(str(out_folder)).expanduser().resolve()
    if customer == project or customer.is_relative_to(project):
        raise ValueError(
            f"output folder {customer} is inside the project folder {project}; "
            "choose a folder outside the project"
        )
    if customer.exists() and not customer.is_dir():
        raise ValueError(f"output path is not a folder: {customer}")
    return project, customer


def _run_dir_key(path: Path) -> tuple[str, int, str]:
    match = _DATE_DIR_RE.fullmatch(path.name)
    if not match:
        return ("", 0, path.name)
    return (match.group(1), int(match.group(2) or "1"), path.name)


def _latest_previous(customer: Path) -> Optional[Path]:
    if not customer.is_dir():
        return None
    candidates = [
        child for child in customer.iterdir()
        if child.is_dir() and (child / "findings.json").is_file()
    ]
    if not candidates:
        return None
    return max(candidates, key=_run_dir_key)


def _make_run_dir(customer: Path, day: str) -> Path:
    if not isinstance(day, str) or not day:
        raise ValueError(f"day must be a folder name, got {day!r}")
    if day in {".", ".."} or Path(day).name != day:
        raise ValueError(f"day must be one folder name, not a path: {day!r}")
    customer.mkdir(parents=True, exist_ok=True)
    number = 1
    while True:
        name = day if number == 1 else f"{day}-{number}"
        run_dir = customer / name
        try:
            run_dir.mkdir()
        except FileExistsError:
            number += 1
            continue
        return run_dir


def _load_saved(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{path} is not valid JSON: line {exc.lineno}, column {exc.colno}: "
            f"{exc.msg}"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must hold a saved checkup object")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError(f"{path} does not hold a findings list")
    if not all(isinstance(finding, dict) for finding in findings):
        raise ValueError(f"{path} does not hold a findings list of objects")
    return data




def _find_previous_complete_run(customer: Path, all_scanners_names: list[str]) -> Optional[Path]:
    """Find the newest run directory where all scanners finished.

    Looks back from the latest run, skipping any runs where scanners did not finish.
    Returns None if no complete run is found.
    """
    if not customer.is_dir():
        return None

    # Get all run directories with saved findings, sorted by date (newest first)
    candidates = []
    for child in customer.iterdir():
        if child.is_dir() and (child / "findings.json").is_file():
            match = _DATE_DIR_RE.fullmatch(child.name)
            if not match:
                continue
            # Read the scanners_ran from this run
            try:
                data = _load_saved(child / "findings.json")
                scanners_ran = data.get("scanners_ran", [])
                if not isinstance(scanners_ran, list):
                    continue
                run_scanners = {s.strip().lower() for s in scanners_ran if isinstance(s, str) and s.strip()}
                if all(s.strip().lower() in run_scanners for s in all_scanners_names):
                    candidates.append(child)
            except Exception:
                continue

    if not candidates:
        return None

    # Sort by date (newest first) and return the first complete run
    return max(candidates, key=_run_dir_key)


def run_checkup(
    project_folder: str,
    out_folder: str,
    today: Optional[str] = None,
) -> dict[str, Any]:
    """Run one complete checkup and return what was written.

    The scan sees the project folder only. Every finding is masked before it
    is saved, and both sides of the comparison are masked lists, so a secret
    cannot change a finding's identity between runs.
    """
    project, customer = _resolve_folders(project_folder, out_folder)
    day = today or _today()

    findings = list(run_full_scan(str(project)) or [])
    ran = scanners_that_ran(findings)
    masked = mask_findings(findings)

    previous = _find_previous_complete_run(customer, all_scanners.FULL_SCAN_SCANNERS)
    previous_findings: list[dict[str, Any]] = []
    if previous is not None:
        previous_findings = _load_saved(previous / "findings.json")["findings"]

    comparison = None
    if previous is not None:
        comparison = compare_findings(previous_findings, masked, ran)

    run_dir = _make_run_dir(customer, day)
    findings_path = run_dir / "findings.json"
    findings_path.write_text(
        json.dumps(
            {"date": day, "scanners_ran": ran, "findings": masked},
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )

    report_path = write_report(
        previous_findings,
        masked,
        str(project),
        run_dir.name,
        "",
        day,
        ran,
        str(run_dir / "report.html"),
    )

    changes_path = None
    counts = None
    if previous is not None and comparison is not None:
        changes_path = write_compare_report(
            previous_findings,
            masked,
            str(run_dir / "changes.html"),
            scanners_ran=ran,
            repo_path=str(project),
            before_label=previous.name,
            after_label=run_dir.name,
        )
        counts = comparison["counts"]

    return {
        "run_dir": run_dir,
        "report_path": report_path,
        "findings_path": str(findings_path.resolve()),
        "changes_path": changes_path,
        "previous_dir": previous,
        "finding_count": len(masked),
        "scanners_ran": ran,
        "counts": counts,
    }


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="checkup.py",
        description="Run a full local scan and write a customer checkup folder.",
    )
    parser.add_argument("project_folder", help="local project folder to scan")
    parser.add_argument("--out", required=True, dest="out_folder", help="customer folder for the checkup output")
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        summary = run_checkup(args.project_folder, args.out_folder)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"checkup: {exc}", file=sys.stderr)
        return 2

    print(f"Findings: {summary['finding_count']}")
    missing = [name for name in all_scanners.FULL_SCAN_SCANNERS if name not in summary["scanners_ran"]]
    if missing:
        print(f"NOT COMPLETE, did not finish: {', '.join(missing)}. Fix that and run again before you send it.")
    print(f"Report: {summary['report_path']}")
    if summary["counts"] is not None:
        counts = summary["counts"]
        print(
            f"Changes: {counts['fixed']} fixed, "
            f"{counts['still_open']} still open, {counts['new']} new"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
