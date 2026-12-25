"""Compare two saved finding lists and write one customer page.

The two inputs are JSON lists in the shape run_full_scan saves. This module
runs no scanner and sends nothing anywhere: it reads the two files, matches
the findings, and writes one HTML page in the same plain-word style as
report.py.

Matching reuses report.finding_key. That key is rule id + file + normalised
code, so it does not contain the line number: a finding that only moved to
another line still matches and stays "Still open". Two equal findings in one
file are matched one for one and counted as two, never collapsed into one.

Column names understood in a finding: rule_id, file or path, line or
start_line, severity, message, matched_code or snippet, suggested_fix or
explanation or ai_reasoning, and scanner.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Iterable, Optional

from report import (
    _escape,
    _finding_scanner,
    _fix,
    _is_gitleaks,
    _plain_title,
    _severity,
    _short_path,
    _sort_key,
    finding_key,
    mask_secrets,
)

_KNOWN_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _safe(value: Any) -> str:
    """Mask any secret, then escape HTML. Everything from an input file goes
    through here before it reaches the page."""
    return _escape(mask_secrets(str(value or "")))


def _badge_class(severity: str) -> str:
    name = str(severity or "").strip().lower()
    return name if name in _KNOWN_SEVERITIES else "info"


def compare_findings(
    before: Iterable[dict[str, Any]],
    after: Iterable[dict[str, Any]],
    scanners_ran: Optional[Iterable[str]] = None,
) -> dict[str, Any]:
    """Match two finding lists and split the result into three buckets.

    Matching is one for one, so duplicates are preserved. A before finding
    that has no after match is only called Fixed when we know its scanner ran
    the second time; otherwise it is put in the not-checked bucket. When
    scanners_ran is None we do not know which scanners ran, so nothing that
    disappeared is called fixed.
    """
    before_list = list(before or [])
    after_list = list(after or [])

    after_left = Counter(finding_key(f) for f in after_list)
    after_by_key: dict[str, deque] = defaultdict(deque)
    for f in after_list:
        after_by_key[finding_key(f)].append(f)

    still_open: list[dict[str, Any]] = []
    gone: list[dict[str, Any]] = []
    for f in before_list:
        key = finding_key(f)
        if after_left.get(key, 0):
            after_left[key] -= 1
            still_open.append(after_by_key[key].popleft())
        else:
            gone.append(f)

    new: list[dict[str, Any]] = []
    for f in after_list:
        key = finding_key(f)
        if after_left.get(key, 0):
            after_left[key] -= 1
            new.append(f)

    ran = None if scanners_ran is None else {
        str(name).strip().lower() for name in scanners_ran if str(name).strip()
    }
    fixed: list[dict[str, Any]] = []
    not_checked: list[dict[str, Any]] = []
    for f in gone:
        if ran is not None and _finding_scanner(f) in ran:
            fixed.append(f)
        else:
            not_checked.append(f)

    not_checked_by_scanner = Counter(_finding_scanner(f) for f in not_checked)
    return {
        "fixed": sorted(fixed, key=_sort_key),
        "still_open": sorted(still_open, key=_sort_key),
        "new": sorted(new, key=_sort_key),
        "not_checked": sorted(not_checked, key=_sort_key),
        "not_checked_by_scanner": dict(sorted(not_checked_by_scanner.items())),
        "ran_known": ran is not None,
        "counts": {
            "fixed": len(fixed),
            "still_open": len(still_open),
            "new": len(new),
        },
    }


def _finding_block(f: dict[str, Any], repo_path: str) -> str:
    severity = _severity(f)
    title = _safe(_plain_title(f.get("rule_id")))
    message = _safe(f.get("message", ""))
    fix = _safe(_fix(f))
    path = _safe(_short_path(f.get("file") or f.get("path"), repo_path))
    line = f.get("line")
    if line in (None, ""):
        line = f.get("start_line")
    loc = f"{path}:{_safe(line)}" if line not in (None, "") else path
    if _is_gitleaks(f):
        snippet = ""
    else:
        snippet = _safe(f.get("snippet") or f.get("matched_code") or "")

    parts = [
        f'<h3>{title} <span class="badge b-{_badge_class(severity)}">'
        f"{_escape(severity)}</span></h3>"
    ]
    if message:
        parts.append(f"<p><b>What is wrong:</b> {message}</p>")
    parts.append(f'<p><b>Where:</b> <span class="loc">{loc}</span></p>')
    if fix:
        parts.append(f"<p><b>The fix:</b> {fix}</p>")
    if snippet:
        parts.append(f"<pre>{snippet}</pre>")
    parts.append(
        f'<p class="rule">Rule for your developer: '
        f'{_safe(f.get("rule_id", "unknown-rule"))}</p>'
    )
    return "\n".join(parts)


def _section(title: str, findings: list[dict[str, Any]], repo_path: str) -> str:
    parts = [f"<h2>{title}</h2>"]
    if not findings:
        parts.append("<p>None.</p>")
    else:
        parts.extend(_finding_block(f, repo_path) for f in findings)
    return "\n".join(parts)


def generate_compare_html(
    before: Iterable[dict[str, Any]],
    after: Iterable[dict[str, Any]],
    scanners_ran: Optional[Iterable[str]] = None,
    repo_path: str = "",
    before_label: str = "before",
    after_label: str = "after",
) -> str:
    """Return the whole self-contained comparison page as a string."""
    result = compare_findings(before, after, scanners_ran)
    counts = result["counts"]

    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>What changed since your last checkup</title>")
    parts.append(
        "<style>"
        "body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;"
        "margin:24px;color:#111;max-width:960px;}"
        "h1{font-size:22px;margin:0 0 4px;}h2{font-size:17px;margin:24px 0 8px;}"
        "h3{font-size:15px;margin:20px 0 4px;}"
        ".meta{color:#555;font-size:13px;margin-bottom:16px;}"
        "table{border-collapse:collapse;width:100%;margin:8px 0;}"
        "th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:13px;}"
        "th{background:#f4f4f4;}"
        ".summary td{font-size:20px;font-weight:700;text-align:center;}"
        ".badge{display:inline-block;padding:1px 7px;border-radius:9px;"
        "font-size:11px;color:#fff;font-weight:600;}"
        ".b-critical{background:#b00020;}.b-high{background:#d97706;}"
        ".b-medium{background:#c79100;}.b-low{background:#15803d;}"
        ".b-info{background:#64748b;}"
        ".fixed{color:#166534;}.open{color:#b45309;}.new{color:#1d4ed8;}"
        ".not-checked{color:#b45309;font-weight:600;}"
        "pre{background:#f4f4f4;padding:8px;border-radius:6px;font-size:12px;"
        "overflow:auto;white-space:pre-wrap;word-wrap:break-word;}"
        ".loc{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#333;}"
        ".rule{color:#666;font-size:12px;border-bottom:1px solid #e5e5e5;"
        "padding-bottom:14px;}"
        "</style></head><body>"
    )

    parts.append("<h1>What changed since your last checkup</h1>")
    parts.append(
        f'<div class="meta">A second look at two saved finding lists: '
        f"{_safe(before_label)} and {_safe(after_label)}.</div>"
    )

    parts.append("<h2>Summary</h2>")
    parts.append("<table class=\"summary\"><tr><th>Fixed</th><th>Still open</th><th>New</th></tr>")
    parts.append(
        f'<tr><td class="fixed">{counts["fixed"]}</td>'
        f'<td class="open">{counts["still_open"]}</td>'
        f'<td class="new">{counts["new"]}</td></tr></table>'
    )

    for scanner, number in result["not_checked_by_scanner"].items():
        word = "finding" if number == 1 else "findings"
        parts.append(
            f'<p class="not-checked">not checked again: {_safe(scanner)} '
            f"({number} {word})</p>"
        )
    if result["not_checked"] and not result["ran_known"]:
        parts.append(
            '<p class="not-checked">No list of scanners that ran the second time '
            "was given, so nothing that disappeared from the second list is "
            "called fixed.</p>"
        )

    parts.append(_section("Fixed", result["fixed"], repo_path))
    parts.append(_section("Still open", result["still_open"], repo_path))
    parts.append(_section("New", result["new"], repo_path))
    if result["not_checked"]:
        parts.append(_section("Not checked again", result["not_checked"], repo_path))

    parts.append("</body></html>")
    return "\n".join(parts)


def write_compare_report(
    before: Iterable[dict[str, Any]],
    after: Iterable[dict[str, Any]],
    out_path: str,
    scanners_ran: Optional[Iterable[str]] = None,
    repo_path: str = "",
    before_label: str = "before",
    after_label: str = "after",
) -> str:
    """Render the comparison to out_path (creating parent dirs) and return the
    absolute path written."""
    text = generate_compare_html(
        before,
        after,
        scanners_ran=scanners_ran,
        repo_path=repo_path,
        before_label=before_label,
        after_label=after_label,
    )
    path = Path(str(out_path)).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path.resolve())


def load_findings(path: str) -> list[dict[str, Any]]:
    """Read one saved finding list, stopping with a clear message on a broken
    file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{path} is not valid JSON: line {exc.lineno}, column {exc.colno}: "
            f"{exc.msg}"
        ) from exc
    if not isinstance(data, list):
        raise ValueError(
            f"{path} must hold a JSON list of findings, got {type(data).__name__}"
        )
    for number, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(
                f"{path} item {number} is not a finding object, "
                f"got {type(item).__name__}"
            )
    return data


def _split_ran(values: Optional[Iterable[str]]) -> Optional[list[str]]:
    if not values:
        return None
    names: list[str] = []
    for value in values:
        names.extend(
            part for part in str(value).replace(",", " ").split() if part
        )
    return names or None


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compare_reports.py",
        description="Compare two saved finding lists and write one HTML page.",
    )
    parser.add_argument("before", help="JSON finding list saved from the first scan")
    parser.add_argument("after", help="JSON finding list saved from the second scan")
    parser.add_argument("out", help="HTML page to write")
    parser.add_argument(
        "--ran",
        action="append",
        default=None,
        metavar="SCANNER",
        help=(
            "scanner name that ran the second time. Repeat it, or give one "
            "comma separated value. Without it nothing that disappeared is "
            "called fixed."
        ),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        before = load_findings(args.before)
        after = load_findings(args.after)
    except ValueError as exc:
        print(f"compare_reports: {exc}", file=sys.stderr)
        return 2

    try:
        written = write_compare_report(
            before,
            after,
            args.out,
            scanners_ran=_split_ran(args.ran),
            before_label=Path(args.before).name,
            after_label=Path(args.after).name,
        )
    except OSError as exc:
        print(f"compare_reports: cannot write {args.out}: {exc}", file=sys.stderr)
        return 2
    print(written)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
