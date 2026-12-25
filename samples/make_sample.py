#!/usr/bin/env python3
"""Scan the made up shop before and after half its mistakes are fixed, and write
samples/sample-report.html with the same report program a customer gets (card 1604).

Real scans only: the code scanner and the leaked key scanner. No model call,
and the report itself names what was not checked.
"""
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))

from gitleaks import run_gitleaks_scan  # noqa: E402
from report import write_report  # noqa: E402
from scanner import run_scan  # noqa: E402

SHOP = HERE / "demo-shop"
OUT = HERE / "sample-report.html"
BANNER = (
    '<p style="margin:0;padding:12px 16px;background:#7a4b00;color:#fff;font-weight:700;text-align:center">'
    "SAMPLE, made up shop. The mistakes in it were planted on purpose.</p>"
)


def scan(copy: str) -> list:
    folder = SHOP / copy
    found = run_scan(str(folder)) + run_gitleaks_scan(str(folder))
    # Both copies must look like one project, or nothing would ever match as fixed.
    for finding in found:
        finding["path"] = Path(str(finding.get("path", ""))).name
    return found


def main() -> int:
    before, after = scan("before"), scan("after")
    write_report(
        before, after, "made-up-shop", "sample", "fixed-copy", date.today().isoformat(),
        ["semgrep", "gitleaks"], str(OUT),
        not_checked=["outside packages with known holes", "how the shop's own rules work, such as prices and logins", "the server and hosting"],
    )
    page = OUT.read_text(encoding="utf-8")
    cut = page.index("<body")
    cut = page.index(">", cut) + 1
    OUT.write_text(page[:cut] + "\n" + BANNER + page[cut:], encoding="utf-8")
    print(f"{len(before)} found before, {len(after)} after: {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
