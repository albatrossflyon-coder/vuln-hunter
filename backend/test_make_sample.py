"""Card 1604: the sample report comes from two real scans of the made up shop."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_sample_report_is_real_and_honest():
    run = subprocess.run([sys.executable, str(ROOT / "samples" / "make_sample.py")],
                         capture_output=True, text=True, timeout=110)
    assert run.returncode == 0, run.stderr[-800:]
    before, after = map(int, re.search(r"(\d+) found before, (\d+) after", run.stdout).groups())
    page = (ROOT / "samples" / "sample-report.html").read_text(encoding="utf-8")
    assert "SAMPLE, made up shop" in page
    assert "NOT-A-REAL-KEY" not in page
    still_open, fixed = map(int, re.search(r"<b>Total</b></td><td><b>(\d+)</b></td><td><b>(\d+)</b>", page).groups())
    assert before > after > 0
    assert (still_open, fixed) == (after, before - after)
    assert "Fixed, checked again on" in page and "Still open." in page
