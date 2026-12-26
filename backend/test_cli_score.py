"""Test for cli.py score subcommand integration.

Verifies that the `vuln-hunter` program has the `score` subcommand
wired in via the benchmark_score module.
"""
import json
import os
import subprocess
import sys
from pathlib import Path


def _run_cli_score(csv_text: str, findings: list) -> subprocess.CompletedProcess:
    """Run the cli score subcommand and return the result."""
    findings_json = json.dumps(findings)
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep + str(Path('backend').resolve())
    result = subprocess.run(
        [sys.executable, '-m', 'cli', 'score',
         '--csv', csv_text,
         '--findings', findings_json],
        cwd=str(Path('.').resolve()),
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    return result


def test_basic_score():
    """Test with 6 test cases in 2 categories and 5 findings (one double, one wrong CWE)."""
    csv_text = """# test_name,category,real vulnerability,cwe
T1,CatA,True,CWE-101
T2,CatA,True,CWE-102
T3,CatA,False,CWE-103
T4,CatB,True,CWE-201
T5,CatB,False,CWE-202
T6,CatB,False,CWE-203"""

    findings = [
        {"path": "T1.py", "cwe": "CWE-101"},   # hits T1
        {"path": "T1.py", "cwe": "CWE-101"},   # double of F1
        {"path": "T3.py", "cwe": "CWE-104"},   # wrong CWE, no hit
        {"path": "T4.py", "cwe": "CWE-201"},   # hits T4
        {"path": "T5.py", "cwe": "CWE-202"},   # hits T5 (FP: real vuln=False)
    ]

    result = _run_cli_score(csv_text, findings)
    assert result.returncode == 0, f" CLI failed: {result.stderr}"

    output = result.stdout.strip()
    assert "tp=2" in output, f"Expected tp=2 in output, got: {output}"
    assert "fp=1" in output, f"Expected fp=1 in output, got: {output}"
    assert "fn=1" in output, f"Expected fn=1 in output, got: {output}"
    assert "tn=2" in output, f"Expected tn=2 in output, got: {output}"
    assert "tpr=0.667" in output, f"Expected tpr=0.667 in output, got: {output}"
    assert "fpr=0.333" in output, f"Expected fpr=0.333 in output, got: {output}"
    assert "score=0.333" in output, f"Expected score=0.333 in output, got: {output}"

    # by_category checks
    assert "CatA" in result.stdout, "Expected CatA in output"
    assert "CatB" in result.stdout, "Expected CatB in output"


def test_empty_findings():
    """Empty findings list should give zeros."""
    csv_text = """# test_name,category,real vulnerability,cwe
T1,CatA,True,CWE-101
T2,CatA,False,CWE-102"""

    findings = []

    result = _run_cli_score(csv_text, findings)
    assert result.returncode == 0, f" CLI failed: {result.stderr}"
    output = result.stdout.strip()
    assert "tp=0" in output, f"Expected tp=0 in output, got: {output}"
    assert "fp=0" in output, f"Expected fp=0 in output, got: {output}"
    assert "fn=1" in output, f"Expected fn=1 in output, got: {output}"
    assert "tn=1" in output, f"Expected tn=1 in output, got: {output}"
    assert "tpr=0.0" in output, f"Expected tpr=0.0 in output, got: {output}"
    assert "fpr=0.0" in output, f"Expected fpr=0.0 in output, got: {output}"
    assert "score=0.0" in output, f"Expected score=0.0 in output, got: {output}"


def test_no_header():
    """CSV without # header line should still work."""
    csv_text = """T1,CatA,True,CWE-101
T2,CatA,False,CWE-102"""

    findings = [{"path": "T1.py", "cwe": "CWE-101"}]

    result = _run_cli_score(csv_text, findings)
    assert result.returncode == 0, f" CLI failed: {result.stderr}"
    output = result.stdout.strip()
    assert "tp=1" in output, f"Expected tp=1 in output, got: {output}"
    assert "fp=0" in output, f"Expected fp=0 in output, got: {output}"
    assert "fn=0" in output, f"Expected fn=0 in output, got: {output}"
    assert "tn=1" in output, f"Expected tn=1 in output, got: {output}"
