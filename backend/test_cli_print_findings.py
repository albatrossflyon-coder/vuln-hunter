"""Focused tests for backend.cli._print_findings (card 2492)."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from cli import _print_findings


NORMAL_FINDINGS = [
    {
        "rule_id": "semgrep.python.lang.security.audit.eval",
        "path": "backend/app.py",
        "start_line": 42,
        "message": "Avoid eval on untrusted input.",
        "severity": "HIGH",
    },
    {
        "rule_id": "gitleaks.aws-access-token",
        "path": "config/settings.py",
        "start_line": 7,
        "message": "AWS access token committed.",
        "severity": "ERROR",
    },
]


def test_json_output_is_complete_and_indented(capsys):
    _print_findings(NORMAL_FINDINGS, True)

    assert capsys.readouterr().out == json.dumps(NORMAL_FINDINGS, indent=2) + "\n"


def test_json_output_wins_over_the_empty_text_branch(capsys):
    _print_findings([], True)

    assert capsys.readouterr().out == "[]\n"


def test_empty_and_missing_input_print_no_findings(capsys):
    _print_findings([], False)
    assert capsys.readouterr().out == "No findings.\n"

    _print_findings(None, False)
    assert capsys.readouterr().out == "No findings.\n"


def test_normal_findings_print_count_and_each_field(capsys):
    _print_findings(NORMAL_FINDINGS, False)

    assert capsys.readouterr().out == (
        "2 finding(s):\n"
        "\n"
        "[HIGH] semgrep.python.lang.security.audit.eval -- backend/app.py:42\n"
        "  Avoid eval on untrusted input.\n"
        "\n"
        "[ERROR] gitleaks.aws-access-token -- config/settings.py:7\n"
        "  AWS access token committed.\n"
        "\n"
    )


def test_missing_severity_prints_question_mark(capsys):
    _print_findings(
        [{"rule_id": "semgrep.rule", "path": "app.py", "start_line": 3, "message": "m"}],
        False,
    )

    assert capsys.readouterr().out == (
        "1 finding(s):\n"
        "\n"
        "[?] semgrep.rule -- app.py:3\n"
        "  m\n"
        "\n"
    )


def test_broken_finding_does_not_hide_later_findings(capsys):
    broken = {"severity": "HIGH", "message": "scanner did not finish"}
    valid = {
        "rule_id": "semgrep.valid",
        "path": "good.py",
        "start_line": 3,
        "message": "valid finding",
        "severity": "MEDIUM",
    }

    _print_findings([broken, valid], False)

    assert capsys.readouterr().out == (
        "2 finding(s):\n"
        "\n"
        "[HIGH] ? -- ?:?\n"
        "  scanner did not finish\n"
        "\n"
        "[MEDIUM] semgrep.valid -- good.py:3\n"
        "  valid finding\n"
        "\n"
    )
