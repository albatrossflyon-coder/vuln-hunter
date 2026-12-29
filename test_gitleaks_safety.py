"""Safety tests for backend.gitleaks - tests that crash on invalid input."""

import sys
from pathlib import Path

# Dynamically find the repo path - don't hardcode the work folder name
REPO_PATH = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_PATH))

from backend.gitleaks import _to_finding


def test_to_finding_handles_missing_commit():
    """Test that _to_finding doesn't crash when Commit is None."""
    # This should not crash - it should handle None commit gracefully
    finding = _to_finding(
        {
            "RuleID": "test/rule",
            "File": "test.py",
            "StartLine": 1,
            "EndLine": 1,
            "Description": "test secret",
            "Secret": "abc123",
            "Match": "abc123",
            "Commit": None,  # gitleaks might return None for Commit in some cases
        },
        "/tmp"
    )
    # Verify the finding was created successfully
    assert finding is not None
    assert finding["rule_id"] == "gitleaks.test/rule"


def test_to_finding_handles_missing_file():
    """Test that _to_finding doesn't crash when File key is missing."""
    # This should not crash - it should handle missing File gracefully
    finding = _to_finding(
        {
            "RuleID": "test/rule",
            "StartLine": 1,
            "EndLine": 1,
            "Description": "test secret",
            "Secret": "abc123",
            "Match": "abc123",
            # "File" key is intentionally missing
        },
        "/tmp"
    )
    # Verify the finding was created successfully
    assert finding is not None
    assert finding["rule_id"] == "gitleaks.test/rule"
