"""Behavioral proof for the custom Node.js Semgrep rules.

Run from the repository root with:
    python3 -m pytest backend/test_js_rules_test.py
"""

import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from backend.scanner import DEFAULT_CONFIGS

RULES = HERE / "rules" / "custom-nodejs-security.yml"
FIXTURES = HERE / "test_js_rules"

EXPECTED_BAD = {
    "eval-bad.js": "eval-of-request-data",
    "childprocess-bad.js": "child-process-with-request-data",
    "sql-bad.js": "sql-injection-concat",
    "innerhtml-bad.js": "innerHTML-with-request-data",
    "path-bad.js": "path-from-request",
    "jwt-bad.js": "jwt-verify-off",
    "cors-bad.js": "cors-star-with-credentials",
    "secrets-bad.js": "secrets-in-client-code",
}


def test_nodejs_rules_are_registered_and_match_only_bad_fixtures():
    assert str(RULES) in DEFAULT_CONFIGS

    semgrep = shutil.which("semgrep")
    assert semgrep, "semgrep must be installed to run this test"

    proc = subprocess.run(
        [
            semgrep,
            "scan",
            "--config",
            str(RULES),
            str(FIXTURES),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in (0, 1), proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["errors"] == []

    counts = Counter(
        (Path(result["path"]).name, result["check_id"].split(".")[-1])
        for result in payload["results"]
    )

    for name, rule_id in EXPECTED_BAD.items():
        assert counts[(name, rule_id)] == 1, (name, rule_id, counts)
        total_for_bad_file = sum(
            count for (fixture_name, _), count in counts.items() if fixture_name == name
        )
        assert total_for_bad_file == 1, (name, counts)

    bad_names = set(EXPECTED_BAD)
    for fixture in FIXTURES.glob("*.js"):
        if fixture.name not in bad_names:
            findings = sum(count for (name, _), count in counts.items() if name == fixture.name)
            assert findings == 0, (fixture.name, findings)
