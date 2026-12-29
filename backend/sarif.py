"""Convert triaged findings to SARIF 2.1.0 — the industry-standard static
analysis result format consumed by GitHub Security tab, most CI tooling,
and other scanners. https://sarifweb.azurewebsites.net/
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

# Claude's contextual exploitability rating is the more meaningful signal we
# have (vs. the scanner's generic ERROR/WARNING), so that's what drives level.
EXPLOITABILITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "unknown": "note",
}


def to_sarif(
    findings: List[Dict[str, Any]],
    tool_name: str = "vuln-hunter",
    repo_root: Optional[str] = None,
) -> Dict[str, Any]:
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in findings:
        rule_id = finding["rule_id"]
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding["message"][:200]},
                "fullDescription": {"text": finding["message"]},
                "properties": {
                    k: v for k, v in {"cwe": finding.get("cwe"), "owasp": finding.get("owasp")}.items()
                    if v
                },
            }

        # Normalize path: if repo_root given, make path relative with forward slashes;
        # otherwise keep byte-for-byte unchanged.
        try:
            p = str(finding["path"]).replace("\\", "/")
            if repo_root is not None:
                root = str(repo_root).replace("\\", "/").rstrip("/")
                if p.startswith(root + "/"):
                    uri = p[len(root) + 1 :]
                else:
                    uri = p
            else:
                uri = p
        except (TypeError, ValueError):
            uri = finding["path"]

        start = int(finding.get("start_line") or 1)
        end = int(finding.get("end_line") or start)

        exploitability = finding.get("exploitability")
        level = EXPLOITABILITY_TO_LEVEL.get(exploitability, "note") if isinstance(exploitability, str) else "note"

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": finding.get("explanation") or finding["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": max(start, 1),
                        "endLine": max(end, start, 1),
                    },
                }
            }],
            "properties": {
                "exploitability": finding.get("exploitability"),
                "scanner_severity": finding.get("severity"),
                "suggested_fix": finding.get("suggested_fix"),
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "informationUri": "https://github.com/albatrossflyon-coder/vuln-hunter",
                    "version": "0.1.0",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }
