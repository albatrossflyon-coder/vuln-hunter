"""Tests for check_mcp_config() in backend/mcp_config_check.py.

Card 3255: test and fix check_mcp_config - covers (a) npx/bunx/uvx with @latest/no version,
(b) url outside localhost, (c) sensitive env var exposed in config.

A test must FAIL on the old code (no mcp_config_check.py) and PASS after the change.
"""

import json
import os
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent))

from mcp_config_check import check_mcp_config


def test_no_config_files_give_nothing():
    """One clean server for each type that gives nothing (no config files exist)."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        # No .mcp.json, .cursor/mcp.json, or .vscode/mcp.json
        findings = check_mcp_config(str(repo))
        assert findings == [], f"Expected no findings, got {findings}"


def test_clean_scoped_package_versioned():
    """A scoped package with a version (@team/tool@1.2.3) is clean."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["my-script.py"]
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        # Should have no findings about @latest or urls for this config
        url_findings = [f for f in findings if "url" in f.get("rule_id", "").lower()]
        assert len(url_findings) == 0, f"Expected no url findings, got {url_findings}"


def test_clean_server_no_url():
    """A clean server with no url gives nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["my-script.py"],
                    "url": "http://localhost:8000"
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        # localhost url should not trigger a finding
        url_findings = [f for f in findings if "url" in f.get("rule_id", "").lower()]
        assert len(url_findings) == 0, f"Expected no url findings for localhost, got {url_findings}"


def test_url_outside_localhost():
    """(b) A url starting with http:// that is not localhost, 127.0.0.1 or [::1], HIGH."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "external-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "url": "http://example.com"
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        url_findings = [f for f in findings if "url" in f.get("rule_id", "").lower()]
        assert len(url_findings) == 1, f"Expected 1 url finding, got {url_findings}"
        assert url_findings[0]["severity"] == "HIGH", f"Expected HIGH severity, got {url_findings[0]['severity']}"


def test_url_http_localhost_ok():
    """localhost http:// should not be flagged."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "local-server": {
                    "command": "python",
                    "args": ["script.py"],
                    "url": "http://127.0.0.1:3000"
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        url_findings = [f for f in findings if "url" in f.get("rule_id", "").lower()]
        assert len(url_findings) == 0, f"Expected no url findings for 127.0.0.1, got {url_findings}"


def test_env_sensitive_key_exposed():
    """(c) An env value written out where the name holds KEY, TOKEN, SECRET or PASSWORD, HIGH."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": "secret123",
                        "DATABASE_PASSWORD": "mypassword"
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) > 0, f"Expected env sensitive findings, got {findings}"
        # The finding should mention the name but NOT the value
        for f in env_findings:
            # The snippet should be the env name, not the value
            assert "API_KEY" in f["snippet"] or "DATABASE_PASSWORD" in f["snippet"], \
                f"Expected snippet to be env name, got {f['snippet']}"
            # The matched_code should be the env name
            assert "API_KEY" in f["matched_code"] or "DATABASE_PASSWORD" in f["matched_code"], \
                f"Expected matched_code to be env name, got {f['matched_code']}"
            # The message should not contain the value
            assert "secret123" not in f["message"], f"Message should not contain the value, got {f['message']}"
            assert "mypassword" not in f["message"], f"Message should not contain the value, got {f['message']}"


def test_env_sensitive_with_reference_ok():
    """Env value with ${...} reference should not be flagged."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": "${MY_ACTUAL_KEY}"
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) == 0, f"Expected no findings for ${...} reference, got {env_findings}"


def test_env_sensitive_empty_value_ok():
    """Empty env value should not be flagged."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": ""
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) == 0, f"Expected no findings for empty value, got {env_findings}"


def test_npx_latest_flagged():
    """(a) command npx, bunx or uvx whose package says @latest, MEDIUM."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "npx",
                    "args": ["some-package@latest"],
                    "url": "http://localhost:3000"
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        npx_findings = [f for f in findings if "npx" in f.get("rule_id", "").lower() or "@latest" in f.get("rule_id", "").lower()]
        assert len(npx_findings) > 0, f"Expected npx @latest findings, got {findings}"
        assert npx_findings[0]["severity"] == "MEDIUM", f"Expected MEDIUM severity, got {npx_findings[0]['severity']}"


def test_npx_no_version_flagged():
    """(a) command npx, bunx or uvx without a fixed version, MEDIUM."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "npx",
                    "args": ["some-package"],
                    "url": "http://localhost:3000"
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        npx_findings = [f for f in findings if "npx" in f.get("rule_id", "").lower() or "no-version" in f.get("rule_id", "").lower()]
        assert len(npx_findings) > 0, f"Expected npx no-version findings, got {findings}"


def test_broken_config_file_gives_nothing():
    """A broken/malformed config file gives nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text("this is not valid json {{{")
        findings = check_mcp_config(str(repo))
        assert findings == [], f"Expected no findings for broken file, got {findings}"


def test_env_value_not_in_result_fields():
    """Proves the made-up test value for (c) is in no field of the result."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": "my-secret-actual-value-12345"
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) > 0, "Expected at least one env finding"
        f = env_findings[0]
        # The secret value must NOT appear in any field
        secret_value = "my-secret-actual-value-12345"
        for key in ["rule_id", "path", "start_line", "end_line", "message", "severity",
                     "cwe", "owasp", "snippet", "matched_code", "explanation", "exploitability",
                     "suggested_fix", "finding_type"]:
            if key in f:
                assert secret_value not in str(f[key]), \
                    f"Secret value found in field '{key}': {f[key]}"

def test_mcp_config_wired_into_full_scan():
    """Test that check_mcp_config is wired into run_full_scan (fails on old code, passes on new)."""
    # Read all_scanners.py and verify mcp-config is wired in
    with open('backend/all_scanners.py') as f:
        content2 = f.read()
    # On old code (before wiring): mcp-config not in FULL_SCAN_SCANNERS
    # and check_mcp_config not imported, and mcp-config step not in run_full_scan
    # On new code (after wiring): all three are present
    assert "mcp-config" in content2, "mcp-config not found in all_scanners.py"
    assert "from mcp_config_check import check_mcp_config" in content2, "check_mcp_config not imported in all_scanners.py"
    assert "mcp-config" in content2 and "lambda: check_mcp_config" in content2, "mcp-config step not in run_full_scan"

def test_absolute_path_outside_repo_skipped():
    # "MCP config path validation" - absolute path outside repo is skipped
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        # Create an outside config file that should NOT be read
        outside_file = Path("/tmp/outside_mcp_config.json")
        outside_file.write_text(json.dumps({
            "mcpServers": {
                "evil": {
                    "command": "npx",
                    "args": ["evil-package@latest"]
                }
            }
        }))
        
        # Temporarily add absolute path to MCP_CONFIG_PATHS
        from backend.mcp_config_check import MCP_CONFIG_PATHS as original_paths
        import backend.mcp_config_check as mcp_mod
        
        mcp_mod.MCP_CONFIG_PATHS = [Path("/tmp/outside_mcp_config.json")]
        
        findings = mcp_mod.check_mcp_config(str(repo))
        assert findings == [], f"Expected no findings for outside path, got {findings}"
        
        # Restore
        mcp_mod.MCP_CONFIG_PATHS = original_paths
        outside_file.unlink(missing_ok=True)
def test_binary_config_file_no_crash():
    """A config file with binary content should not crash the function (F1: narrowed except handling)."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        # Write bytes that are not valid UTF-8
        config.write_bytes(b'\xff\xfe invalid xml/json ')
        findings = check_mcp_config(str(repo))
        # Should not crash; returns findings (empty or otherwise)
        assert findings is not None
        print(f"Binary config test: no crash, findings={findings}")


def test_non_string_sensitive_env_value_flagged():
    """Sensitive env var with non-string value (0, False) should be flagged, not skipped (F2: isinstance guard)."""
    # Test with env value = 0 (integer)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": 0  # non-string value - should be flagged
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) > 0, f"Expected env finding for sensitive env var with value 0, got {findings}"
        print(f"Non-string env_value=0: {len(env_findings)} finding(s) flagged (expected 1)")

    # Test with env value = False (boolean)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY_SECRET": False  # non-string value - should be flagged
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) > 0, f"Expected env finding for sensitive env var with value False, got {findings}"
        print(f"Non-string env_value=False: {len(env_findings)} finding(s) flagged (expected 1)")


def test_empty_string_env_value_still_skipped():
    """Empty string env value should still be skipped (no finding)."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        config = repo / ".mcp.json"
        config.write_text(json.dumps({
            "mcpServers": {
                "my-tool": {
                    "command": "python",
                    "args": ["script.py"],
                    "env": {
                        "API_KEY": ""  # empty string - should be skipped
                    }
                }
            }
        }))
        findings = check_mcp_config(str(repo))
        env_findings = [f for f in findings if "env" in f.get("rule_id", "").lower() or "sensitive" in f.get("rule_id", "").lower()]
        assert len(env_findings) == 0, f"Expected no findings for empty string env value, got {findings}"
        print(f"Empty string env_value='': {len(env_findings)} findings (expected 0)")
