"""Check MCP configuration files for risky settings."""

import json
from pathlib import Path
from typing import Any, Dict, List

# Paths to check for MCP configuration
MCP_CONFIG_PATHS = [
    Path(".mcp.json"),
    Path(".cursor/mcp.json"),
    Path(".vscode/mcp.json"),
]

# Keywords for env var detection (HIGH severity)
SENSITIVE_KEYWORDS = ["KEY", "TOKEN", "SECRET", "PASSWORD"]


def check_mcp_config(repo_path: str) -> List[Dict[str, Any]]:
    """Check MCP config files for risky settings.

    Returns a list of findings with the same keys as _failed_scanner_finding():
    rule_id, path, start_line, end_line, message, severity, cwe, owasp,
    snippet, matched_code, explanation, exploitability, suggested_fix, finding_type.

    What we check:
      (a) command npx, bunx or uvx whose package has no fixed version or says @latest, MEDIUM
      (b) a url starting with http:// that is not localhost, 127.0.0.1 or [::1], HIGH
      (c) an env value written out in the file where the name holds KEY, TOKEN, SECRET or PASSWORD
          and the value is not empty and not a ${...} reference, HIGH - never put the value in
          any field, write only the name.
    """
    findings: List[Dict[str, Any]] = []
    repo = Path(repo_path).resolve()

    for config_path in MCP_CONFIG_PATHS:
        # Resolve relative to repo root if not absolute
        if not config_path.is_absolute():
            full_path = repo / config_path
        else:
            full_path = config_path

        # Validate that the resolved path stays under the repo root
        # to avoid reading outside the scanned repository
        try:
            resolved = full_path.resolve()
        except Exception:
            continue
        if not str(resolved).startswith(str(repo) + "/") and resolved != repo:
            continue

        if not full_path.is_file():
            continue

        try:
            content = full_path.read_text()
        except (UnicodeDecodeError, PermissionError):
            # Unreadable or non-UTF8 file - skip it, don't treat as clean config
            continue
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Broken JSON - skip
            continue

        _check_servers_url(data, repo, findings, str(full_path))
        _check_commands_latest(data, repo, findings, str(full_path))
        _check_env_sensitive_values(data, repo, findings, str(full_path))

    return findings


def _is_localhost_url(url: str) -> bool:
    """Check if URL is localhost, 127.0.0.1, or [::1] (with optional port)."""
    return (
        url == "http://localhost"
        or url == "http://127.0.0.1"
        or url == "http://[::1]"
        or url.startswith("http://localhost:")
        or url.startswith("http://127.0.0.1:")
        or url.startswith("http://[::1]:")
    )


def _check_servers_url(data: Any, repo: Path, findings: List[Dict[str, Any]], config_path: str) -> None:
    """Check (b) a url starting with http:// that is not localhost, HIGH."""
    if not isinstance(data, dict):
        return

    servers = data.get("mcpServers", data.get("servers", {}))
    if not isinstance(servers, dict):
        return

    for name, server in servers.items():
        if not isinstance(server, dict):
            continue

        # Check for url starting with http:// that is not localhost
        url = server.get("url", "")
        if url.startswith("http://") and not _is_localhost_url(url):
            findings.append({
                "rule_id": "mcp-config.url-outside-localhost",
                "path": config_path,
                "start_line": 1,
                "end_line": 1,
                "message": f"MCP server '{name}' has a url starting with http:// that is not localhost: {url}",
                "severity": "HIGH",
                "cwe": None,
                "owasp": None,
                "snippet": url,
                "matched_code": url,
                "explanation": "URL outside localhost may expose the MCP server to network access",
                "exploitability": "unknown",
                "suggested_fix": "Use http://localhost, http://127.0.0.1, or https:// with proper TLS",
                "finding_type": "mcp_config",
            })


def _check_commands_latest(data: Any, repo: Path, findings: List[Dict[str, Any]], config_path: str) -> None:
    """Check (a) command npx, bunx or uvx whose package has no fixed version or says @latest, MEDIUM."""
    if not isinstance(data, dict):
        return

    servers = data.get("mcpServers", data.get("servers", {}))
    if not isinstance(servers, dict):
        return

    for name, server in servers.items():
        if not isinstance(server, dict):
            continue

        command = server.get("command", "")
        # Check for npx, bunx, uvx commands
        if command not in ("npx", "bunx", "uvx"):
            continue

        args = server.get("args", [])
        if not isinstance(args, list):
            args = []

        # Find the package specification
        has_latest = False
        has_no_version = False
        package_spec = None

        for arg in args:
            # arg could be like "package@version" or just "package" or "@latest"
            if not isinstance(arg, str):
                continue
            if arg == "@latest" or arg.endswith("@latest"):
                has_latest = True
                package_spec = arg
                break
            # Check if arg contains a version (has @ but not @latest)
            if "@" in arg and not arg.endswith("@latest"):
                # Has a specific version, it's fine
                package_spec = arg
                break
            # arg with no @ sign - no version specified
            if not arg.startswith("-") and not arg.startswith("/"):
                has_no_version = True
                package_spec = arg + " (no version specified)"
                break

        if has_latest:
            findings.append({
                "rule_id": "mcp-config.npx-latest",
                "path": config_path,
                "start_line": 1,
                "end_line": 1,
                "message": f"MCP server '{name}' uses npx/bunx/uvx with @latest: {package_spec}",
                "severity": "MEDIUM",
                "cwe": None,
                "owasp": None,
                "snippet": package_spec,
                "matched_code": package_spec,
                "explanation": "Using @latest can pull breaking or unsafe updates automatically",
                "exploitability": "unknown",
                "suggested_fix": "Pin to a specific version, e.g. package@1.2.3",
                "finding_type": "mcp_config",
            })
        elif has_no_version:
            findings.append({
                "rule_id": "mcp-config.npx-no-version",
                "path": config_path,
                "start_line": 1,
                "end_line": 1,
                "message": f"MCP server '{name}' uses npx/bunx/uvx without a specific package version",
                "severity": "MEDIUM",
                "cwe": None,
                "owasp": None,
                "snippet": package_spec if package_spec else command,
                "matched_code": package_spec if package_spec else command,
                "explanation": "Using npx/bunx/uvx without a specific package version can pull latest unexpectedly",
                "exploitability": "unknown",
                "suggested_fix": "Specify an exact version or package@version range",
                "finding_type": "mcp_config",
            })


def _check_env_sensitive_values(data: Any, repo: Path, findings: List[Dict[str, Any]], config_path: str) -> None:
    """Check (c) an env value written out where the name holds KEY, TOKEN, SECRET or PASSWORD,
    and the value is not empty and not a ${...} reference, HIGH.

    Never put the value in any field, write only the name.
    """
    if not isinstance(data, dict):
        return

    servers = data.get("mcpServers", data.get("servers", {}))
    if not isinstance(servers, dict):
        return

    for name, server in servers.items():
        if not isinstance(server, dict):
            continue

        # Check env field
        env = server.get("env", {})
        if not isinstance(env, dict):
            continue

        for env_name, env_value in env.items():
            # Check if the env name contains KEY, TOKEN, SECRET, or PASSWORD
            is_sensitive = any(
                keyword in env_name.upper() for keyword in SENSITIVE_KEYWORDS
            )

            if not is_sensitive:
                continue

            # Check if the value is not empty
            if isinstance(env_value, str) and not env_value:
                continue  # empty value, skip

            # Check if value is a ${...} reference
            if isinstance(env_value, str) and env_value.startswith("${") and env_value.endswith("}"):
                continue  # It's a reference, skip

            # Value is a sensitive env var with a real value exposed in the file
            findings.append({
                "rule_id": "mcp-config.env-sensitive-exposed",
                "path": config_path,
                "start_line": 1,
                "end_line": 1,
                "message": f"MCP server '{name}' has a sensitive env var '{env_name}' with exposed value",
                "severity": "HIGH",
                "cwe": None,
                "owasp": None,
                "snippet": env_name,
                "matched_code": env_name,
                "explanation": f"Sensitive env var '{env_name}' with non-reference value written in MCP config file",
                "exploitability": "unknown",
                # Important: never put the value in any field, write only the name
                "suggested_fix": "Remove the value and keep only the env var name, use external .env file",
                "finding_type": "mcp_config",
            })
