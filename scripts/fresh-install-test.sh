#!/usr/bin/env bash
# scripts/fresh-install-test.sh
# Verifies that vuln-hunter can install and scan from a clean clone.
# Clones to a temporary directory, creates a venv, installs requirements,
# runs a test scan, and exits non-zero on any failure.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vh-fresh-install-XXXXXX")"
echo "=== Fresh Install Test ==="
echo "Temporary directory: $TEMP_DIR"

cleanup() {
    if [[ -n "${TEMP_DIR:-}" && -d "${TEMP_DIR:-}" ]]; then
        echo "Cleaning up temporary directory: $TEMP_DIR"
        rm -rf "$TEMP_DIR"
    fi
}
trap cleanup EXIT
echo "--- Step 1: Cloning repository into clean directory ---"
git clone --no-hardlinks "$REPO_DIR" "$TEMP_DIR/clone"
cd "$TEMP_DIR/clone"

echo "--- Step 2: Creating virtual environment ---"
VENV_PATH="$TEMP_DIR/venv"
if command -v uv >/dev/null 2>&1; then
    uv venv --seed "$VENV_PATH"
elif python3 -m venv "$VENV_PATH" 2>/dev/null; then
    :
elif command -v virtualenv >/dev/null 2>&1; then
    virtualenv "$VENV_PATH"
else
    echo "ERROR: No supported tool found to create venv (uv, python3 -m venv, or virtualenv)." >&2
    exit 1
fi

source "$VENV_PATH/bin/activate"

echo "--- Step 3: Installing backend requirements ---"
if command -v uv >/dev/null 2>&1; then
    # Check uv version to determine if --overrides flag is supported
    UV_VERSION=$(uv --version 2>/dev/null || echo "0.0.0")
    # Parse major.minor version properly
    UV_MAJOR=$(echo "$UV_VERSION" | cut -d. -f1)
    UV_MINOR=$(echo "$UV_VERSION" | cut -d. -f2)
    # Use --overrides if uv version supports it
    # The --overrides flag was added in uv 0.1.0+, so we check if we can use it
    if [[ "$UV_MAJOR" -eq 0 && "$UV_MINOR" -lt 1 ]]; then
        echo "WARNING: uv version $UV_VERSION is old; --overrides flag may not be supported, proceeding without it"
        uv pip install -r backend/requirements.txt
    else
        uv pip install -r backend/requirements.txt --overrides backend/uv.overrides.txt
    fi
    # Post-install: verify mcp version was resolved to 1.30.x
    MCP_INSTALLED=$(python -c "import importlib.metadata; print(importlib.metadata.version('mcp'))" 2>/dev/null || echo "0.0.0")
    echo "Installed mcp version: $MCP_INSTALLED"
    # Simple comparison using sort -V
    if ! printf '%s\n' "$MCP_INSTALLED" | sort -V | grep -qx '1.30.'* || [[ "$MCP_INSTALLED" != "1.30."* && "$MCP_INSTALLED" != "1.31."* && "$MCP_INSTALLED" != "1.32."* && "$MCP_INSTALLED" != "1.33."* && "$MCP_INSTALLED" != "1.34."* ]]; then
        echo "ERROR: mcp $MCP_INSTALLED is not the fixed version >= 1.30.0" >&2
        exit 1
    fi
else
    echo "ERROR: uv is required to install backend requirements (semgrep pins a vulnerable mcp; see backend/uv.overrides.txt)." >&2
    exit 1
fi

echo "--- Step 4: Running test scan on backend/test_sample ---"
export HERDR_REVIEWER="${HERDR_REVIEWER:-1}"
unset ANTHROPIC_API_KEY OPENAI_API_KEY ZAI_API_KEY GROQ_API_KEY LANGFUSE_SECRET_KEY

SCAN_OUTPUT=$(python backend/cli.py scan backend/test_sample 2>&1)
echo "$SCAN_OUTPUT"

echo "--- Step 5: Validating scan output ---"
if ! echo "$SCAN_OUTPUT" | grep -q "finding(s)"; then
    echo "ERROR: Scan did not report findings as expected." >&2
    exit 1
fi

echo "=== Fresh Install Test PASSED ==="
