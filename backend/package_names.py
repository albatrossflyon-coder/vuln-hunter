"""Read package names from requirements files and package.json."""

from pathlib import Path
import json
import re


def read_package_names(repo_path):
    """Read package names from a repo path.

    Returns a list of dicts with keys: ecosystem, name, path, line.
    Reads requirements*.txt (ecosystem "pypi") and package.json (ecosystem "npm").
    Skips folders: node_modules, .git, .venv, venv.
    A broken file gives nothing for that file and never raises.
    """
    repo = Path(repo_path)
    if not repo.exists():
        return []

    results = []

    # Walk the directory, skipping certain folders
    skip_dirs = {"node_modules", ".git", ".venv", "venv"}

    def _should_skip_dir(parent_path):
        """Check if any directory component in parent_path is a skip dir."""
        for part in parent_path.parts:
            if part in skip_dirs:
                return True
        return False

    # Collect all package.json paths first to avoid walking during req processing
    # Process requirements files
    for req_file in repo.rglob("requirements*.txt"):
        if _should_skip_dir(req_file.parent):
            continue

        try:
            lines = req_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Skip empty lines
            if not stripped:
                continue

            # Skip comments
            if stripped.startswith("#"):
                continue

            # Skip lines starting with -
            if stripped.startswith("-"):
                continue

            # Skip lines installing from a web address or local path
            # Patterns to skip:
            # - "package @ https://..." or "package @ file://..."
            # - Lines starting with http:// or https://
            # - Lines starting with ./ or ../ (local paths)
            # - Lines starting with file://
            # - Git protocol lines: git+..., hg+..., svn+..., bzr+...
            lower = stripped.lower()
            
            # Check for "package @ url" pattern
            if "@" in stripped:
                # Extract what comes after @
                after_at = stripped.split("@", 1)[1].strip()
                # If after @ starts with a URL protocol or ./ or ../, skip
                if after_at.startswith(("http://", "https://", "file://", "./", "../")):
                    continue
                # Also skip if it's a git protocol
                if re.match(r"git\+|hg\+|svn\+|bzr\+", after_at):
                    continue
                # Pure @ without URL - could be -e flag, but we already skip - lines
                # Let's also skip if the whole line looks like a URL install
                if re.search(r"https?://|file://", after_at):
                    continue

            # Skip lines starting with git+, hg+, svn+, bzr+ protocols
            if re.match(r"git\+|hg\+|svn\+|bzr\+", lower):
                continue

            # Skip lines starting with http:// or https://
            if stripped.startswith(("http://", "https://")):
                continue

            # Skip lines starting with file://
            if stripped.startswith("file://"):
                continue

            # Skip lines starting with ./ or ../ (local paths)
            if stripped.startswith(("./", "../")):
                continue

            # Cut off extras, versions and markers
            # Remove markers (everything after ;)
            name_part = stripped.split(";")[0].strip()
            # Remove version specifiers (>=, ==, !=, <=, >=, >, <, ~=) and extras [...]
            # Keep only the package name part
            # PEP 508: name[extras]>=version or name>=version
            # Step 1: Remove extras [name]
            name = re.sub(r"\[.*?\]", "", name_part).strip()
            # Step 2: Split on version operators and take first part
            name = re.split(r"[>=!<~]+", name)[0].strip()
            # Step 3: Remove trailing dots or spaces
            name = name.strip(" .")

            # Skip if name is empty
            if not name:
                continue

            # Make sure it looks like a real package name (alphanumeric + hyphens)
            # but don't be too strict - just skip obvious non-names
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", name) and name != "*":
                # Allow common wildcards and such, but skip things that are clearly not names
                # However, some valid names might have unusual chars, so let's be lenient
                pass

            results.append({
                "ecosystem": "pypi",
                "name": name,
                "path": str(req_file),
                "line": i,
            })

    # Read package.json files
    for pkg_file in repo.rglob("package.json"):
        if _should_skip_dir(pkg_file.parent):
            continue

        try:
            content = pkg_file.read_text(encoding="utf-8", errors="replace")
            data = json.loads(content)
        except (json.JSONDecodeError, OSError):
            # Broken file gives nothing for that file and never raises
            continue

        if not isinstance(data, dict):
            continue

        # Get dependencies and devDependencies
        dependencies = data.get("dependencies", {}) or {}
        dev_dependencies = data.get("devDependencies", {}) or {}

        # Helper to process a dict of packages
        def process_packages(pkg_dict, ecosystem):
            for name, version in pkg_dict.items():
                # Skip packages with invalid version prefixes: file:, link:, workspace:, git, http
                # Also skip if version is not a plain string (e.g., dict, list, object)
                if version is None:
                    pass  # No version specified, include the package
                elif not isinstance(version, str):
                    continue  # Non-string version, skip
                elif version.startswith(("file:", "link:", "workspace:", "git", "http")):
                    continue  # Skip invalid version prefixes
                else:
                    # For plain names without version or with valid version string
                    results.append({
                        "ecosystem": ecosystem,
                        "name": name,
                        "path": str(pkg_file),
                        "line": None,
                    })

        process_packages(dependencies, "npm")
        process_packages(dev_dependencies, "npm")

    return results
