"""Create-only generator for Git pre-commit hook and GitHub Actions CI gate templates."""

from __future__ import annotations

from pathlib import Path

from mcplock.safety import create_output_dir, format_display_path, write_create_only_file

PRE_COMMIT_TEMPLATE = """#!/usr/bin/env sh
# mcplock pre-commit gate template
# Opt in explicitly with: git config core.hooksPath .githooks
set -eu

CONFIG_FILE="${MCPLOCK_CONFIG:-.mcp.json}"
LOCK_FILE="${MCPLOCK_LOCK:-mcp.lock.json}"

if [ ! -f "$CONFIG_FILE" ] || [ ! -f "$LOCK_FILE" ]; then
  exit 0
fi

if command -v mcplock >/dev/null 2>&1; then
  mcplock verify "$CONFIG_FILE" --lock "$LOCK_FILE"
else
  python3 -B -m mcplock verify "$CONFIG_FILE" --lock "$LOCK_FILE"
fi
"""

GITHUB_WORKFLOW_TEMPLATE = """name: mcplock-gate

on:
  pull_request:
    paths:
      - ".mcp.json"
      - "mcp.lock.json"
      - "mcp_config.json"
      - ".cursor/mcp.json"
      - ".vscode/mcp.json"
  push:
    branches: [main]

jobs:
  verify-mcp-lock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Verify MCP config against mcp.lock.json
        run: |
          python -B -m mcplock verify .mcp.json --lock mcp.lock.json --strict --out ./mcplock-report
      - name: Upload mcplock report on failure
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: mcplock-report
          path: ./mcplock-report
"""

HOOK_README_TEMPLATE = """# mcplock Hook & CI Templates

Generated into a create-only directory without touching `.git/hooks`.

## Enable local Git pre-commit gate (opt-in)

1. Copy `.githooks/pre-commit` into your repository's `.githooks/` directory.
2. Mark executable if needed (`chmod +x .githooks/pre-commit`).
3. Enable explicitly:
   ```bash
   git config core.hooksPath .githooks
   ```

## Enable GitHub Actions CI gate

Copy `.github/workflows/mcplock-gate.yml` into your repository's `.github/workflows/` directory
and adjust `--catalog` / config paths to match your project.
"""


def init_hook_templates(out_dir: Path) -> dict[str, object]:
    """Emit pre-commit and GitHub Actions templates into a brand-new create-only directory."""
    create_output_dir(out_dir)

    pre_commit_path = write_create_only_file(
        out_dir / ".githooks" / "pre-commit",
        PRE_COMMIT_TEMPLATE,
        executable=True,
    )
    workflow_path = write_create_only_file(
        out_dir / ".github" / "workflows" / "mcplock-gate.yml",
        GITHUB_WORKFLOW_TEMPLATE,
        executable=False,
    )
    readme_path = write_create_only_file(
        out_dir / "HOOK_SETUP.md",
        HOOK_README_TEMPLATE,
        executable=False,
    )

    return {
        "status": "ok",
        "out_dir": format_display_path(out_dir),
        "files": [
            format_display_path(pre_commit_path),
            format_display_path(workflow_path),
            format_display_path(readme_path),
        ],
        "note": "Templates written to create-only directory; .git/hooks was not modified.",
    }
