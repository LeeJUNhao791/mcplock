# Changelog

All notable changes to `mcplock` are documented in this file.

## [v0.1.1] - 2026-12-24

### Changed
- Aligned `.github/workflows/publish-pypi.yml` (OIDC Trusted Publishing for `mcplock-gate`) and `MANIFEST.in` source-distribution packaging metadata inside the tagged `v0.1.1` release.
- Bumped package version, CLI `--version` output (`mcplock 0.1.1`), SVG version badge, README references, and unit-test assertions from `0.1.0` to `0.1.1`.

## [v0.1.0] - 2026-12-22

### Changed
- Promoted `v0.1.0-preview.1` to stable `v0.1.0` after full unit-test (20/20), three-state exit contract (`0`/`1`/`2`), secret-free lockfile & `<USER_HOME>`/`prefix_***` redaction, and zero-script CSP HTML report verification.
- Updated release badges, SVG version badge, and packaging metadata (`pyproject.toml` `0.1.0`, `Development Status :: 4 - Beta`).

## [v0.1.0-preview.1] - 2026-12-15

### Added
- Pure Python 3.11+ standard-library CLI (`mcplock` / `python -m mcplock`) with zero third-party runtime dependencies and strict three-state exit contract (`0` pass, `1` fail, `2` unable).
- `mcplock lock`: parses `.mcp.json`, `mcp_config.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, and `.vscode/mcp.json` (`mcpServers` & `servers`, stdio & HTTP/SSE) plus optional `--catalog` (`{"tools": [...]}`, multi-server `{"servers": {...}}`, or JSONL cassettes) into a secret-free `mcp.lock.json` containing canonical SHA-256 digests and sorted env/header key allowlists. Enforces create-only output unless `--update` is passed and rejects symlinks/reparse points.
- `mcplock verify`: deterministic verification across rules `ML001` (`TOOL_DESCRIPTION_DRIFT` rug-pull detection with diff snippets & suspicious instruction hints), `ML002` (`TOOL_SCHEMA_DRIFT`), `ML003` (`CONFIG_SERVER_TAMPERED`), `ML004` (`UNPINNED_PACKAGE_SPEC`), `ML005` (`LITERAL_SECRET_IN_ENV`), and `ML006` (`ENV_ALLOWLIST_EXPANDED`), with built-in `<USER_HOME>` host-path redaction and create-only `--out` emission of `report.json`, `report.md`, and zero-script CSP-hardened `report.html`.
- `mcplock init-hook`: emits ready-to-use `.githooks/pre-commit`, `.github/workflows/mcplock-gate.yml`, and `HOOK_SETUP.md` into a create-only directory without modifying `.git/hooks`.
- Synthetic v1.0.1 clean vs v1.0.2 rug-pull fixtures, `examples/run_demo.py`, 15-second terminal GIF, overview SVG, offline transcript, bilingual READMEs, unit tests, and cross-platform CI.
