# Security Policy

## Scope

`mcplock` is an offline, deterministic integrity verifier for AI agent MCP configuration files (`.mcp.json`, `mcp_config.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`) and exported `tools/list` catalogs. It makes zero network calls, never executes MCP servers, and never writes raw secret values into `mcp.lock.json` or verification reports.

### Security Guarantees & Known Boundaries

- **Secret-free lockfiles**: `mcplock lock` strips all `env` and `headers` values and records only sorted allowlist key names plus canonical SHA-256 digests.
- **Symlink / reparse-point & create-only guards**: All file and directory writers reject POSIX symlinks and Windows reparse points/junctions. `verify --out` and `init-hook --out` are strictly create-only; `lock --out` refuses overwriting existing lockfiles unless `--update` is explicitly passed.
- **Host-path redaction & zero-script CSP HTML**: Reports redact OS user home paths to `<USER_HOME>`, scrub known secret token prefixes, escape all HTML entities, and enforce `script-src 'none'` via Content Security Policy in `report.html`.
- **Static & offline boundary**: `mcplock` inspects local configs and exported `tools/list` snapshots. It does not intercept live MCP runtime traffic, inspect remote npm/PyPI package contents, or replace OS-level sandboxing.

## Reporting a Vulnerability

Please report security defects, rule bypasses, redaction leaks, or symlink/path handling issues via GitHub Security Advisories with a minimal synthetic reproduction containing no real credentials or private host paths.
