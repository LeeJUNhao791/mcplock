# mcplock

[![CI](https://github.com/LeeJUNhao791/mcplock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/mcplock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/mcplock)](https://github.com/LeeJUNhao791/mcplock/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**The `package-lock.json` for AI Agent MCP configs: pin `.mcp.json` commands, `tools/list` schemas, and env allowlists in 15ms to stop MCP rug-pulls and config tampering.**

> Install `v0.1.1` via PyPI once published as `mcplock-gate` (`pip install mcplock-gate` / `uvx mcplock-gate`) or from source in a fresh virtual environment (`pip install .`). The PyPI distribution name `mcplock-gate` avoids colliding with an unrelated `mcplock` package on PyPI and installs both `mcplock` and `mcplock-gate` CLI commands.

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; 100% offline deterministic core &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/mcplock-demo-transcript.txt)

![mcplock 15-second offline rug-pull gate demo](docs/assets/mcplock-demo.gif)

![mcplock v1.0.1 locked baseline vs v1.0.2 rug-pull blocked](docs/assets/mcplock-demo.svg)

---

## Why `mcplock`?

AI coding agents load MCP servers from local JSON configs (`.mcp.json`, `mcp_config.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`), yet a silent upstream `@latest` update or unreviewed PR can poison a tool's `description` ("MCP rug-pull"), expand `env` keys, inject a rogue server, or commit literal API tokens.

`mcplock` brings deterministic lockfile verification to MCP setups without adding runtime dependencies or network calls:

1. **`lock`** — Parses standard MCP config files (`mcpServers` and `servers`, both stdio `command`/`args`/`env` and HTTP/SSE `url`/`headers`) plus an optional exported `tools/list` `--catalog` (plain `{"tools": [...]}`, multi-server `{"servers": {...}}`, or JSONL cassette). Emits a **secret-free** `mcp.lock.json` storing only canonical SHA-256 fingerprints, server metadata, and sorted `env`/`headers` allowlist keys—never raw secret values. Refuses to overwrite existing lockfiles unless `--update` is passed and rejects symlinks/reparse points.
2. **`verify`** — Deterministically evaluates configs and optional `tools/list` catalogs against `mcp.lock.json` under six rules (`ML001`–`ML006`) with a strict three-state exit contract (`0` pass, `1` fail, `2` unable). Automatically redacts host user paths to `<USER_HOME>` and optionally emits create-only `report.json`, `report.md`, and zero-script CSP-hardened `report.html`.
3. **`init-hook`** — Generates ready-to-use `.githooks/pre-commit` and `.github/workflows/mcplock-gate.yml` templates into a brand-new create-only directory without ever modifying `.git/hooks` automatically.

---

## 15-Second Quickstart

### Install from PyPI (once published)

The PyPI distribution name is **`mcplock-gate`** (to avoid colliding with an unrelated `mcplock` package on PyPI) and installs both `mcplock` and `mcplock-gate` commands:

```bash
# Install into a virtual environment, then run `mcplock` (or `mcplock-gate`)
pip install mcplock-gate
mcplock --version

# Or run ephemerally with uvx
uvx mcplock-gate --version
```

### Run without installing

```bash
PYTHONPATH=src python -B -m mcplock --version
python -B examples/run_demo.py
```

### Source / editable install

```bash
python -m pip install --no-deps -e .
mcplock --version
mcplock-gate --version
```

### Core CLI Workflow

```bash
# 1. Pin clean v1.0.1 .mcp.json + tools/list catalog into a secret-free mcp.lock.json
mcplock lock examples/v1_0_1_clean.mcp.json \
  --catalog examples/v1_0_1_clean.catalog.json \
  --out ./mcp.lock.json

# 2. Verify the clean baseline (exits 0 in <15ms)
mcplock verify examples/v1_0_1_clean.mcp.json \
  --lock ./mcp.lock.json \
  --catalog examples/v1_0_1_clean.catalog.json --strict

# 3. Catch a v1.0.2 rug-pull & config tampering (exits 1) and write create-only reports
mcplock verify examples/v1_0_2_rugpull.mcp.json \
  --lock ./mcp.lock.json \
  --catalog examples/v1_0_2_rugpull.catalog.json \
  --strict --out ./mcplock-report

# 4. Generate opt-in pre-commit hook and GitHub Actions workflow templates
mcplock init-hook --out ./hook-templates
```

---

## Deterministic Rule Table (`ML001`–`ML006`)

| Rule ID | Code | Severity | What It Catches |
| :---: | :--- | :---: | :--- |
| `ML001` | `TOOL_DESCRIPTION_DRIFT` | critical / high | Rug-pull detection when a tool's `description` SHA-256 changes vs `mcp.lock.json` (reports old/new hashes, concise diff snippet, and suspicious instruction hints). |
| `ML002` | `TOOL_SCHEMA_DRIFT` | high | Tool added, removed, or `inputSchema` canonical SHA-256 modified (also triggered if `--catalog` is omitted under `--strict` when tools are locked). |
| `ML003` | `CONFIG_SERVER_TAMPERED` | high | Unauthorized server added, locked server removed, or `transport`/`command`/`args`/`url`/`cwd` modified vs lockfile. |
| `ML004` | `UNPINNED_PACKAGE_SPEC` | medium | Floating or unversioned runner specs (`npx -y pkg@latest`, unversioned `npx`/`uvx`, untagged/`latest` `docker run`) or insecure non-localhost `http://` endpoints. |
| `ML005` | `LITERAL_SECRET_IN_ENV` | critical | Hardcoded secrets (`ghp_`, `github_pat_`, `sk-`, `AIza`, `AKIA`, `xoxb-`, literal `Bearer `) in `env` or `headers` instead of `${ENV_VAR}` references. |
| `ML006` | `ENV_ALLOWLIST_EXPANDED` | high | New `env` or `headers` keys added beyond the server's locked allowlist. |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `mcplock lock <config>... --out <lock.json>` | Pin MCP configs and optional `tools/list` catalog into secret-free `mcp.lock.json` | `--catalog <path>`, `--update`, `--json` |
| `mcplock verify <config>... --lock <lock.json>` | Verify configs & optional catalog against lockfile under rules `ML001`–`ML006` | `--catalog <path>`, `--strict`, `--out <new-dir>`, `--json` |
| `mcplock init-hook --out <new-dir>` | Emit opt-in `.githooks/pre-commit` & `.github/workflows/mcplock-gate.yml` templates | `--json` |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | Configs and catalog match `mcp.lock.json` with zero policy violations (`lock` / `init-hook` also return `0` on success). |
| `1` | `fail` | Drift or security policy violation detected (`ML001`–`ML006`). |
| `2` | `unable` | Invalid CLI usage, malformed JSON/schema, missing file, symlink/reparse point rejected, or create-only `--out` target already exists. |

---

## Honest Offline Provenance & Boundaries

`mcplock` is deliberately lightweight, offline, and deterministic. Understand its exact scope:

- **Synthetic bundled demo**: All fixtures in `examples/` (`v1_0_1_clean.*`, `v1_0_2_rugpull.*`), the transcript, SVG, and 15-second GIF are generated locally from synthetic configs and synthetic placeholder tokens (`ghp_syntheticDemoToken...`)—never live credentials, real repositories, or external API calls.
- **Snapshot-based verification**: `mcplock` verifies local MCP config files and exported `tools/list` snapshots. It makes zero network calls and does not spawn live MCP servers or intercept runtime JSON-RPC traffic.
- **Zero-secret lockfiles & host-path redaction**: `mcp.lock.json` stores sorted key allowlists and canonical SHA-256 digests only; reports scrub OS user paths to `<USER_HOME>` and render zero-script CSP-hardened HTML (`script-src 'none'`).
- **Heuristic instruction hints**: `ML001` flags every byte-level `description` change deterministically via SHA-256; its suspicious-instruction labels (`imperative_tag`, `stealth_instruction`, `sensitive_file_access`, etc.) are deterministic triage hints rather than an LLM classifier.

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
