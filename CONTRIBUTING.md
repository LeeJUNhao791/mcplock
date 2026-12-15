# Contributing to mcplock

Thank you for helping keep AI agent MCP configurations pinned, auditable, and free of silent rug-pulls.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/mcplock/` strictly on the Python 3.11+ standard library.
2. **100% offline & deterministic core**: `lock`, `verify`, and `init-hook` must never make network calls, spawn external MCP servers, or invoke LLMs.
3. **Secret-free lockfiles & create-only safety**: `mcp.lock.json` must never store raw `env`/`headers` secret values; all output writers must reject symlinks/reparse points and refuse accidental overwrites unless `--update` is explicitly passed on `lock`.
4. **Host-path redaction & synthetic fixtures only**: never commit real host paths, private tokens, or proprietary MCP exports in `examples/` or `tests/`.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
