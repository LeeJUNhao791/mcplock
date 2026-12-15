---
name: Bug report
about: Report a reproducible defect in mcplock
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic `.mcp.json` / `tools/list` catalog (no real credentials or host paths) and exact `mcplock` command:

```bash
PYTHONPATH=src python -B -m mcplock ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `ML001`–`ML006`):
- **Actual**:

## Environment
- OS:
- Python version:
- `mcplock --version`:
