---
name: Feature request
about: Suggest an enhancement aligned with mcplock's offline, zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the MCP config pinning, rug-pull detection, or CI gate workflow gap.

## Proposed CLI / Rule Design
Include proposed flags, rule ID behavior, exit codes (`0` / `1` / `2`), and any backwards-compatibility notes.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (no third-party runtime dependencies).
- [ ] Preserves secret-free lockfiles, create-only output safety, and symlink/reparse-point rejection.
