"""Typed error hierarchy for mcplock's three-state exit contract (0 / 1 / 2)."""

from __future__ import annotations


class McplockError(Exception):
    """Base error with machine-readable code and exit code."""

    exit_code: int = 2

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UnableError(McplockError):
    """Input, schema, path, symlink, or create-only output error (exit code 2)."""

    exit_code = 2
