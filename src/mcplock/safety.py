"""Input validation, symlink/reparse-point safety, create-only outputs, and redaction."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

from mcplock.errors import UnableError

MAX_INPUT_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap for local JSON/JSONL files

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\\s\"',;<>|]+"),
    re.compile(r"(?i)[A-Za-z]:/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/home/[^/\s\"',;<>|]+"),
)

_SECRET_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{6,}\b"), "github_pat_***REDACTED***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{6,}\b"), "ghp_***REDACTED***"),
    (re.compile(r"\bsk-[A-Za-z0-9._-]{8,}\b"), "sk-***REDACTED***"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{8,}\b"), "AIza***REDACTED***"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{8,}\b"), "AKIA***REDACTED***"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{8,}\b"), "xoxb-***REDACTED***"),
    (re.compile(r"\bglpat-[0-9A-Za-z_-]{8,}\b"), "glpat-***REDACTED***"),
    (re.compile(r"\bnpm_[0-9A-Za-z]{8,}\b"), "npm_***REDACTED***"),
    (re.compile(r"\bhf_[0-9A-Za-z]{8,}\b"), "hf_***REDACTED***"),
    (re.compile(r"(?i)\bBearer\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9._~+/=-]{8,}"), "Bearer ***REDACTED***"),
    (re.compile(r"(?i)\bBasic\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9+/=]{8,}"), "Basic ***REDACTED***"),
)


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON-compatible value into deterministic canonical UTF-8 bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return lowercase hex SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _runtime_home_variants() -> tuple[str, ...]:
    """Return concrete non-root home directory strings for runtime redaction."""
    try:
        home = Path.home()
    except RuntimeError:
        return ()
    variants: list[str] = []
    for candidate in (str(home), home.as_posix()):
        cleaned = candidate.rstrip("\\/")
        if len(cleaned) >= 4 and cleaned not in variants:
            variants.append(cleaned)
    return tuple(variants)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths with `<USER_HOME>` deterministically."""
    out = text
    for home_str in _runtime_home_variants():
        if home_str in out:
            out = out.replace(home_str, "<USER_HOME>")
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Scrub known secret token prefixes so raw credentials never appear in artifacts."""
    out = text
    for pattern, replacement in _SECRET_SCRUB_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Redact host user paths (and optionally secret tokens) from a string."""
    out = redact_host_paths(text)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path) -> str:
    """Format a path safely for lockfiles and reports with host-path redaction."""
    return redact_host_paths(path.as_posix())


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent (and any newly traversed suffix) is not a symlink/reparse point."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def read_text_file(path: Path, max_bytes: int = MAX_INPUT_BYTES, label: str = "input") -> tuple[bytes, str]:
    """Read a regular UTF-8 file safely (rejects symlinks/reparse points and oversized files)."""
    check_not_symlink(path, label=label)
    if not os.path.lexists(path):
        raise UnableError("E_INPUT_NOT_FOUND", f"Input file not found: {format_display_path(path)}")
    if not path.is_file():
        raise UnableError("E_INPUT_NOT_FILE", f"Input path is not a regular file: {format_display_path(path)}")

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise UnableError("E_INPUT_READ_FAILED", f"Failed to stat {format_display_path(path)}: {exc}") from exc

    if size > max_bytes:
        raise UnableError(
            "E_INPUT_TOO_LARGE",
            f"Input file exceeds {max_bytes} byte limit ({size} bytes): {format_display_path(path)}",
        )

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise UnableError("E_INPUT_READ_FAILED", f"Failed to read {format_display_path(path)}: {exc}") from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnableError("E_INPUT_NOT_UTF8", f"Input file is not valid UTF-8: {format_display_path(path)}") from exc

    return raw_bytes, raw_text


def read_json_file(path: Path, max_bytes: int = MAX_INPUT_BYTES, label: str = "JSON input") -> tuple[Any, bytes, str, str]:
    """Read and parse a UTF-8 JSON file, returning (data, raw_bytes, raw_text, sha256_hex)."""
    raw_bytes, raw_text = read_text_file(path, max_bytes=max_bytes, label=label)
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise UnableError(
            "E_MALFORMED_JSON",
            f"Malformed JSON in {format_display_path(path)} at line {exc.lineno}, column {exc.colno}: {exc.msg}",
        ) from exc
    return data, raw_bytes, raw_text, sha256_bytes(raw_bytes)


def write_create_only_file(
    path: Path,
    content: str,
    executable: bool = False,
    allow_update: bool = False,
) -> Path:
    """Write a UTF-8 file safely; refuses existing files unless allow_update=True, always rejects symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    exists = os.path.lexists(path)
    if exists and not allow_update:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file (pass --update to refresh): {format_display_path(path)}",
        )
    if exists and path.is_dir():
        raise UnableError(
            "E_OUTPUT_IS_DIR",
            f"Output path is a directory, expected file: {format_display_path(path)}",
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    payload = content.encode("utf-8")

    if not allow_update:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        mode = 0o755 if executable else 0o644
        try:
            fd = os.open(str(path), flags, mode)
        except FileExistsError as exc:
            raise UnableError(
                "E_OUTPUT_EXISTS",
                f"Refusing to overwrite existing output file: {format_display_path(path)}",
            ) from exc
        except OSError as exc:
            raise UnableError("E_OUTPUT_WRITE_FAILED", f"Failed to create {format_display_path(path)}: {exc}") from exc

        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
        except OSError as exc:
            raise UnableError("E_OUTPUT_WRITE_FAILED", f"Failed to write {format_display_path(path)}: {exc}") from exc
    else:
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".mcplock_tmp_", dir=str(path.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            check_not_symlink(path, label="output file")
            os.replace(tmp_path, path)
            tmp_path = None
        except UnableError:
            raise
        except OSError as exc:
            raise UnableError("E_OUTPUT_WRITE_FAILED", f"Failed to update {format_display_path(path)}: {exc}") from exc
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    if executable and os.name != "nt":
        try:
            os.chmod(path, 0o755)
        except OSError:
            pass
    return path


def create_output_dir(path: Path) -> Path:
    """Create a brand-new output directory; refuses symlinks/reparse points or any existing path."""
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output directory: {format_display_path(path)}",
        )
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output directory: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path
