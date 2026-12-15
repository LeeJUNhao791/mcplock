"""Lockfile generation, canonical hashing, and strict schema loading."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcplock import __version__
from mcplock.errors import UnableError
from mcplock.parser import ParsedCatalog, ParsedConfigs
from mcplock.safety import (
    canonical_json_bytes,
    format_display_path,
    read_json_file,
    redact_data,
    sha256_bytes,
    write_create_only_file,
)

LOCKFILE_SCHEMA_VERSION = "mcplock.v1"


def build_lockfile(configs: ParsedConfigs, catalog: ParsedCatalog | None = None) -> dict[str, Any]:
    """Build a deterministic, secret-free mcp.lock.json dictionary."""
    servers_obj: dict[str, Any] = {}
    for srv_name, srv in sorted(configs.servers.items()):
        fp = srv.fingerprint_payload()
        servers_obj[srv_name] = {
            **fp,
            "config_sha256": srv.config_sha256(),
        }

    tools_obj: dict[str, dict[str, Any]] = {}
    tool_count = 0
    if catalog is not None:
        for srv_name, tool_map in sorted(catalog.tools_by_server.items()):
            srv_tools: dict[str, Any] = {}
            for tool_name, tool in sorted(tool_map.items()):
                srv_tools[tool_name] = {
                    "description_sha256": tool.description_sha256,
                    "input_schema_sha256": tool.input_schema_sha256,
                    "tool_sha256": tool.tool_sha256,
                    "description_preview": tool.description_preview,
                }
                tool_count += 1
            tools_obj[srv_name] = srv_tools

    lock_digest = sha256_bytes(canonical_json_bytes({"servers": servers_obj, "tools": tools_obj}))

    payload: dict[str, Any] = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "mcplock_version": __version__,
        "summary": {
            "config_count": len(configs.sources),
            "server_count": len(servers_obj),
            "tool_count": tool_count,
            "has_catalog": catalog is not None,
        },
        "sources": {
            "configs": list(configs.sources),
            "catalog": (
                {"path": catalog.source_path, "sha256": catalog.source_sha256}
                if catalog is not None
                else None
            ),
        },
        "servers": servers_obj,
        "tools": tools_obj,
        "lock_sha256": lock_digest,
    }
    # Final defense-in-depth redaction pass ensures zero host user paths or raw secret tokens enter mcp.lock.json.
    return redact_data(payload, scrub_secret_tokens=True)


def write_lockfile(lock_data: dict[str, Any], out_path: Path, update: bool = False) -> Path:
    """Serialize and write mcp.lock.json (refusing overwrites unless update=True, always refusing symlinks)."""
    serialized = json.dumps(lock_data, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    return write_create_only_file(out_path, serialized, executable=False, allow_update=update)


def load_lockfile(lock_path: Path) -> tuple[dict[str, Any], str]:
    """Load and validate an existing mcp.lock.json file, returning (lock_data, raw_sha256)."""
    data, _raw_bytes, _raw_text, digest = read_json_file(lock_path, label="lockfile")
    src = format_display_path(lock_path)

    if not isinstance(data, dict):
        raise UnableError("E_INVALID_LOCKFILE", f"Lockfile root must be a JSON object: {src}")

    version = data.get("schema_version")
    if version != LOCKFILE_SCHEMA_VERSION:
        raise UnableError(
            "E_INVALID_LOCKFILE",
            f"Unsupported or missing lockfile schema_version {version!r} in {src} (expected {LOCKFILE_SCHEMA_VERSION!r})",
        )

    servers = data.get("servers")
    if not isinstance(servers, dict):
        raise UnableError("E_INVALID_LOCKFILE", f"Lockfile field 'servers' must be a JSON object: {src}")
    for srv_name, entry in servers.items():
        if not isinstance(srv_name, str) or not isinstance(entry, dict):
            raise UnableError("E_INVALID_LOCKFILE", f"Invalid server entry {srv_name!r} in lockfile {src}")
        if not isinstance(entry.get("env_allowlist", []), list):
            raise UnableError("E_INVALID_LOCKFILE", f"Server '{srv_name}' env_allowlist must be a list in {src}")
        if not isinstance(entry.get("header_allowlist", []), list):
            raise UnableError("E_INVALID_LOCKFILE", f"Server '{srv_name}' header_allowlist must be a list in {src}")
        if not isinstance(entry.get("args", []), list):
            raise UnableError("E_INVALID_LOCKFILE", f"Server '{srv_name}' args must be a list in {src}")

    tools = data.get("tools", {})
    if not isinstance(tools, dict):
        raise UnableError("E_INVALID_LOCKFILE", f"Lockfile field 'tools' must be a JSON object: {src}")
    for srv_name, tool_map in tools.items():
        if not isinstance(srv_name, str) or not isinstance(tool_map, dict):
            raise UnableError("E_INVALID_LOCKFILE", f"Invalid tools section for server {srv_name!r} in {src}")
        for tool_name, t_entry in tool_map.items():
            if not isinstance(tool_name, str) or not isinstance(t_entry, dict):
                raise UnableError("E_INVALID_LOCKFILE", f"Invalid tool entry {tool_name!r} in {src}")
            if not isinstance(t_entry.get("description_sha256"), str) or not isinstance(
                t_entry.get("input_schema_sha256"), str
            ):
                raise UnableError(
                    "E_INVALID_LOCKFILE",
                    f"Tool '{srv_name}/{tool_name}' missing SHA-256 digests in lockfile {src}",
                )

    return data, digest
