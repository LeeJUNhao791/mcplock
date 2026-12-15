"""Parsers for standard MCP config files and exported tools/list catalogs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcplock.errors import UnableError
from mcplock.safety import (
    canonical_json_bytes,
    format_display_path,
    read_json_file,
    read_text_file,
    redact_host_paths,
    redact_text,
    sha256_bytes,
    sha256_text,
)

DESCRIPTION_PREVIEW_MAX_CHARS = 480
DESCRIPTION_PREVIEW_MAX_LINES = 8


@dataclass(frozen=True)
class ServerConfig:
    """Normalized MCP server configuration extracted from an MCP config JSON."""

    name: str
    source_path: str
    transport: str  # "stdio" | "http" | "sse" | "streamable-http"
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def env_allowlist(self) -> tuple[str, ...]:
        return tuple(sorted(self.env.keys()))

    @property
    def header_allowlist(self) -> tuple[str, ...]:
        return tuple(sorted(self.headers.keys()))

    def fingerprint_payload(self) -> dict[str, Any]:
        """Return secret-free canonical payload used for lockfile hashing."""
        return {
            "transport": self.transport,
            "command": redact_host_paths(self.command) if self.command is not None else None,
            "args": [redact_text(a) for a in self.args],
            "url": redact_text(self.url) if self.url is not None else None,
            "cwd": redact_host_paths(self.cwd) if self.cwd is not None else None,
            "env_allowlist": list(self.env_allowlist),
            "header_allowlist": list(self.header_allowlist),
        }

    def config_sha256(self) -> str:
        return sha256_bytes(canonical_json_bytes(self.fingerprint_payload()))


@dataclass(frozen=True)
class ParsedConfigs:
    """Merged MCP server definitions across one or more config files."""

    sources: tuple[dict[str, str], ...]
    servers: dict[str, ServerConfig]


@dataclass(frozen=True)
class ToolDefinition:
    """Normalized MCP tool definition with canonical SHA-256 fingerprints."""

    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    description_sha256: str
    input_schema_sha256: str
    tool_sha256: str
    description_preview: str


@dataclass(frozen=True)
class ParsedCatalog:
    """Parsed tools/list catalog grouped by server name then tool name."""

    source_path: str
    source_sha256: str
    tools_by_server: dict[str, dict[str, ToolDefinition]]

    @property
    def tool_count(self) -> int:
        return sum(len(tools) for tools in self.tools_by_server.values())


def _stringify_kv_map(raw: Any, field_name: str, server_name: str, src: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{server_name}' field '{field_name}' must be a JSON object in {src}",
        )
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k:
            raise UnableError(
                "E_INVALID_CONFIG_SCHEMA",
                f"Server '{server_name}' field '{field_name}' contains an invalid key in {src}",
            )
        if isinstance(v, (str, int, float, bool)):
            out[k] = str(v)
        elif v is None:
            out[k] = ""
        else:
            raise UnableError(
                "E_INVALID_CONFIG_SCHEMA",
                f"Server '{server_name}' field '{field_name}.{k}' must be a scalar value in {src}",
            )
    return out


def _normalize_server_entry(name: str, raw: Any, src: str) -> ServerConfig:
    if not isinstance(name, str) or not name.strip():
        raise UnableError("E_INVALID_CONFIG_SCHEMA", f"Empty server name in {src}")
    if not isinstance(raw, dict):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' definition must be a JSON object in {src}",
        )

    command = raw.get("command")
    url = raw.get("url") or raw.get("serverUrl") or raw.get("baseUrl")
    raw_type = raw.get("type") or raw.get("transport")

    if command is not None and not isinstance(command, str):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' field 'command' must be a string in {src}",
        )
    if url is not None and not isinstance(url, str):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' field 'url' must be a string in {src}",
        )
    if raw_type is not None and not isinstance(raw_type, str):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' field 'type'/'transport' must be a string in {src}",
        )

    if not command and not url:
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' must define either 'command' (stdio) or 'url' (HTTP/SSE) in {src}",
        )

    raw_args = raw.get("args", [])
    if raw_args is None:
        raw_args = []
    if not isinstance(raw_args, list) or not all(isinstance(a, (str, int, float)) for a in raw_args):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' field 'args' must be a list of strings in {src}",
        )
    args = tuple(str(a) for a in raw_args)

    cwd = raw.get("cwd")
    if cwd is not None and not isinstance(cwd, str):
        raise UnableError(
            "E_INVALID_CONFIG_SCHEMA",
            f"Server '{name}' field 'cwd' must be a string in {src}",
        )

    env = _stringify_kv_map(raw.get("env"), "env", name, src)
    headers = _stringify_kv_map(raw.get("headers"), "headers", name, src)

    if raw_type:
        transport = raw_type.strip().lower()
    elif command:
        transport = "stdio"
    else:
        transport = "sse" if (url and "/sse" in url.lower()) else "http"

    return ServerConfig(
        name=name.strip(),
        source_path=src,
        transport=transport,
        command=command,
        args=args,
        url=url,
        cwd=cwd,
        env=env,
        headers=headers,
    )


def parse_mcp_configs(config_paths: list[Path] | tuple[Path, ...]) -> ParsedConfigs:
    """Parse one or more standard MCP JSON config files into normalized ServerConfigs."""
    if not config_paths:
        raise UnableError("E_NO_CONFIGS", "At least one MCP config path is required.")

    sources: list[dict[str, str]] = []
    servers: dict[str, ServerConfig] = {}

    for path in config_paths:
        data, _raw_bytes, _raw_text, digest = read_json_file(path, label="MCP config")
        src = format_display_path(path)
        sources.append({"path": src, "sha256": digest})

        if not isinstance(data, dict):
            raise UnableError("E_INVALID_CONFIG_SCHEMA", f"MCP config root must be a JSON object: {src}")

        containers: list[tuple[str, Any]] = []
        if "mcpServers" in data:
            containers.append(("mcpServers", data["mcpServers"]))
        if "servers" in data:
            containers.append(("servers", data["servers"]))

        if not containers:
            raise UnableError(
                "E_INVALID_CONFIG_SCHEMA",
                f"MCP config must contain a top-level 'mcpServers' or 'servers' object: {src}",
            )

        for key_name, mapping in containers:
            if not isinstance(mapping, dict):
                raise UnableError(
                    "E_INVALID_CONFIG_SCHEMA",
                    f"Top-level '{key_name}' must be a JSON object in {src}",
                )
            for server_name, raw_entry in mapping.items():
                normalized = _normalize_server_entry(server_name, raw_entry, src)
                if normalized.name in servers:
                    raise UnableError(
                        "E_DUPLICATE_SERVER",
                        f"Duplicate server '{normalized.name}' found across config inputs (conflict in {src})",
                    )
                servers[normalized.name] = normalized

    sorted_servers = dict(sorted(servers.items(), key=lambda kv: kv[0]))
    return ParsedConfigs(sources=tuple(sources), servers=sorted_servers)


def _make_description_preview(description: str) -> str:
    """Build a bounded, redacted description preview for offline ML001 diff snippets."""
    cleaned = redact_text(description.replace("\r\n", "\n").replace("\r", "\n"), scrub_secret_tokens=True)
    lines = cleaned.split("\n")
    truncated = False
    if len(lines) > DESCRIPTION_PREVIEW_MAX_LINES:
        lines = lines[:DESCRIPTION_PREVIEW_MAX_LINES]
        truncated = True
    joined = "\n".join(lines)
    if len(joined) > DESCRIPTION_PREVIEW_MAX_CHARS:
        joined = joined[: DESCRIPTION_PREVIEW_MAX_CHARS - 3].rstrip() + "..."
    elif truncated:
        joined = joined.rstrip() + "\n..."
    return joined


def _normalize_tool(server: str, raw: Any, src: str) -> ToolDefinition:
    if not isinstance(raw, dict):
        raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Tool entry for server '{server}' must be an object in {src}")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Tool entry for server '{server}' missing non-empty 'name' in {src}")

    description = raw.get("description", "")
    if description is None:
        description = ""
    if not isinstance(description, str):
        raise UnableError(
            "E_INVALID_CATALOG_SCHEMA",
            f"Tool '{server}/{name}' field 'description' must be a string in {src}",
        )

    schema = raw.get("inputSchema")
    if schema is None and "input_schema" in raw:
        schema = raw.get("input_schema")
    if schema is None:
        schema = {}
    if not isinstance(schema, dict):
        raise UnableError(
            "E_INVALID_CATALOG_SCHEMA",
            f"Tool '{server}/{name}' field 'inputSchema' must be a JSON object in {src}",
        )

    desc_sha = sha256_text(description)
    schema_sha = sha256_bytes(canonical_json_bytes(schema))
    tool_sha = sha256_bytes(
        canonical_json_bytes(
            {
                "name": name.strip(),
                "description_sha256": desc_sha,
                "input_schema_sha256": schema_sha,
            }
        )
    )
    return ToolDefinition(
        server=server.strip() or "default",
        name=name.strip(),
        description=description,
        input_schema=schema,
        description_sha256=desc_sha,
        input_schema_sha256=schema_sha,
        tool_sha256=tool_sha,
        description_preview=_make_description_preview(description),
    )


def _add_tool(bucket: dict[str, dict[str, ToolDefinition]], tool: ToolDefinition, src: str) -> None:
    srv_map = bucket.setdefault(tool.server, {})
    if tool.name in srv_map:
        raise UnableError(
            "E_DUPLICATE_TOOL",
            f"Duplicate tool '{tool.name}' under server '{tool.server}' in {src}",
        )
    srv_map[tool.name] = tool


def _extract_tools_from_object(
    obj: Any,
    bucket: dict[str, dict[str, ToolDefinition]],
    src: str,
    allow_cassette_skip: bool = False,
) -> int:
    """Extract tool definitions from a single parsed JSON object; returns count added."""
    if not isinstance(obj, dict):
        raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Catalog entry must be a JSON object in {src}")

    added = 0

    # 1. Multi-server catalog: {"servers": {"github": {"tools": [...]} | [...]}}
    if "servers" in obj and isinstance(obj["servers"], dict):
        for srv_name, srv_val in obj["servers"].items():
            if not isinstance(srv_name, str) or not srv_name.strip():
                raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Invalid server key in catalog {src}")
            if isinstance(srv_val, list):
                tools_list = srv_val
            elif isinstance(srv_val, dict) and isinstance(srv_val.get("tools"), list):
                tools_list = srv_val["tools"]
            elif isinstance(srv_val, dict) and isinstance(srv_val.get("result"), dict) and isinstance(
                srv_val["result"].get("tools"), list
            ):
                tools_list = srv_val["result"]["tools"]
            else:
                raise UnableError(
                    "E_INVALID_CATALOG_SCHEMA",
                    f"Server '{srv_name}' in catalog {src} must map to a tool list or object with 'tools'",
                )
            for item in tools_list:
                _add_tool(bucket, _normalize_tool(srv_name, item, src), src)
                added += 1
        return added

    # Cassette entry filtering: skip non-tools/list RPC records if method is explicitly another RPC
    method = obj.get("method")
    if allow_cassette_skip and isinstance(method, str) and method != "tools/list":
        return 0

    default_server = obj.get("server") or obj.get("server_name") or "default"
    if not isinstance(default_server, str) or not default_server.strip():
        default_server = "default"

    # 2. Direct {"tools": [...]}
    if "tools" in obj:
        if not isinstance(obj["tools"], list):
            raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Catalog field 'tools' must be a list in {src}")
        for item in obj["tools"]:
            srv = item.get("server") if isinstance(item, dict) and isinstance(item.get("server"), str) else default_server
            _add_tool(bucket, _normalize_tool(srv, item, src), src)
            added += 1
        return added

    # 3. JSON-RPC {"result": {"tools": [...]}} or cassette {"response": {"result": {"tools": [...]}}}
    result_obj = obj.get("result")
    if result_obj is None and isinstance(obj.get("response"), dict):
        result_obj = obj["response"].get("result")
    if isinstance(result_obj, dict) and isinstance(result_obj.get("tools"), list):
        for item in result_obj["tools"]:
            srv = item.get("server") if isinstance(item, dict) and isinstance(item.get("server"), str) else default_server
            _add_tool(bucket, _normalize_tool(srv, item, src), src)
            added += 1
        return added

    # 4. Single tool object in JSONL: {"server": "...", "name": "...", "description": "...", "inputSchema": {...}}
    if "name" in obj and ("description" in obj or "inputSchema" in obj or "input_schema" in obj):
        _add_tool(bucket, _normalize_tool(default_server, obj, src), src)
        return 1

    if allow_cassette_skip:
        return 0

    raise UnableError(
        "E_INVALID_CATALOG_SCHEMA",
        f"Unrecognized tools/list catalog structure in {src}; expected 'tools', 'servers', 'result.tools', or JSONL records",
    )


def parse_tools_catalog(path: Path) -> ParsedCatalog:
    """Parse an exported tools/list JSON or JSONL catalog file."""
    raw_bytes, raw_text = read_text_file(path, label="tools catalog")
    src = format_display_path(path)
    digest = sha256_bytes(raw_bytes)
    stripped = raw_text.strip()
    if not stripped:
        raise UnableError("E_INVALID_CATALOG_SCHEMA", f"Tools catalog is empty: {src}")

    bucket: dict[str, dict[str, ToolDefinition]] = {}
    is_jsonl = path.suffix.lower() == ".jsonl"

    if not is_jsonl:
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            # Fallback: allow newline-delimited JSON even if extension isn't .jsonl when multiple lines exist
            lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
            if len(lines) > 1:
                is_jsonl = True
            else:
                raise UnableError(
                    "E_MALFORMED_JSON",
                    f"Malformed JSON in {src} at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                ) from exc
        else:
            if isinstance(data, list):
                for item in data:
                    _extract_tools_from_object(item, bucket, src, allow_cassette_skip=False)
            else:
                _extract_tools_from_object(data, bucket, src, allow_cassette_skip=False)

    if is_jsonl:
        total_added = 0
        for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise UnableError(
                    "E_MALFORMED_JSON",
                    f"Malformed JSONL in {src} at line {line_no}: {exc.msg}",
                ) from exc
            total_added += _extract_tools_from_object(entry, bucket, src, allow_cassette_skip=True)
        if total_added == 0:
            raise UnableError(
                "E_INVALID_CATALOG_SCHEMA",
                f"No tools/list tool definitions found in JSONL catalog: {src}",
            )

    sorted_bucket: dict[str, dict[str, ToolDefinition]] = {}
    for srv in sorted(bucket.keys()):
        sorted_bucket[srv] = dict(sorted(bucket[srv].items(), key=lambda kv: kv[0]))

    return ParsedCatalog(
        source_path=src,
        source_sha256=digest,
        tools_by_server=sorted_bucket,
    )
