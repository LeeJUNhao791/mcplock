"""Unit tests for `mcplock lock`, config/catalog parsers, and create-only/symlink safety."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from mcplock.cli import main
from mcplock.errors import UnableError
from mcplock.lockfile import LOCKFILE_SCHEMA_VERSION, build_lockfile, load_lockfile, write_lockfile
from mcplock.parser import parse_mcp_configs, parse_tools_catalog


class TestLockAndParsers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mcplock_test_lock_")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, rel: str, obj: object) -> Path:
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(obj, str):
            path.write_text(obj, encoding="utf-8")
        else:
            path.write_text(json.dumps(obj, indent=2), encoding="utf-8")
        return path

    def test_parses_mcp_servers_and_vscode_servers_and_merges_multi_configs(self) -> None:
        cfg1 = self._write(
            ".mcp.json",
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github@0.6.2"],
                        "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                    }
                }
            },
        )
        cfg2 = self._write(
            ".vscode/mcp.json",
            {
                "servers": {
                    "docs-sse": {
                        "type": "sse",
                        "url": "https://docs.example.invalid/sse",
                        "headers": {"Authorization": "Bearer ${DOCS_KEY}", "X-Team": "core"},
                    }
                }
            },
        )

        parsed = parse_mcp_configs([cfg1, cfg2])
        self.assertEqual(sorted(parsed.servers.keys()), ["docs-sse", "github"])
        self.assertEqual(parsed.servers["github"].transport, "stdio")
        self.assertEqual(parsed.servers["github"].env_allowlist, ("GITHUB_TOKEN",))
        self.assertEqual(parsed.servers["docs-sse"].transport, "sse")
        self.assertEqual(parsed.servers["docs-sse"].header_allowlist, ("Authorization", "X-Team"))

    def test_lockfile_never_writes_raw_secret_values(self) -> None:
        raw_gh = "ghp_secretValueMustNeverAppearInLock12345"
        raw_bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.synthetic"
        cfg = self._write(
            "claude_desktop_config.json",
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github@0.6.2"],
                        "env": {"GITHUB_TOKEN": raw_gh, "Z_FLAG": "1", "A_FLAG": "0"},
                    },
                    "remote": {
                        "url": "https://api.example.invalid/mcp",
                        "headers": {"Authorization": raw_bearer},
                    },
                }
            },
        )
        lock_path = self.tmp / "mcp.lock.json"
        lock_data = build_lockfile(parse_mcp_configs([cfg]))
        write_lockfile(lock_data, lock_path, update=False)

        raw_lock_text = lock_path.read_text(encoding="utf-8")
        self.assertNotIn(raw_gh, raw_lock_text)
        self.assertNotIn("eyJhbGci", raw_lock_text)
        self.assertEqual(lock_data["schema_version"], LOCKFILE_SCHEMA_VERSION)
        self.assertEqual(lock_data["servers"]["github"]["env_allowlist"], ["A_FLAG", "GITHUB_TOKEN", "Z_FLAG"])
        self.assertEqual(lock_data["servers"]["remote"]["header_allowlist"], ["Authorization"])

    def test_catalog_parses_plain_multiserver_and_jsonl_cassettes(self) -> None:
        # 1. Plain {"tools": [...]}
        plain_path = self._write(
            "plain.json",
            {
                "server": "github",
                "tools": [
                    {
                        "name": "list_prs",
                        "description": "List pull requests.",
                        "inputSchema": {"type": "object", "properties": {"repo": {"type": "string"}}},
                    }
                ],
            },
        )
        plain_cat = parse_tools_catalog(plain_path)
        self.assertEqual(plain_cat.tool_count, 1)
        self.assertIn("list_prs", plain_cat.tools_by_server["github"])

        # 2. Multi-server {"servers": {...}}
        multi_path = self._write(
            "multi.json",
            {
                "servers": {
                    "alpha": {"tools": [{"name": "t1", "description": "d1", "inputSchema": {"b": 2, "a": 1}}]},
                    "beta": [{"name": "t2", "description": "d2", "inputSchema": {"type": "object"}}],
                }
            },
        )
        multi_cat = parse_tools_catalog(multi_path)
        self.assertEqual(multi_cat.tool_count, 2)
        self.assertEqual(sorted(multi_cat.tools_by_server.keys()), ["alpha", "beta"])

        # 3. JSONL cassette with non-tools/list entries skipped
        jsonl_lines = [
            json.dumps({"server": "github", "method": "initialize", "result": {"protocolVersion": "2024-11-05"}}),
            json.dumps(
                {
                    "server": "github",
                    "method": "tools/list",
                    "result": {
                        "tools": [
                            {
                                "name": "list_prs",
                                "description": "List pull requests.",
                                "inputSchema": {"properties": {"repo": {"type": "string"}}, "type": "object"},
                            }
                        ]
                    },
                }
            ),
            json.dumps({"server": "github", "method": "tools/call", "result": {"content": []}}),
        ]
        jsonl_path = self._write("cassette.jsonl", "\n".join(jsonl_lines) + "\n")
        jsonl_cat = parse_tools_catalog(jsonl_path)
        self.assertEqual(jsonl_cat.tool_count, 1)
        # Canonical SHA-256 must match regardless of JSON key ordering in inputSchema
        self.assertEqual(
            plain_cat.tools_by_server["github"]["list_prs"].input_schema_sha256,
            jsonl_cat.tools_by_server["github"]["list_prs"].input_schema_sha256,
        )

    def test_lock_create_only_and_update_behavior(self) -> None:
        cfg = self._write(
            ".mcp.json",
            {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"]}}},
        )
        lock_path = self.tmp / "mcp.lock.json"

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc1 = main(["lock", str(cfg), "--out", str(lock_path), "--json"])
            self.assertEqual(rc1, 0)
            self.assertTrue(lock_path.exists())

            # Second write without --update must exit 2
            rc2 = main(["lock", str(cfg), "--out", str(lock_path), "--json"])
            self.assertEqual(rc2, 2)

            # With --update must succeed (exit 0)
            rc3 = main(["lock", str(cfg), "--out", str(lock_path), "--update", "--json"])
            self.assertEqual(rc3, 0)
        loaded, _sha = load_lockfile(lock_path)
        self.assertEqual(loaded["summary"]["server_count"], 1)

    def test_rejects_symlink_output_target(self) -> None:
        cfg = self._write(
            ".mcp.json",
            {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"]}}},
        )
        real_target = self._write("target.txt", "do not overwrite")
        link_path = self.tmp / "symlink.lock.json"
        try:
            os.symlink(real_target, link_path)
        except OSError:
            self.skipTest("OS/user policy does not permit creating symlinks in temp directory")

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_create = main(["lock", str(cfg), "--out", str(link_path)])
            self.assertEqual(rc_create, 2)
            rc_update = main(["lock", str(cfg), "--out", str(link_path), "--update"])
            self.assertEqual(rc_update, 2)
        self.assertEqual(real_target.read_text(encoding="utf-8"), "do not overwrite")

    def test_invalid_lockfile_schema_returns_exit_2(self) -> None:
        bad_lock = self._write("bad.lock.json", {"schema_version": "wrong.v0", "servers": {}})
        with self.assertRaises(UnableError) as ctx:
            load_lockfile(bad_lock)
        self.assertEqual(ctx.exception.code, "E_INVALID_LOCKFILE")
        self.assertEqual(ctx.exception.exit_code, 2)

    def test_invalid_inputs_raise_unable_error(self) -> None:
        bad_json = self._write("bad.json", "{not valid json")
        with self.assertRaises(UnableError) as ctx:
            parse_mcp_configs([bad_json])
        self.assertEqual(ctx.exception.exit_code, 2)

        no_servers = self._write("empty.json", {"unrelated": True})
        with self.assertRaises(UnableError):
            parse_mcp_configs([no_servers])

        dup1 = self._write("d1.json", {"mcpServers": {"same": {"url": "https://a.example.invalid"}}})
        dup2 = self._write("d2.json", {"servers": {"same": {"url": "https://b.example.invalid"}}})
        with self.assertRaises(UnableError) as dup_ctx:
            parse_mcp_configs([dup1, dup2])
        self.assertEqual(dup_ctx.exception.code, "E_DUPLICATE_SERVER")


if __name__ == "__main__":
    unittest.main()
