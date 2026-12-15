"""Command-line interface for mcplock with strict 3-state exit contract (0 / 1 / 2)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from mcplock import __version__
from mcplock.errors import McplockError, UnableError
from mcplock.hooks import init_hook_templates
from mcplock.lockfile import build_lockfile, load_lockfile, write_lockfile
from mcplock.parser import parse_mcp_configs, parse_tools_catalog
from mcplock.reporter import write_report_bundle
from mcplock.rules import verify_configs
from mcplock.safety import format_display_path, redact_data, redact_text


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises UnableError instead of printing raw usage and exiting inconsistently."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="mcplock",
        description=(
            "The package-lock.json for AI Agent MCP configs: pin .mcp.json commands, "
            "tools/list schemas, and env allowlists offline to stop MCP rug-pulls and config tampering."
        ),
    )
    parser.add_argument("--version", action="version", version=f"mcplock {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # 1. lock
    p_lock = sub.add_parser(
        "lock",
        help="Pin MCP config files and optional tools/list catalog into a secret-free mcp.lock.json.",
    )
    p_lock.add_argument("config_paths", nargs="+", help="One or more MCP config JSON files.")
    p_lock.add_argument("--out", required=True, help="Output lockfile path (refuses overwrite unless --update).")
    p_lock.add_argument("--catalog", default=None, help="Optional exported tools/list JSON or JSONL catalog.")
    p_lock.add_argument("--update", action="store_true", help="Explicitly allow updating an existing non-symlink lockfile.")
    p_lock.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output.")

    # 2. verify
    p_verify = sub.add_parser(
        "verify",
        help="Verify MCP config files and optional tools/list catalog against a lockfile (exit 0/1/2).",
    )
    p_verify.add_argument("config_paths", nargs="+", help="One or more MCP config JSON files to verify.")
    p_verify.add_argument("--lock", required=True, help="Path to pinned mcp.lock.json.")
    p_verify.add_argument("--catalog", default=None, help="Optional exported tools/list JSON or JSONL catalog.")
    p_verify.add_argument("--strict", action="store_true", help="Fail if lockfile pins tools but --catalog is omitted.")
    p_verify.add_argument("--out", default=None, help="Create-only directory for report.json, report.md, report.html.")
    p_verify.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output.")

    # 3. init-hook
    p_hook = sub.add_parser(
        "init-hook",
        help="Emit ready-to-use .githooks/pre-commit and GitHub Actions gate templates into a create-only directory.",
    )
    p_hook.add_argument("--out", required=True, help="Brand-new create-only output directory.")
    p_hook.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output.")

    return parser


def _print_json(obj: dict[str, Any], stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    safe = redact_data(obj, scrub_secret_tokens=True)
    target.write(json.dumps(safe, indent=2, ensure_ascii=False) + "\n")


def _print_verify_text(report: dict[str, Any], written_files: dict[str, str] | None) -> None:
    summary = report["summary"]
    status_tag = "PASS" if report["exit_code"] == 0 else "FAIL"
    print(
        f"[{status_tag}] mcplock verify ({report['elapsed_ms']} ms) | "
        f"servers={summary['servers_checked']}/{summary['servers_locked']} "
        f"tools={summary['tools_checked']}/{summary['tools_locked']} "
        f"violations={summary['violation_count']}"
    )
    for item in report.get("findings", []):
        target = f"{item['server']}/{item['tool']}" if item.get("tool") else item["server"]
        print(f"  - {item['rule_id']} [{item['severity'].upper()}] ({target}): {item['message']}")
        if item["rule_id"] == "ML001":
            details = item.get("details") or {}
            snippet = details.get("diff_snippet")
            if snippet:
                for line in str(snippet).splitlines():
                    print(f"      {line}")
    if summary.get("skipped_checks"):
        print(f"  [NOTE] Skipped checks: {', '.join(summary['skipped_checks'])} (pass --strict to enforce)")
    if written_files:
        print(f"  [REPORT] Written create-only reports: {', '.join(written_files.values())}")


def _cmd_lock(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    configs = parse_mcp_configs([Path(p) for p in args.config_paths])
    catalog = parse_tools_catalog(Path(args.catalog)) if args.catalog else None
    lock_data = build_lockfile(configs, catalog=catalog)
    out_path = write_lockfile(lock_data, Path(args.out), update=bool(args.update))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    result = {
        "status": "ok",
        "exit_code": 0,
        "mcplock_version": __version__,
        "lock_path": format_display_path(out_path),
        "updated": bool(args.update),
        "elapsed_ms": elapsed_ms,
        "summary": lock_data["summary"],
        "lock_sha256": lock_data["lock_sha256"],
    }
    if args.as_json:
        _print_json(result)
    else:
        s = lock_data["summary"]
        print(
            f"[OK] Locked {s['server_count']} server(s) and {s['tool_count']} tool(s) "
            f"-> {result['lock_path']} ({elapsed_ms} ms, sha256={lock_data['lock_sha256'][:12]})"
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    configs = parse_mcp_configs([Path(p) for p in args.config_paths])
    lock_path = Path(args.lock)
    lock_data, lock_sha = load_lockfile(lock_path)
    catalog = parse_tools_catalog(Path(args.catalog)) if args.catalog else None

    report = verify_configs(
        configs=configs,
        lock_data=lock_data,
        lock_path=lock_path,
        lock_sha256=lock_sha,
        catalog=catalog,
        strict=bool(args.strict),
    )

    written_files: dict[str, str] | None = None
    if args.out:
        written_files = write_report_bundle(report, Path(args.out))
        report["written_reports"] = written_files

    if args.as_json:
        _print_json(report)
    else:
        _print_verify_text(report, written_files)

    return int(report["exit_code"])


def _cmd_init_hook(args: argparse.Namespace) -> int:
    result = init_hook_templates(Path(args.out))
    result["exit_code"] = 0
    if args.as_json:
        _print_json(result)
    else:
        print(f"[OK] Emitted hook & CI templates into {result['out_dir']}:")
        for fpath in result["files"]:
            print(f"  - {fpath}")
        print("  (Note: .git/hooks was not modified automatically.)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (pass/ok), 1 (fail), or 2 (unable)."""
    arg_list = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in arg_list
    parser = _build_parser()

    try:
        args = parser.parse_args(arg_list)
        if args.command == "lock":
            return _cmd_lock(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "init-hook":
            return _cmd_init_hook(args)
        raise UnableError("E_UNKNOWN_COMMAND", f"Unknown command: {args.command}")
    except McplockError as exc:
        err_payload = {
            "status": "unable",
            "exit_code": exc.exit_code,
            "error": {
                "code": exc.code,
                "message": redact_text(exc.message, scrub_secret_tokens=True),
            },
        }
        if want_json:
            _print_json(err_payload, stream=sys.stdout)
        else:
            sys.stderr.write(f"[UNABLE] {exc.code}: {err_payload['error']['message']}\n")
        return exc.exit_code
    except SystemExit as exc:
        # Handle --help / --version cleanly (code 0); map any non-zero argparse exit to 2.
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
