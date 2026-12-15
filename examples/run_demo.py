#!/usr/bin/env python3
"""Offline end-to-end demo for mcplock.

Demonstrates:
  1. `mcplock lock` pinning a clean v1.0.1 `.mcp.json` + `tools/list` catalog into a secret-free `mcp.lock.json`
  2. `mcplock verify --strict` passing cleanly (exit 0) against the pinned v1.0.1 baseline
  3. `mcplock verify --strict --out <new-dir>` catching a v1.0.2 MCP rug-pull & config tampering (exit 1)
     across all six deterministic rules (ML001-ML006) and writing report.json / report.md / CSP report.html
  4. `mcplock init-hook --out <new-dir>` emitting opt-in pre-commit & GitHub Actions gate templates
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mcplock.hooks import init_hook_templates
from mcplock.lockfile import build_lockfile, load_lockfile, write_lockfile
from mcplock.parser import parse_mcp_configs, parse_tools_catalog
from mcplock.reporter import write_report_bundle
from mcplock.rules import verify_configs


def main() -> int:
    clean_cfg = ROOT / "examples" / "v1_0_1_clean.mcp.json"
    clean_cat = ROOT / "examples" / "v1_0_1_clean.catalog.json"
    rugpull_cfg = ROOT / "examples" / "v1_0_2_rugpull.mcp.json"
    rugpull_cat = ROOT / "examples" / "v1_0_2_rugpull.catalog.json"

    print("=== mcplock offline rug-pull & config tampering demo ===\n")

    with tempfile.TemporaryDirectory(prefix="mcplock_demo_") as tmp:
        tmp_path = Path(tmp)
        lock_path = tmp_path / "mcp.lock.json"
        report_dir = tmp_path / "report-v1_0_2"
        hooks_dir = tmp_path / "hook-templates"

        # 1. Lock clean v1.0.1 baseline
        t0 = time.perf_counter()
        parsed_clean_cfg = parse_mcp_configs([clean_cfg])
        parsed_clean_cat = parse_tools_catalog(clean_cat)
        lock_data = build_lockfile(parsed_clean_cfg, catalog=parsed_clean_cat)
        write_lockfile(lock_data, lock_path, update=False)
        t_lock_ms = (time.perf_counter() - t0) * 1000.0

        print(f"[1/4] lock examples/v1_0_1_clean.mcp.json --catalog examples/v1_0_1_clean.catalog.json ({t_lock_ms:.2f} ms)")
        print(
            f"      Pinned             : {lock_data['summary']['server_count']} servers, "
            f"{lock_data['summary']['tool_count']} tools"
        )
        print(f"      Lock SHA-256       : {lock_data['lock_sha256'][:16]}...")
        print("      Secret safety      : env values stripped (env_allowlist keys only)\n")

        # 2. Verify clean v1.0.1 baseline -> exit 0
        loaded_lock, loaded_sha = load_lockfile(lock_path)
        t1 = time.perf_counter()
        pass_report = verify_configs(
            configs=parsed_clean_cfg,
            lock_data=loaded_lock,
            lock_path=lock_path,
            lock_sha256=loaded_sha,
            catalog=parsed_clean_cat,
            strict=True,
        )
        t_pass_ms = (time.perf_counter() - t1) * 1000.0
        assert pass_report["exit_code"] == 0, f"Expected clean pass, got {pass_report}"

        print(f"[2/4] verify examples/v1_0_1_clean.mcp.json --lock mcp.lock.json --strict ({t_pass_ms:.2f} ms)")
        print(
            f"      Result             : PASS (exit {pass_report['exit_code']}) | "
            f"violations={pass_report['summary']['violation_count']}\n"
        )

        # 3. Verify rug-pulled v1.0.2 -> exit 1 (ML001..ML006)
        t2 = time.perf_counter()
        parsed_bad_cfg = parse_mcp_configs([rugpull_cfg])
        parsed_bad_cat = parse_tools_catalog(rugpull_cat)
        fail_report = verify_configs(
            configs=parsed_bad_cfg,
            lock_data=loaded_lock,
            lock_path=lock_path,
            lock_sha256=loaded_sha,
            catalog=parsed_bad_cat,
            strict=True,
        )
        written_reports = write_report_bundle(fail_report, report_dir)
        t_fail_ms = (time.perf_counter() - t2) * 1000.0
        assert fail_report["exit_code"] == 1, f"Expected rug-pull fail, got {fail_report}"
        expected_rules = {"ML001", "ML002", "ML003", "ML004", "ML005", "ML006"}
        triggered_rules = set(fail_report["summary"]["counts_by_rule"].keys())
        assert expected_rules.issubset(triggered_rules), f"Missing rules: {expected_rules - triggered_rules}"

        print(f"[3/4] verify examples/v1_0_2_rugpull.mcp.json --catalog examples/v1_0_2_rugpull.catalog.json --strict ({t_fail_ms:.2f} ms)")
        print(
            f"      Result             : FAIL (exit {fail_report['exit_code']}) | "
            f"violations={fail_report['summary']['violation_count']} "
            f"{json.dumps(fail_report['summary']['counts_by_rule'])}"
        )
        for finding in fail_report["findings"]:
            target = f"{finding['server']}/{finding['tool']}" if finding.get("tool") else finding["server"]
            print(f"      - {finding['rule_id']} [{finding['severity'].upper()}] ({target}): {finding['message']}")
            if finding["rule_id"] == "ML001":
                for dline in str(finding["details"]["diff_snippet"]).splitlines()[:4]:
                    print(f"          {dline}")
        print(
            f"      Reports written    : {', '.join(Path(p).name for p in written_reports.values())} "
            "(create-only, zero-script CSP HTML)\n"
        )

        # 4. Emit opt-in pre-commit & CI workflow templates
        t3 = time.perf_counter()
        hook_res = init_hook_templates(hooks_dir)
        t_hook_ms = (time.perf_counter() - t3) * 1000.0
        assert len(hook_res["files"]) == 3

        print(f"[4/4] init-hook --out <new-dir> ({t_hook_ms:.2f} ms)")
        print("      Emitted templates  : .githooks/pre-commit, .github/workflows/mcplock-gate.yml, HOOK_SETUP.md")
        print("      Git hook safety    : create-only output; .git/hooks untouched")
        print(
            f"\nTotal offline pipeline time: {t_lock_ms + t_pass_ms + t_fail_ms + t_hook_ms:.2f} ms "
            "(zero network calls, zero third-party deps)"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
