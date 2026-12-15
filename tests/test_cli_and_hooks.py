"""End-to-end CLI exit-contract (0/1/2), init-hook, and offline demo tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-B", "-m", "mcplock", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestCliAndHooks(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mcplock_test_cli_")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_version_flag(self) -> None:
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("mcplock 0.1.0-preview.1", proc.stdout)

    def test_full_cli_three_state_exit_contract(self) -> None:
        clean_cfg = ROOT / "examples" / "v1_0_1_clean.mcp.json"
        clean_cat = ROOT / "examples" / "v1_0_1_clean.catalog.json"
        bad_cfg = ROOT / "examples" / "v1_0_2_rugpull.mcp.json"
        bad_cat = ROOT / "examples" / "v1_0_2_rugpull.catalog.json"
        lock_file = self.tmp / "mcp.lock.json"
        report_dir = self.tmp / "rep-out"

        # 1. lock -> 0
        p_lock = _run_cli("lock", str(clean_cfg), "--catalog", str(clean_cat), "--out", str(lock_file), "--json")
        self.assertEqual(p_lock.returncode, 0, p_lock.stderr)
        lock_res = json.loads(p_lock.stdout)
        self.assertEqual(lock_res["status"], "ok")
        self.assertEqual(lock_res["summary"]["server_count"], 3)
        self.assertEqual(lock_res["summary"]["tool_count"], 6)

        # 2. verify clean -> 0
        p_pass = _run_cli(
            "verify", str(clean_cfg), "--lock", str(lock_file), "--catalog", str(clean_cat), "--strict", "--json"
        )
        self.assertEqual(p_pass.returncode, 0, p_pass.stderr)
        pass_res = json.loads(p_pass.stdout)
        self.assertEqual(pass_res["status"], "pass")

        # 3. verify rugpull -> 1 + create-only report bundle
        p_fail = _run_cli(
            "verify",
            str(bad_cfg),
            "--lock",
            str(lock_file),
            "--catalog",
            str(bad_cat),
            "--strict",
            "--out",
            str(report_dir),
            "--json",
        )
        self.assertEqual(p_fail.returncode, 1, p_fail.stderr)
        fail_res = json.loads(p_fail.stdout)
        self.assertEqual(fail_res["status"], "fail")
        self.assertEqual(
            set(fail_res["summary"]["counts_by_rule"].keys()),
            {"ML001", "ML002", "ML003", "ML004", "ML005", "ML006"},
        )
        self.assertTrue((report_dir / "report.json").is_file())
        self.assertTrue((report_dir / "report.md").is_file())
        self.assertTrue((report_dir / "report.html").is_file())

        # 4. verify with existing --out dir -> 2 (create-only enforcement)
        p_exists = _run_cli(
            "verify",
            str(bad_cfg),
            "--lock",
            str(lock_file),
            "--catalog",
            str(bad_cat),
            "--out",
            str(report_dir),
            "--json",
        )
        self.assertEqual(p_exists.returncode, 2)
        err_res = json.loads(p_exists.stdout)
        self.assertEqual(err_res["error"]["code"], "E_OUTPUT_EXISTS")

        # 5. verify with missing file -> 2
        p_missing = _run_cli("verify", str(self.tmp / "missing.json"), "--lock", str(lock_file), "--json")
        self.assertEqual(p_missing.returncode, 2)
        self.assertEqual(json.loads(p_missing.stdout)["error"]["code"], "E_INPUT_NOT_FOUND")

        # 6. invalid CLI args -> 2
        p_bad_args = _run_cli("verify", "--unknown-flag")
        self.assertEqual(p_bad_args.returncode, 2)

    def test_init_hook_create_only(self) -> None:
        hooks_dir = self.tmp / "hooks-out"
        p_ok = _run_cli("init-hook", "--out", str(hooks_dir), "--json")
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        payload = json.loads(p_ok.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue((hooks_dir / ".githooks" / "pre-commit").is_file())
        self.assertTrue((hooks_dir / ".github" / "workflows" / "mcplock-gate.yml").is_file())
        self.assertTrue((hooks_dir / "HOOK_SETUP.md").is_file())

        # Re-running against same directory must fail with exit 2
        p_dup = _run_cli("init-hook", "--out", str(hooks_dir), "--json")
        self.assertEqual(p_dup.returncode, 2)
        self.assertEqual(json.loads(p_dup.stdout)["error"]["code"], "E_OUTPUT_EXISTS")

    def test_examples_run_demo_script(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "examples" / "run_demo.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS (exit 0)", proc.stdout)
        self.assertIn("FAIL (exit 1)", proc.stdout)
        self.assertIn("ML001", proc.stdout)
        self.assertIn("ML006", proc.stdout)


if __name__ == "__main__":
    unittest.main()
