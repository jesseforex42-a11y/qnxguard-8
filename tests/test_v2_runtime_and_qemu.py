"""Fault-injected unit & CLI tests for QNXGuard 8.0 v2.0 runtime deadlock, APS, .kev, QEMU preflight & auto-fix."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

from qnxguard.qemu_orchestrator import generate_autofix_patch, run_qemu_preflight
from qnxguard.runtime_audit import analyze_aps_snapshot, analyze_kev_trace, analyze_pidin_snapshot

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "qnx8-motor-controller"


class TestQnxGuardV2RuntimeAndQemu(unittest.TestCase):
    def test_pidin_detects_circular_ipc_deadlock_and_priority_inversion(self) -> None:
        raw = (EXAMPLES / "pidin_deadlock_snapshot.txt").read_text(encoding="utf-8")
        res = analyze_pidin_snapshot(raw)
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertEqual(res["deadlock_cycles"], 1)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("QNX-RT-DEADLOCK-01", rule_ids)
        self.assertIn("QNX-RT-PRIOINV-01", rule_ids)
        self.assertIn("QNX-RT-PRIO-01", rule_ids)
        self.assertIn("QNX-RT-ROOT-01", rule_ids)

    def test_pidin_clean_target_passes(self) -> None:
        raw = (EXAMPLES / "pidin_clean_snapshot.txt").read_text(encoding="utf-8")
        res = analyze_pidin_snapshot(raw)
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)

    def test_aps_detects_bankruptcy_and_saturation(self) -> None:
        raw = (EXAMPLES / "aps_starvation_snapshot.txt").read_text(encoding="utf-8")
        res = analyze_aps_snapshot(raw)
        self.assertEqual(res["verdict"], "BLOCK")
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("QNX-APS-01", rule_ids)
        self.assertIn("QNX-APS-02", rule_ids)

    def test_aps_clean_partitions_pass(self) -> None:
        raw = (EXAMPLES / "aps_clean_snapshot.txt").read_text(encoding="utf-8")
        res = analyze_aps_snapshot(raw)
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["score"], 100)

    def test_kev_trace_detects_isr_storm_and_msgsend_spike(self) -> None:
        raw = (EXAMPLES / "kev_isr_storm_trace.txt").read_text(encoding="utf-8")
        res = analyze_kev_trace(raw, isr_limit_us=50.0, msg_limit_us=500.0)
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertEqual(len(res["isr_violations"]), 1)
        self.assertEqual(len(res["msgsend_violations"]), 1)

    def test_autofix_patches_buildfile_and_c_file(self) -> None:
        build_raw = (EXAMPLES / "qnx8_x86_64_qemu_vulnerable.build").read_text(encoding="utf-8")
        res_b = generate_autofix_patch("qnx8_x86_64_qemu_vulnerable.build", build_raw)
        self.assertTrue(res_b["changed"])
        self.assertIn("--- a/qnx8_x86_64_qemu_vulnerable.build", res_b["unified_diff"])
        self.assertNotIn("\nqconn ", res_b["patched_content"])

        c_raw = (EXAMPLES / "motor_resmgr_vulnerable.c").read_text(encoding="utf-8")
        res_c = generate_autofix_patch("motor_resmgr_vulnerable.c", c_raw)
        self.assertTrue(res_c["changed"])
        self.assertIn("O_NONBLOCK", res_c["patched_content"])
        self.assertIn("0660", res_c["patched_content"])

    def test_qemu_preflight_discovers_real_host_tools_and_buildfiles(self) -> None:
        res = run_qemu_preflight(ROOT)
        self.assertGreaterEqual(len(res["discovered_buildfiles"]), 2)
        self.assertIn("qemu-system-x86_64", res["recommended_qemu_command"])
        self.assertIn("qnxguard pidin -", res["live_target_collect_command"])

    def test_cli_stdin_piping_for_live_pidin_stream(self) -> None:
        raw = (EXAMPLES / "pidin_deadlock_snapshot.txt").read_text(encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "qnxguard", "pidin", "-"],
            input=raw,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "BLOCK")
        self.assertEqual(payload["deadlock_cycles"], 1)


if __name__ == "__main__":
    unittest.main()
