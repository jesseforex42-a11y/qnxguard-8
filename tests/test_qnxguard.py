"""Automated fault-injected test suite for QNXGuard 8.0."""

from pathlib import Path
import json
import unittest

from qnxguard.analyzer import (
    RULE_CATALOG,
    analyze_directory,
    analyze_rt_trace,
    analyze_source_text,
    to_sarif,
)
from qnxguard.cli import main as cli_main

ROOT = Path(__file__).resolve().parent.parent
EX_DIR = ROOT / "examples" / "qnx8-motor-controller"


class TestQnxGuard8(unittest.TestCase):
    def test_catalog_has_12_rules(self):
        self.assertEqual(len(RULE_CATALOG), 12)

    def test_vulnerable_c_blocks_and_catches_all_9_c_defects(self):
        report = analyze_directory(EX_DIR / "motor_resmgr_vulnerable.c")
        self.assertEqual(report["verdict"], "BLOCK")
        self.assertEqual(report["score"], 0)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {
            "QNX-IPC-01",
            "QNX-IPC-02",
            "QNX-IPC-03",
            "QNX-MEM-01",
            "QNX-MEM-02",
            "QNX-RESMGR-01",
            "QNX-SLOG-01",
            "QNX-SCHED-01",
            "QNX-PPS-01",
        }
        self.assertTrue(expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}")

    def test_hardened_c_passes_100_zero_false_positives(self):
        report = analyze_directory(EX_DIR / "motor_resmgr_hardened.c")
        self.assertEqual(report["verdict"], "PASS", report["findings"])
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["finding_count"], 0)

    def test_vulnerable_buildfile_catches_qconn_32bit_missing_secpol_slogger2(self):
        report = analyze_directory(EX_DIR / "qnx8_x86_64_qemu_vulnerable.build")
        self.assertEqual(report["verdict"], "BLOCK")
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("QNX-BUILD-01", rule_ids)
        self.assertIn("QNX-QCC-01", rule_ids)

    def test_hardened_buildfile_passes_100(self):
        report = analyze_directory(EX_DIR / "qnx8_x86_64_qemu_hardened.build")
        self.assertEqual(report["verdict"], "PASS", report["findings"])
        self.assertEqual(report["score"], 100)

    def test_vulnerable_secpol_blocks_and_hardened_secpol_passes(self):
        vuln = analyze_directory(EX_DIR / "motor_service_vulnerable.secpol")
        self.assertEqual(vuln["verdict"], "BLOCK")
        self.assertIn("QNX-SECPOL-01", {f["rule_id"] for f in vuln["findings"]})

        hard = analyze_directory(EX_DIR / "motor_service_hardened.secpol")
        self.assertEqual(hard["verdict"], "PASS", hard["findings"])
        self.assertEqual(hard["score"], 100)

    def test_legacy_32bit_cmake_flagged_and_qnx8_toolchain_passes(self):
        legacy = analyze_source_text("CMakeLists.txt", "set(CMAKE_C_COMPILER_TARGET gcc_ntox86)\n")
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0].rule_id, "QNX-QCC-01")

        good = analyze_directory(ROOT / "cmake" / "qnx8-x86_64-toolchain.cmake")
        self.assertEqual(good["verdict"], "PASS")
        self.assertEqual(good["score"], 100)

    def test_slog2_rt_trace_detects_wcet_deadline_miss(self):
        text = (EX_DIR / "slog2_rt_trace.log").read_text(encoding="utf-8")
        res = analyze_rt_trace(text, deadline_us=500.0)
        self.assertEqual(res["status"], "DEADLINE_MISS")
        self.assertEqual(res["missed_count"], 1)
        self.assertAlmostEqual(res["max_us"], 612.8)

        res_loose = analyze_rt_trace(text, deadline_us=1000.0)
        self.assertEqual(res_loose["status"], "DETERMINISTIC_PASS")

    def test_sarif_export_valid_schema(self):
        report = analyze_directory(EX_DIR / "motor_resmgr_vulnerable.c")
        sarif = to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "QNXGuard 8.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 9)

    def test_cli_exit_codes_and_sarif_output(self):
        sarif_out = ROOT / "tests" / "_tmp_test.sarif"
        try:
            rc_block = cli_main(["scan", str(EX_DIR / "motor_resmgr_vulnerable.c"), "--fail-on-block", "--sarif", str(sarif_out)])
            self.assertEqual(rc_block, 2)
            self.assertTrue(sarif_out.exists())
            parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["version"], "2.1.0")

            rc_pass = cli_main(["scan", str(EX_DIR / "motor_resmgr_hardened.c"), "--fail-on-block"])
            self.assertEqual(rc_pass, 0)
        finally:
            sarif_out.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
