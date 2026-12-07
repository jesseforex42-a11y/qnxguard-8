"""CLI entrypoint for QNXGuard 8.0 v2.0 — Host-to-Target QNX Neutrino 8.0 Safety, Deadlock & QEMU Auditor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .analyzer import RULE_CATALOG, analyze_directory, analyze_rt_trace, to_sarif
from .qemu_orchestrator import generate_autofix_patch, run_qemu_preflight
from .runtime_audit import analyze_aps_snapshot, analyze_kev_trace, analyze_pidin_snapshot


def _read_text_or_stdin(path_arg: str) -> str:
    if path_arg == "-":
        return sys.stdin.read()
    return Path(path_arg).read_text(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qnxguard",
        description="QNXGuard 8.0 v2.0 — Host-to-target static safety, pidin IPC deadlock, APS budget, slog2/kev trace & QEMU preflight suite for QNX Neutrino 8.0.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan QNX 8.0 C/C++, .secpol, .build, and CMake/Makefile files.")
    scan.add_argument("path", help="Target file or project directory")
    scan.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    scan.add_argument("--sarif", metavar="FILE", help="Write SARIF 2.1.0 report to FILE")
    scan.add_argument("--fail-on-block", action="store_true", help="Exit with code 2 when verdict is BLOCK")

    trace = sub.add_parser("trace", help="Analyze QNX slog2 / kernel pulse latency trace against WCET deadline.")
    trace.add_argument("log_file", help="Path to slog2/pulse latency log file (or '-' for stdin)")
    trace.add_argument("--deadline-us", type=float, default=500.0, help="Hard real-time WCET deadline in microseconds")

    pidin = sub.add_parser("pidin", help="Audit QNX `pidin` thread snapshot for circular IPC REPLY/MUTEX deadlocks & priority inversion.")
    pidin.add_argument("snapshot_file", help="Path to pidin output file (or '-' to pipe from live QEMU/target SSH)")

    aps = sub.add_parser("aps", help="Audit QNX `aps show -v` Adaptive Partitioning Scheduler budgets for saturation & bankruptcies.")
    aps.add_argument("snapshot_file", help="Path to `aps show -v` output file (or '-' for stdin)")
    aps.add_argument("--saturation", type=float, default=0.90, help="Warning utilization threshold (default 0.90)")

    kev = sub.add_parser("kev", help="Audit QNX System Profiler `traceprinter` (.kev text dump) for ISR storms & MsgSend spikes.")
    kev.add_argument("trace_file", help="Path to traceprinter text dump (or '-' for stdin)")
    kev.add_argument("--isr-limit-us", type=float, default=50.0, help="Max allowed ISR duration in microseconds")
    kev.add_argument("--msg-limit-us", type=float, default=500.0, help="Max allowed MsgSend block duration in microseconds")

    qemu = sub.add_parser("qemu-preflight", help="Inspect host QEMU x86_64 + QNX SDP 8.0 readiness and generate target launch commands.")
    qemu.add_argument("project_dir", nargs="?", default=".", help="Project directory containing .build/.secpol files")

    autofix = sub.add_parser("auto-fix", help="Generate deterministic unified diff patching safe QNX 8.0 defects.")
    autofix.add_argument("file", help="Target C, .build, or CMake/Makefile file")
    autofix.add_argument("--write", action="store_true", help="Apply fixes in place instead of printing diff only")

    sub.add_parser("rules", help="List all 12 QNX Neutrino 8.0 static safety & security rules.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for r in RULE_CATALOG:
            print(f"{r['id']:<14} | {r['severity']:<8} | {r['category']:<32} | {r['title']}")
        return 0

    if args.command == "trace":
        res = analyze_rt_trace(_read_text_or_stdin(args.log_file), deadline_us=args.deadline_us)
        print(json.dumps(res, indent=2))
        return 2 if res["status"] == "DEADLINE_MISS" else 0

    if args.command == "pidin":
        res = analyze_pidin_snapshot(_read_text_or_stdin(args.snapshot_file))
        print(json.dumps(res, indent=2))
        return 2 if res["verdict"] == "BLOCK" else 0

    if args.command == "aps":
        res = analyze_aps_snapshot(_read_text_or_stdin(args.snapshot_file), saturation_ratio=args.saturation)
        print(json.dumps(res, indent=2))
        return 2 if res["verdict"] == "BLOCK" else 0

    if args.command == "kev":
        res = analyze_kev_trace(
            _read_text_or_stdin(args.trace_file),
            isr_limit_us=args.isr_limit_us,
            msg_limit_us=args.msg_limit_us,
        )
        print(json.dumps(res, indent=2))
        return 2 if res["verdict"] == "BLOCK" else 0

    if args.command == "qemu-preflight":
        res = run_qemu_preflight(args.project_dir)
        print(json.dumps(res, indent=2))
        return 0 if res["host_qemu_x86_64"]["installed"] else 1

    if args.command == "auto-fix":
        p = Path(args.file)
        res = generate_autofix_patch(p.name, p.read_text(encoding="utf-8", errors="replace"))
        if args.write and res["changed"]:
            p.write_text(res["patched_content"], encoding="utf-8")
        print(json.dumps({k: v for k, v in res.items() if k != "patched_content"}, indent=2))
        return 0

    report = analyze_directory(args.path)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== QNXGuard 8.0 Audit Report ({report['qnx_target_version']}) ===")
        print(f"Target:  {report['target_path']} ({report['files_scanned']} file(s) scanned)")
        print(f"Verdict: {report['verdict']} | Safety Score: {report['score']}/100 | Findings: {report['finding_count']}")
        for f in report["findings"]:
            print(f"  [{f['severity']:<8}] {f['rule_id']} {f['file']}:{f['line']} — {f['title']}")
            print(f"             Snippet: {f['snippet']}")
            print(f"             Fix:     {f['remediation']}")

    if args.fail_on_block and report["verdict"] == "BLOCK":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
