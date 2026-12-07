"""CLI entrypoint for QNXGuard 8.0 host-based QNX Neutrino 8.0 safety & security analyzer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .analyzer import RULE_CATALOG, analyze_directory, analyze_rt_trace, to_sarif


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qnxguard",
        description="QNXGuard 8.0 — Host-based static safety, IPC, secpol & IFS buildfile auditor for QNX Neutrino 8.0.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan QNX 8.0 C/C++, .secpol, .build, and CMake/Makefile files.")
    scan.add_argument("path", help="Target file or project directory")
    scan.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    scan.add_argument("--sarif", metavar="FILE", help="Write SARIF 2.1.0 report to FILE")
    scan.add_argument("--fail-on-block", action="store_true", help="Exit with code 2 when verdict is BLOCK")

    trace = sub.add_parser("trace", help="Analyze QNX slog2 / kernel pulse latency trace against WCET deadline.")
    trace.add_argument("log_file", help="Path to slog2/pulse latency log file")
    trace.add_argument("--deadline-us", type=float, default=500.0, help="Hard real-time WCET deadline in microseconds")

    sub.add_parser("rules", help="List all 12 QNX Neutrino 8.0 safety & security rules.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for r in RULE_CATALOG:
            print(f"{r['id']:<14} | {r['severity']:<8} | {r['category']:<32} | {r['title']}")
        return 0

    if args.command == "trace":
        text = Path(args.log_file).read_text(encoding="utf-8", errors="replace")
        res = analyze_rt_trace(text, deadline_us=args.deadline_us)
        print(json.dumps(res, indent=2))
        return 2 if res["status"] == "DEADLINE_MISS" else 0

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
