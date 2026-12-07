"""QNXGuard 8.0 v2.0 — Runtime Telemetry, pidin IPC Deadlock Cycle & APS Starvation Auditors.

Zero-dependency parsers for live QNX Neutrino 8.0 target diagnostics:
- `pidin -F "%a %b %N %p %J %B"` (thread state, priority, IPC REPLY/MUTEX blocked-on graph)
- `aps show -v` (Adaptive Partitioning Scheduler budget & bankruptcy telemetry)
- `traceprinter` (QNX System Profiler .kev text dump: ISR storm & kernel-call latency)
"""

from __future__ import annotations

import re
from typing import Any


# Example pidin line:
# 409612 2 motor_resmgr 60r REPLY 409618
# 409618 1 sensor_hub   15r REPLY 409612
# 409624 3 logger_svc   10r MUTEX 409618
_PIDIN_ROW_RE = re.compile(
    r"^\s*(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<name>[A-Za-z0-9_./:-]+)\s+"
    r"(?P<prio>\d+)(?P<sched>[rfso]?)\s+(?P<state>[A-Z_]+)"
    r"(?:\s+(?P<blocked_on>\d+|0x[0-9a-fA-F]+|-))?"
    r"(?:\s+uid=(?P<uid>\d+))?"
)


def analyze_pidin_snapshot(text: str) -> dict[str, Any]:
    """Audit a QNX Neutrino 8.0 `pidin` output for IPC deadlocks, priority inversions, and root/prio violations."""
    threads: list[dict[str, Any]] = []
    by_pid: dict[int, list[dict[str, Any]]] = {}

    for line in text.splitlines():
        m = _PIDIN_ROW_RE.match(line)
        if not m:
            continue
        pid = int(m.group("pid"))
        tid = int(m.group("tid"))
        prio = int(m.group("prio"))
        state = m.group("state").upper()
        raw_blk = m.group("blocked_on")
        blocked_pid = int(raw_blk) if raw_blk and raw_blk.isdigit() else None
        uid = int(m.group("uid")) if m.group("uid") else None
        row = {
            "pid": pid,
            "tid": tid,
            "name": m.group("name"),
            "priority": prio,
            "sched": m.group("sched") or "r",
            "state": state,
            "blocked_on_pid": blocked_pid,
            "uid": uid,
        }
        threads.append(row)
        by_pid.setdefault(pid, []).append(row)

    findings: list[dict[str, Any]] = []

    # 1. Build directed wait-for graph (REPLY / SEND / MUTEX -> target PID) & detect cycles
    wait_edges: dict[int, set[int]] = {}
    for t in threads:
        if t["state"] in {"REPLY", "SEND", "MUTEX"} and t["blocked_on_pid"] is not None:
            wait_edges.setdefault(t["pid"], set()).add(t["blocked_on_pid"])

    visited: set[int] = set()
    stack: list[int] = []
    in_stack: set[int] = set()
    cycles_seen: set[tuple[int, ...]] = set()

    def _dfs(node: int) -> None:
        visited.add(node)
        stack.append(node)
        in_stack.add(node)
        for nxt in sorted(wait_edges.get(node, ())):
            if nxt not in visited:
                if nxt in wait_edges:
                    _dfs(nxt)
            elif nxt in in_stack:
                idx = stack.index(nxt)
                cyc = stack[idx:]
                canon = tuple(sorted(cyc))
                if canon not in cycles_seen:
                    cycles_seen.add(canon)
                    chain = " -> ".join(
                        f"{by_pid[p][0]['name']}({p})" if p in by_pid else str(p)
                        for p in cyc + [nxt]
                    )
                    findings.append(
                        {
                            "rule_id": "QNX-RT-DEADLOCK-01",
                            "severity": "CRITICAL",
                            "title": "Circular IPC REPLY/MUTEX deadlock cycle detected in pidin snapshot",
                            "evidence": chain,
                            "remediation": "Break symmetric MsgSend() loops with asynchronous MsgSendPulse() or strict client-server hierarchy + TimerTimeout().",
                        }
                    )
        stack.pop()
        in_stack.discard(node)

    for pid in sorted(wait_edges):
        if pid not in visited:
            _dfs(pid)

    # 2. Priority inversion detection: high-prio (>= 40) waiter blocked on low-prio holder (< 25)
    for t in threads:
        blk = t["blocked_on_pid"]
        if t["state"] in {"REPLY", "MUTEX"} and blk in by_pid:
            holder_max_prio = max(h["priority"] for h in by_pid[blk])
            if t["priority"] >= 40 and holder_max_prio < 25:
                findings.append(
                    {
                        "rule_id": "QNX-RT-PRIOINV-01",
                        "severity": "HIGH",
                        "title": "Real-time priority inversion detected across QNX IPC/mutex boundary",
                        "evidence": f"{t['name']}(pid={t['pid']}, prio={t['priority']}) blocked in {t['state']} on {by_pid[blk][0]['name']}(pid={blk}, max_prio={holder_max_prio})",
                        "remediation": "Enable PTHREAD_PRIO_INHERIT on mutexes and ensure QNX server channels inherit client priority (_NTO_CHF_FIXED_PRIORITY disabled).",
                    }
                )

    # 3. Kernel-starving priority (>= 250) on non-procnto process
    for t in threads:
        if t["priority"] >= 250 and "procnto" not in t["name"].lower():
            findings.append(
                {
                    "rule_id": "QNX-RT-PRIO-01",
                    "severity": "HIGH",
                    "title": "User-space thread running at kernel-starving priority (>= 250)",
                    "evidence": f"{t['name']}(pid={t['pid']}, tid={t['tid']}, prio={t['priority']})",
                    "remediation": "Cap application RT threads below priority 63 (or 240 max) and reserve >= 250 for procnto/critical watchdogs.",
                }
            )

    # 4. Non-system resource manager running as root uid=0
    for t in threads:
        if t["uid"] == 0 and not any(sys_p in t["name"].lower() for sys_p in ("procnto", "slogger2", "secpol")):
            findings.append(
                {
                    "rule_id": "QNX-RT-ROOT-01",
                    "severity": "MEDIUM",
                    "title": "Application service still executing as uid=0 (root) on QNX 8.0 target",
                    "evidence": f"{t['name']}(pid={t['pid']}, uid=0)",
                    "remediation": "Drop privileges via secpol_transition_type() and run under a dedicated non-root UID in .secpol.",
                }
            )

    critical_or_high = sum(1 for f in findings if f["severity"] in {"CRITICAL", "HIGH"})
    score = max(0, 100 - sum(35 if f["severity"] == "CRITICAL" else 20 if f["severity"] == "HIGH" else 10 for f in findings))
    verdict = "BLOCK" if critical_or_high > 0 else ("WARN" if findings else "PASS")
    return {
        "engine": "QNXGuard 8.0 pidin Runtime Auditor",
        "threads_parsed": len(threads),
        "wait_edges": {str(k): sorted(v) for k, v in wait_edges.items()},
        "deadlock_cycles": len(cycles_seen),
        "finding_count": len(findings),
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }


# Example `aps show -v` row:
# System               |  40% |  12.4% |   0ms |   0
# motor_rt             |  35% |  34.2% |  18ms |   2
_APS_ROW_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9_.-]+)\s*\|\s*(?P<budget>\d+(?:\.\d+)?)%\s*\|\s*"
    r"(?P<used>\d+(?:\.\d+)?)%\s*\|\s*(?P<crit_ms>\d+(?:\.\d+)?)ms\s*\|\s*(?P<bankrupt>\d+)\s*$"
)


def analyze_aps_snapshot(text: str, saturation_ratio: float = 0.90) -> dict[str, Any]:
    """Audit QNX Adaptive Partitioning Scheduler (`aps show -v`) output for saturation & bankruptcies."""
    partitions: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for line in text.splitlines():
        m = _APS_ROW_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        budget = float(m.group("budget"))
        used = float(m.group("used"))
        crit_ms = float(m.group("crit_ms"))
        bankruptcies = int(m.group("bankrupt"))
        util = round((used / budget), 4) if budget > 0 else 0.0
        partitions.append(
            {
                "partition": name,
                "budget_pct": budget,
                "used_pct": used,
                "utilization_ratio": util,
                "critical_budget_used_ms": crit_ms,
                "bankruptcies": bankruptcies,
            }
        )
        if bankruptcies > 0:
            findings.append(
                {
                    "rule_id": "QNX-APS-01",
                    "severity": "CRITICAL",
                    "title": f"APS partition '{name}' suffered {bankruptcies} critical-budget bankruptcy event(s)",
                    "evidence": f"{name}: budget={budget}%, used={used}%, crit_used={crit_ms}ms, bankruptcies={bankruptcies}",
                    "remediation": "Increase partition budget or offload non-deterministic work out of the critical RT partition before deployment.",
                }
            )
        elif budget > 0 and util >= saturation_ratio:
            findings.append(
                {
                    "rule_id": "QNX-APS-02",
                    "severity": "HIGH",
                    "title": f"APS partition '{name}' saturated at {util*100:.1f}% of guaranteed CPU budget",
                    "evidence": f"{name}: used={used}% / budget={budget}% (threshold >= {saturation_ratio*100:.0f}%)",
                    "remediation": "Rebalance APS budgets or profile worst-case execution paths with QNX System Profiler (.kev).",
                }
            )

    verdict = "BLOCK" if any(f["severity"] == "CRITICAL" for f in findings) else ("WARN" if findings else "PASS")
    score = max(0, 100 - sum(40 if f["severity"] == "CRITICAL" else 20 for f in findings))
    return {
        "engine": "QNXGuard 8.0 APS Partition Auditor",
        "partitions_parsed": len(partitions),
        "partitions": partitions,
        "finding_count": len(findings),
        "score": score,
        "verdict": verdict,
        "findings": findings,
    }


_KEV_ISR_RE = re.compile(r"INT_ENTR\s+irq=(?P<irq>\d+)\s+duration_us=(?P<us>\d+(?:\.\d+)?)")
_KEV_MSG_RE = re.compile(r"KER_CALL\s+MsgSend[^\n]*blocked_us=(?P<us>\d+(?:\.\d+)?)")


def analyze_kev_trace(text: str, isr_limit_us: float = 50.0, msg_limit_us: float = 500.0) -> dict[str, Any]:
    """Audit QNX System Profiler `traceprinter` (.kev text dump) for ISR storms and blocking MsgSend spikes."""
    isr_spikes: list[dict[str, Any]] = []
    msg_spikes: list[dict[str, Any]] = []
    for ln_no, line in enumerate(text.splitlines(), 1):
        m_isr = _KEV_ISR_RE.search(line)
        if m_isr:
            us = float(m_isr.group("us"))
            if us > isr_limit_us:
                isr_spikes.append({"line": ln_no, "irq": int(m_isr.group("irq")), "duration_us": us})
        m_msg = _KEV_MSG_RE.search(line)
        if m_msg:
            us = float(m_msg.group("us"))
            if us > msg_limit_us:
                msg_spikes.append({"line": ln_no, "blocked_us": us})

    verdict = "BLOCK" if (isr_spikes or msg_spikes) else "PASS"
    return {
        "engine": "QNXGuard 8.0 Kernel Trace (.kev/traceprinter) Auditor",
        "isr_limit_us": isr_limit_us,
        "msg_limit_us": msg_limit_us,
        "isr_violations": isr_spikes,
        "msgsend_violations": msg_spikes,
        "verdict": verdict,
    }
