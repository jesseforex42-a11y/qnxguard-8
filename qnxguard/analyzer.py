"""QNXGuard 8.0 — Host-Based Static Safety, IPC, Secpol & Buildfile Analyzer for QNX Neutrino 8.0."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
import json
import re
from typing import Any


@dataclass(frozen=True)
class QnxFinding:
    rule_id: str
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    penalty: int
    file: str
    line: int
    title: str
    snippet: str
    qnx8_rationale: str
    remediation: str


RULE_CATALOG: list[dict[str, Any]] = [
    {
        "id": "QNX-IPC-01",
        "category": "IPC & Kernel Pulses",
        "severity": "CRITICAL",
        "penalty": 30,
        "title": "MsgReceive() lacks rcvid == 0 pulse guard before MsgReply()",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-IPC-02",
        "category": "Real-Time Locking",
        "severity": "HIGH",
        "penalty": 20,
        "title": "pthread_mutex_init() missing PTHREAD_PRIO_INHERIT protocol",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-IPC-03",
        "category": "IPC & Watchdog Safety",
        "severity": "HIGH",
        "penalty": 20,
        "title": "Unbounded blocking MsgSend() without TimerTimeout() guard",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-MEM-01",
        "category": "Interrupt & RT Determinism",
        "severity": "CRITICAL",
        "penalty": 30,
        "title": "Deprecated InterruptAttach() ISR or dynamic allocation in RT path",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-MEM-02",
        "category": "Device Driver I/O Safety",
        "severity": "CRITICAL",
        "penalty": 25,
        "title": "mmap_device_memory/io() missing _NTO_TCTL_IO_PRIV or MAP_FAILED check",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-RESMGR-01",
        "category": "Resource Manager Privilege",
        "severity": "HIGH",
        "penalty": 20,
        "title": "Overly permissive resource manager mode (0666/0777) in iofunc_attr_init",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-SLOG-01",
        "category": "Deterministic Telemetry",
        "severity": "MEDIUM",
        "penalty": 10,
        "title": "Blocking printf()/fprintf() used inside QNX RT module instead of slog2f()",
        "applies_to": [".c", ".cc", ".cpp"],
    },
    {
        "id": "QNX-SCHED-01",
        "category": "Scheduler & APS Safety",
        "severity": "HIGH",
        "penalty": 18,
        "title": "Unsafe kernel-tier thread priority (>= 250) in sched_priority / SIGEV_PULSE_INIT",
        "applies_to": [".c", ".cc", ".cpp", ".h", ".hpp"],
    },
    {
        "id": "QNX-PPS-01",
        "category": "Persistent Publish/Subscribe",
        "severity": "MEDIUM",
        "penalty": 12,
        "title": "Blocking open() on /pps/ object without O_NONBLOCK flag",
        "applies_to": [".c", ".cc", ".cpp"],
    },
    {
        "id": "QNX-SECPOL-01",
        "category": "QNX 8.0 Security Policy (.secpol)",
        "severity": "CRITICAL",
        "penalty": 30,
        "title": "Wildcard ability or root-retained type in QNX .secpol policy",
        "applies_to": [".secpol"],
    },
    {
        "id": "QNX-BUILD-01",
        "category": "QNX mkifs Boot Image (.build)",
        "severity": "HIGH",
        "penalty": 22,
        "title": "Insecure debug daemon (qconn/telnetd) or missing secpol/slogger2 in IFS .build",
        "applies_to": [".build"],
    },
    {
        "id": "QNX-QCC-01",
        "category": "QNX SDP 8.0 Toolchain Migration",
        "severity": "HIGH",
        "penalty": 18,
        "title": "Legacy 32-bit target (ntox86/armle-v7) incompatible with 64-bit-only QNX 8.0",
        "applies_to": [".cmake", "CMakeLists.txt", "Makefile", ".mk"],
    },
]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet_at(lines: list[str], line_no: int) -> str:
    idx = max(0, min(len(lines) - 1, line_no - 1))
    return lines[idx].strip()[:140]


def _strip_c_comments_preserve_lines(text: str) -> str:
    """Replace /* ... */ and // ... comments with spaces while keeping newlines intact for exact line numbers."""
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", _blank, text)


def analyze_source_text(filename: str, content: str) -> list[QnxFinding]:
    """Analyze a single C/C++, .secpol, .build, or CMake/Makefile artifact targeting QNX 8.0."""
    findings: list[QnxFinding] = []
    lines = content.splitlines() or [""]
    fname_lower = filename.lower()
    suffix = Path(filename).suffix.lower()
    base = Path(filename).name

    # --- 1. C / C++ QNX Neutrino 8.0 Rules ---
    if suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
        code = _strip_c_comments_preserve_lines(content)
        # QNX-IPC-01: MsgReceive without rcvid == 0 pulse branch before MsgReply
        m_recv = re.search(r"\bMsgReceive(?:_r)?\s*\(", code)
        m_reply = re.search(r"\bMsgReply(?:v)?(?:_r)?\s*\(", code)
        if m_recv and m_reply:
            has_pulse_guard = bool(
                re.search(r"\b(?:rcvid|id)\s*==\s*0\b|\b0\s*==\s*(?:rcvid|id)\b|\brcvid\s*>\s*0\b|\brcvid\s*<=\s*0\b", code)
            )
            if not has_pulse_guard:
                ln = _line_of(code, m_recv.start())
                findings.append(
                    QnxFinding(
                        rule_id="QNX-IPC-01",
                        category="IPC & Kernel Pulses",
                        severity="CRITICAL",
                        penalty=30,
                        file=filename,
                        line=ln,
                        title="MsgReceive() lacks rcvid == 0 pulse guard before MsgReply()",
                        snippet=_snippet_at(lines, ln),
                        qnx8_rationale="In QNX Neutrino 8.0, MsgReceive() returns rcvid == 0 for kernel pulses (timers, ISR events, disconnect pulses). Calling MsgReply(0, ...) fails with ESRCH and corrupts IPC state.",
                        remediation="Branch explicitly on `if (rcvid == 0) { handle_pulse(&msg.pulse); continue; }` before invoking MsgReply().",
                    )
                )

        # QNX-IPC-02: pthread_mutex_init with NULL attr (missing PTHREAD_PRIO_INHERIT)
        for m in re.finditer(r"\bpthread_mutex_init\s*\(\s*[^,]+,\s*NULL\s*\)", code):
            ln = _line_of(code, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-IPC-02",
                    category="Real-Time Locking",
                    severity="HIGH",
                    penalty=20,
                    file=filename,
                    line=ln,
                    title="pthread_mutex_init() called with NULL attributes (no PTHREAD_PRIO_INHERIT)",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Default mutex attributes without PTHREAD_PRIO_INHERIT risk unbounded priority inversion across high- and low-priority RT threads on QNX 8.0.",
                    remediation="Initialize pthread_mutexattr_t and call pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) before pthread_mutex_init().",
                )
            )

        # QNX-IPC-03: MsgSend without TimerTimeout guard
        for m in re.finditer(r"\bMsgSend(?:v|nc)?(?:_r)?\s*\(", code):
            if not re.search(r"\bTimerTimeout\s*\(", code):
                ln = _line_of(code, m.start())
                findings.append(
                    QnxFinding(
                        rule_id="QNX-IPC-03",
                        category="IPC & Watchdog Safety",
                        severity="HIGH",
                        penalty=20,
                        file=filename,
                        line=ln,
                        title="Blocking MsgSend() lacks TimerTimeout() deadline bound",
                        snippet=_snippet_at(lines, ln),
                        qnx8_rationale="If a peer QNX server hangs in REPLY-blocked state, an unguarded MsgSend() stalls the caller indefinitely and breaks deterministic WCET.",
                        remediation="Arm `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &nsec, NULL)` immediately prior to MsgSend().",
                    )
                )
                break

        # QNX-MEM-01: Deprecated InterruptAttach (vs InterruptAttachEvent) OR malloc in while/for RT loop
        for m in re.finditer(r"\bInterruptAttach\s*\(", code):
            ln = _line_of(code, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-MEM-01",
                    category="Interrupt & RT Determinism",
                    severity="CRITICAL",
                    penalty=30,
                    file=filename,
                    line=ln,
                    title="Kernel-space InterruptAttach() used instead of InterruptAttachEvent()",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="QNX 8.0 strongly discourages kernel-mode ISR handlers (InterruptAttach) due to microkernel fault-isolation risk; prefer InterruptAttachEvent() delivering a pulse to an IST thread.",
                    remediation="Replace InterruptAttach() with InterruptAttachEvent(irq, &event, _NTO_INTR_FLAGS_TRK_MSK) and handle hardware work in a dedicated high-priority pulse thread.",
                )
            )

        for m in re.finditer(r"\bwhile\s*\([^)]*\)\s*\{[\s\S]{0,420}?\b(malloc|calloc|realloc)\s*\(", code):
            ln = _line_of(code, m.start(1))
            findings.append(
                QnxFinding(
                    rule_id="QNX-MEM-01",
                    category="Interrupt & RT Determinism",
                    severity="CRITICAL",
                    penalty=25,
                    file=filename,
                    line=ln,
                    title=f"Dynamic heap allocation `{m.group(1)}()` inside real-time loop",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Dynamic heap allocation inside a real-time QNX control or MsgReceive loop introduces non-deterministic allocator latency and fragmentation.",
                    remediation="Pre-allocate fixed-size static buffers or lock-free ring pools during startup before entering the RT loop.",
                )
            )

        # QNX-MEM-02: mmap_device_memory / mmap_device_io without _NTO_TCTL_IO_PRIV or MAP_FAILED check
        for m in re.finditer(r"\b(mmap_device_memory|mmap_device_io)\s*\(", code):
            ln = _line_of(code, m.start())
            has_io_priv = bool(re.search(r"\b_NTO_TCTL_IO_PRIV\b", code))
            has_map_check = bool(re.search(r"\bMAP_FAILED\b", code))
            if not has_io_priv or not has_map_check:
                missing = []
                if not has_io_priv:
                    missing.append("ThreadCtl(_NTO_TCTL_IO_PRIV, 0)")
                if not has_map_check:
                    missing.append("MAP_FAILED check")
                findings.append(
                    QnxFinding(
                        rule_id="QNX-MEM-02",
                        category="Device Driver I/O Safety",
                        severity="CRITICAL",
                        penalty=25,
                        file=filename,
                        line=ln,
                        title=f"{m.group(1)}() missing {' and '.join(missing)}",
                        snippet=_snippet_at(lines, ln),
                        qnx8_rationale="QNX 8.0 tightened I/O privilege checks: drivers mapping physical registers require ThreadCtl(_NTO_TCTL_IO_PRIV, 0) plus explicit MAP_FAILED validation to avoid SIGSEGV.",
                        remediation="Call `ThreadCtl(_NTO_TCTL_IO_PRIV, 0)` (with secpol PROCMGR_AID_IO ability) and check `if (ptr == MAP_FAILED)` before dereferencing registers.",
                    )
                )

        # QNX-RESMGR-01: World-writable mode 0666 / 0777 in iofunc_attr_init or resmgr
        for m in re.finditer(r"\biofunc_attr_init\s*\([^;\n]*\b(0666|0777)\b", code):
            ln = _line_of(code, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-RESMGR-01",
                    category="Resource Manager Privilege",
                    severity="HIGH",
                    penalty=20,
                    file=filename,
                    line=ln,
                    title=f"World-writable resource manager permission `{m.group(1)}` in iofunc_attr_init()",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Exposing QNX /dev/* resource managers with 0666/0777 allows any unprivileged process to inject control commands into safety actuators.",
                    remediation="Restrict iofunc_attr_init() mode to 0660 or 0640 and enforce client credentials via secpol / iofunc_check_access().",
                )
            )

        # QNX-SLOG-01: printf in QNX code instead of slog2f
        if re.search(r"#include\s*<sys/(?:neutrino|iofunc|dispatch)\.h>", code):
            for m in re.finditer(r"\bprintf\s*\(", code):
                ln = _line_of(code, m.start())
                findings.append(
                    QnxFinding(
                        rule_id="QNX-SLOG-01",
                        category="Deterministic Telemetry",
                        severity="MEDIUM",
                        penalty=10,
                        file=filename,
                        line=ln,
                        title="Blocking printf() used inside QNX Neutrino module instead of slog2f()",
                        snippet=_snippet_at(lines, ln),
                        qnx8_rationale="Writing to stdout/UART via printf() can block real-time threads on slow serial consoles; QNX 8.0 uses lock-free shared-memory slogger2 (slog2f).",
                        remediation="Register a buffer set with slog2_register() and log via slog2f(buf, code, SLOG2_INFO, ...).",
                    )
                )
                break

        # QNX-SCHED-01: Kernel-tier thread priority >= 250
        for m in re.finditer(r"(?:sched_priority\s*=\s*|SIGEV_PULSE_INIT\s*\([^,]+,[^,]+,\s*)(25[0-5]|2[6-9]\d|[3-9]\d\d)\b", code):
            ln = _line_of(code, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-SCHED-01",
                    category="Scheduler & APS Safety",
                    severity="HIGH",
                    penalty=18,
                    file=filename,
                    line=ln,
                    title=f"Unsafe kernel-tier priority `{m.group(1)}` (>= 250) starves procnto/drivers",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Priorities 250-255 on QNX 8.0 compete with kernel system threads and interrupt handling; user-space RT apps should remain <= 63 (or <= 240 for critical ISTs with APS budgets).",
                    remediation="Lower thread/pulse priority to an engineered RT band (e.g., 21-40) and enforce CPU guarantees with Adaptive Partitioning (APS).",
                )
            )

        # QNX-PPS-01: Blocking /pps/ open without O_NONBLOCK
        for m in re.finditer(r'\bopen\s*\(\s*"/pps/[^"]+"\s*,\s*([^)]+)\)', code):
            if "O_NONBLOCK" not in m.group(1):
                ln = _line_of(code, m.start())
                findings.append(
                    QnxFinding(
                        rule_id="QNX-PPS-01",
                        category="Persistent Publish/Subscribe",
                        severity="MEDIUM",
                        penalty=12,
                        file=filename,
                        line=ln,
                        title="Blocking open() on /pps/ object without O_NONBLOCK",
                        snippet=_snippet_at(lines, ln),
                        qnx8_rationale="Opening QNX /pps objects without O_NONBLOCK in an event loop can stall delta updates and violate response-time deadlines.",
                        remediation="Pass `O_RDONLY | O_NONBLOCK` (or `O_RDWR | O_NONBLOCK`) and multiplex updates with ionotify() or select().",
                    )
                )

    # --- 2. QNX 8.0 Security Policy (.secpol) Rules ---
    if suffix == ".secpol" or "secpol" in fname_lower:
        for m in re.finditer(r"\ballow\s+\S+\s+(?:ability\s+(?:all|\*|PROCMGR_AID_EOL|root)|self:ability\s+\*)", content, re.I):
            ln = _line_of(content, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-SECPOL-01",
                    category="QNX 8.0 Security Policy (.secpol)",
                    severity="CRITICAL",
                    penalty=30,
                    file=filename,
                    line=ln,
                    title="Over-privileged wildcard/root ability granted in .secpol policy",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Granting wildcard or all abilities in a QNX 8.0 security policy defeats least-privilege microkernel sandboxing (ISO/SAE 21434).",
                    remediation="Grant only narrow required abilities (e.g., `allow motor_t self:ability { io mem_phys pathspace };`) and drop root via `secpol_transition_type()`.",
                )
            )
        if not re.search(r"\b(?:allow_attach|secpol_transition_type|type\s+\w+)\b", content):
            findings.append(
                QnxFinding(
                    rule_id="QNX-SECPOL-01",
                    category="QNX 8.0 Security Policy (.secpol)",
                    severity="HIGH",
                    penalty=18,
                    file=filename,
                    line=1,
                    title="Security policy missing explicit service type declarations",
                    snippet=_snippet_at(lines, 1),
                    qnx8_rationale="Every QNX 8.0 daemon should run in a dedicated non-root secpol type.",
                    remediation="Declare dedicated service types (`type motor_srv_t;`) and explicit `allow_attach` paths.",
                )
            )

    # --- 3. QNX 8.0 mkifs Boot Image (.build) Rules ---
    if suffix == ".build":
        for m in re.finditer(r"\b(qconn|telnetd|inetd)\b", content):
            ln = _line_of(content, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-BUILD-01",
                    category="QNX mkifs Boot Image (.build)",
                    severity="CRITICAL",
                    penalty=28,
                    file=filename,
                    line=ln,
                    title=f"Unauthenticated debug/remote daemon `{m.group(1)}` enabled in IFS .build",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="Shipping qconn or telnetd inside a production QNX 8.0 IFS exposes unauthenticated remote execution and memory inspection on TCP port 8000.",
                    remediation="Remove qconn/telnetd from production .build files (keep only in isolated dev-qemu.build images).",
                )
            )
        if not re.search(r"\bsecpolpush\b", content):
            findings.append(
                QnxFinding(
                    rule_id="QNX-BUILD-01",
                    category="QNX mkifs Boot Image (.build)",
                    severity="HIGH",
                    penalty=20,
                    file=filename,
                    line=1,
                    title="QNX 8.0 IFS startup-script missing `secpolpush` security policy activation",
                    snippet=_snippet_at(lines, 1),
                    qnx8_rationale="Without `secpolpush` early in startup-script, QNX 8.0 services launch without enforced microkernel security policies.",
                    remediation="Include `/etc/system/secpol.bin` in the IFS and run `secpolpush` before starting user-space services.",
                )
            )
        if not re.search(r"\bslogger2\b", content):
            findings.append(
                QnxFinding(
                    rule_id="QNX-BUILD-01",
                    category="QNX mkifs Boot Image (.build)",
                    severity="MEDIUM",
                    penalty=12,
                    file=filename,
                    line=1,
                    title="QNX 8.0 IFS startup-script missing `slogger2` telemetry daemon",
                    snippet=_snippet_at(lines, 1),
                    qnx8_rationale="Without `slogger2`, all `slog2f()` calls silently fail and fault diagnostics are lost on target.",
                    remediation="Start `slogger2 -U 21:21` early in `[+script] startup-script`.",
                )
            )
        if re.search(r"\[virtual=(?:x86|armle-v7)\b", content):
            m32 = re.search(r"\[virtual=(?:x86|armle-v7)\b[^\]]*\]", content)
            ln = _line_of(content, m32.start()) if m32 else 1
            findings.append(
                QnxFinding(
                    rule_id="QNX-QCC-01",
                    category="QNX SDP 8.0 Toolchain Migration",
                    severity="CRITICAL",
                    penalty=25,
                    file=filename,
                    line=ln,
                    title="32-bit virtual target in .build is unsupported on QNX 8.0 (64-bit only)",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="QNX SDP 8.0 supports 64-bit targets only (x86_64 and aarch64le); 32-bit x86 / armle-v7 IFS images fail to build on SDP 8.0.",
                    remediation="Migrate virtual target header to `[virtual=x86_64,bios]` (for QEMU x86_64) or `[virtual=aarch64le,raw]`.",
                )
            )

    # --- 4. QNX SDP 8.0 CMake / Makefile Toolchain Rules ---
    if suffix in {".cmake", ".mk"} or base in {"CMakeLists.txt", "Makefile"}:
        for m in re.finditer(r"\b(gcc_ntox86(?!_64)|gcc_ntoarmv7le|armle-v7)\b", content):
            ln = _line_of(content, m.start())
            findings.append(
                QnxFinding(
                    rule_id="QNX-QCC-01",
                    category="QNX SDP 8.0 Toolchain Migration",
                    severity="HIGH",
                    penalty=18,
                    file=filename,
                    line=ln,
                    title=f"Legacy 32-bit QNX 7.1 toolchain variant `{m.group(1)}` breaks on QNX SDP 8.0",
                    snippet=_snippet_at(lines, ln),
                    qnx8_rationale="QNX SDP 8.0 removed 32-bit x86 and armv7le toolchains; builds must target gcc_ntox86_64 or gcc_ntoaarch64le.",
                    remediation="Update compiler flag to `-Vgcc_ntox86_64` or `-Vgcc_ntoaarch64le` and verify `QNX_TARGET` points to SDP 8.0.",
                )
            )

    return findings


def analyze_directory(target_path: str | Path) -> dict[str, Any]:
    """Scan a file or directory tree of QNX 8.0 artifacts and return structured verdict & findings."""
    root = Path(target_path)
    files: list[Path] = []
    allowed_suffixes = {".c", ".cc", ".cpp", ".h", ".hpp", ".secpol", ".build", ".cmake", ".mk"}
    allowed_names = {"CMakeLists.txt", "Makefile"}

    if root.is_file():
        files = [root]
    elif root.is_dir():
        for p in sorted(root.rglob("*")):
            if p.is_file() and (p.suffix.lower() in allowed_suffixes or p.name in allowed_names):
                files.append(p)
    else:
        raise FileNotFoundError(f"Path not found: {target_path}")

    all_findings: list[QnxFinding] = []
    scanned_files: list[str] = []
    for f in files:
        rel = str(f.relative_to(root)) if root.is_dir() else f.name
        scanned_files.append(rel)
        text = f.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(analyze_source_text(rel, text))

    total_penalty = sum(f.penalty for f in all_findings)
    score = max(0, 100 - total_penalty)
    has_blocker = any(f.severity in {"CRITICAL", "HIGH"} for f in all_findings)
    verdict = "BLOCK" if (has_blocker or score < 60) else ("WARN" if score < 85 else "PASS")

    return {
        "tool": "QNXGuard 8.0",
        "qnx_target_version": "QNX SDP 8.0 (x86_64 / aarch64le)",
        "target_path": str(root),
        "files_scanned": len(scanned_files),
        "scanned_files": scanned_files,
        "score": score,
        "verdict": verdict,
        "finding_count": len(all_findings),
        "severity_counts": {
            sev: sum(1 for f in all_findings if f.severity == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "findings": [asdict(f) for f in all_findings],
    }


def analyze_rt_trace(log_text: str, deadline_us: float = 500.0) -> dict[str, Any]:
    """Parse QNX slog2 / kernel pulse latency lines (`pulse_us=<N>` or `latency_us=<N>`) and check WCET deadlines."""
    samples: list[dict[str, Any]] = []
    for idx, line in enumerate(log_text.splitlines(), start=1):
        m = re.search(r"(?:pulse_us|latency_us|wcet_us)\s*=\s*([0-9]+(?:\.[0-9]+)?)", line)
        if m:
            val = float(m.group(1))
            m_prio = re.search(r"prio\s*=\s*(\d+)", line)
            samples.append(
                {
                    "line": idx,
                    "latency_us": val,
                    "prio": int(m_prio.group(1)) if m_prio else None,
                    "missed_deadline": val > deadline_us,
                    "raw": line.strip()[:120],
                }
            )
    if not samples:
        return {
            "sample_count": 0,
            "deadline_us": deadline_us,
            "max_us": 0.0,
            "p99_us": 0.0,
            "missed_count": 0,
            "status": "NO_SAMPLES",
            "samples": [],
        }

    vals = sorted(s["latency_us"] for s in samples)
    p99_idx = min(len(vals) - 1, int(round(0.99 * (len(vals) - 1))))
    missed = [s for s in samples if s["missed_deadline"]]
    return {
        "sample_count": len(samples),
        "deadline_us": deadline_us,
        "min_us": vals[0],
        "p99_us": vals[p99_idx],
        "max_us": vals[-1],
        "missed_count": len(missed),
        "status": "DEADLINE_MISS" if missed else "DETERMINISTIC_PASS",
        "samples": samples,
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Export QNXGuard 8.0 findings as standard SARIF 2.1.0 for GitHub Code Scanning / Momentics CI."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in report.get("findings", []):
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']} — {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QNXGuard 8.0",
                        "informationUri": "https://github.com/jesseforex42-a11y/qnxguard-8",
                        "version": "1.0.0",
                        "rules": [
                            {
                                "id": r["id"],
                                "shortDescription": {"text": r["title"]},
                                "properties": {"category": r["category"], "severity": r["severity"]},
                            }
                            for r in RULE_CATALOG
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
