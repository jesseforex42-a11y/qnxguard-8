# QNXGuard 8.0 (v2.0) — Host-to-Target Safety, IPC Deadlock, APS & QEMU Suite for QNX Neutrino 8.0

**Built by AlphaRail Studio for the QNX Global Hackathon (`Developer Tooling & Host Tools` + `Best Codelab / Tutorial`).**

- **Live Web Workbench:** https://jesseforex42-a11y.github.io/qnxguard-8/
- **Interactive 8-Lab Codelab:** https://jesseforex42-a11y.github.io/qnxguard-8/codelab.html
- **Markdown Codelab (`CODELAB.md`):** [CODELAB.md](./CODELAB.md)
- **License:** MIT

## Capabilities (Zero External Dependencies · Python 3.10+ · Linux / macOS / Windows)
1. **12 QNX Neutrino 8.0 Static Safety & Security Rules (`python3 -m qnxguard scan`):**
   - `QNX-IPC-01/02/03`: `MsgReceive()` pulse guard (`rcvid == 0`), `PTHREAD_PRIO_INHERIT`, `TimerTimeout()` before `MsgSend()`
   - `QNX-MEM-01/02`: `InterruptAttachEvent()` vs legacy `InterruptAttach()`, real-time `malloc()`, `ThreadCtl(_NTO_TCTL_IO_PRIV, 0)` + `MAP_FAILED`
   - `QNX-RESMGR-01`, `QNX-SLOG-01`, `QNX-SCHED-01`, `QNX-PPS-01`, `QNX-SECPOL-01`, `QNX-BUILD-01`, `QNX-QCC-01` (64-bit QNX 8.0 migration)
2. **Live `pidin` Circular IPC Deadlock & Priority Inversion Auditor (`python3 -m qnxguard pidin`):**
   - Pipe directly from QEMU/hardware over SSH (`ssh -p 2222 qnxuser@127.0.0.1 'pidin -F "%a %b %N %p %J %B"' | python3 -m qnxguard pidin -`) to detect circular `REPLY`/`MUTEX` deadlocks (`QNX-RT-DEADLOCK-01`), priority inversions (`QNX-RT-PRIOINV-01`), kernel-starving priorities `>= 250`, and root `uid=0` services.
3. **Adaptive Partitioning Scheduler (`aps show -v`) & `.kev` Kernel Trace Auditors (`aps` / `kev` / `trace`):**
   - Detects critical-budget APS bankruptcies (`QNX-APS-01`), `>= 90%` partition saturation (`QNX-APS-02`), `traceprinter` ISR storms (`> 50 us`), and `slog2f` WCET deadline misses.
4. **Host-to-Target QEMU `x86_64` Preflight & Deterministic Auto-Fix (`qemu-preflight` / `auto-fix`):**
   - Probes real host `qemu-system-x86_64`, `/dev/kvm`, `qcc`, `mkifs`, discovers `.build`/`.secpol` targets, generates ready-to-boot QEMU commands, and emits unified diffs patching `qconn`/`telnetd`, `[virtual=x86]`, `O_NONBLOCK`, and `0666` permissions.
5. **VS Code / QNX Momentics Extension (`vscode-extension/`) + GitHub Code Scanning SARIF 2.1.0 CI (`.github/workflows/qnxguard-ci.yml`).**

## Quickstart & Verification (`18/18` Automated Tests PASS)
```bash
git clone https://github.com/jesseforex42-a11y/qnxguard-8.git && cd qnxguard-8
python3 -m unittest discover -s tests -v
python3 -m qnxguard qemu-preflight .
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_vulnerable.c --sarif report.sarif --fail-on-block
python3 -m qnxguard pidin examples/qnx8-motor-controller/pidin_deadlock_snapshot.txt
python3 -m qnxguard aps examples/qnx8-motor-controller/aps_starvation_snapshot.txt
python3 -m qnxguard kev examples/qnx8-motor-controller/kev_isr_storm_trace.txt
python3 -m qnxguard trace examples/qnx8-motor-controller/slog2_rt_trace.log --deadline-us 500
```
