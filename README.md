# QNXGuard 8.0 — Host-Based Safety, IPC, Secpol & IFS Auditor for QNX Neutrino 8.0

**QNX Global Hackathon Submission (`Developer Tooling & Host Tools` + `Best Codelab / Tutorial` + `Best use of QNX-specific Technologies`) by AlphaRail Studio**

- **Live Web Workbench:** https://jesseforex42-a11y.github.io/qnxguard-8/
- **Interactive 6-Lab Codelab:** https://jesseforex42-a11y.github.io/qnxguard-8/codelab.html
- **Public GitHub Repository (MIT):** https://github.com/jesseforex42-a11y/qnxguard-8

## Target QNX Version, Architecture & Toolchain
- **QNX Version:** QNX Neutrino RTOS **8.0** (QNX SDP 8.0 / QNX Everywhere)
- **Target:** `x86_64` (QEMU `qemu-system-x86_64`) and `aarch64le`
- **Toolchain:** `qcc -Vgcc_ntox86_64` via [cmake/qnx8-x86_64-toolchain.cmake](./cmake/qnx8-x86_64-toolchain.cmake) + `mkifs` + `secpol` + `slogger2`
- **Host Tool Runtime:** Zero-dependency Python 3.10+ CLI (Linux / macOS / Windows) + Browser Web Workbench

## Evidence of QNX 8.0 Integration
QNXGuard 8.0 is engineered specifically for QNX Neutrino 8.0 kernel semantics and SDP 8.0 migrations:
1. **12 QNX 8.0-Specific Static Safety & Security Rules** ([qnxguard/analyzer.py](./qnxguard/analyzer.py)):
   - `QNX-IPC-01`: Missing `rcvid == 0` kernel pulse guard between `MsgReceive()` and `MsgReply()`
   - `QNX-IPC-02`: `pthread_mutex_init()` missing `PTHREAD_PRIO_INHERIT` protocol
   - `QNX-IPC-03`: Unbounded `MsgSend()` lacking `TimerTimeout(CLOCK_MONOTONIC, ...)`
   - `QNX-MEM-01`: Deprecated kernel-mode `InterruptAttach()` (vs `InterruptAttachEvent()`) & dynamic `malloc()` inside RT loops
   - `QNX-MEM-02`: `mmap_device_memory()`/`mmap_device_io()` missing QNX 8.0 `ThreadCtl(_NTO_TCTL_IO_PRIV, 0)` or `MAP_FAILED` check
   - `QNX-RESMGR-01`: World-writable `0666`/`0777` mode in `iofunc_attr_init()`
   - `QNX-SLOG-01`: Blocking `printf()` in QNX Neutrino modules instead of lock-free `slog2f()`
   - `QNX-SCHED-01`: Unsafe kernel-tier thread/pulse priority `>= 250`
   - `QNX-PPS-01`: Blocking `open("/pps/...", ...)` without `O_NONBLOCK`
   - `QNX-SECPOL-01`: Wildcard abilities (`allow *`, `PROCMGR_AID_EOL`) in QNX 8.0 `.secpol` files
   - `QNX-BUILD-01`: Exposed `qconn`/`telnetd` or missing `secpolpush`/`slogger2` in `mkifs` `.build` images
   - `QNX-QCC-01`: Legacy 32-bit targets (`gcc_ntox86`, `armle-v7`, `[virtual=x86]`) unsupported by 64-bit-only QNX 8.0
2. **Real QNX 8.0 C, `.secpol`, `.build`, and `CMake` Reference Artifacts** ([examples/qnx8-motor-controller/](./examples/qnx8-motor-controller/)):
   - Vulnerable vs. Hardened QNX 8.0 C resource managers (`motor_resmgr_vulnerable.c` -> `0/100 BLOCK`, `motor_resmgr_hardened.c` -> `100/100 PASS`)
   - Vulnerable vs. Hardened QEMU `x86_64` `mkifs` boot buildfiles & `.secpol` security policies
3. **QNX `slog2` Real-Time WCET Latency Trace Analyzer & SARIF 2.1.0 CI Export** (`python3 -m qnxguard trace` & `--sarif`).

## Quick Start (Host CLI + Tests)

```bash
# 1. Run all 10 automated fault-injected unit tests
python3 -m unittest discover -s tests -v

# 2. Scan vulnerable vs hardened QNX 8.0 C resource managers
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_vulnerable.c --sarif report.sarif
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_hardened.c

# 3. Audit QNX slog2 pulse latency trace against a 500 us hard deadline
python3 -m qnxguard trace examples/qnx8-motor-controller/slog2_rt_trace.log --deadline-us 500
```

## Cross-Compiling the Hardened Reference Target with QNX SDP 8.0

```bash
source ~/qnx800/qnxsdp-env.sh
cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-x86_64-toolchain.cmake
cmake --build build
mkifs examples/qnx8-motor-controller/qnx8_x86_64_qemu_hardened.build qnx8-qemu.ifs
```

## License

MIT License — see [LICENSE](./LICENSE).
