# QNXGuard 8.0 Codelab — Hardening QNX Neutrino 8.0 Real-Time Systems (Host to QEMU `x86_64`)

> **Target OS & Toolchain:** QNX Software Development Platform (SDP) **8.0** (`QNX Everywhere` non-commercial license) · Targets: `x86_64` (QEMU) & `aarch64le` (Raspberry Pi 5) · Host OS: Ubuntu 22.04/24.04 Linux, macOS, or Windows (Python 3.10+, zero third-party packages).
> **Interactive Browser Version:** https://jesseforex42-a11y.github.io/qnxguard-8/codelab.html
> **Source Repository (MIT):** https://github.com/jesseforex42-a11y/qnxguard-8

---

## What You Will Build & Verify
By the end of these **8 hands-on labs (~35 minutes)**, you will:
1. Install **QNX SDP 8.0 (QNX Everywhere)** headlessly on Ubuntu Linux via `qnxsoftwarecenter_clt`.
2. Run a real host preflight (`qnxguard qemu-preflight`) verifying `qemu-system-x86_64`, KVM, `qcc`, and `mkifs`.
3. Catch **10 real QNX Neutrino 8.0 defects** (`0/100 BLOCK`) in a vulnerable motor-controller resource manager before boot.
4. Generate deterministic remediation patches (`qnxguard auto-fix`) and harden C code, `.secpol`, and `.build` IFS images to **`100/100 PASS`**.
5. Cross-compile with 64-bit `qcc -Vgcc_ntox86_64`, build a hardened `mkifs` image, and boot **QNX 8.0 on QEMU `x86_64`**.
6. Pipe live target **`pidin`** telemetry into `qnxguard pidin -` to catch circular `REPLY`/`MUTEX` IPC deadlocks and priority inversions.
7. Audit **`aps show -v`** Adaptive Partitioning Scheduler budgets and **`traceprinter` (`.kev`)** ISR storms against hard real-time deadlines.
8. Wire **SARIF 2.1.0** + the **VS Code / Momentics extension** into GitHub Code Scanning CI.

---

## Lab 1 — Headless QNX SDP 8.0 (`QNX Everywhere`) Setup on Linux

Register for a free non-commercial QNX Everywhere license at `https://www.qnx.com/products/everywhere/`, download the Linux installer (`qnx-setup-*.run`), and install SDP 8.0 headlessly:

```bash
chmod +x qnx-setup-*.run
./qnx-setup-*.run force-override disable-auto-start agree-to-license-terms ~/qnx

~/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt -addLicenseKey "$QNX_LICENSE_KEY"
~/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt \
  -myqnx.user "$MYQNX_EMAIL" -myqnx.password "$MYQNX_PASS" \
  -cleanInstall -mirrorBaseline qnx800 -installBaseline com.qnx.qnx800 \
  -destination "$HOME/qnx800"

source ~/qnx800/qnxsdp-env.sh
qcc -V
```

**Expected Output:**
```text
cc: targets available in /home/<user>/qnx800/host/linux/x86_64/etc/qcc:
    12.2.0,gcc_ntox86_64        (default)
    12.2.0,gcc_ntoaarch64le
```

> **Note on 64-bit QNX 8.0:** QNX Neutrino 8.0 dropped all 32-bit targets (`gcc_ntox86`, `armle-v7`). Rule `QNX-QCC-01` catches legacy 32-bit toolchains automatically.

---

## Lab 2 — Clone QNXGuard 8.0 & Run Host QEMU Preflight

```bash
git clone https://github.com/jesseforex42-a11y/qnxguard-8.git
cd qnxguard-8
python3 -m qnxguard qemu-preflight .
```

**Expected Output (excerpt):**
```json
{
  "engine": "QNXGuard 8.0 Host-to-Target QEMU Preflight",
  "host_qemu_x86_64": { "installed": true, "path": "/usr/bin/qemu-system-x86_64" },
  "discovered_buildfiles": [
    "examples/qnx8-motor-controller/qnx8_x86_64_qemu_hardened.build",
    "examples/qnx8-motor-controller/qnx8_x86_64_qemu_vulnerable.build"
  ],
  "recommended_qemu_command": "qemu-system-x86_64 ... -kernel qnx8-qemu.ifs -netdev user,id=net0,hostfwd=tcp::2222-:22 ..."
}
```

---

## Lab 3 — Catch 10 QNX Neutrino 8.0 Defects in a Vulnerable Resource Manager

```bash
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_vulnerable.c --fail-on-block
echo "Exit code: $?"
```

**Expected Output:**
- **Verdict:** `BLOCK` · **Safety Score:** `0/100` · **Exit code:** `2`
- Flags `QNX-IPC-01` (missing `rcvid == 0` pulse check), `QNX-IPC-02` (`pthread_mutex_init` missing `PTHREAD_PRIO_INHERIT`), `QNX-IPC-03` (unbounded `MsgSend`), `QNX-MEM-01` (legacy `InterruptAttach` + `malloc` in RT loop), `QNX-MEM-02` (missing `_NTO_TCTL_IO_PRIV`), `QNX-RESMGR-01` (`0666`), `QNX-SCHED-01` (priority `252`), `QNX-PPS-01` (blocking `/pps/`), `QNX-SLOG-01` (`printf`).

---

## Lab 4 — Deterministic Auto-Fix & Hardening `.build` + `.secpol`

Inspect the deterministic patch generator before editing manually:

```bash
python3 -m qnxguard auto-fix examples/qnx8-motor-controller/qnx8_x86_64_qemu_vulnerable.build
python3 -m qnxguard auto-fix examples/qnx8-motor-controller/motor_resmgr_vulnerable.c
```

Then verify the fully hardened QNX 8.0 target files achieve **`100/100 PASS`**:

```bash
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_hardened.c --fail-on-block
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_service_hardened.secpol --fail-on-block
python3 -m qnxguard scan examples/qnx8-motor-controller/qnx8_x86_64_qemu_hardened.build --fail-on-block
```

---

## Lab 5 — Cross-Compile (`qcc`) & Boot Hardened QNX 8.0 on QEMU `x86_64`

```bash
source ~/qnx800/qnxsdp-env.sh
cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-x86_64-toolchain.cmake
cmake --build build
mkifs examples/qnx8-motor-controller/qnx8_x86_64_qemu_hardened.build qnx8-qemu.ifs

# Launch QNX 8.0 headless on QEMU with SSH port-forwarding on host :2222
qemu-system-x86_64 -cpu max -m 1024 -smp 2 -nographic -serial mon:stdio \
  -kernel qnx8-qemu.ifs \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 -device virtio-net-pci,netdev=net0
```

---

## Lab 6 — Detect Live `pidin` Circular IPC Deadlocks & Priority Inversion

Pipe `pidin` directly from a live QEMU/RPi5 target (or replay the included fault-injected capture):

```bash
# Live target over SSH:
# ssh -p 2222 qnxuser@127.0.0.1 'pidin -F "%a %b %N %p %J %B"' | python3 -m qnxguard pidin -

# Reproducible fault-injected capture:
python3 -m qnxguard pidin examples/qnx8-motor-controller/pidin_deadlock_snapshot.txt
```

**Expected Output:**
- `verdict`: **`BLOCK`** (`score: 0`, `deadlock_cycles: 1`)
- Catches `QNX-RT-DEADLOCK-01`: `motor_resmgr(409612) -> sensor_hub(409618) -> motor_resmgr(409612)`
- Catches `QNX-RT-PRIOINV-01`: `motor_resmgr(prio=60)` blocked on `sensor_hub(max_prio=15)`
- Catches `QNX-RT-PRIO-01` (`watchdog_rogue` at prio `252`) and `QNX-RT-ROOT-01` (`motor_resmgr` at `uid=0`).

Verify the clean hardened snapshot returns **`PASS` (`100/100`)**:
```bash
python3 -m qnxguard pidin examples/qnx8-motor-controller/pidin_clean_snapshot.txt
```

---

## Lab 7 — Audit `aps show -v`, `slog2` WCET Latency, and `.kev` ISR Storms

```bash
# 1. Adaptive Partitioning Scheduler (APS) bankruptcy & 90% budget saturation:
python3 -m qnxguard aps examples/qnx8-motor-controller/aps_starvation_snapshot.txt

# 2. slog2 real-time pulse latency against 500 us hard deadline:
python3 -m qnxguard trace examples/qnx8-motor-controller/slog2_rt_trace.log --deadline-us 500

# 3. QNX System Profiler traceprinter (.kev) ISR storm (> 50 us) & MsgSend (> 500 us):
python3 -m qnxguard kev examples/qnx8-motor-controller/kev_isr_storm_trace.txt
```

---

## Lab 8 — Export SARIF 2.1.0 & Enable VS Code / Momentics + GitHub CI Gate

```bash
python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_vulnerable.c --sarif report.sarif
python3 -m unittest discover -s tests -v
```
Copy `.github/workflows/qnxguard-ci.yml` into your QNX repo to upload `SARIF 2.1.0` directly to GitHub Code Scanning, and load `vscode-extension/` in VS Code (`F5` Extension Development Host) for inline red squiggles on save.

---

## Troubleshooting Matrix

| Symptom | Root Cause on QNX 8.0 | Exact Fix |
| :--- | :--- | :--- |
| `qcc: unknown target gcc_ntox86` | QNX 8.0 is strictly 64-bit (`x86_64` / `aarch64le`) | Run `qnxguard auto-fix` or switch toolchain to `gcc_ntox86_64` |
| `MsgReply() returns ESRCH` | Kernel pulse received (`rcvid == 0`) | Add `if (rcvid == 0) { handle_pulse(&msg.pulse); continue; }` (`QNX-IPC-01`) |
| `mmap_device_memory() fails EPERM` | Missing QNX 8.0 thread I/O privilege | Call `ThreadCtl(_NTO_TCTL_IO_PRIV, 0)` before `mmap_device_memory()` (`QNX-MEM-02`) |
| QEMU hangs with no console output | Missing serial redirection or wrong `[virtual=]` header | Use `[virtual=x86_64,bios]` + `-nographic -serial mon:stdio` (`qnxguard qemu-preflight`) |
| `aps` partition bankruptcy on RT loop | Blocking `printf()` or unbounded `MsgSend` inside critical partition | Switch to `slog2f()`, add `TimerTimeout()`, and verify with `qnxguard aps` |
