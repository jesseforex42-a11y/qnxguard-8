const PRESETS = {
  vuln_c: {
    filename: "motor_resmgr_vulnerable.c",
    cli: "python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_vulnerable.c --sarif report.sarif --fail-on-block",
    code: `#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/neutrino.h>

static pthread_mutex_t g_motor_lock;

int main(void) {
    pthread_mutex_init(&g_motor_lock, NULL);

    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);

    volatile uint32_t *regs = mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0xFE000000ULL);
    regs[0] = 0x1;

    int intr_id = InterruptAttach(11, legacy_motor_isr, NULL, 0, 0);
    int pps_fd = open("/pps/robotics/motor_state", O_RDONLY);

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, 0, 254, _PULSE_CODE_MINAVAIL, 0);

    int chid = ChannelCreate(0);
    while (1) {
        void *scratch = malloc(256);
        int rcvid = MsgReceive(chid, &cmd, sizeof(cmd), NULL);
        printf("Received torque=%d\\n", cmd.torque_nm);
        MsgReply(rcvid, EOK, &cmd, sizeof(cmd));
        MsgSend(1, &cmd, sizeof(cmd), &status, sizeof(status));
        free(scratch);
    }
}`
  },
  hard_c: {
    filename: "motor_resmgr_hardened.c",
    cli: "python3 -m qnxguard scan examples/qnx8-motor-controller/motor_resmgr_hardened.c --fail-on-block",
    code: `#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <secpol/secpol.h>

static uint8_t g_static_scratch[256];

int main(void) {
    pthread_mutexattr_t mattr;
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&g_motor_lock, &mattr);

    iofunc_attr_init(&attr, S_IFCHR | 0660, NULL, NULL);

    if (ThreadCtl(_NTO_TCTL_IO_PRIV, 0) == -1) return 1;
    volatile uint32_t *regs = mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0xFE000000ULL);
    if (regs == MAP_FAILED) return 1;

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, 32, _PULSE_CODE_MINAVAIL, 0);
    InterruptAttachEvent(11, &ev, _NTO_INTR_FLAGS_TRK_MSK);
    secpol_transition_type(NULL, "motor_srv_t", 0);
    open("/pps/robotics/motor_state", O_RDONLY | O_NONBLOCK);

    while (1) {
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == 0) { slog2f(buf, 10, SLOG2_INFO, "pulse"); continue; }
        MsgReply(rcvid, EOK, &msg.cmd, sizeof(msg.cmd));
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL);
        MsgSend(coid, &msg.cmd, sizeof(msg.cmd), &status, sizeof(status));
    }
}`
  },
  vuln_build: {
    filename: "qnx8_x86_64_qemu_vulnerable.build",
    cli: "python3 -m qnxguard scan examples/qnx8-motor-controller/qnx8_x86_64_qemu_vulnerable.build",
    code: `# Legacy QNX IFS Buildfile (vulnerable)
[virtual=x86,bios +compress] boot = {
    startup-x86
    PATH=/proc/boot:/bin procnto-smp-instr
}

[+script] startup-script = {
    display_msg "Booting insecure legacy QNX image..."
    qconn port=8000 &
    telnetd &
    /proc/boot/motor_resmgr &
}`
  },
  hard_build: {
    filename: "qnx8_x86_64_qemu_hardened.build",
    cli: "python3 -m qnxguard scan examples/qnx8-motor-controller/qnx8_x86_64_qemu_hardened.build",
    code: `# QNX 8.0 Hardened QEMU x86_64 IFS Buildfile
[virtual=x86_64,bios +compress] boot = {
    startup-x86
    PATH=/proc/boot:/system/bin LD_LIBRARY_PATH=/proc/boot:/system/lib procnto-smp-instr -v
}

[+script] startup-script = {
    display_msg "Booting hardened QNX Neutrino 8.0 x86_64 QEMU image..."
    secpolpush
    slogger2 -U 21:21
    random -U 22:22
    on -T motor_srv_t -u 100:100 /proc/boot/motor_resmgr_hardened &
}`
  },
  vuln_secpol: {
    filename: "motor_service_vulnerable.secpol",
    cli: "python3 -m qnxguard scan examples/qnx8-motor-controller/motor_service_vulnerable.secpol",
    code: `# Over-privileged QNX 8.0 Security Policy
allow motor_srv_t self:ability *;
allow motor_srv_t ability PROCMGR_AID_EOL;`
  }
};

const TRACE_SAMPLES = [
  { seq: 1001, us: 42.5, note: "nominal" },
  { seq: 1002, us: 51.2, note: "nominal" },
  { seq: 1003, us: 68.0, note: "nominal" },
  { seq: 1004, us: 612.8, note: "priority_inversion_spike" },
  { seq: 1005, us: 47.9, note: "nominal" },
  { seq: 1006, us: 44.1, note: "nominal" }
];

const $ = (id) => document.getElementById(id);
let lastSarif = null;

function stripCommentsPreserveLines(text) {
  return text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m) => m.replace(/[^\n]/g, " "));
}

function lineOf(text, idx) {
  return text.slice(0, idx).split("\n").length;
}

function analyzeQnx8(filename, raw) {
  const findings = [];
  const lines = raw.split("\n");
  const lower = filename.toLowerCase();
  const isC = /\.(c|cc|cpp|h|hpp)$/.test(lower);
  const isBuild = lower.endsWith(".build");
  const isSecpol = lower.endsWith(".secpol") || lower.includes("secpol");
  const isCmake = lower.endsWith(".cmake") || lower.endsWith("cmakelists.txt") || lower.endsWith("makefile");

  const push = (rule_id, domain, severity, penalty, line, title, remediation) => {
    findings.push({
      rule_id,
      domain,
      severity,
      penalty,
      file: filename,
      line,
      title,
      snippet: (lines[line - 1] || "").trim().slice(0, 120),
      remediation
    });
  };

  if (isC) {
    const code = stripCommentsPreserveLines(raw);
    const mRecv = /\bMsgReceive(?:_r)?\s*\(/.exec(code);
    const mRep = /\bMsgReply(?:v)?(?:_r)?\s*\(/.exec(code);
    if (mRecv && mRep && !/\b(?:rcvid|id)\s*==\s*0\b|\brcvid\s*>\s*0\b/.test(code)) {
      push("QNX-IPC-01", "ipc", "CRITICAL", 30, lineOf(code, mRecv.index),
        "MsgReceive() lacks rcvid == 0 pulse guard before MsgReply()",
        "Branch on `if (rcvid == 0) { handle_pulse(); continue; }` before MsgReply().");
    }
    for (const m of code.matchAll(/\bpthread_mutex_init\s*\(\s*[^,]+,\s*NULL\s*\)/g)) {
      push("QNX-IPC-02", "ipc", "HIGH", 20, lineOf(code, m.index),
        "pthread_mutex_init() missing PTHREAD_PRIO_INHERIT protocol",
        "Call pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) before mutex init.");
    }
    const mSend = /\bMsgSend(?:v|nc)?(?:_r)?\s*\(/.exec(code);
    if (mSend && !/\bTimerTimeout\s*\(/.test(code)) {
      push("QNX-IPC-03", "ipc", "HIGH", 20, lineOf(code, mSend.index),
        "Blocking MsgSend() lacks TimerTimeout() deadline bound",
        "Arm TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, ...) before MsgSend().");
    }
    for (const m of code.matchAll(/\bInterruptAttach\s*\(/g)) {
      push("QNX-MEM-01", "rt", "CRITICAL", 30, lineOf(code, m.index),
        "Kernel-space InterruptAttach() used instead of InterruptAttachEvent()",
        "Use InterruptAttachEvent() delivering a pulse to a high-priority IST thread.");
    }
    for (const m of code.matchAll(/\bwhile\s*\([^)]*\)\s*\{[\s\S]{0,420}?\b(malloc|calloc|realloc)\s*\(/g)) {
      const idx = m.index + m[0].indexOf(m[1]);
      push("QNX-MEM-01", "rt", "CRITICAL", 25, lineOf(code, idx),
        `Dynamic heap allocation \`${m[1]}()\` inside real-time loop`,
        "Pre-allocate static buffers or fixed pools before entering the RT loop.");
    }
    for (const m of code.matchAll(/\b(mmap_device_memory|mmap_device_io)\s*\(/g)) {
      if (!/\b_NTO_TCTL_IO_PRIV\b/.test(code) || !/\bMAP_FAILED\b/.test(code)) {
        push("QNX-MEM-02", "rt", "CRITICAL", 25, lineOf(code, m.index),
          `${m[1]}() missing ThreadCtl(_NTO_TCTL_IO_PRIV, 0) or MAP_FAILED check`,
          "Request _NTO_TCTL_IO_PRIV and verify ptr != MAP_FAILED before register access.");
      }
    }
    for (const m of code.matchAll(/\biofunc_attr_init\s*\([^;\n]*\b(0666|0777)\b/g)) {
      push("QNX-RESMGR-01", "secpol", "HIGH", 20, lineOf(code, m.index),
        `World-writable resource manager permission \`${m[1]}\``,
        "Restrict mode to 0660/0640 and enforce credentials via QNX 8.0 secpol.");
    }
    if (/#include\s*<sys\/(?:neutrino|iofunc|dispatch)\.h>/.test(code)) {
      const mPr = /\bprintf\s*\(/.exec(code);
      if (mPr) {
        push("QNX-SLOG-01", "rt", "MEDIUM", 10, lineOf(code, mPr.index),
          "Blocking printf() used inside QNX RT module instead of slog2f()",
          "Register slog2_register() and log deterministically via slog2f().");
      }
    }
    for (const m of code.matchAll(/(?:sched_priority\s*=\s*|SIGEV_PULSE_INIT\s*\([^,]+,[^,]+,\s*)(25[0-5]|2[6-9]\d)\b/g)) {
      push("QNX-SCHED-01", "rt", "HIGH", 18, lineOf(code, m.index),
        `Unsafe kernel-tier priority \`${m[1]}\` (>= 250) starves procnto`,
        "Lower thread/pulse priority to 21-40 and enforce APS CPU partitions.");
    }
    for (const m of code.matchAll(/\bopen\s*\(\s*"\/pps\/[^"]+"\s*,\s*([^)]+)\)/g)) {
      if (!m[1].includes("O_NONBLOCK")) {
        push("QNX-PPS-01", "ifs", "MEDIUM", 12, lineOf(code, m.index),
          "Blocking open() on /pps/ object without O_NONBLOCK",
          "Pass O_RDONLY | O_NONBLOCK and use ionotify() / select().");
      }
    }
  }

  if (isSecpol) {
    for (const m of raw.matchAll(/\ballow\s+\S+\s+(?:ability\s+(?:all|\*|PROCMGR_AID_EOL|root)|self:ability\s+\*)/gi)) {
      push("QNX-SECPOL-01", "secpol", "CRITICAL", 30, lineOf(raw, m.index),
        "Over-privileged wildcard/root ability granted in .secpol policy",
        "Grant narrow abilities only (io, mem_phys, pathspace) and drop root via secpol_transition_type().");
    }
  }

  if (isBuild) {
    for (const m of raw.matchAll(/\b(qconn|telnetd|inetd)\b/g)) {
      push("QNX-BUILD-01", "ifs", "CRITICAL", 28, lineOf(raw, m.index),
        `Unauthenticated remote debug daemon \`${m[1]}\` enabled in IFS .build`,
        "Remove qconn/telnetd from production IFS images.");
    }
    if (!/\bsecpolpush\b/.test(raw)) {
      push("QNX-BUILD-01", "secpol", "HIGH", 20, 1,
        "QNX 8.0 IFS startup-script missing `secpolpush`",
        "Add /etc/system/secpol.bin and invoke `secpolpush` early in startup-script.");
    }
    if (!/\bslogger2\b/.test(raw)) {
      push("QNX-BUILD-01", "rt", "MEDIUM", 12, 1,
        "QNX 8.0 IFS startup-script missing `slogger2`",
        "Start `slogger2 -U 21:21` in startup-script.");
    }
    const m32 = /\[virtual=(?:x86|armle-v7)\b[^\]]*\]/.exec(raw);
    if (m32) {
      push("QNX-QCC-01", "ifs", "CRITICAL", 25, lineOf(raw, m32.index),
        "32-bit virtual target incompatible with 64-bit-only QNX 8.0",
        "Migrate header to `[virtual=x86_64,bios +compress]` for QEMU x86_64.");
    }
  }

  if (isCmake) {
    for (const m of raw.matchAll(/\b(gcc_ntox86(?!_64)|gcc_ntoarmv7le|armle-v7)\b/g)) {
      push("QNX-QCC-01", "ifs", "HIGH", 18, lineOf(raw, m.index),
        `Legacy 32-bit QNX 7.1 toolchain variant \`${m[1]}\``,
        "Migrate to `-Vgcc_ntox86_64` or `-Vgcc_ntoaarch64le`.");
    }
  }

  const penalty = findings.reduce((a, f) => a + f.penalty, 0);
  const score = Math.max(0, 100 - penalty);
  const hasBlocker = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
  const verdict = hasBlocker || score < 60 ? "BLOCK" : score < 85 ? "WARN" : "PASS";
  return { filename, score, verdict, findings };
}

function renderWcetChart(deadlineUs = 500) {
  const svg = $("wcet-svg");
  const maxVal = 700;
  const w = 460;
  const h = 175;
  const padL = 44;
  const padB = 28;
  const plotH = h - padB - 18;
  const yDeadline = 18 + plotH * (1 - deadlineUs / maxVal);

  let bars = "";
  TRACE_SAMPLES.forEach((s, i) => {
    const bw = 46;
    const x = padL + 16 + i * 64;
    const bh = Math.max(4, (s.us / maxVal) * plotH);
    const y = 18 + plotH - bh;
    const miss = s.us > deadlineUs;
    const fill = miss ? "#ef4444" : "#10b981";
    bars += `
      <rect x="${x}" y="${y.toFixed(1)}" width="${bw}" height="${bh.toFixed(1)}" rx="5" fill="${fill}" opacity="0.9" />
      <text x="${x + bw / 2}" y="${(y - 5).toFixed(1)}" text-anchor="middle" fill="${miss ? "#fca5a5" : "#a7f3d0"}" font-size="10" font-family="JetBrains Mono">${s.us}µs</text>
      <text x="${x + bw / 2}" y="${h - 8}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="JetBrains Mono">#${s.seq}</text>
    `;
  });

  svg.innerHTML = `
    <line x1="${padL}" y1="${yDeadline.toFixed(1)}" x2="${w - 14}" y2="${yDeadline.toFixed(1)}" stroke="#f59e0b" stroke-width="1.6" stroke-dasharray="5 4" />
    <text x="${w - 16}" y="${(yDeadline - 5).toFixed(1)}" text-anchor="end" fill="#fbbf24" font-size="10" font-family="JetBrains Mono">WCET DEADLINE 500µs</text>
    ${bars}
  `;

  $("trace-badge").className = "badge badge-crimson";
  $("trace-badge").textContent = "1 DEADLINE MISS · 612.8 µs";
}

function runAudit() {
  const filename = $("input-filename").value.trim() || "target.c";
  const code = $("input-code").value;
  const res = analyzeQnx8(filename, code);

  const badge = $("verdict-badge");
  badge.className = "badge " + (res.verdict === "PASS" ? "badge-emerald" : res.verdict === "WARN" ? "badge-amber" : "badge-crimson");
  badge.textContent = `${res.verdict} · ${res.score}/100`;

  $("score-val").textContent = String(res.score);
  $("summary-copy").textContent =
    res.verdict === "PASS"
      ? `READY (${res.score}/100): Zero QNX Neutrino 8.0 safety, IPC, secpol, or IFS blockers detected in ${filename}.`
      : `BLOCKED (${res.score}/100): ${res.findings.length} QNX 8.0 defect(s) detected in ${filename} before target QEMU/hardware deploy.`;

  $("arch-pill").className = "badge " + (res.verdict === "PASS" ? "badge-emerald" : "badge-crimson");
  $("arch-pill").textContent = `${res.verdict} · ${res.findings.length} FINDING(S)`;

  // Update 4 microkernel domain tiles
  const domains = ["ipc", "rt", "secpol", "ifs"];
  for (const d of domains) {
    const count = res.findings.filter((f) => f.domain === d).length;
    const box = $(`dom-${d}`);
    box.classList.remove("pass", "block");
    box.classList.add(count > 0 ? "block" : "pass");
    $(`dom-${d}-status`).textContent = count > 0 ? `BLOCK (${count} ISSUE${count > 1 ? "S" : ""})` : "PASS · VERIFIED";
  }

  // Render findings
  const list = $("findings-list");
  list.innerHTML = "";
  if (res.findings.length === 0) {
    list.innerHTML = `<li class="muted">Zero QNX 8.0 defects found — ready for qcc -Vgcc_ntox86_64 build &amp; QEMU x86_64 boot.</li>`;
  } else {
    for (const f of res.findings) {
      const li = document.createElement("li");
      li.className = `finding-card ${f.severity}`;
      li.innerHTML = `
        <div class="finding-top"><span>[${f.rule_id}] ${escapeHtml(f.title)}</span><span>${f.severity} L${f.line} (-${f.penalty})</span></div>
        <div class="finding-ev">${escapeHtml(f.snippet)}</div>
        <div class="finding-fix">Fix: ${escapeHtml(f.remediation)}</div>
      `;
      list.appendChild(li);
    }
  }

  // Build SARIF 2.1.0
  lastSarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "QNXGuard 8.0", version: "1.0.0", informationUri: "https://github.com/jesseforex42-a11y/qnxguard-8" } },
        results: res.findings.map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === "MEDIUM" ? "warning" : "error",
          message: { text: `${f.title} — ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }]
        }))
      }
    ]
  };
  $("output-panel-title").textContent = "7. Machine-Readable SARIF 2.1.0 CI Output (GitHub Code Scanning / VS Code / Momentics)";
  $("sarif-pill").textContent = `results: ${res.findings.length}`;
  $("sarif-preview").textContent = JSON.stringify(lastSarif, null, 2);
}

function renderRuntimeCockpit() {
  const pidinSvg = $("pidin-svg");
  if (pidinSvg) {
    pidinSvg.innerHTML = `
      <defs>
        <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#ef4444" />
        </marker>
        <marker id="arr-amb" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#f59e0b" />
        </marker>
      </defs>
      <rect x="14" y="18" width="168" height="60" rx="10" fill="#1e1b2e" stroke="#ef4444" stroke-width="2" />
      <text x="26" y="40" fill="#fecaca" font-size="11" font-weight="700" font-family="JetBrains Mono">motor_resmgr (409612)</text>
      <text x="26" y="58" fill="#fca5a5" font-size="10" font-family="JetBrains Mono">prio=60r · uid=0 · REPLY</text>

      <rect x="276" y="18" width="168" height="60" rx="10" fill="#1e1b2e" stroke="#ef4444" stroke-width="2" />
      <text x="288" y="40" fill="#fecaca" font-size="11" font-weight="700" font-family="JetBrains Mono">sensor_hub (409618)</text>
      <text x="288" y="58" fill="#fca5a5" font-size="10" font-family="JetBrains Mono">prio=15r · REPLY · INVERTED</text>

      <path d="M 182 36 Q 229 14 274 36" fill="none" stroke="#ef4444" stroke-width="2.2" marker-end="url(#arr-red)" />
      <text x="229" y="18" text-anchor="middle" fill="#f87171" font-size="9.5" font-family="JetBrains Mono">REPLY WAIT</text>
      <path d="M 276 62 Q 229 84 184 62" fill="none" stroke="#ef4444" stroke-width="2.2" marker-end="url(#arr-red)" />
      <text x="229" y="88" text-anchor="middle" fill="#f87171" font-size="9.5" font-family="JetBrains Mono">DEADLOCK CYCLE</text>

      <rect x="128" y="102" width="212" height="44" rx="8" fill="#1c1917" stroke="#f59e0b" stroke-width="1.6" />
      <text x="140" y="121" fill="#fde68a" font-size="10.5" font-weight="700" font-family="JetBrains Mono">telemetry_logger (prio=55r)</text>
      <text x="140" y="137" fill="#fbbf24" font-size="9.5" font-family="JetBrains Mono">MUTEX blocked on pid=409618 (prio=15)</text>
      <path d="M 340 120 Q 375 106 365 80" fill="none" stroke="#f59e0b" stroke-width="1.8" stroke-dasharray="4 3" marker-end="url(#arr-amb)" />
    `;
  }

  const apsSvg = $("aps-svg");
  if (apsSvg) {
    const parts = [
      { name: "System", budget: 35, used: 14.2, bankrupt: 0, color: "#10b981" },
      { name: "motor_rt", budget: 40, used: 39.4, bankrupt: 2, color: "#ef4444" },
      { name: "vision_ai", budget: 25, used: 23.1, bankrupt: 0, color: "#f59e0b" },
    ];
    let rows = "";
    parts.forEach((p, idx) => {
      const y = 18 + idx * 45;
      const pct = Math.min(100, (p.used / p.budget) * 100);
      const barW = (pct / 100) * 230;
      const tag = p.bankrupt > 0 ? `BANKRUPT (${p.bankrupt}x)` : pct >= 90 ? "SATURATED (92%)" : "HEALTHY (41%)";
      rows += `
        <text x="12" y="${y + 15}" fill="#e2e8f0" font-size="11" font-weight="700" font-family="JetBrains Mono">${p.name}</text>
        <rect x="102" y="${y + 3}" width="230" height="16" rx="5" fill="#1e293b" />
        <rect x="102" y="${y + 3}" width="${barW.toFixed(1)}" height="16" rx="5" fill="${p.color}" />
        <text x="342" y="${y + 15}" fill="${p.color}" font-size="10" font-weight="700" font-family="JetBrains Mono">${tag}</text>
        <text x="102" y="${y + 32}" fill="#94a3b8" font-size="9.5" font-family="JetBrains Mono">used ${p.used}% / budget ${p.budget}%</text>
      `;
    });
    apsSvg.innerHTML = rows;
  }
}

function previewAutoFix() {
  const filename = $("input-filename").value.trim() || "target.c";
  const raw = $("input-code").value;
  let fixed = raw;
  const notes = [];
  if (filename.endsWith(".build")) {
    fixed = fixed.replace(/^\s*qconn[^\n]*$/gm, "# [QNXGuard] Removed unauthenticated qconn daemon");
    fixed = fixed.replace(/^\s*telnetd[^\n]*$/gm, "# [QNXGuard] Removed plaintext telnetd daemon");
    fixed = fixed.replace("[virtual=x86,", "[virtual=x86_64,");
    notes.push("QNX-BUILD-01 / QNX-QCC-01: Removed qconn/telnetd & upgraded to [virtual=x86_64]");
  } else {
    fixed = fixed.replace(/open\s*\(\s*("\/pps\/[^"]+")\s*,\s*([^,\)]+)\)/g, (_m, p1, p2) =>
      p2.includes("O_NONBLOCK") ? _m : `open(${p1}, ${p2} | O_NONBLOCK)`
    );
    fixed = fixed.replace(/(iofunc_attr_init\s*\([^;]*)\b0(?:666|777)\b/g, "$10660");
    notes.push("QNX-PPS-01 / QNX-RESMGR-01: Added O_NONBLOCK to /pps/ & tightened 0666 -> 0660");
  }
  const changed = fixed !== raw;
  $("output-panel-title").textContent = "7. Deterministic QNXGuard 8.0 Auto-Fix Preview (`python3 -m qnxguard auto-fix`)";
  $("sarif-pill").textContent = changed ? "PATCH READY" : "ALREADY CLEAN";
  $("sarif-preview").textContent = changed
    ? `# CLI: python3 -m qnxguard auto-fix ${filename} --write\n# Fixes: ${notes.join("; ")}\n\n${fixed}`
    : `// ${filename} already has zero auto-fixable anti-patterns.`;
}

function escapeHtml(s) {
  return String(s).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function loadPreset(key) {
  const p = PRESETS[key];
  if (!p) return;
  $("input-filename").value = p.filename;
  $("input-code").value = p.code;
  $("cli-preview").textContent = p.cli;
  document.querySelectorAll(".chip-btn").forEach((b) => b.classList.toggle("active", b.dataset.preset === key));
  runAudit();
}

document.querySelectorAll(".chip-btn").forEach((b) => b.addEventListener("click", () => loadPreset(b.dataset.preset)));
$("btn-run-scan").addEventListener("click", runAudit);
if ($("btn-run-autofix")) $("btn-run-autofix").addEventListener("click", previewAutoFix);
$("btn-run-trace").addEventListener("click", () => {
  renderWcetChart(500);
  renderRuntimeCockpit();
});
$("btn-export-sarif").addEventListener("click", () => {
  if (!lastSarif) runAudit();
  const blob = new Blob([JSON.stringify(lastSarif, null, 2)], { type: "application/sarif+json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "qnxguard-8.sarif";
  a.click();
});

renderWcetChart(500);
renderRuntimeCockpit();
loadPreset("vuln_c");
