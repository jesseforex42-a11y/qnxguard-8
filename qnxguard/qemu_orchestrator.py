"""QNXGuard 8.0 v2.0 — Host-to-Target QEMU x86_64 Preflight & Deterministic Auto-Fix Engine."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any


def run_qemu_preflight(project_dir: str | Path = ".") -> dict[str, Any]:
    """Probe the real host Linux/macOS/Windows environment for QNX SDP 8.0 + QEMU x86_64 readiness."""
    root = Path(project_dir).resolve()
    qemu_bin = shutil.which("qemu-system-x86_64")
    qemu_version = None
    if qemu_bin:
        try:
            proc = subprocess.run([qemu_bin, "--version"], capture_output=True, text=True, timeout=5)
            qemu_version = (proc.stdout.splitlines() or [""])[0].strip()
        except Exception as exc:
            qemu_version = f"error: {exc}"

    qcc_bin = shutil.which("qcc")
    mkifs_bin = shutil.which("mkifs")
    qnx_host = os.environ.get("QNX_HOST", "")
    qnx_target = os.environ.get("QNX_TARGET", "")
    kvm_available = Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK)

    buildfiles = sorted(str(p.relative_to(root)) for p in root.rglob("*.build"))
    secpols = sorted(str(p.relative_to(root)) for p in root.rglob("*.secpol"))

    accel_flag = "-enable-kvm -cpu host" if kvm_available else "-cpu max"
    recommended_cmd = (
        f"qemu-system-x86_64 {accel_flag} -m 1024 -smp 2 -nographic "
        f"-serial mon:stdio -kernel qnx8-qemu.ifs "
        f"-netdev user,id=net0,hostfwd=tcp::2222-:22 -device virtio-net-pci,netdev=net0"
    )

    host_ready_qemu = bool(qemu_bin)
    sdp_ready = bool(qcc_bin and mkifs_bin and qnx_host and qnx_target)
    return {
        "engine": "QNXGuard 8.0 Host-to-Target QEMU Preflight",
        "project_dir": str(root),
        "host_qemu_x86_64": {"installed": host_ready_qemu, "path": qemu_bin, "version": qemu_version},
        "kvm_accel": kvm_available,
        "qnx_sdp_800": {
            "ready": sdp_ready,
            "QNX_HOST": qnx_host or None,
            "QNX_TARGET": qnx_target or None,
            "qcc": qcc_bin,
            "mkifs": mkifs_bin,
            "setup_hint": "source ~/qnx800/qnxsdp-env.sh (free QNX Everywhere non-commercial license via qnx.com)",
        },
        "discovered_buildfiles": buildfiles,
        "discovered_secpols": secpols,
        "recommended_qemu_command": recommended_cmd,
        "live_target_collect_command": (
            "ssh -p 2222 qnxuser@127.0.0.1 'pidin -F \"%a %b %N %p %J %B\"' | python3 -m qnxguard pidin -"
        ),
    }


def generate_autofix_patch(filename: str, content: str) -> dict[str, Any]:
    """Generate a deterministic unified diff remediating safe QNX 8.0 anti-patterns."""
    fixed = content
    applied: list[str] = []
    suffix = Path(filename).suffix.lower()

    if suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
        # Fix blocking /pps/ open without O_NONBLOCK
        def _add_nonblock(m: re.Match[str]) -> str:
            flags = m.group(2)
            if "O_NONBLOCK" in flags:
                return m.group(0)
            applied.append("QNX-PPS-01: Added O_NONBLOCK to /pps/ open() call")
            return f'open({m.group(1)}, {flags} | O_NONBLOCK)'

        fixed = re.sub(r'open\s*\(\s*("\/pps\/[^"]+")\s*,\s*([^,\)]+)\)', _add_nonblock, fixed)

        # Fix world-writable resource manager permissions 0666 / 0777 -> 0660
        if re.search(r"iofunc_attr_init\s*\([^;]*\b0(?:666|777)\b", fixed):
            fixed = re.sub(
                r"(iofunc_attr_init\s*\([^;]*)\b0(?:666|777)\b",
                r"\g<1>0660",
                fixed,
            )
            applied.append("QNX-RESMGR-01: Tightened iofunc_attr_init mode from 0666/0777 to 0660")

    elif suffix == ".build":
        if re.search(r"^\s*qconn\b", fixed, re.M):
            fixed = re.sub(r"^\s*qconn[^\n]*$", "# [QNXGuard] Removed unauthenticated qconn daemon for production IFS", fixed, flags=re.M)
            applied.append("QNX-BUILD-01: Commented out unauthenticated qconn daemon")
        if re.search(r"^\s*telnetd\b", fixed, re.M):
            fixed = re.sub(r"^\s*telnetd[^\n]*$", "# [QNXGuard] Removed plaintext telnetd daemon for production IFS", fixed, flags=re.M)
            applied.append("QNX-BUILD-01: Commented out plaintext telnetd daemon")
        if "[virtual=x86," in fixed:
            fixed = fixed.replace("[virtual=x86,", "[virtual=x86_64,")
            applied.append("QNX-QCC-01: Upgraded [virtual=x86] boot header to 64-bit [virtual=x86_64]")

    elif suffix in {".cmake", ".mk"} or Path(filename).name in {"CMakeLists.txt", "Makefile"}:
        if "gcc_ntox86" in fixed and "gcc_ntox86_64" not in fixed:
            fixed = re.sub(r"\bgcc_ntox86\b", "gcc_ntox86_64", fixed)
            applied.append("QNX-QCC-01: Upgraded legacy 32-bit gcc_ntox86 to 64-bit gcc_ntox86_64")
        if "armle-v7" in fixed:
            fixed = fixed.replace("armle-v7", "aarch64le")
            applied.append("QNX-QCC-01: Upgraded legacy 32-bit armle-v7 to 64-bit aarch64le")

    diff = "".join(
        difflib.unified_diff(
            content.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )
    return {
        "file": filename,
        "fixes_applied": applied,
        "changed": fixed != content,
        "unified_diff": diff,
        "patched_content": fixed,
    }
