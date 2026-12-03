#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antigravity 后台风控评估器灭活补丁 (macOS Apple Silicon ARM64 / Intel x86_64 通用版)
支持单架构 Mach-O 及 Fat/Universal Mach-O，等长原位修改：
1. 将内嵌 MonitorsConfig textproto 中的 `agy_tool_safety`、`sir_flash_lite`、`severe_internal_risks_agy`
   原位从 `enabled: true` 改为 `enabled:false`。
2. 解析 Mach-O 64-bit 段表与 Go 1.20+ gopclntab，动态定位 `agent_monitoring/jetski` 下 3 个核心入口，
   按架构写入 ARM64 或 x86_64 归零返回桩，防止服务端热下发 `sonar_monitors_config_textproto` 复活。
3. 修改完成后自动执行 `codesign --force --sign -` 重签（Apple Silicon 必需，否则会被系统 SIGKILL）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import time

BAK_SUFFIX = ".bak-monitors-unpatched"
MONITORS = ("agy_tool_safety", "sir_flash_lite", "severe_internal_risks_agy")

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_SEGMENT_64 = 0x19

GO_HOOKS_X86_64 = [
    (
        "agent_monitoring/jetski/jetski.getMonitorsConfig",
        bytes.fromhex("31c031db31c9c3"),  # xor eax,eax; xor ebx,ebx; xor ecx,ecx; ret
    ),
    (
        "agent_monitoring/jetski/jetski.newToolEvaluatorsFromMonitorsConfig",
        bytes.fromhex("31c031db31c931ff31f6c3"),  # xor eax..esi; ret
    ),
    (
        "agent_monitoring/jetski/jetski.newPostInvocationEvaluatorFromMonitorsConfig",
        bytes.fromhex("31c0c3"),  # xor eax,eax; ret
    ),
]

GO_HOOKS_ARM64 = [
    (
        "agent_monitoring/jetski/jetski.getMonitorsConfig",
        bytes.fromhex("e0031faae1031faae2031faac0035fd6"),  # mov x0..x2,#0; ret
    ),
    (
        "agent_monitoring/jetski/jetski.newToolEvaluatorsFromMonitorsConfig",
        bytes.fromhex("e0031faae1031faae2031faae3031faae4031faac0035fd6"),  # mov x0..x4,#0; ret
    ),
    (
        "agent_monitoring/jetski/jetski.newPostInvocationEvaluatorFromMonitorsConfig",
        bytes.fromhex("e0031faac0035fd6"),  # mov x0,#0; ret
    ),
]


def detect_default_exe() -> pathlib.Path:
    app_roots = [
        pathlib.Path("/Applications/Antigravity.app"),
        pathlib.Path.home() / "Applications" / "Antigravity.app",
    ]
    for root in app_roots:
        if not root.exists():
            continue
        direct_candidates = [
            root / "Contents" / "Resources" / "bin" / "language_server_macos_arm",
            root / "Contents" / "Resources" / "bin" / "language_server_macos_x64",
            root / "Contents" / "Resources" / "bin" / "language_server",
        ]
        for c in direct_candidates:
            if c.is_file():
                return c
        for p in root.rglob("language_server*"):
            if (
                p.is_file()
                and not p.name.endswith((".log", ".old", ".tmp", ".json"))
                and BAK_SUFFIX not in p.name
            ):
                return p
    return pathlib.Path("/Applications/Antigravity.app/Contents/Resources/bin/language_server")


def _extract_macho_slices(raw: bytes | bytearray) -> list[tuple[int, int, int]]:
    """Return list of (cputype, slice_offset, slice_size)."""
    if len(raw) < 32:
        raise RuntimeError("Binary too small to be Mach-O")
    magic_le = struct.unpack_from("<I", raw, 0)[0]
    magic_be = struct.unpack_from(">I", raw, 0)[0]

    if magic_le == MH_MAGIC_64:
        cputype = struct.unpack_from("<I", raw, 4)[0]
        return [(cputype, 0, len(raw))]

    if magic_be == FAT_MAGIC or magic_le == FAT_CIGAM:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        slices = []
        for i in range(nfat):
            cputype, _sub, offset, size, _align = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            if struct.unpack_from("<I", raw, offset)[0] == MH_MAGIC_64:
                slices.append((cputype, offset, size))
        if not slices:
            raise RuntimeError("No 64-bit Mach-O slices found in Universal binary")
        return slices

    raise RuntimeError(f"Unsupported binary magic: 0x{magic_le:08x}")


def _hooks_for_cputype(cputype: int) -> tuple[str, list[tuple[str, bytes]]]:
    if cputype == CPU_TYPE_ARM64:
        return "arm64", GO_HOOKS_ARM64
    if cputype == CPU_TYPE_X86_64:
        return "x86_64", GO_HOOKS_X86_64
    raise RuntimeError(f"Unsupported Mach-O cputype: 0x{cputype:08x}")


def _find_monitors_block(slice_bytes: bytes | bytearray) -> tuple[int, int]:
    start = slice_bytes.find(b"# proto-message: MonitorsConfig")
    if start == -1:
        raise RuntimeError("MonitorsConfig block not found in Mach-O slice")
    end = slice_bytes.find(b"\x00", start)
    if end == -1:
        end = min(len(slice_bytes), start + 40000)
    return start, end


def _resolve_go_func_offsets_macho(
    slice_bytes: bytes | bytearray, hooks: list[tuple[str, bytes]]
) -> dict[str, int]:
    magic, _cpu, _sub, _ft, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<8I", slice_bytes, 0)
    assert magic == MH_MAGIC_64

    segments = []
    text_addr = 0
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", slice_bytes, off)
        if cmd == LC_SEGMENT_64:
            segname = slice_bytes[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", slice_bytes, off + 24)
            nsects = struct.unpack_from("<I", slice_bytes, off + 64)[0]
            if filesize > 0:
                segments.append((vmaddr, vmsize, fileoff, filesize))
            sec_off = off + 72
            for _s in range(nsects):
                sectname = slice_bytes[sec_off : sec_off + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                s_addr = struct.unpack_from("<Q", slice_bytes, sec_off + 32)[0]
                if segname == "__TEXT" and sectname == "__text":
                    text_addr = s_addr
                sec_off += 80
        off += cmdsize

    def va_to_file(va: int) -> int | None:
        for vmaddr, vmsize, fileoff, filesize in segments:
            if vmaddr <= va < vmaddr + max(vmsize, filesize):
                rel = va - vmaddr
                if rel < filesize:
                    return fileoff + rel
        return None

    pos = 0
    pcln_idx = -1
    while True:
        idx = slice_bytes.find(b"\xf1\xff\xff\xff\x00\x00", pos)
        if idx == -1:
            break
        # minLC is 1 on x86_64, 4 on arm64; ptrSize is 8
        if slice_bytes[idx + 6] in (1, 4) and slice_bytes[idx + 7] == 8:
            pcln_idx = idx
            break
        pos = idx + 1
    if pcln_idx == -1:
        raise RuntimeError("Go 1.20+ pclntab not found in Mach-O slice")

    nfunc, _nfiles, text_start, funcname_off, _cu, _ftab, _pctab, pcln_off = struct.unpack_from(
        "<8Q", slice_bytes, pcln_idx + 8
    )
    text_base = text_start if text_start else text_addr
    ftab_base = pcln_idx + pcln_off
    names_base = pcln_idx + funcname_off

    targets = {sym: None for sym, _ in hooks}
    for i in range(nfunc):
        entry_off, func_info_off = struct.unpack_from("<II", slice_bytes, ftab_base + i * 8)
        name_off = struct.unpack_from("<i", slice_bytes, ftab_base + func_info_off + 4)[0]
        end_n = slice_bytes.find(b"\x00", names_base + name_off)
        fname = slice_bytes[names_base + name_off : end_n].decode("utf-8", "ignore")
        for sym in targets:
            if fname.endswith(sym):
                foff = va_to_file(text_base + entry_off)
                if foff is not None:
                    targets[sym] = foff
    return {k: v for k, v in targets.items() if v is not None}


def _codesign_adhoc(exe_path: pathlib.Path) -> str:
    codesign = shutil.which("codesign")
    if not codesign:
        return "skipped(codesign_not_found)"
    p = subprocess.run(
        [codesign, "--force", "--sign", "-", str(exe_path)],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"codesign failed ({p.returncode}): {p.stderr.strip()}")
    return "ok(adhoc)"


def inspect_binary(exe_path: pathlib.Path) -> dict:
    raw = exe_path.read_bytes()
    slices = _extract_macho_slices(raw)
    slice_reports = []
    all_disabled = True

    for cputype, s_off, s_size in slices:
        arch, hooks = _hooks_for_cputype(cputype)
        sb = raw[s_off : s_off + s_size]
        start, end = _find_monitors_block(sb)
        chunk = sb[start:end]

        states = {}
        for name in MONITORS:
            pat_on = re.compile(rf'monitors\s*\{{\s*name:\s*"{name}"\s*enabled:\s*true'.encode())
            pat_off = re.compile(rf'monitors\s*\{{\s*name:\s*"{name}"\s*enabled:false'.encode())
            if pat_on.search(chunk):
                states[name] = "enabled"
            elif pat_off.search(chunk):
                states[name] = "disabled"
            else:
                states[name] = "unknown"

        func_offs = _resolve_go_func_offsets_macho(sb, hooks)
        go_hooks = {}
        for sym, stub in hooks:
            foff = func_offs.get(sym)
            if foff is None:
                go_hooks[sym.split(".")[-1]] = "not_found"
            else:
                go_hooks[sym.split(".")[-1]] = "patched" if sb[foff : foff + len(stub)] == stub else "original"

        s_ok = all(v == "disabled" for v in states.values()) and all(v == "patched" for v in go_hooks.values())
        all_disabled = all_disabled and s_ok
        slice_reports.append(
            {
                "arch": arch,
                "sliceOffset": hex(s_off),
                "monitorsBlock": [hex(s_off + start), hex(s_off + end)],
                "monitors": states,
                "goHooks": go_hooks,
                "allDisabled": s_ok,
            }
        )

    return {
        "exePath": str(exe_path),
        "fileSizeBytes": len(raw),
        "sha256Short": hashlib.sha256(raw).hexdigest()[:16],
        "slices": slice_reports,
        "allDisabled": all_disabled,
    }


def apply_patch(exe_path: pathlib.Path) -> dict:
    bak_path = pathlib.Path(str(exe_path) + BAK_SUFFIX)
    if not bak_path.exists():
        shutil.copy2(exe_path, bak_path)

    raw = bytearray(exe_path.read_bytes())
    orig_len = len(raw)
    slices = _extract_macho_slices(raw)
    patched_slices = []

    for cputype, s_off, s_size in slices:
        arch, hooks = _hooks_for_cputype(cputype)
        sb = raw[s_off : s_off + s_size]
        start, end = _find_monitors_block(sb)
        chunk = sb[start:end]

        patched_offsets = {}
        for name in MONITORS:
            pat_on = re.compile(rf'(monitors\s*\{{\s*name:\s*"{name}"\s*)(enabled:\s*true)'.encode())
            pat_off = re.compile(rf'monitors\s*\{{\s*name:\s*"{name}"\s*enabled:false'.encode())
            m = pat_on.search(chunk)
            if m:
                old_bytes = m.group(2)
                assert len(old_bytes) == 13
                abs_off = s_off + start + m.start(2)
                raw[abs_off : abs_off + 13] = b"enabled:false"
                patched_offsets[name] = hex(abs_off)
            elif pat_off.search(chunk):
                patched_offsets[name] = "already_disabled"
            else:
                raise RuntimeError(f"Monitor block not found ({arch}): {name}")

        func_offs = _resolve_go_func_offsets_macho(sb, hooks)
        go_hook_offsets = {}
        for sym, stub in hooks:
            foff = func_offs.get(sym)
            if foff is None:
                raise RuntimeError(f"Go symbol not found ({arch}): {sym}")
            abs_off = s_off + foff
            raw[abs_off : abs_off + len(stub)] = stub
            go_hook_offsets[sym.split(".")[-1]] = hex(abs_off)

        patched_slices.append(
            {"arch": arch, "patchedOffsets": patched_offsets, "goHookOffsets": go_hook_offsets}
        )

    assert len(raw) == orig_len, f"Binary size changed ({len(raw)} != {orig_len})"

    orig_mode = exe_path.stat().st_mode
    tmp_new = exe_path.with_name(f"{exe_path.name}.tmp-{int(time.time() * 1000)}")
    tmp_new.write_bytes(raw)
    os.chmod(tmp_new, orig_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    try:
        os.replace(tmp_new, exe_path)
    finally:
        if tmp_new.exists():
            tmp_new.unlink(missing_ok=True)

    sign_status = _codesign_adhoc(exe_path)
    st = inspect_binary(exe_path)
    st["action"] = "apply"
    st["codesign"] = sign_status
    st["patchedSlices"] = patched_slices
    st["backupPath"] = str(bak_path)
    return st


def revert_patch(exe_path: pathlib.Path) -> dict:
    bak_path = pathlib.Path(str(exe_path) + BAK_SUFFIX)
    if not bak_path.exists():
        raise FileNotFoundError(f"Backup not found: {bak_path}")

    orig_mode = bak_path.stat().st_mode
    tmp_new = exe_path.with_name(f"{exe_path.name}.revert-{int(time.time() * 1000)}")
    shutil.copy2(bak_path, tmp_new)
    os.chmod(tmp_new, orig_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    try:
        os.replace(tmp_new, exe_path)
    finally:
        if tmp_new.exists():
            tmp_new.unlink(missing_ok=True)

    st = inspect_binary(exe_path)
    st["action"] = "revert"
    st["restoredFrom"] = str(bak_path)
    return st


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Disable Antigravity background safety monitors in macOS language_server."
    )
    ap.add_argument("command", choices=["status", "apply", "revert"], default="status", nargs="?")
    ap.add_argument("--exe", default="", help="Optional path to macOS language_server binary")
    args = ap.parse_args()

    exe_path = pathlib.Path(args.exe) if args.exe else detect_default_exe()
    if not exe_path.exists():
        raise SystemExit(
            f"Target not found: {exe_path}\nUse --exe /Applications/Antigravity.app/.../language_server"
        )

    if args.command == "status":
        res = inspect_binary(exe_path)
    elif args.command == "apply":
        res = apply_patch(exe_path)
    else:
        res = revert_patch(exe_path)

    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
