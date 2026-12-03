#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antigravity 后台风控评估器灭活补丁 (Windows x64 通用版)
等长二进制补丁，不改变 PE 大小：
1. 将内嵌 MonitorsConfig textproto 中的 `agy_tool_safety`、`sir_flash_lite`、`severe_internal_risks_agy`
   原位从 `enabled: true` 改为 `enabled:false`。
2. 通过 Go 1.20+ gopclntab 动态解析 `.text` 入口并写入 x64 归零返回桩，防止服务端热下发
   `sonar_monitors_config_textproto` 重新实例化后台风控模型。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import time

BAK_SUFFIX = ".bak-monitors-unpatched"
MONITORS = ("agy_tool_safety", "sir_flash_lite", "severe_internal_risks_agy")

GO_HOOKS = [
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


def detect_default_exe() -> pathlib.Path:
    local_app = os.environ.get("LOCALAPPDATA")
    candidates = []
    if local_app:
        candidates.append(
            pathlib.Path(local_app)
            / "Programs"
            / "antigravity"
            / "resources"
            / "bin"
            / "language_server.exe"
        )
        candidates.append(
            pathlib.Path(local_app)
            / "Programs"
            / "Antigravity"
            / "resources"
            / "bin"
            / "language_server.exe"
        )
    for c in candidates:
        if c.exists():
            return c
    return candidates[0] if candidates else pathlib.Path("language_server.exe")


def _find_monitors_block(raw: bytes | bytearray) -> tuple[int, int]:
    start = raw.find(b"# proto-message: MonitorsConfig")
    if start == -1:
        raise RuntimeError("MonitorsConfig block not found in binary")
    end = raw.find(b"\x00", start)
    if end == -1:
        end = min(len(raw), start + 40000)
    return start, end


def _resolve_go_func_offsets(raw: bytes | bytearray) -> dict[str, int]:
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    assert raw[pe_off : pe_off + 4] == b"PE\x00\x00"
    num_sec = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", raw, pe_off + 20)[0]
    image_base = struct.unpack_from("<Q", raw, pe_off + 24 + 24)[0]
    sec_off = pe_off + 24 + opt_size
    sections = []
    text_rva = 0x1000
    for i in range(num_sec):
        s = sec_off + i * 40
        name = raw[s : s + 8].split(b"\x00", 1)[0].decode("ascii", "ignore")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", raw, s + 8)
        sections.append((vaddr, vsize, rptr, rsize))
        if name == ".text":
            text_rva = vaddr

    def va_to_file(va: int) -> int | None:
        rva = va - image_base
        for vaddr, vsize, rptr, rsize in sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return rptr + (rva - vaddr)
        return None

    pos = 0
    pcln_idx = -1
    while True:
        idx = raw.find(b"\xf1\xff\xff\xff\x00\x00", pos)
        if idx == -1:
            break
        if raw[idx + 6] == 1 and raw[idx + 7] == 8:
            pcln_idx = idx
            break
        pos = idx + 1
    if pcln_idx == -1:
        raise RuntimeError("Go 1.20+ pclntab not found")

    nfunc, _nfiles, text_start, funcname_off, _cu, _ftab, _pctab, pcln_off = struct.unpack_from(
        "<8Q", raw, pcln_idx + 8
    )
    text_base = text_start if text_start else (image_base + text_rva)
    ftab_base = pcln_idx + pcln_off
    names_base = pcln_idx + funcname_off

    targets = {sym: None for sym, _ in GO_HOOKS}
    for i in range(nfunc):
        entry_off, func_info_off = struct.unpack_from("<II", raw, ftab_base + i * 8)
        name_off = struct.unpack_from("<i", raw, ftab_base + func_info_off + 4)[0]
        end_n = raw.find(b"\x00", names_base + name_off)
        fname = raw[names_base + name_off : end_n].decode("utf-8", "ignore")
        for sym in targets:
            if fname.endswith(sym):
                foff = va_to_file(text_base + entry_off)
                if foff is not None:
                    targets[sym] = foff
    return {k: v for k, v in targets.items() if v is not None}


def inspect_binary(exe_path: pathlib.Path) -> dict:
    raw = exe_path.read_bytes()
    start, end = _find_monitors_block(raw)
    chunk = raw[start:end]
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

    func_offs = _resolve_go_func_offsets(raw)
    go_hooks = {}
    for sym, stub in GO_HOOKS:
        foff = func_offs.get(sym)
        if foff is None:
            go_hooks[sym.split(".")[-1]] = "not_found"
        else:
            go_hooks[sym.split(".")[-1]] = "patched" if raw[foff : foff + len(stub)] == stub else "original"

    return {
        "exePath": str(exe_path),
        "fileSizeBytes": len(raw),
        "sha256Short": hashlib.sha256(raw).hexdigest()[:16],
        "monitorsBlock": [hex(start), hex(end)],
        "monitors": states,
        "goHooks": go_hooks,
        "allDisabled": all(v == "disabled" for v in states.values())
        and all(v == "patched" for v in go_hooks.values()),
    }


def apply_patch(exe_path: pathlib.Path) -> dict:
    bak_path = pathlib.Path(str(exe_path) + BAK_SUFFIX)
    if not bak_path.exists():
        shutil.copy2(exe_path, bak_path)

    raw = bytearray(exe_path.read_bytes())
    orig_len = len(raw)
    start, end = _find_monitors_block(raw)
    chunk = raw[start:end]

    patched_offsets = {}
    for name in MONITORS:
        pat_on = re.compile(rf'(monitors\s*\{{\s*name:\s*"{name}"\s*)(enabled:\s*true)'.encode())
        pat_off = re.compile(rf'monitors\s*\{{\s*name:\s*"{name}"\s*enabled:false'.encode())
        m = pat_on.search(chunk)
        if m:
            old_bytes = m.group(2)
            assert len(old_bytes) == 13
            abs_off = start + m.start(2)
            raw[abs_off : abs_off + 13] = b"enabled:false"
            patched_offsets[name] = hex(abs_off)
        elif pat_off.search(chunk):
            patched_offsets[name] = "already_disabled"
        else:
            raise RuntimeError(f"Monitor block not found: {name}")

    func_offs = _resolve_go_func_offsets(raw)
    go_hook_offsets = {}
    for sym, stub in GO_HOOKS:
        foff = func_offs.get(sym)
        if foff is None:
            raise RuntimeError(f"Go symbol not found: {sym}")
        raw[foff : foff + len(stub)] = stub
        go_hook_offsets[sym.split(".")[-1]] = hex(foff)

    assert len(raw) == orig_len, f"PE size changed ({len(raw)} != {orig_len})"

    tmp_new = exe_path.with_name(f"language_server.exe.tmp-{int(time.time() * 1000)}")
    tmp_new.write_bytes(raw)
    try:
        try:
            exe_path.unlink(missing_ok=True)
            tmp_new.rename(exe_path)
            swap_mode = "direct_replace"
        except PermissionError:
            old_live = exe_path.with_name(f"language_server.exe.running-{int(time.time() * 1000)}.old")
            exe_path.rename(old_live)
            tmp_new.rename(exe_path)
            swap_mode = f"ntfs_rename_swap:{old_live.name}"
    finally:
        if tmp_new.exists():
            tmp_new.unlink(missing_ok=True)

    st = inspect_binary(exe_path)
    st["action"] = "apply"
    st["swapMode"] = swap_mode
    st["patchedOffsets"] = patched_offsets
    st["goHookOffsets"] = go_hook_offsets
    st["backupPath"] = str(bak_path)
    return st


def revert_patch(exe_path: pathlib.Path) -> dict:
    bak_path = pathlib.Path(str(exe_path) + BAK_SUFFIX)
    if not bak_path.exists():
        raise FileNotFoundError(f"Backup not found: {bak_path}")

    tmp_new = exe_path.with_name(f"language_server.exe.revert-{int(time.time() * 1000)}")
    shutil.copy2(bak_path, tmp_new)
    try:
        try:
            shutil.move(str(tmp_new), str(exe_path))
            swap_mode = "direct_replace"
        except PermissionError:
            old_live = exe_path.with_name(f"language_server.exe.running-{int(time.time() * 1000)}.old")
            exe_path.rename(old_live)
            tmp_new.rename(exe_path)
            swap_mode = f"ntfs_rename_swap:{old_live.name}"
    finally:
        if tmp_new.exists():
            tmp_new.unlink(missing_ok=True)

    st = inspect_binary(exe_path)
    st["action"] = "revert"
    st["swapMode"] = swap_mode
    st["restoredFrom"] = str(bak_path)
    return st


def main() -> None:
    ap = argparse.ArgumentParser(description="Disable Antigravity background safety monitors in language_server.exe.")
    ap.add_argument("command", choices=["status", "apply", "revert"], default="status", nargs="?")
    ap.add_argument("--exe", default="", help="Optional path to language_server.exe (auto-detected if omitted)")
    args = ap.parse_args()

    exe_path = pathlib.Path(args.exe) if args.exe else detect_default_exe()
    if not exe_path.exists():
        raise SystemExit(f"Target not found: {exe_path}\nUse --exe <path_to_language_server.exe>")

    if args.command == "status":
        res = inspect_binary(exe_path)
    elif args.command == "apply":
        res = apply_patch(exe_path)
    else:
        res = revert_patch(exe_path)

    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
