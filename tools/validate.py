#!/usr/bin/env python3
"""Validate emulator-cpp profile constants, payload, built DLL and artifact hashes."""
from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

import zstandard as zstd


def parse_profile(hpp_text: str) -> dict[str, str]:
    vals: dict[str, str] = {}
    for k, v in re.findall(r'inline constexpr const char\* (\w+) = "([^"]*)";', hpp_text):
        vals[k] = v
    for k, v in re.findall(r"inline constexpr uint32_t (\w+) = (0x[0-9A-Fa-f]+|\d+);", hpp_text):
        vals[k] = v
    return vals


def parse_exports(data: bytes) -> set[str] | None:
    try:
        if len(data) < 0x100 or data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return None
        machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        opt = e_lfanew + 24
        if machine != 0x8664 or opt + 112 > len(data):
            return None
        if struct.unpack_from("<H", data, opt)[0] != 0x20B:
            return None
        sec_tbl = opt + opt_size
        if sec_tbl + nsec * 40 > len(data):
            return None
        sections: list[tuple[int, int, int, int]] = []
        for i in range(nsec):
            o = sec_tbl + i * 40
            vsize, va, raw_size, raw = struct.unpack_from("<IIII", data, o + 8)
            sections.append((va, max(vsize, raw_size), raw, raw_size))

        def rva_to_off(rva: int) -> int | None:
            for va, span, raw, raw_size in sections:
                if va <= rva < va + span:
                    off = raw + (rva - va)
                    return off if 0 <= off < len(data) else None
            return None

        exp_rva, exp_size = struct.unpack_from("<II", data, opt + 112)
        if exp_rva == 0 or exp_size == 0:
            return set()
        exp_off = rva_to_off(exp_rva)
        if exp_off is None or exp_off + 40 > len(data):
            return None
        num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
        names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
        names_off = rva_to_off(names_rva)
        if names_off is None:
            return None
        names: set[str] = set()
        for i in range(min(num_names, 4096)):
            if names_off + (i + 1) * 4 > len(data):
                return None
            name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            name_off = rva_to_off(name_rva)
            if name_off is None:
                return None
            end = data.find(b"\0", name_off, min(len(data), name_off + 256))
            if end < 0:
                return None
            names.add(data[name_off:end].decode("ascii", errors="replace"))
        return names
    except (struct.error, ValueError):
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(root: Path, paths: list[Path]) -> Path | None:
    entries: list[str] = []
    for path in paths:
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            entries.append(f"{sha256_file(path)}  {rel}")
    if not entries:
        return None
    out = root / "build" / "artifacts.sha256"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(entries) + "\n", encoding="ascii")
    return out


def main() -> int:
    cpp_root = Path(__file__).resolve().parent.parent
    hpp_path = cpp_root / "include" / "profile.hpp"
    cpp_path = cpp_root / "src" / "profile.cpp"
    hpp_cpp_path = cpp_root / "include" / "profile.hpp"
    zst_path = cpp_root / "assets" / "payload.zst"
    rc_path = cpp_root / "res" / "version.rc"
    dll_path = cpp_root / "build" / "RobloxPlayerBeta.dll"
    ini_path = cpp_root / "emu.ini"

    checks = 0
    fails = 0

    def ok(msg: str) -> None:
        nonlocal checks
        checks += 1
        print(f"ok    {msg}")

    def fail(msg: str) -> None:
        nonlocal checks, fails
        checks += 1
        fails += 1
        print(f"FAIL  {msg}")

    if not hpp_path.is_file() or not cpp_path.is_file():
        fail("profile.hpp or profile.cpp missing")
        return 1

    prof = parse_profile(hpp_path.read_text(encoding="utf-8"))
    text_map = int(prof["TEXT_MAP"], 0)
    text_vsize = int(prof["TEXT_VSIZE"], 0)
    unwind_count = int(prof["UNWIND_COUNT"], 0)
    payload_size = text_map + 8 + unwind_count * 12
    expected_sha = prof["PAYLOAD_RESTORE_SHA256"]

    if rc_path.is_file():
        rc_text = rc_path.read_text(encoding="utf-8")
        if prof["CLIENT_BUILD"] in rc_text:
            ok(f"version.rc matches CLIENT_BUILD {prof['CLIENT_BUILD']}")
        else:
            fail(f"version.rc missing CLIENT_BUILD {prof['CLIENT_BUILD']}")
    else:
        fail("res/version.rc missing")

    if ini_path.is_file() and ini_path.stat().st_size > 0:
        ok(f"emu.ini present ({ini_path.stat().st_size:,} B)")
    else:
        fail("emu.ini missing or empty")

    zst_bytes = b""
    if zst_path.is_file():
        zst_bytes = zst_path.read_bytes()
        dctx = zstd.ZstdDecompressor()
        raw = dctx.decompress(zst_bytes, max_output_size=payload_size + 1024)
        if len(raw) == payload_size:
            ok(f"payload.zst decompressed size == {payload_size}")
        else:
            fail(f"payload.zst decompressed size {len(raw)} != {payload_size}")

        got_sha = hashlib.sha256(raw).hexdigest()
        if got_sha == expected_sha:
            ok(f"payload.zst sha256 == {got_sha[:16]}...")
        else:
            fail(f"payload.zst sha256 {got_sha} != {expected_sha}")

        count_in_payload = struct.unpack_from("<Q", raw, text_map)[0]
        if count_in_payload == unwind_count:
            ok(f"payload unwind count == {unwind_count}")
        else:
            fail(f"payload unwind count {count_in_payload} != {unwind_count}")

        traps = raw[:text_vsize].count(b"\x0f\x0b\xcc\xcc")
        if traps <= 16:
            ok(f"trap signature count == {traps} (<= 16)")
        else:
            fail(f"trap signature count == {traps} (> 16)")
    else:
        fail("assets/payload.zst missing")

    if dll_path.is_file():
        dll_bytes = dll_path.read_bytes()
        sz = len(dll_bytes)
        if sz >= 30_000_000:
            ok(f"built DLL size == {sz:,} B")
        else:
            fail(f"built DLL too small: {sz:,} B (payload missing?)")

        if zst_bytes and zst_bytes in dll_bytes:
            ok("built DLL embeds assets/payload.zst (RCDATA 101)")
        else:
            fail("built DLL does not contain the compressed payload")

        exports = parse_exports(dll_bytes)
        if exports is not None and "run" in exports:
            ok("built DLL is x64 PE and exports run")
        else:
            fail(f"built DLL PE/export smoke failed (exports={sorted(exports or [])[:8]})")
        ok(f"built DLL sha256 == {hashlib.sha256(dll_bytes).hexdigest()[:16]}...")
    else:
        print("info  built DLL not present yet (pre-build validation)")

    manifest = write_manifest(cpp_root, [dll_path, ini_path, zst_path, hpp_cpp_path])
    if manifest is not None:
        ok(f"artifact sha256 manifest == {manifest.relative_to(cpp_root).as_posix()}")
    else:
        fail("artifact sha256 manifest could not be written")

    print(f"validate: {checks - fails}/{checks} passed")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
