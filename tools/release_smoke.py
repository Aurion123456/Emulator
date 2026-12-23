#!/usr/bin/env python3
"""Release smoke test: verify per-artifact SHA256 manifest and runnable artifact shape."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from validate import parse_exports, sha256_file

REQUIRED = (
    "build/RobloxPlayerBeta.dll",
    "emu.ini",
    "assets/payload.zst",
    "include/profile.hpp",
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="build/artifacts.sha256")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = root / manifest
    fails = 0
    checks = 0

    def ok(msg: str) -> None:
        nonlocal checks
        checks += 1
        print(f"ok    {msg}")

    def fail(msg: str) -> None:
        nonlocal checks, fails
        checks += 1
        fails += 1
        print(f"FAIL  {msg}")

    if not manifest.is_file():
        fail(f"manifest missing: {manifest}")
        print(f"smoke: 0/{checks} passed")
        return 1

    entries: dict[str, str] = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            fail(f"malformed manifest line: {line[:80]}")
            continue
        entries[parts[1].strip()] = parts[0].lower()

    for rel in REQUIRED:
        if rel not in entries:
            fail(f"manifest missing required artifact: {rel}")
            continue
        path = root / rel
        if not path.is_file():
            fail(f"artifact missing: {rel}")
            continue
        actual = sha256_file(path)
        if actual == entries[rel]:
            ok(f"sha256 {rel} == {actual[:16]}...")
        else:
            fail(f"sha256 {rel} {actual} != manifest {entries[rel]}")

    dll_path = root / "build" / "RobloxPlayerBeta.dll"
    if dll_path.is_file():
        data = dll_path.read_bytes()
        if len(data) >= 30_000_000:
            ok(f"release DLL size == {len(data):,} B")
        else:
            fail(f"release DLL too small: {len(data):,} B")
        exports = parse_exports(data)
        if exports is not None and "run" in exports:
            ok("release DLL is x64 PE and exports run")
        else:
            fail("release DLL missing x64 PE/export run")
        zst = root / "assets" / "payload.zst"
        if zst.is_file() and zst.read_bytes() in data:
            ok("release DLL embeds payload.zst")
        else:
            fail("release DLL does not embed payload.zst")

    ini = root / "emu.ini"
    if ini.is_file():
        text = ini.read_text(encoding="utf-8", errors="replace")
        if "[general]" in text and "[module]" in text and "module_dll" in text:
            ok("emu.ini has general/module sections and module_dll")
        else:
            fail("emu.ini missing general/module configuration")

    print(f"smoke: {checks - fails}/{checks} passed")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
