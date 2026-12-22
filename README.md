![look at my devs bro](@ezanism.gif)

pro emu yes or no

credit to Nil(nildadev) my boy :3 and angek(angek0870)

violation reader logic & c1f9 offsets adapted from the TrulyyGold awesome Violation Reader by @trulyy.gold

## Requirements

- Windows x64 + Visual Studio (C++ desktop tools: `cl`, `ml64`, `rc`, `link`, `nmake`)
- Python 3 + `zstandard` (`pip install zstandard`) for `retarget.ps1` and `tools/`

## Build & Retarget

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1          # build DLL
powershell -ExecutionPolicy Bypass -File build.ps1 -Test    # build + unit tests
powershell -ExecutionPolicy Bypass -File build.ps1 -Clean   # clean build/
powershell -ExecutionPolicy Bypass -File retarget.ps1 <decrypted exe|bin> # retarget + rebuild
```

Output: `build\RobloxPlayerBeta.dll` (embeds `assets\payload.zst` as `RCDATA 101`, exports `run`).

## Config & Diagnostics

- **`emu.ini`** (next to DLL): runtime toggles (`debug_console`, `debug_log`, `status_file`, `stealth`, `rotate_hwid`, `hwid_seed`, `module_dll`, `load_module`, `tls_enable`, `violation_enable`, `multi_instance`, `iat_clean`, `win_crash_dialog`). Precedence: defaults `<` Registry `<` `emu.ini` `<` `EMU_*` env vars.
- **`emu_status.txt`**: written next to DLL on init/crash/failure when `status_file = true`.
- **Violation monitor**: mirrors the standalone TrulyyGold awesome Violation Reader by `@trulyy.gold` (c1f9 offsets: `ScriptContext` lua_State slots `+0x438/+0x758`, global `+0x20`, flags `+0x630`, guard bits 28..30). Reports Luau guard bits plus session GUID, place ID, and Heartbeat job diagnostics in the debug console and `emu_status.txt`.
