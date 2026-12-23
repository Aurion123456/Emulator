# Changelog

All notable changes for **2026-12-22** and **2026-12-23** are documented here.

## [Unreleased] — 2026-12-23

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Defense-in-Depth Hardening P0/P1/P2 (2026-12-23)

- **Adaptive resolver source tracking (P0)**: `resolver::Layout::discovered_mask`
  now records which fields came from the live image (`src::IMAGE`, `PAYLOAD`,
  `PNG`, `LUA`, `IDENTITY`, `TLS`, `WATERMARK`, `MUX`, `RULES`,
  `HEARTBEAT_NAME`, `RAW_TS`, `IMPORTS`, `PROXY`, `CHALLENGE`) instead of
  keeping the profile fallback. `discover_imports` rejects bootstrap/small
  tables and keeps the verified profile manifest when imports are absent.
- **Image-owned native surfaces (P1)**: raw-syscall relays live in the image
  `.tramp` pool when reachable, with a hidden nearby RX page fallback. Native
  unwind/stack hooks and path-by-handle leak fixes were added, and the module
  watcher runs continuously with executable-span hashing and WX detection.
- **Compact ntdll prologue patch (P2)**: wrapped `Nt*` exports now use a 5-byte
  `E9 rel32` jump to a 14-byte `FF 25` relay thunk written into validated
  zero-filled executable `.text` slack, preserving the remaining prologue
  bytes. When slack is unavailable or out of range the install falls back to the
  16-byte absolute jump. The install logs `nt inline: compact=<n> full=<n>
  cave=<0|1>`.
- **Raw-syscall surveillance (P2)**: a baselined executable-region scanner runs
  from the violation watchdog, throttled to 1 Hz, and scans newly appearing
  executable pages for canonical direct-syscall stubs. Matching SSNs are
  redirected through the existing relay when reachable, counted in
  `RawSyscallStats`, and logged as `DetKind::RawSyscall`. Diagnostic-only
  stubs are counted as skipped instead of patched.
- **Robustness coverage (P2)**: tests expanded to 17 green cases covering
  malformed/truncated PE boot and payload resolution, invalid zstd frames,
  output-size limits, truncation, compact/full patch planning, `.text` cave
  validation, and synthetic RX-page raw surveillance.
- **Artifact integrity and release smoke (P2)**: `tools/validate.py` writes a
  per-artifact SHA-256 manifest (`build/artifacts.sha256`, covering the DLL,
  `emu.ini`, `payload.zst`, and `profile.hpp`) and validates PE/export shape.
  `tools/release_smoke.py` re-verifies every manifest entry, DLL size/export,
  embedded payload, and required INI sections. All build/update/retarget
  workflows run validate and the smoke test and upload the manifest with the
  release artifacts.

### Adaptive Offsetless Resolver (2026-12-23)

- **Runtime layout resolution**: added `resolver` (`include/resolver.hpp`,
  `src/resolver.cpp`) as the single source of image, payload, runtime and
  structure offsets. Callers read an atomically published `Layout` snapshot
  instead of static profile constants.
- **Payload layout derived from live PE**: `resolver::boot` parses the mapped
  PE headers and sections, derives the payload split from the unwind section
  (`.pdata` or the unnamed large section), verifies the stored unwind count at
  the computed `TEXT_MAP`, and records original entry, timestamp, text shape
  and data range. `zstd` decompression now runs unbounded and the restored
  payload boundary is validated against the parsed PE instead of fixed sizes.
- **AOB + xref site discovery**: `resolver::resolve_payload` scans the
  decrypted `.text` for PNG/LUA/IDENTITY/TLS/watermark/mux signatures, follows
  the watermark thunk's RIP-relative target to its restored entry, resolves the
  mux call/import displacement, and decodes the service rule table (fault,
  return RVA, RCX match, expected RAX, service kind). Verified profile values
  remain as per-site fallbacks.
- **Runtime string/xref resolution**: `resolver::resolve_runtime` locates the
  `Heartbeat`/`TaskScheduler::Job: ` strings and follows code cross-references
  to the live `TaskScheduler` pointer; `image::img_why` now logs `.text` head
  drift instead of rejecting a moved build.
- **Structural discovery**: `resolver::discover_structure` locates the job
  vector containing the heartbeat job, derives job start/name offsets,
  re-validates the ScriptContext field and decrypt-chain lua_State slots
  (`lua_State +0x20 → global +0x630`), adapts `state_mode` with a localized
  fallback, and verifies heartbeat last/interval/sequence offsets with
  nearest-valid fallback and hint retention. `resolver::discover_ssid` scans
  `.data` for 36-character GUID `std::string` layouts and caches the pair.
  Heartbeat interval hint corrected to `+0xB8` (50 ms timer) and sequence
  offset to `+0x1D0`.
- **Integration + tests**: migrated `image`, `init`, `hooks`, `hwid`, `probes`,
  `services`, and `violation` to resolved layout/structure with lazy retry in
  the watchdog. Added `test_resolver` (real `payload.zst` decode, exact
  recovered PNG/LUA/IDENTITY/watermark/mux/TLS/rules) and
  `test_resolver_runtime` (synthetic PE + moved scheduler/ctx offsets + SSID),
  for 16/16 green tests and 3 clean live client launches.

### Anti-Detection Audit Hardening (2026-12-23)

- **Module-owned trampoline pool**: ntdll inline hooks and other injected stubs
  now allocate from the image's own `MEM_IMAGE` `.tramp` section instead of
  per-target private RWX allocations. The pool is toggled per allocation and
  ends RX, eliminating persistent private executable pages from memory scans.
- **Executable-safe patching**: page-protection changes keep executable pages
  executable while patched (`PAGE_EXECUTE_READWRITE`, original protection
  restored immediately); non-executable pages use `PAGE_READWRITE`. No page is
  left RWX.
- **Relay page hardening**: the raw-syscall relay page is allocated RW, switched
  to RX only after population, freed if no stubs are patched, and registered as
  a hidden region so process memory queries do not expose it.
- **Native hidden-region filtering**: `NtQueryVirtualMemory` now denies hidden
  addresses for classes 2, 3, and 6 on the current process and zeroes
  `MemoryWorkingSetExInformation` entries (class 4) that reference hidden pages.
- **Real clocks in stealth**: removed per-clock virtual-time smoothing for
  `GetTickCount(64)`, `QueryPerformanceCounter`, `QueryUnbiasedInterruptTime`,
  and wall-time APIs. Clocks pass real values through so client timing stays
  coherent with the service timing table and server time. Timing detlog events
  are only recorded while the diagnostics ring is active.
- **Single DR arming path**: removed the two persistent data-breakpoint arming
  loops. The existing violation watchdog calls `probes::service_dr_arming()`
  every tick, arms each new thread once, prunes dead TIDs, and skips
  already-armed threads.
- **Stock DR watchpoint preserved**: `scrub_debug_context()` keeps the matching
  stock DR0/DR7 watchpoint visible and clears only foreign DR1..DR3 and DR6,
  removing a contradiction between reported and actual debug-register state.
- **Helper thread hiding**: all remaining `CreateThread` sites (module watcher,
  LOD loader, service reporter, violation watchdog, console UI) register their
  TIDs as hidden. Hidden region capacity raised `16 → 32`, hidden TID capacity
  raised `16 → 24`.
- **Stealth process-surface cleanup**: the unhandled-exception filter is no
  longer registered while stealth is active (its callback pointed into the
  hidden module and could not write diagnostics anyway). Compiled default for
  `win_crash_dialog` changed to `false` to match `emu.ini`.
- **Module trust watcher fix**: liveness checks now use
  `probes::query_committed_raw()` through the original `NtQueryVirtualMemory`
  trampoline, because the hidden module's masked mapping otherwise looked like
  `MEM_FREE` to `VirtualQuery`.
- **Watchdog write reduction**: `violation::fixer_thread` only repairs guard
  bits or `state_mode` when they are wrong, avoiding repeated `VirtualProtect`
  toggles on an already-clean context.
- **PEB module list**: removed the stealth `shim_module_list()` call from
  initialization; hiding the module no longer relies on rewriting the loader's
  list.

### Fixed (2026-12-23)

- **Roblox startup crash during ntdll hook installation**:
  `install_nt_inline()` now builds every trampoline in the `.tramp` pool before
  patching any ntdll export, then patches prologues in a second pass while
  keeping the page executable. Previously patching a page to `PAGE_READWRITE`
  stripped execute permission from live ntdll `.text` and terminated the client,
  and patching `NtProtectVirtualMemory` before its trampoline existed/executed
  broke the follow-up protection restore.
- **Boot diagnostics**: added prep-stage trace markers around TLS callbacks,
  image hooks, and service installation to localize startup failures when
  `debug_log` is enabled.

## [Unreleased] — 2026-12-22

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Added

- **Automated Roblox update pipeline**: `.github/workflows/check-roblox-update.yml`
  now detects new live/future WindowsPlayer builds, opens an English update
  issue, and runs the Windows `auto-update` job. The job fetches artifacts from
  the Credoxy API and Roblox's RDD/CDN setup bucket, regenerates the profile and
  payload, builds, tests, validates, commits to `main`, dispatches
  `build.yml` via `workflow_dispatch`, and closes the matching issue. If
  Credoxy or the CDN does not have the build yet, it exits cleanly and retries
  on the next scheduled run.
- **Credoxy/CDN update helper**: `tools/credoxy_update.py` authenticates with
  `CREDOXY_API_KEY` via `Authorization: Bearer`, matches
  `version-<hash>` entries from `/api/versions`, downloads `hyperion.hpp` and
  `payload.7z`, verifies `payload.bin` against the header SHA-256, probes the
  RDD-style `rbxPkgManifest.txt`, downloads `RobloxApp.zip` with CDN mirror
  fallback and MD5 verification, and extracts the packed
  `RobloxPlayerBeta.exe`.
- **Payload-aware profile generation**: `tools/gen_profile_cpp.py` accepts
  `--payload`, validates the raw payload SHA-256, resolves the restored entry
  from the packed watermark thunk, and derives `IMAGE_TIMESTAMP`, `TEXT_HEAD`,
  and `TEXT_VSIZE` from the downloaded live EXE. Generated profile refreshed
  to `901` imports and `18` rules for the current Credoxy header.
- **Violation reader and console UI**: updated violation logic adapted from
  TrulyyGold's Violation Reader by `@trulyy.gold` (c1f9 offsets:
  `ScriptContext` lua_State slots `+0x438/+0x758`, global `+0x20`, flags
  `+0x630`, guard bits 28..30). Snapshots now include `ScriptContext`, both raw
  Luau flag words, combined guard mask, `state_mode`, session GUID, place ID,
  and Heartbeat job diagnostics (job pointer, sequence, interval, last tick).
  Added the colorized `Orion // Runtime Monitor` console dashboard with live
  Luau guard indicators, module/status rows, `R` refresh, and `S` save-status
  controls.
- **Credits**: README now credits Nil (`nildadev`), angek (`angek0870`),
  TrulyyGold (`@trulyy.gold`) for violation reader logic and c1f9 offsets, and
  credosde_v for Credoxy (`hyperion.hpp`, `payload.7z`, and offsets).

### Anti-Detection Hardening (2026-12-22)

- **Coherent fingerprint profile**: one persistent `ProfileSeed`
  (`HKCU\Software\Emu4080\ProfileSeed`) now drives every HWID and session
  surface. `rotate_hwid` defaults to off; enabling it produces a fresh coherent
  profile per launch, and `seed_set` pins a seed on demand.
- **Expanded HWID spoofing**: `GetComputerNameW/A` and
  `GetComputerNameExW/A`, volume serials by path and handle, adapter MAC
  addresses through `GetAdaptersAddresses`, `GetAdaptersInfo`,
  `GetIfEntry`, `GetIfTable`, `GetIfEntry2`, and `GetIfTable2` (per interface
  index, locally administered, including `PermanentPhysicalAddress`), HwProfile
  GUID, `RegGetValueA/W`, SMBIOS system UUID plus system/baseboard/chassis serial
  strings, and suffix-based identity keys (`*BTID`, `*TrackerId`, `*UserId`).
- **GPU and monitor coherence**: `EnumDisplayDevicesW/A` adapter and monitor
  identifiers derive from the profile seed. `CreateDXGIFactory`, `1`, and `2`
  patch factory and adapter vtables so `EnumAdapters`, `EnumAdapters1`,
  `EnumAdapterByLuid`, `EnumAdapterByGpuPreference`, and `GetDesc(1/2/3)`
  report the same GPU name, PCI IDs, VRAM sizes, and adapter LUID.
- **Display configuration and EDID**: `DisplayConfigGetDeviceInfo` rewrites
  `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor
  device path) and `GET_ADAPTER_NAME` (PCI device path). `EDID` values read
  through `RegQueryValueExA/W` and `RegGetValueA/W` return a coherent 128-byte
  base EDID block with matching manufacturer, product code, serial, monitor
  name, and checksum, with stale extension blocks cleared.
- **Window stealth (multi-instance)**: windows owned by other
  `RobloxPlayerBeta.exe` processes are filtered from `EnumWindows`,
  `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, Z-order walks,
  `GetTopWindow`, `GetForegroundWindow`, and `GetShellWindow`. Their titles and
  class names are blanked through `GetWindowText(A/W)`,
  `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)`,
  and `RealGetWindowClass(A/W)`.
- **Registry stealth**: `HKCU\Software\Emu4080` is hidden from external code via
  `RegOpenKeyExA/W` and `RegGetValueA/W` (`ERROR_FILE_NOT_FOUND`),
  `RegCreateKeyExA/W` (`ERROR_ACCESS_DENIED`), `RegEnumKeyExA/W` filtering, and
  `RegQueryInfoKeyA/W` subkey-count adjustment.
- **File stealth**: hidden module names are skipped by `FindFirstFile(A/W)`,
  `FindFirstFileEx(A/W)`, and `FindNextFile(A/W)`, hidden from
  `GetFileAttributes(A/W)` and `GetFileAttributesEx(A/W)`, and refused by
  `CreateFile(A/W)` and `CreateFile2` with `ERROR_FILE_NOT_FOUND`.
- **Native directory query filtering**: `NtQueryDirectoryFile`,
  `ZwQueryDirectoryFile`, `NtQueryDirectoryFileEx`, and
  `ZwQueryDirectoryFileEx` rewrite returned buffers in place for
  `FileDirectoryInformation`, `FileFullDirectoryInformation`,
  `FileBothDirectoryInformation`, `FileNamesInformation`,
  `FileIdBothDirectoryInformation`, `FileIdFullDirectoryInformation`,
  `FileIdExtdDirectoryInformation`, `FileIdExtdBothDirectoryInformation`,
  `FileId64ExtdDirectoryInformation`, `FileId64ExtdBothDirectoryInformation`,
  `FileIdAllExtdDirectoryInformation`, and
  `FileIdAllExtdBothDirectoryInformation`. Hidden entries are unlinked, and
  `STATUS_NO_MORE_FILES` is returned when nothing visible remains.
- **Ntdll inline syscall hooks**: wrapped `Nt*`/`Zw*` exports are patched in
  `ntdll.dll` with a RIP-relative absolute jump to the existing wrappers, backed
  by private trampolines containing the original prologue and a jump back.
  `Nt*`/`Zw*` aliases share trampolines by address. Calls resolved through PEB
  or export walking, `LdrGetProcedureAddress`, or direct ntdll exports reach the
  same wrappers even when they bypass the host IAT and `GetProcAddress`.
- **Canonical direct-syscall stub guard**: the main module's executable sections
  are scanned for canonical 11-byte stubs
  (`4C 8B D1 B8 <SSN> 0F 05 C3`). Stubs whose SSN matches a wrapped ntdll target
  are rewritten to `E9 rel32` plus NOPs and tail-jump through a nearby relay
  page into the matching wrapper, preserving arguments and stack alignment.
- **Native introspection hardening**: hidden modules and helper threads are
  hidden from `EnumProcessModules(Ex)`, `Module32First/Next`,
  `Thread32First/Next`, `NtGetNextThread`, `OpenThread`,
  `GetThreadDescription`, `GetModuleFileNameExA/W`, `GetModuleBaseNameA/W`,
  `K32GetMappedFileNameW`, `GetModuleInformation`, `LdrGetDllHandle`,
  `LdrGetProcedureAddress`, `SymGetModuleBase(64)`, `SymFromAddr`,
  `SymGetLineFromAddr`, `SymGetSymFromAddr`, and `StackWalk64`. Hidden module
  names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- **Native handle and memory guards**: dynamically resolved
  `NtOpenThread`/`ZwOpenThread`, `NtSuspendThread`, `NtResumeThread`,
  `NtSetContextThread`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`,
  `NtFreeVirtualMemory`, and `NtDuplicateObject` refuse hidden threads and
  hidden memory regions. `NtOpenProcess` hides other `RobloxPlayerBeta.exe`
  processes in multi-instance mode.
- **Luau guard watchdog**: every live `ScriptContext` found in the
  TaskScheduler job list is patched for guard bits 28..30 on both lua_State
  slots, with `state_mode` repaired at `+0x1738`, non-guard flag bits preserved,
  and 50 Hz polling while a context is live (4 Hz idle).
- **Test coverage**: unit tests expanded to cover the new wrappers, raw syscall
  stub detection and patching, directory information classes, EDID generation,
  violation session formatting, and wrapper coverage (`14 passed, 0 failed`).

### Changed

- **Zero-trace defaults**: stealth mode keeps diagnostics memory-only. Status,
  boot, and detlog files are suppressed; the detlog ring uses an anonymous
  mapping; the `Local\RobloxObserve` observer event is not probed; and `EMU_*`
  environment variables are wiped from the process environment after config
  load.
- **Device ID coherence**: `SetupDiGetDeviceInstanceIdW/A` and
  `CM_Get_Device_IDA/W` share one suffix transform.
- **Timing coherence**: `GetTickCount(64)`, `QueryPerformanceCounter`,
  `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`,
  `GetSystemTimePreciseAsFileTime`, `GetSystemTime`, and `GetLocalTime` share
  jump-clamped virtual timelines. `GetThreadTimes` refuses hidden thread
  handles.
- **DXGI vtable clone**: factory vtable cloning widened to 64 slots so modern
  `IDXGIFactory1..7` methods never read past the hook copy.
- **README**: added the Automated Updates section, local pipeline behavior,
  `CREDOXY_API_KEY` secret requirement, and contributor credits.

### Fixed

- **Detlog lock stall**: replaced the blocking detlog critical section with a
  try-enter path plus an owner-thread recursion guard, and removed
  `thread_local` state from the hook logging path to prevent startup freezes.
- **DR arming mutual suspension**: the two data-breakpoint arming loops now skip
  each other and themselves instead of suspending one another.

### Known Limitations

- Raw `syscall` instructions assembled or generated at runtime, non-canonical
  direct-syscall stubs, and raw syscalls issued outside the main module image
  cannot be intercepted from user mode.
- Kernel-mode inspection and hardware-based telemetry are outside the scope of
  user-mode interception.
