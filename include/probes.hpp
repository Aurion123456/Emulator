#pragma once

#include "win.hpp"

#include <cstdint>

namespace probes {

bool hook(const char* name, void* real, void** out);
void prepare_dr_watch();
void start_dr_arming();
// Periodic reset of the stock DR watchpoint on newly created client threads;
// driven by the existing violation watchdog so no extra helper thread exists.
void service_dr_arming();
// Queries the kernel for a region's state through the original NtQueryVirtualMemory
// entry, bypassing hidden-region masking (for internal watchdog use only).
bool query_committed_raw(const void* addr);
bool nt_selftest(uint8_t* base);
bool nt_install_check(void* gpa_ptr);
bool install_nt_inline();
size_t populate_nt_ssn_map();
void* nt_wrapper_for_ssn(uint32_t ssn);
uint32_t raw_stub_ssn(const uint8_t* bytes, size_t len);
size_t install_raw_syscall_guard(uint8_t* base);
// Plans an ntdll prologue patch: compact 5-byte rel32 jump to a cave thunk
// when reachable, otherwise the legacy 16-byte absolute jump. Returns the
// number of bytes written into `out` (5 or 16), or 0 on invalid input.
size_t nt_patch_plan(uint8_t out[16], const uint8_t orig[16], uintptr_t stub_addr, uintptr_t wrap_addr,
                     uintptr_t thunk_addr);
bool find_nt_text_cave(uint8_t* module_base, size_t need, uintptr_t& cave, size_t& avail);
struct RawSyscallStats {
    uint32_t scans = 0;
    uint32_t regions_seen = 0;
    uint32_t stubs_found = 0;
    uint32_t stubs_patched = 0;
    uint32_t stubs_skipped = 0;
};
// Baseline/new-region scanner for canonical direct-syscall stubs.
size_t scan_raw_syscall_surveillance();
void service_raw_syscall_surveillance();
void reset_raw_syscall_surveillance();
RawSyscallStats raw_syscall_stats();
bool dir_entry_layout_for(uint32_t cls, uint32_t& name_len_off, uint32_t& name_off);
void filter_directory_raw(void* buffer, uint32_t& bytes, uint32_t cls);
void filter_modules(void* info, uint32_t len, uintptr_t hidden);
uintptr_t wrapper_for(const char* symbol);
bool is_self_module_name_a(const char* name);
bool is_self_module_name_w(const wchar_t* name);
uint64_t smooth_timing_step(uint64_t prev_real, uint64_t cur_real, uint64_t prev_virt, uint64_t max_jump,
                            uint64_t clamp_step);

} // namespace probes
