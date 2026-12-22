#pragma once

#include "win.hpp"

#include <cstdint>

namespace probes {

bool hook(const char* name, void* real, void** out);
void prepare_dr_watch();
void start_dr_arming();
bool nt_selftest(uint8_t* base);
bool nt_install_check(void* gpa_ptr);
bool install_nt_inline();
void filter_modules(void* info, uint32_t len, uintptr_t hidden);
uintptr_t wrapper_for(const char* symbol);
bool is_self_module_name_a(const char* name);
bool is_self_module_name_w(const wchar_t* name);
uint64_t smooth_timing_step(uint64_t prev_real, uint64_t cur_real, uint64_t prev_virt, uint64_t max_jump,
                            uint64_t clamp_step);

} // namespace probes
