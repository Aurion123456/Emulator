#pragma once

#include "profile.hpp"

#include <cstddef>
#include <cstdint>

namespace resolver {

inline constexpr size_t MAX_RULES = 32;
inline constexpr size_t TLS_SLOTS = 4;

// Structural offsets inside the live client. Defaults are the known-good
// fallback hints; discover_structure() verifies them against live memory and
// replaces them when the layout moved.
struct Structure {
    bool discovered = false;
    uint32_t job_start = profile::JOB_START;
    uint32_t job_end_delta = 8;
    uint32_t job_script_context = 0x1C0;
    uint32_t job_name = profile::HEARTBEAT_NAME_OFFSET;
    uint32_t hb_last = 0x50;
    uint32_t hb_interval = 0xB8;
    uint32_t hb_ctx_seq = 0x1D0;
    uint32_t state_mode = 0x1738;
    uint32_t lua_slots[2] = {0x438, 0x758};
    uint32_t lua_global = 0x20;
    uint32_t global_det_flags = 0x630;
    uint32_t ssid_string = 0x936CB78;
    uint32_t ssid_string_alt = 0x93B0178;
    uint32_t arbiter_to_datamodel = 0x1F0;
    uint32_t children = 0x70;
    uint32_t script_context_from_child = 0x440;
};

struct Layout {
    bool pe_parsed = false;
    bool payload_resolved = false;
    bool sites_discovered = false;
    bool runtime_resolved = false;

    uint32_t image_size = profile::IMAGE_SIZE;
    uint32_t original_entry = profile::ORIGINAL_ENTRY;
    uint32_t image_timestamp = profile::IMAGE_TIMESTAMP;
    uint32_t text_rva = profile::TEXT_RVA;
    uint32_t text_vsize = profile::TEXT_VSIZE;
    uint32_t text_map = profile::TEXT_MAP;
    uint32_t text_pad = profile::TEXT_PAD;
    uint32_t unwind_rva = profile::UNWIND_RVA;
    uint32_t unwind_count = profile::UNWIND_COUNT;
    uint32_t payload_size = profile::PAYLOAD_SIZE;
    uint32_t data_rva = 0;
    uint32_t data_size = 0;

    uint32_t lua_rva = profile::LUA_RVA;
    uint32_t png_rva = profile::PNG_RVA;
    uint32_t identity_rva = profile::IDENTITY_RVA;
    uint32_t proxy_rva = profile::PROXY_RVA;
    uint32_t mux_rva = profile::MUX_RVA;
    uint32_t tls_rvas[TLS_SLOTS] = {profile::TLS_RVAS[0], profile::TLS_RVAS[1], profile::TLS_RVAS[2],
                                    profile::TLS_RVAS[3]};
    uint32_t watermark_entry = profile::WATERMARK_ENTRY;
    uint32_t restored_entry = profile::RESTORED_ENTRY;
    uint32_t heartbeat_name = profile::HEARTBEAT_NAME;
    uint32_t raw_taskscheduler = profile::RAW_TASKSCHEDULER;
    uint32_t device_io_rva = profile::DEVICE_IO_RVA;
    uint32_t getproc_rva = profile::GETPROC_RVA;

    size_t rule_count = profile::RULE_COUNT;
    profile::Rule rules[MAX_RULES]{};
};

// Snapshot of the currently published layout. Stages below publish a new
// snapshot atomically, so callers never observe a partially updated layout.
Layout layout();

// Stage 1: parse the live PE headers, sections and unwind target from memory.
bool boot(uint8_t* base, const char*& reason);

// Stage 2: derive the payload split from the PE unwind section and scan the
// decrypted text for every code/data site and the service rules.
bool resolve_payload(const uint8_t* payload_data, size_t payload_len);

// Stage 3: resolve strings and code cross-references in the restored image.
bool resolve_runtime(uint8_t* base);

// Stage 4: verify or rediscover the live scheduler / ScriptContext layout.
bool discover_structure(uintptr_t base);
bool discover_ssid(uintptr_t base);

Structure structure();
void set_structure(const Structure& s);
void reset_structure();
void reset_all();

} // namespace resolver
