#include "image.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "resolver.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"
#include "zstd.hpp"

#include <cstring>
#include <mutex>
#include <utility>
#include <vector>

namespace image {

namespace {

std::mutex g_pad_mu;
size_t g_pad_off = 0;
std::vector<std::pair<void*, void*>> g_pad_cache;

bool file_head(uint32_t raw_offset, uint8_t out[32]) {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;

    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!file || file == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER dist{};
    dist.QuadPart = raw_offset;
    LARGE_INTEGER moved{};
    DWORD got = 0;
    bool ok = SetFilePointerEx(file, dist, &moved, FILE_BEGIN) && ReadFile(file, out, 32, &got, nullptr) && got == 32;
    CloseHandle(file);
    return ok;
}

uint64_t pack_mod(const char* name) {
    uint64_t val = 0;
    for (size_t i = 0; i < 8 && name[i] != '\0'; ++i) {
        val |= static_cast<uint64_t>(static_cast<uint8_t>(name[i])) << (i * 8);
    }
    return val;
}

} // namespace

bool img(uint8_t* base) {
    const char* reason = nullptr;
    return img_why(base, reason);
}

bool img_why(uint8_t* base, const char*& reason) {
    if (!base) {
        reason = "null base";
        return false;
    }

    const char* boot_reason = nullptr;
    if (!resolver::boot(base, boot_reason)) {
        reason = boot_reason ? boot_reason : "pe parse";
        return false;
    }
    const resolver::Layout L = resolver::layout();
    if (!L.pe_parsed) {
        reason = "pe parse";
        return false;
    }

    const auto* nt = win::nt_headers(base);
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) {
        reason = "nt signature";
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        reason = "pe32+ magic";
        return false;
    }
    if (nt->OptionalHeader.SizeOfImage != L.image_size) {
        reason = "size of image";
        return false;
    }
    if (nt->OptionalHeader.AddressOfEntryPoint != L.original_entry) {
        reason = "entry point";
        return false;
    }
    if (nt->FileHeader.TimeDateStamp != L.image_timestamp) {
        reason = "timestamp";
        return false;
    }

    const IMAGE_SECTION_HEADER* text = nullptr;
    const IMAGE_SECTION_HEADER* sh = win::section_headers(base);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sh) {
        if (win::section_name_eq(sh, ".text")) {
            text = sh;
            break;
        }
    }
    if (!text) {
        reason = ".text missing";
        return false;
    }
    if (text->VirtualAddress != L.text_rva || text->Misc.VirtualSize != L.text_vsize) {
        reason = ".text shape";
        return false;
    }

    uint8_t head[32]{};
    if (file_head(text->PointerToRawData, head) && std::memcmp(head, profile::TEXT_HEAD, 32) != 0) {
        // The payload resolver adapts to layout drift, so a shifted .text head
        // is informational rather than a hard version gate.
        detlog::trace("img: .text head differs from profile");
    }
    return true;
}

bool decode(const uint8_t* compressed, size_t len, std::vector<uint8_t>& out) {
    return zstd::decompress(compressed, len, out, 0);
}

bool payload(std::vector<uint8_t>& out) {
    auto mod = static_cast<HMODULE>(state::this_module());
    if (!mod) return false;
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(win::IDR_PAYLOAD_ID), MAKEINTRESOURCEW(10)); // RT_RCDATA
    if (!res) return false;
    DWORD size = SizeofResource(mod, res);
    if (size == 0) return false;
    HGLOBAL handle = LoadResource(mod, res);
    if (!handle) return false;
    const void* raw = LockResource(handle);
    if (!raw) return false;
    return decode(static_cast<const uint8_t*>(raw), size, out);
}

bool restore(uint8_t* base, const uint8_t* payload_data, size_t payload_len) {
    if (!base || !payload_data || payload_len < 0x1000) return false;
    if (!resolver::layout().payload_resolved) {
        if (!resolver::resolve_payload(payload_data, payload_len)) return false;
    }
    const resolver::Layout L = resolver::layout();
    if (!L.payload_resolved || payload_len != L.payload_size) return false;
    if (L.unwind_count == 0 || static_cast<uint64_t>(L.text_map) + 8 > payload_len) return false;
    uint64_t count = 0;
    std::memcpy(&count, payload_data + L.text_map, 8);
    if (count != L.unwind_count) return false;

    const uint8_t* text = payload_data;
    const uint8_t* unwind = payload_data + L.text_map + 8;
    const size_t unwind_len = payload_len - (static_cast<size_t>(L.text_map) + 8);
    if (unwind_len != static_cast<size_t>(L.unwind_count) * 12) return false;

    return util::wr(base + L.text_rva, text, L.text_vsize, PAGE_EXECUTE_READ) &&
           (L.text_pad == 0 ||
            util::wr_zero(base + L.text_rva + L.text_vsize, L.text_pad, PAGE_EXECUTE_READ)) &&
           util::wr(base + L.unwind_rva, unwind, unwind_len, PAGE_READONLY);
}

bool sec(uint8_t* base) {
    if (!base) return false;
    IMAGE_SECTION_HEADER* sh = win::section_headers(base);
    WORD count = win::nt_headers(base)->FileHeader.NumberOfSections;
    bool found_text = false;
    bool found_tempest = false;

    for (WORD i = 0; i < count; ++i, ++sh) {
        bool is_text = win::section_name_eq(sh, ".text");
        bool is_tempest = win::section_name_eq(sh, "tempest");
        if (is_text || is_tempest) {
            DWORD old = 0;
            if (!VirtualProtect(&sh->Characteristics, sizeof(DWORD), PAGE_READWRITE, &old)) {
                return false;
            }
            sh->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
            DWORD tmp = 0;
            VirtualProtect(&sh->Characteristics, sizeof(DWORD), old, &tmp);
            found_text |= is_text;
            found_tempest |= is_tempest;
        }
    }
    return found_text && found_tempest;
}

const char* proc_name_for_symbol(const char* symbol) {
    if (!symbol) return nullptr;
    const char* digits = nullptr;
    if (symbol[0] == '#' && symbol[1] >= '0' && symbol[1] <= '9') {
        digits = symbol + 1;
    } else if (symbol[0] == 'o' && symbol[1] == 'r' && symbol[2] == 'd' && symbol[3] == '_' &&
               symbol[4] >= '0' && symbol[4] <= '9') {
        digits = symbol + 4;
    }
    if (digits) {
        uint32_t ord = 0;
        for (size_t i = 0; digits[i] != '\0'; ++i) {
            if (digits[i] < '0' || digits[i] > '9') return symbol;
            ord = ord * 10 + static_cast<uint32_t>(digits[i] - '0');
            if (ord > 0xFFFFu) return symbol;
        }
        return reinterpret_cast<const char*>(static_cast<uintptr_t>(ord));
    }
    return symbol;
}

bool is_iat_clean_symbol(const char* symbol) {
    return config::iat_clean() && symbol &&
           (std::strcmp(symbol, "VirtualQuery") == 0 ||
            std::strcmp(symbol, "VirtualQueryEx") == 0 ||
            std::strcmp(symbol, "GetThreadContext") == 0);
}

void* alloc_pad_code_unlocked(const void* code, size_t len) {
    if (!code || len == 0) return nullptr;
    size_t aligned = (len + 15u) & ~size_t(15u);
    uint8_t* base = state::base();
    const resolver::Layout L = resolver::layout();
    if (!base || g_pad_off + aligned > L.text_pad) return nullptr;
    uint8_t* stub = base + L.text_rva + L.text_vsize + g_pad_off;
    if (!util::wr(stub, static_cast<const uint8_t*>(code), len, PAGE_EXECUTE_READ) || !util::cfg(stub)) {
        return nullptr;
    }
    FlushInstructionCache(GetCurrentProcess(), stub, len);
    g_pad_off += aligned;
    return stub;
}

void* alloc_pad_code(const void* code, size_t len) {
    std::lock_guard<std::mutex> lock(g_pad_mu);
    return alloc_pad_code_unlocked(code, len);
}

void* trampoline(void* target) {
    if (!target) return nullptr;
    std::lock_guard<std::mutex> lock(g_pad_mu);
    for (const auto& entry : g_pad_cache) {
        if (entry.first == target) return entry.second;
    }
    auto jmp = util::jmp_abs(target);
    void* stub = alloc_pad_code_unlocked(jmp.data(), jmp.size());
    if (!stub) return target;
    g_pad_cache.emplace_back(target, stub);
    return stub;
}

bool imp(uint8_t* base) {
    if (!base) return false;
    {
        std::lock_guard<std::mutex> lock(g_pad_mu);
        g_pad_off = 0;
        g_pad_cache.clear();
    }
    const char* last = nullptr;
    HMODULE module = nullptr;
    bool skip = false;

    auto resolve_site = [&](const char* mod_name, const char* symbol, uint32_t slot_rva) -> bool {
        if (!last || std::strcmp(last, mod_name) != 0) {
            last = mod_name;
            module = GetModuleHandleA(mod_name);
            if (!module) {
                module = LoadLibraryExA(mod_name, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            }
            if (!module) {
                module = LoadLibraryA(mod_name);
            }
            skip = (module == nullptr);
        }
        if (skip) return true;

        FARPROC addr = GetProcAddress(module, proc_name_for_symbol(symbol));
        if (!addr) {
            detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::Resolve, detlog::DetVerdict::Confirmed, 0,
                        pack_mod(mod_name), slot_rva, 0, 0);
            detlog::fatal_fmt("FAIL imp resolve %s!%s", mod_name, symbol);
            return false;
        }
        void* wrapped = reinterpret_cast<void*>(addr);
        bool is_hooked = !is_iat_clean_symbol(symbol) && probes::hook(symbol, reinterpret_cast<void*>(addr), &wrapped);
        uintptr_t val = reinterpret_cast<uintptr_t>(is_hooked ? trampoline(wrapped) : wrapped);
        if (!util::poke(base + slot_rva, reinterpret_cast<const uint8_t*>(&val), sizeof(val))) {
            detlog::fatal_fmt("FAIL imp poke %s!%s rva=0x%X", mod_name, symbol, slot_rva);
            return false;
        }
        return true;
    };

    std::vector<resolver::ImportSite> discovered(resolver::MAX_IMPORT_SITES);
    const size_t discovered_count = resolver::import_sites(discovered.data(), discovered.size());
    if (discovered_count != 0) {
        for (size_t i = 0; i < discovered_count; ++i) {
            const auto& it = discovered[i];
            if (!resolve_site(it.module, it.symbol, it.slot_rva)) return false;
        }
        detlog::trace_fmt("imp: resolved %zu live import sites", discovered_count);
    } else {
        for (size_t i = 0; i < profile::IMPORT_COUNT; ++i) {
            const auto& it = profile::IMPORTS[i];
            if (!resolve_site(it.module, it.symbol, it.slot_rva)) return false;
        }
    }
    return !config::rand_hwid() || (state::firmware() != nullptr && state::adapters() != nullptr);
}

bool patch(uint8_t* at, const uint8_t* old_bytes, const uint8_t* new_bytes, size_t len) {
    if (!at || !old_bytes || !new_bytes || len == 0) return false;
    uint8_t* base = state::base();
    uint64_t rva = (base && at >= base) ? static_cast<uint64_t>(at - base) : 0;

    if (std::memcmp(at, new_bytes, len) == 0) {
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::PatchApplied, detlog::DetVerdict::Observed, 0, rva,
                    len, 0, 0);
        return true;
    }
    if (std::memcmp(at, old_bytes, len) != 0 || !util::wr(at, new_bytes, len, PAGE_EXECUTE_READ)) {
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::PatchFailed, detlog::DetVerdict::Suspicious, 0, rva,
                    len, 0, 0);
        return false;
    }
    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::PatchApplied, detlog::DetVerdict::Observed, 0, rva, len,
                0, 0);
    return std::memcmp(at, new_bytes, len) == 0;
}

bool png(uint8_t* base) {
    if (!base) return false;
    const resolver::Layout L = resolver::layout();
    if (L.png_rva == 0) return false;
    return patch(base + L.png_rva, profile::PNG_EXPECTED, profile::PNG_REPLACEMENT, 7);
}

bool lua(uint8_t* base) {
    if (!base) return false;
    const resolver::Layout L = resolver::layout();
    if (L.lua_rva == 0) return false;
    return patch(base + L.lua_rva, profile::LUA_EXPECTED, LUA_NEW, 10);
}

bool proxy(uint8_t* base) {
    if (!base) return false;
    const resolver::Layout L = resolver::layout();
    if (L.proxy_rva == 0) return true;
    uint8_t* at = base + L.proxy_rva;
    if (*at > 1) return false;
    uint8_t zero = 0;
    return util::poke(at, &zero, 1);
}

bool token(uint64_t& out) {
    uint64_t val = 0;
    NTSTATUS st = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&val), 8, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st < 0) return false;
    out = val;
    return true;
}

} // namespace image
