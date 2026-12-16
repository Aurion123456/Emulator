// tools/rblx_dumper/decrypt_rbx.cpp
// C++20 / Windows x64 / MSVC
// Multi-version native static .text decryptor using Unicorn Engine (no Python dependency).

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::uint32_t kPageSize = 0x1000;
constexpr std::uint32_t kClusterSize = 0x8000;
constexpr std::uint64_t kSecretBase = 0x20321100000ULL;
constexpr std::uint64_t kPageTableBase = 0x2b180000000ULL;
constexpr std::uint64_t kHeapBase = 0x3000000000ULL;
constexpr std::uint64_t kStackBase = 0x0000001000000000ULL;
constexpr std::uint64_t kTebBase = 0x0000002000000000ULL;
constexpr std::uint64_t kPebBase = 0x0000002000010000ULL;
constexpr std::uint64_t kLdrBase = 0x0000002000011000ULL;
constexpr std::uint64_t kNtdllBase = 0x7ff8fe2d0000ULL;
constexpr std::uint64_t kKuserShared = 0x7ffe0000ULL;

struct SectionEntry {
    std::string name;
    std::uint32_t va = 0;
    std::uint32_t vsize = 0;
    std::uint32_t ra = 0;
    std::uint32_t rsize = 0;
};

struct DecryptConfig {
    std::uint64_t exe_base = 0;
    std::uint32_t exe_size = 0;
    std::uint32_t text_rva = 0;
    std::uint32_t text_size = 0;
    std::uint32_t text_end = 0;

    std::uint64_t dll_base = 0;
    std::uint32_t dll_size = 0;
    std::uint32_t data_va = 0;
    std::uint32_t data_end = 0;
    std::uint32_t tail_va = 0;
    std::uint32_t ret1 = 0;

    std::vector<std::uint32_t> heap_calls;
    std::vector<std::uint32_t> kued_cands;
    std::vector<std::uint32_t> psc_cands;

    std::uint64_t secret_base = kSecretBase;
    std::uint32_t kued_handler = 0;
    std::uint32_t page_state_check = 0;
};

static std::vector<std::uint8_t> read_file_bytes(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs) return {};
    const auto sz = static_cast<std::size_t>(ifs.tellg());
    ifs.seekg(0);
    std::vector<std::uint8_t> buf(sz);
    ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    return buf;
}

static bool parse_pe64(const std::vector<std::uint8_t>& data,
                       std::uint64_t& image_base,
                       std::uint32_t& image_size,
                       std::vector<SectionEntry>& sections,
                       const IMAGE_NT_HEADERS64*& out_nt) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > data.size())
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    image_base = nt->OptionalHeader.ImageBase;
    image_size = nt->OptionalHeader.SizeOfImage;
    out_nt = nt;

    sections.clear();
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char nm[9]{};
        std::memcpy(nm, sec[i].Name, 8);
        sections.push_back({nm, sec[i].VirtualAddress, sec[i].Misc.VirtualSize, sec[i].PointerToRawData, sec[i].SizeOfRawData});
    }
    return true;
}

static const SectionEntry* find_sec(const std::vector<SectionEntry>& secs, const char* name) {
    for (const auto& s : secs) {
        if (s.name == name) return &s;
    }
    return nullptr;
}

static double calc_entropy(const std::uint8_t* data, std::size_t len) {
    if (len == 0) return 0.0;
    std::uint32_t counts[256]{};
    for (std::size_t i = 0; i < len; ++i) {
        ++counts[data[i]];
    }
    double ent = 0.0;
    const double n = static_cast<double>(len);
    for (std::uint32_t c : counts) {
        if (c > 0) {
            double p = static_cast<double>(c) / n;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

static std::vector<std::uint8_t> build_ntdll_mapped_image(const fs::path& ntdll_path) {
    auto raw = read_file_bytes(ntdll_path);
    if (raw.empty()) return {};
    std::uint64_t ib = 0;
    std::uint32_t isz = 0;
    std::vector<SectionEntry> secs;
    const IMAGE_NT_HEADERS64* nt = nullptr;
    if (!parse_pe64(raw, ib, isz, secs, nt)) return {};

    const std::size_t mapped_sz = (static_cast<std::size_t>(isz) + 0xFFFULL) & ~0xFFFULL;
    std::vector<std::uint8_t> mapped(mapped_sz, 0);
    const std::size_t hdr_copy = std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
    std::memcpy(mapped.data(), raw.data(), hdr_copy);

    for (const auto& s : secs) {
        if (s.ra == 0 || s.rsize == 0) continue;
        if (s.ra + s.rsize <= raw.size() && s.va + s.rsize <= mapped.size()) {
            std::memcpy(mapped.data() + s.va, raw.data() + s.ra, s.rsize);
        }
    }
    return mapped;
}

static std::uint32_t find_heap_alloc_iat_rva(const std::vector<std::uint8_t>& h_bytes, const IMAGE_NT_HEADERS64* nt) {
    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return 0;

    for (std::size_t off = imp_dir.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= h_bytes.size(); off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(h_bytes.data() + off);
        if (desc->Name == 0 && desc->FirstThunk == 0) break;

        std::uint32_t oft = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        std::uint32_t ft = desc->FirstThunk;
        if (!oft || !ft) continue;

        for (std::size_t idx = 0; oft + idx * 8 + 8 <= h_bytes.size() && ft + idx * 8 + 8 <= h_bytes.size(); ++idx) {
            std::uint64_t thunk = 0;
            std::memcpy(&thunk, h_bytes.data() + oft + idx * 8, 8);
            if (thunk == 0) break;
            if ((thunk & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const std::size_t hint_rva = static_cast<std::size_t>(thunk & 0x7FFFFFFFULL);
            if (hint_rva + 2 + 9 <= h_bytes.size()) {
                const char* fn_name = reinterpret_cast<const char*>(h_bytes.data() + hint_rva + 2);
                if (std::strcmp(fn_name, "HeapAlloc") == 0) {
                    return static_cast<std::uint32_t>(ft + idx * 8);
                }
            }
        }
    }
    return 0;
}

static bool analyze_binaries(const std::vector<std::uint8_t>& client_bytes,
                             const std::vector<std::uint8_t>& h_bytes,
                             DecryptConfig& cfg) {
    std::vector<SectionEntry> c_secs, h_secs;
    const IMAGE_NT_HEADERS64* c_nt = nullptr;
    const IMAGE_NT_HEADERS64* h_nt = nullptr;

    if (!parse_pe64(client_bytes, cfg.exe_base, cfg.exe_size, c_secs, c_nt)) return false;
    if (!parse_pe64(h_bytes, cfg.dll_base, cfg.dll_size, h_secs, h_nt)) return false;

    const auto* text_sec = find_sec(c_secs, ".text");
    const auto* data_sec = find_sec(h_secs, ".data");
    const auto* byf_sec = find_sec(h_secs, ".byfron");
    if (!text_sec || !data_sec || !byf_sec) return false;

    cfg.text_rva = text_sec->va;
    cfg.text_size = text_sec->vsize;
    cfg.text_end = (text_sec->va + text_sec->vsize + 0xFFFU) & ~0xFFFU;

    cfg.data_va = data_sec->va;
    cfg.data_end = (data_sec->va + data_sec->vsize + 0xFFFU) & ~0xFFFU;

    cfg.tail_va = byf_sec->va + byf_sec->vsize;
    for (std::size_t i = 0; i + 1 < h_secs.size(); ++i) {
        if (h_secs[i].name == ".byfron") {
            cfg.tail_va = h_secs[i + 1].va;
            break;
        }
    }

    const std::uint32_t byf_va = byf_sec->va;
    const std::uint32_t byf_end = std::min<std::uint32_t>(
        static_cast<std::uint32_t>(h_bytes.size()), byf_va + byf_sec->vsize);

    for (std::uint32_t p = byf_va; p < byf_end; ++p) {
        if (h_bytes[p] == 0xC3) {
            cfg.ret1 = p;
            break;
        }
    }

    const std::uint32_t heap_iat_rva = find_heap_alloc_iat_rva(h_bytes, h_nt);
    if (heap_iat_rva != 0) {
        for (std::uint32_t pos = byf_va; pos + 6 <= byf_end; ++pos) {
            if (h_bytes[pos] == 0xFF && h_bytes[pos + 1] == 0x15) {
                std::int32_t disp = 0;
                std::memcpy(&disp, h_bytes.data() + pos + 2, 4);
                if (static_cast<std::int64_t>(pos) + 6 + disp == static_cast<std::int64_t>(heap_iat_rva)) {
                    cfg.heap_calls.push_back(pos);
                }
            }
        }
    }

    // Scan for large-frame __chkstk + lea rbp, [rsp+80h] prologues
    static const std::uint8_t kChkPat[] = {0x48, 0x29, 0xC4, 0x48, 0x8D, 0xAC, 0x24, 0x80, 0x00, 0x00, 0x00};
    for (std::uint32_t pos = byf_va + 10; pos + sizeof(kChkPat) <= byf_end; ++pos) {
        if (std::memcmp(h_bytes.data() + pos, kChkPat, sizeof(kChkPat)) == 0) {
            if (h_bytes[pos - 10] == 0xB8 && h_bytes[pos - 5] == 0xE8) {
                std::uint32_t fn = pos - 10;
                while (fn > byf_va) {
                    if (fn >= byf_va + 2 && h_bytes[fn - 2] == 0x41 && h_bytes[fn - 1] >= 0x50 && h_bytes[fn - 1] <= 0x57) {
                        fn -= 2;
                    } else if (h_bytes[fn - 1] >= 0x50 && h_bytes[fn - 1] <= 0x57) {
                        fn -= 1;
                    } else {
                        break;
                    }
                }
                cfg.kued_cands.push_back(fn);
            }
        }
    }

    // Scan for test <reg8>, 1; je ... followed by gs:[...]
    for (std::uint32_t pos = byf_va; pos + 0x60 <= byf_end; ++pos) {
        bool is_test_je = false;
        if (h_bytes[pos] == 0xF6 && (h_bytes[pos + 1] & 0xF8) == 0xC0 &&
            h_bytes[pos + 2] == 0x01 && h_bytes[pos + 3] == 0x0F && h_bytes[pos + 4] == 0x84) {
            is_test_je = true;
        }
        if (is_test_je) {
            for (std::uint32_t k = 5; k + 3 <= 0x60; ++k) {
                if (h_bytes[pos + k] == 0x65 && h_bytes[pos + k + 1] == 0x48 && h_bytes[pos + k + 2] == 0x8B) {
                    // If preceded by REX prefix (0x40..0x4F), start at pos - 1
                    std::uint32_t psc_addr = (pos > byf_va && (h_bytes[pos - 1] & 0xF0) == 0x40) ? (pos - 1) : pos;
                    cfg.psc_cands.push_back(psc_addr);
                    break;
                }
            }
        }
    }

    return cfg.ret1 != 0 && !cfg.kued_cands.empty() && !cfg.psc_cands.empty();
}

struct UcEnvState {
    std::uint64_t heap_ptr = kHeapBase;
    std::unordered_set<std::uint64_t> mapped_stubs;
};

static bool hook_unmapped_cb(uc_engine* uc, uc_mem_type type, std::uint64_t address, int, std::int64_t, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    const std::uint64_t page = address & ~0xFFFULL;
    if (st->mapped_stubs.find(page) == st->mapped_stubs.end()) {
        uc_mem_map(uc, page, 0x1000, UC_PROT_ALL);
        if (type == UC_MEM_FETCH_UNMAPPED) {
            std::vector<std::uint8_t> rets(0x1000, 0xC3);
            uc_mem_write(uc, page, rets.data(), rets.size());
        }
        st->mapped_stubs.insert(page);
    }
    return true;
}

static void hook_syscall_cb(uc_engine* uc, void*) {
    std::uint64_t zero = 0;
    uc_reg_write(uc, UC_X86_REG_RAX, &zero);
}

static void hook_psc_cb(uc_engine* uc, std::uint64_t, std::uint32_t, void*) {
    std::uint64_t one = 1;
    uc_reg_write(uc, UC_X86_REG_R11, &one);
}

static void hook_alloc_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    std::uint64_t req_sz = 0;
    uc_reg_read(uc, UC_X86_REG_R8, &req_sz);
    if (req_sz > 0x4000000ULL) { // bogus R8 from non-KuedHandler probe (>64MB)
        uc_emu_stop(uc);
        return;
    }
    const std::uint64_t alloc_sz = (req_sz + 0xFFFULL) & ~0xFFFULL;
    const std::uint64_t alloc_addr = st->heap_ptr;
    st->heap_ptr += alloc_sz + 0x1000ULL;
    if (alloc_sz > 0) {
        std::vector<std::uint8_t> zeros(static_cast<std::size_t>(alloc_sz), 0);
        uc_mem_write(uc, alloc_addr, zeros.data(), zeros.size());
    }
    uc_reg_write(uc, UC_X86_REG_RAX, &alloc_addr);
    const std::uint64_t next_ip = addr + 6;
    uc_reg_write(uc, UC_X86_REG_RIP, &next_ip);
}

static void hook_ext_cb(uc_engine* uc, std::uint64_t, std::uint32_t, void*) {
    std::uint64_t rsp = 0;
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    std::uint64_t ret_to = 0;
    uc_mem_read(uc, rsp, &ret_to, 8);
    rsp += 8;
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc, UC_X86_REG_RIP, &ret_to);
    std::uint64_t zero = 0;
    uc_reg_write(uc, UC_X86_REG_RAX, &zero);
}

static void write_ldr_entry(uc_engine* uc, std::uint64_t addr, std::uint64_t flink, std::uint64_t blink,
                            std::uint64_t base, std::uint32_t size, const std::wstring& name) {
    const std::uint64_t str_addr = addr + 0x80;
    const std::uint16_t byte_len = static_cast<std::uint16_t>(name.size() * 2);
    const std::uint16_t max_len = static_cast<std::uint16_t>(byte_len + 2);
    std::vector<std::uint8_t> name_buf(max_len, 0);
    std::memcpy(name_buf.data(), name.c_str(), byte_len);
    uc_mem_write(uc, str_addr, name_buf.data(), name_buf.size());

    std::uint64_t links[2] = {flink, blink};
    uc_mem_write(uc, addr, links, sizeof(links));
    uc_mem_write(uc, addr + 0x30, &base, 8);
    uc_mem_write(uc, addr + 0x40, &size, 4);

#pragma pack(push, 1)
    struct UniStr {
        std::uint16_t len;
        std::uint16_t max_len;
        std::uint32_t pad;
        std::uint64_t buf;
    } us{byte_len, max_len, 0, str_addr};
#pragma pack(pop)
    uc_mem_write(uc, addr + 0x58, &us, sizeof(us));
}

struct UcInstance {
    uc_engine* uc = nullptr;
    UcEnvState state;

    ~UcInstance() {
        if (uc) uc_close(uc);
    }
};

static bool init_uc_env(UcInstance& inst,
                        const DecryptConfig& cfg,
                        const std::vector<std::uint8_t>& h_bytes,
                        const std::vector<std::uint8_t>& client_bytes,
                        const std::vector<std::uint8_t>& ntdll_img) {
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &inst.uc) != UC_ERR_OK) return false;
    uc_engine* uc = inst.uc;

    const std::size_t dll_sz = (h_bytes.size() + 0xFFFULL) & ~0xFFFULL;
    uc_mem_map(uc, cfg.dll_base, dll_sz, UC_PROT_ALL);
    uc_mem_write(uc, cfg.dll_base, h_bytes.data(), h_bytes.size());

    const std::size_t exe_map_sz = (static_cast<std::size_t>(cfg.text_end) + 0xFFFFFULL) & ~0xFFFFFULL;
    uc_mem_map(uc, cfg.exe_base, exe_map_sz, UC_PROT_ALL);
    uc_mem_write(uc, cfg.exe_base, client_bytes.data(), 0x1000);
    uc_mem_write(uc, cfg.exe_base + cfg.text_rva, client_bytes.data() + cfg.text_rva, cfg.text_size);

    uc_mem_map(uc, cfg.secret_base, exe_map_sz, UC_PROT_ALL);
    uc_mem_write(uc, cfg.secret_base + cfg.text_rva, client_bytes.data() + cfg.text_rva, cfg.text_size);

    uc_mem_map(uc, kStackBase, 0x100000, UC_PROT_ALL);
    uc_mem_map(uc, kTebBase, 0x20000, UC_PROT_ALL);

    std::uint64_t val = kStackBase + 0x100000;
    uc_mem_write(uc, kTebBase + 0x08, &val, 8);
    val = kStackBase;
    uc_mem_write(uc, kTebBase + 0x10, &val, 8);
    val = kTebBase;
    uc_mem_write(uc, kTebBase + 0x30, &val, 8);
    val = kPebBase;
    uc_mem_write(uc, kTebBase + 0x60, &val, 8);
    val = cfg.exe_base;
    uc_mem_write(uc, kPebBase + 0x10, &val, 8);
    val = kLdrBase;
    uc_mem_write(uc, kPebBase + 0x18, &val, 8);

    uc_mem_map(uc, kNtdllBase, ntdll_img.size(), UC_PROT_ALL);
    uc_mem_write(uc, kNtdllBase, ntdll_img.data(), ntdll_img.size());

    const std::uint64_t e1 = kLdrBase + 0x100, e2 = kLdrBase + 0x200, e3 = kLdrBase + 0x300, head = kLdrBase + 0x10;
    std::uint64_t head_links[2] = {e1, e3};
    uc_mem_write(uc, head, head_links, sizeof(head_links));
    write_ldr_entry(uc, e1, e2, head, cfg.exe_base, cfg.exe_size, L"RobloxPlayerBeta.exe");
    write_ldr_entry(uc, e2, e3, e1, cfg.dll_base, cfg.dll_size, L"RobloxPlayerBeta.dll");
    write_ldr_entry(uc, e3, head, e2, kNtdllBase, static_cast<std::uint32_t>(ntdll_img.size()), L"ntdll.dll");

    uc_mem_map(uc, kKuserShared, 0x1000, UC_PROT_ALL);
    val = 123456;
    uc_mem_write(uc, kKuserShared + 0x320, &val, 8);
    val = kTebBase;
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &val);

    uc_mem_map(uc, kPageTableBase, exe_map_sz, UC_PROT_ALL);
    uc_mem_map(uc, kHeapBase, 0x1000000, UC_PROT_ALL);

    uc_hook hh = 0;
    uc_hook_add(uc, &hh, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &inst.state, 1, 0);
    uc_hook_add(uc, &hh, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), nullptr, 1, 0, UC_X86_INS_SYSCALL);
    uc_hook_add(uc, &hh, UC_HOOK_CODE, reinterpret_cast<void*>(hook_psc_cb), nullptr,
                cfg.dll_base + cfg.page_state_check, cfg.dll_base + cfg.page_state_check);
    for (std::uint32_t hc : cfg.heap_calls) {
        uc_hook_add(uc, &hh, UC_HOOK_CODE, reinterpret_cast<void*>(hook_alloc_cb), &inst.state,
                    cfg.dll_base + hc, cfg.dll_base + hc);
    }
    uc_hook_add(uc, &hh, UC_HOOK_CODE, reinterpret_cast<void*>(hook_ext_cb), nullptr,
                kNtdllBase, kNtdllBase + ntdll_img.size());
    return true;
}

static void run_fault_cluster(UcInstance& inst,
                              const DecryptConfig& cfg,
                              const std::vector<std::uint8_t>& h_bytes,
                              const std::vector<std::uint8_t>& client_bytes,
                              std::uint32_t rva,
                              int attempts,
                              std::size_t max_insns = 1000000) {
    uc_engine* uc = inst.uc;
    const std::uint64_t ravasp = kStackBase + 0x80000;
    const std::uint64_t ret_addr = cfg.dll_base + cfg.ret1;

    std::vector<std::uint8_t> a2(0x4D0, 0);
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = 0x10202;
    *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000;

    std::vector<std::uint8_t> a1(0x98, 0);
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005;
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 2;
    *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = 8;

    const std::vector<std::uint8_t> zero_page(0x1000, 0);
    const std::vector<std::uint8_t> zero_stack(0x100000, 0);

    for (int att = 0; att < attempts; ++att) {
        inst.state.heap_ptr = kHeapBase;
        uc_mem_write(uc, cfg.dll_base + cfg.data_va, h_bytes.data() + cfg.data_va, cfg.data_end - cfg.data_va);
        uc_mem_write(uc, cfg.dll_base + cfg.tail_va, h_bytes.data() + cfg.tail_va, h_bytes.size() - cfg.tail_va);
        for (std::uint64_t page : inst.state.mapped_stubs) {
            uc_mem_write(uc, page, zero_page.data(), 0x1000);
        }
        uc_mem_write(uc, kStackBase, zero_stack.data(), zero_stack.size());

        std::uint64_t eflags = 0x202;
        uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);

        const std::uint64_t fault_va = cfg.exe_base + rva;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fault_va;
        uc_mem_write(uc, ravasp, a2.data(), a2.size());

        const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
        uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));

        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fault_va;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = fault_va;
        uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());

        const std::uint64_t frame[5] = {fault_va, 0x33, 0x10202, kStackBase + 0x90000, 0x2B};
        uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
        uc_mem_write(uc, ravasp - 8, &ret_addr, 8);

        std::uint64_t rsp = ravasp - 8;
        std::uint64_t rcx = ravasp + 0x4F0;
        std::uint64_t rdx = ravasp;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx);

        uc_emu_start(uc, cfg.dll_base + cfg.kued_handler, ret_addr, 0, max_insns);

        std::uint8_t out16[16]{};
        uc_mem_read(uc, cfg.secret_base + rva, out16, 16);
        if (std::memcmp(out16, client_bytes.data() + rva, 16) != 0) {
            break;
        }
    }
}

static bool auto_resolve_handlers(DecryptConfig& cfg,
                                  const std::vector<std::uint8_t>& h_bytes,
                                  const std::vector<std::uint8_t>& client_bytes,
                                  const std::vector<std::uint8_t>& ntdll_img) {
    std::uint32_t test_rva = 0;
    for (std::uint32_t rva = cfg.text_rva; rva + 0x1000 <= cfg.text_end; rva += kClusterSize) {
        if (calc_entropy(client_bytes.data() + rva, 0x1000) > 7.2) {
            test_rva = rva;
            break;
        }
    }
    if (test_rva == 0) return false;

    for (std::uint32_t kued : cfg.kued_cands) {
        for (std::uint32_t psc : cfg.psc_cands) {
            if (psc <= kued || psc >= kued + 0x100000) continue;
            cfg.kued_handler = kued;
            cfg.page_state_check = psc;
            cfg.secret_base = kSecretBase;

            UcInstance inst;
            if (!init_uc_env(inst, cfg, h_bytes, client_bytes, ntdll_img)) continue;
            run_fault_cluster(inst, cfg, h_bytes, client_bytes, test_rva, 1);

            std::vector<std::uint8_t> page(0x1000, 0);
            uc_mem_read(inst.uc, cfg.secret_base + test_rva, page.data(), 0x1000);
            double e = calc_entropy(page.data(), 0x1000);
            if (e > 0.5 && e < 6.8) {
                return true;
            }

            // Check if KuedHandler wrote decrypted test_rva to a different runtime Secret base in mapped_stubs
            for (std::uint64_t mp : inst.state.mapped_stubs) {
                if (mp <= test_rva) continue;
                uc_mem_read(inst.uc, mp, page.data(), 0x1000);
                double me = calc_entropy(page.data(), 0x1000);
                if (me > 3.5 && me < 6.8) {
                    const std::uint64_t cand_secret = mp - test_rva;
                    if ((cand_secret & 0xFFFULL) == 0) {
                        cfg.secret_base = cand_secret;
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static std::uint32_t resolve_msvc_entrypoint(const std::vector<std::uint8_t>& img,
                                             std::uint32_t text_rva,
                                             std::uint32_t text_end) {
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t pos = text_rva; pos + 14 <= limit; ++pos) {
        if (img[pos] == 0x48 && img[pos + 1] == 0x83 && img[pos + 2] == 0xEC && img[pos + 3] == 0x28 && img[pos + 4] == 0xE8 &&
            img[pos + 9] == 0x48 && img[pos + 10] == 0x83 && img[pos + 11] == 0xC4 && img[pos + 12] == 0x28 && img[pos + 13] == 0xE9) {
            return pos;
        }
    }
    return 0;
}

static std::uint32_t rebase_pe64(std::vector<std::uint8_t>& img, std::uint64_t new_base) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const std::uint64_t old_base = nt->OptionalHeader.ImageBase;
    if (old_base == new_base) return 0;

    const std::uint64_t delta = new_base - old_base;
    const auto& rel_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (rel_dir.VirtualAddress == 0 || rel_dir.Size == 0) return 0;

    std::uint32_t cur = rel_dir.VirtualAddress;
    const std::uint32_t end = std::min<std::uint32_t>(cur + rel_dir.Size, static_cast<std::uint32_t>(img.size()));
    std::uint32_t applied = 0;

    while (cur + 8 <= end) {
        std::uint32_t page_rva = 0, blk_sz = 0;
        std::memcpy(&page_rva, img.data() + cur, 4);
        std::memcpy(&blk_sz, img.data() + cur + 4, 4);
        if (blk_sz < 8 || cur + blk_sz > end) break;

        const std::uint32_t count = (blk_sz - 8) / 2;
        for (std::uint32_t i = 0; i < count; ++i) {
            std::uint16_t entry = 0;
            std::memcpy(&entry, img.data() + cur + 8 + i * 2, 2);
            if ((entry >> 12) == IMAGE_REL_BASED_DIR64) {
                const std::uint32_t rva = page_rva + (entry & 0xFFFU);
                if (rva + 8 <= img.size()) {
                    std::uint64_t val = 0;
                    std::memcpy(&val, img.data() + rva, 8);
                    val += delta;
                    std::memcpy(img.data() + rva, &val, 8);
                    ++applied;
                }
            }
        }
        cur += blk_sz;
    }

    nt->OptionalHeader.ImageBase = new_base;
    return applied;
}

static std::uint32_t rebuild_pdata(std::vector<std::uint8_t>& img,
                                   std::uint32_t text_rva,
                                   std::uint32_t text_end) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0) return 0;

    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    // Collect 16-byte aligned function starts after CC/90 padding runs in .text
    std::vector<std::uint32_t> starts;
    starts.push_back(text_rva);
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t p = text_rva + 16; p + 16 <= limit; p += 16) {
        if ((img[p - 1] == 0xCC && img[p - 2] == 0xCC) || (img[p - 1] == 0x90 && img[p - 2] == 0x90)) {
            if (img[p] != 0xCC && img[p] != 0x90 && img[p] != 0x00) {
                starts.push_back(p);
            }
        }
    }
    if (starts.size() < 2) return 0;

    const std::uint32_t pdata_va = static_cast<std::uint32_t>((img.size() + 0xFFFULL) & ~0xFFFULL);
    const std::uint32_t rt_bytes = static_cast<std::uint32_t>(starts.size() * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    const std::uint32_t unwind_rva = pdata_va + rt_bytes;
    const std::uint32_t pdata_vsize = rt_bytes + 4;
    const std::uint32_t pdata_aligned = (pdata_vsize + 0xFFFU) & ~0xFFFU;

    img.resize(pdata_va + pdata_aligned, 0);
    auto* rt = reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(img.data() + pdata_va);
    for (std::size_t i = 0; i < starts.size(); ++i) {
        const std::uint32_t begin_rva = starts[i];
        std::uint32_t end_rva = (i + 1 < starts.size()) ? starts[i + 1] : limit;
        while (end_rva > begin_rva && (img[end_rva - 1] == 0xCC || img[end_rva - 1] == 0x90)) {
            --end_rva;
        }
        if (end_rva <= begin_rva) end_rva = begin_rva + 1;
        rt[i].BeginAddress = begin_rva;
        rt[i].EndAddress = end_rva;
        rt[i].UnwindInfoAddress = unwind_rva;
    }
    // Minimal UNWIND_INFO: Version=1, Flags=0, SizeOfProlog=0, CountOfCodes=0
    img[unwind_rva] = 0x01;

    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idx].Name, ".pdata", 6);
    sec[idx].Misc.VirtualSize = pdata_vsize;
    sec[idx].VirtualAddress = pdata_va;
    sec[idx].SizeOfRawData = pdata_vsize;
    sec[idx].PointerToRawData = pdata_va;
    sec[idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idx + 1;
    nt->OptionalHeader.SizeOfImage = pdata_va + pdata_aligned;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = rt_bytes;
    return static_cast<std::uint32_t>(starts.size());
}

} // namespace

int main(int argc, char* argv[]) {
    fs::path exe_dir = fs::path(argv[0]).parent_path();
    fs::path dump_dir = exe_dir.empty() ? fs::path("dump_out") : (exe_dir / "dump_out");

    fs::path client_path = (argc > 1) ? fs::path(argv[1]) : (dump_dir / "RobloxPlayerBeta.exe.dump.exe");
    fs::path hyperion_path = (argc > 2) ? fs::path(argv[2]) : (dump_dir / "RobloxPlayerBeta.dll.dump.exe");
    fs::path out_path = (argc > 3) ? fs::path(argv[3]) : (dump_dir / "RobloxPlayerBeta.exe.decrypted.exe");

    auto t0 = std::chrono::steady_clock::now();

    auto client_bytes = read_file_bytes(client_path);
    auto h_bytes = read_file_bytes(hyperion_path);
    auto ntdll_img = build_ntdll_mapped_image(L"C:\\Windows\\System32\\ntdll.dll");
    if (client_bytes.empty() || h_bytes.empty() || ntdll_img.empty()) {
        std::cerr << "[!] Failed to load input binaries or ntdll.dll.\n";
        return 1;
    }

    DecryptConfig cfg{};
    if (!analyze_binaries(client_bytes, h_bytes, cfg)) {
        std::cerr << "[!] Failed to analyze PE headers or locate .byfron candidates.\n";
        return 1;
    }

    // Prepend live KuedHandler RVA from dump_report.txt if present (update-proof)
    fs::path rep_path = client_path.parent_path() / "dump_report.txt";
    if (std::ifstream rep_in(rep_path); rep_in) {
        std::string line;
        const std::string tag = "(RobloxPlayerBeta.dll+0x";
        while (std::getline(rep_in, line)) {
            auto pos = line.find(tag);
            if (pos != std::string::npos) {
                auto end_p = line.find(')', pos + tag.size());
                if (end_p != std::string::npos) {
                    std::uint32_t rva = static_cast<std::uint32_t>(
                        std::stoul(line.substr(pos + tag.size(), end_p - (pos + tag.size())), nullptr, 16));
                    cfg.kued_cands.insert(cfg.kued_cands.begin(), rva);
                    std::cout << "[+] Loaded live VEH RVA from dump_report.txt: 0x" << std::hex << rva << std::dec << "\n";
                }
            }
        }
    }

    std::cout << "[*] Client .text=0x" << std::hex << cfg.text_rva << "..0x" << cfg.text_end
              << " @ 0x" << cfg.exe_base << "\n"
              << "[*] Hyperion @ 0x" << cfg.dll_base << std::dec
              << " | HeapAlloc=" << cfg.heap_calls.size()
              << " | KuedCands=" << cfg.kued_cands.size()
              << " | PscCands=" << cfg.psc_cands.size() << "\n";

    if (!auto_resolve_handlers(cfg, h_bytes, client_bytes, ntdll_img)) {
        std::cerr << "[!] Failed to auto-resolve KuedHandler/PageStateCheck on this build.\n";
        return 1;
    }

    std::cout << "[+] Auto-resolved: KuedHandler=0x" << std::hex << cfg.kued_handler
              << ", PageStateCheck=0x" << cfg.page_state_check
              << ", SecretBase=0x" << cfg.secret_base
              << ", Ret1=0x" << cfg.ret1 << std::dec << std::endl;

    std::vector<std::uint8_t> out_bytes = client_bytes;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> batches;
    const std::uint32_t batch_span = kClusterSize * 200;
    for (std::uint32_t s = cfg.text_rva; s < cfg.text_end; s += batch_span) {
        batches.emplace_back(s, std::min(s + batch_span, cfg.text_end));
    }

    const unsigned hw_threads = std::max(1u, std::min(8u, std::thread::hardware_concurrency()));
    std::atomic<std::size_t> next_idx{0};
    std::mutex out_mtx;

    auto worker = [&](const std::vector<std::pair<std::uint32_t, std::uint32_t>>& work_list, bool merge_better_only) {
        while (true) {
            const std::size_t idx = next_idx.fetch_add(1);
            if (idx >= work_list.size()) break;

            const auto [b_start, b_end] = work_list[idx];
            UcInstance inst;
            if (!init_uc_env(inst, cfg, h_bytes, client_bytes, ntdll_img)) continue;

            for (std::uint32_t rva = b_start; rva < b_end; rva += kClusterSize) {
                const std::uint32_t r_end = std::min(rva + kClusterSize, cfg.text_end);
                bool has_enc = false;
                for (std::uint32_t p = rva; p + 0x1000 <= r_end; p += 0x1000) {
                    const auto* src_p = merge_better_only ? out_bytes.data() : client_bytes.data();
                    if (calc_entropy(src_p + p, 0x1000) > 7.2) {
                        has_enc = true;
                        break;
                    }
                }
                if (has_enc) {
                    run_fault_cluster(inst, cfg, h_bytes, client_bytes, rva, 2);
                }
            }

            const std::uint32_t chunk_len = std::min<std::uint32_t>(
                b_end - b_start, cfg.text_size - (b_start - cfg.text_rva));
            std::vector<std::uint8_t> chunk(chunk_len);
            uc_mem_read(inst.uc, cfg.secret_base + b_start, chunk.data(), chunk_len);

            std::lock_guard<std::mutex> lock(out_mtx);
            for (std::uint32_t off = 0; off + 0x1000 <= chunk_len; off += 0x1000) {
                const double old_ent = calc_entropy(out_bytes.data() + b_start + off, 0x1000);
                if (old_ent > 7.2) {
                    const double new_ent = calc_entropy(chunk.data() + off, 0x1000);
                    if (!merge_better_only || new_ent < old_ent) {
                        std::memcpy(out_bytes.data() + b_start + off, chunk.data() + off, 0x1000);
                    }
                }
            }
            if (!merge_better_only) {
                auto dt = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "Decrypted Batch 0x" << std::hex << b_start << std::dec
                          << " in " << std::fixed << std::setprecision(1) << dt << "s" << std::endl;
            }
        }
    };

    {
        std::vector<std::thread> pool;
        for (unsigned t = 0; t < hw_threads; ++t) pool.emplace_back(worker, std::cref(batches), false);
        for (auto& th : pool) th.join();
    }

    // Pass 2: isolated single-cluster retry for any remaining pages > 7.2
    std::vector<std::pair<std::uint32_t, std::uint32_t>> missed;
    for (std::uint32_t rva = cfg.text_rva; rva < cfg.text_end; rva += kClusterSize) {
        const std::uint32_t r_end = std::min(rva + kClusterSize, cfg.text_end);
        for (std::uint32_t p = rva; p + 0x1000 <= r_end; p += 0x1000) {
            if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) {
                missed.emplace_back(rva, r_end);
                break;
            }
        }
    }

    if (!missed.empty()) {
        std::cout << "[*] Pass 2: retrying " << missed.size() << " missed clusters..." << std::endl;
        next_idx.store(0);
        std::vector<std::thread> pool;
        for (unsigned t = 0; t < hw_threads; ++t) pool.emplace_back(worker, std::cref(missed), true);
        for (auto& th : pool) th.join();
    }

    // Rebase to standard 0x140000000 and resolve real MSVC EntryPoint
    const std::uint32_t relocs = rebase_pe64(out_bytes, 0x140000000ULL);
    if (relocs > 0) {
        std::cout << "[+] Rebased PE to 0x140000000 (" << relocs << " DIR64 relocations).\n";
    }
    const std::uint32_t real_ep = resolve_msvc_entrypoint(out_bytes, cfg.text_rva, cfg.text_end);
    if (real_ep != 0) {
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + dos->e_lfanew);
        nt->OptionalHeader.AddressOfEntryPoint = real_ep;
        std::cout << "[+] Resolved MSVC EntryPoint: 0x" << std::hex << real_ep << std::dec << "\n";
    }
    const std::uint32_t pdata_cnt = rebuild_pdata(out_bytes, cfg.text_rva, cfg.text_end);
    if (pdata_cnt > 0) {
        std::cout << "[+] Rebuilt .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
    }

    std::ofstream ofs(out_path, std::ios::binary);
    if (!ofs) {
        std::cerr << "[!] Failed to write output: " << out_path.string() << "\n";
        return 1;
    }
    ofs.write(reinterpret_cast<const char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()));

    std::uint32_t enc_before = 0, enc_after = 0, total_pages = (cfg.text_end - cfg.text_rva) / 0x1000;
    for (std::uint32_t p = cfg.text_rva; p + 0x1000 <= cfg.text_end; p += 0x1000) {
        if (calc_entropy(client_bytes.data() + p, 0x1000) > 7.2) ++enc_before;
        if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) ++enc_after;
    }

    auto total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "[+] Finished in " << std::fixed << std::setprecision(1) << total_s << "s"
              << " | Encrypted > 7.2: before=" << enc_before << "/" << total_pages
              << ", after=" << enc_after << "/" << total_pages << "\n";
    return 0;
}
