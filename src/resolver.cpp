#include "resolver.hpp"
#include "detlog.hpp"
#include "win.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

namespace resolver {

namespace {

// Code/data pattern tables mirrored from tools/gen_profile_cpp.py. Mask byte
// 1 means compare, 0 means wildcard.
constexpr uint8_t kPngPat[] = {0x44, 0x8B, 0x6D, 0xAF, 0x45, 0x0B, 0xEA};
constexpr uint8_t kPngMask[] = {1, 1, 1, 1, 1, 1, 1};

constexpr uint8_t kLuaPat[] = {0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDA, 0x48, 0x8B,
                               0xD1, 0x8B, 0x81, 0x00, 0x00, 0x00, 0x00, 0x90, 0x83, 0xF8, 0x03};
constexpr uint8_t kLuaMask[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1};

constexpr uint8_t kIdPat[] = {0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D,
                              0x6C, 0x24, 0xF0, 0x48, 0x81, 0xEC, 0x10, 0x01, 0x00, 0x00, 0x0F, 0x29, 0xB4, 0x24,
                              0x00, 0x01, 0x00, 0x00, 0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0x48, 0x33, 0xC4};
constexpr uint8_t kIdMask[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                               1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1};

constexpr uint8_t kTls0Pat[] = {0x8D, 0x42, 0xFF, 0x83, 0xF8, 0x01, 0x0F, 0x86, 0x00, 0x00, 0x00, 0x00, 0xC3, 0xCC, 0xCC, 0xCC};
constexpr uint8_t kTls0Mask[] = {1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1};

constexpr uint8_t kTls1Pat[] = {0x83, 0xFA, 0x02, 0x75, 0x60, 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48,
                                0x83, 0xEC, 0x20, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8B};
constexpr uint8_t kTls1Mask[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1};

constexpr uint8_t kTls2Pat[] = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x10, 0x48, 0x89, 0x70, 0x18,
                                0x48, 0x89, 0x78, 0x20, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x20, 0x83, 0xFA, 0x03, 0x74, 0x04,
                                0x85, 0xD2, 0x75, 0x67, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8B};
constexpr uint8_t kTls2Mask[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1};

constexpr uint8_t kTls3Pat[] = {0x85, 0xD2, 0x74, 0x05, 0x83, 0xFA, 0x03, 0x75, 0x05, 0xE9, 0x00, 0x00, 0x00, 0x00, 0xC3, 0xCC};
constexpr uint8_t kTls3Mask[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1};

constexpr uint8_t kWatermarkPat[] = {0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x05,
                                     0x00, 0x00, 0x00, 0x00, 0xE9, 0x00, 0x00, 0x00, 0x00};
constexpr uint8_t kWatermarkMask[] = {1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0};

constexpr uint8_t kMuxPat[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x05,
                               0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x84, 0x24};
constexpr uint8_t kMuxMask[] = {1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1};

constexpr uint8_t kHeartbeatNeedle[] = {'H', 'e', 'a', 'r', 't', 'b', 'e', 'a', 't', 0,   0,   0,   0,
                                        0,   0,   0,   'F', 'r', 'a', 'm', 'e', 'N', 'u', 'm', 'b', 'e', 'r'};
constexpr uint8_t kTaskJobNeedle[] = "TaskScheduler::Job: ";

// Hyperion's proxy guard byte is cleared by one unique instruction sequence:
//   mov byte ptr [rip+disp32], r12b ; mov rsi, [rdx] ; lea ecx, [r12+50h]
constexpr uint8_t kProxyPat[] = {0x44, 0x88, 0x25, 0, 0, 0, 0, 0x48, 0x8B, 0x32, 0x41, 0x8D, 0x4C, 0x24, 0x50};
constexpr uint8_t kProxyMask[] = {1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1};

Layout make_defaults() {
    Layout l;
    uint32_t dev = 0, gpa = 0;
    for (size_t i = 0; i < profile::IMPORT_COUNT; ++i) {
        const char* sym = profile::IMPORTS[i].symbol;
        if (!sym) continue;
        if (dev == 0 && std::strcmp(sym, "DeviceIoControl") == 0) dev = profile::IMPORTS[i].slot_rva;
        if (gpa == 0 && std::strcmp(sym, "GetProcAddress") == 0) gpa = profile::IMPORTS[i].slot_rva;
    }
    if (dev != 0) l.device_io_rva = dev;
    if (gpa != 0) l.getproc_rva = gpa;
    const size_t n = std::min(profile::RULE_COUNT, MAX_RULES);
    for (size_t i = 0; i < n; ++i) l.rules[i] = profile::RULES[i];
    l.rule_count = n;
    return l;
}

Layout g_layout = make_defaults();
SRWLOCK g_layout_lock = SRWLOCK_INIT;
Structure g_structure;
SRWLOCK g_structure_lock = SRWLOCK_INIT;
ImportSite g_imports[MAX_IMPORT_SITES]{};
size_t g_import_count = 0;
SRWLOCK g_imports_lock = SRWLOCK_INIT;

Layout layout_unlocked_copy() {
    AcquireSRWLockShared(&g_layout_lock);
    Layout l = g_layout;
    ReleaseSRWLockShared(&g_layout_lock);
    return l;
}

void publish_layout(const Layout& l) {
    AcquireSRWLockExclusive(&g_layout_lock);
    g_layout = l;
    ReleaseSRWLockExclusive(&g_layout_lock);
}

template <typename Fn>
bool update_layout(Fn&& fn) {
    Layout l = layout_unlocked_copy();
    if (!fn(l)) return false;
    publish_layout(l);
    return true;
}

size_t scan_pattern(const uint8_t* data, size_t len, const uint8_t* pat, const uint8_t* mask, size_t plen,
                    size_t* out, size_t cap) {
    if (!data || !pat || !mask || plen == 0 || len < plen || cap == 0) return 0;
    size_t found = 0;
    const size_t limit = len - plen;
    size_t pos = 0;
    for (;;) {
        if (pos > limit) break;
        size_t at = pos;
        if (mask[0] != 0) {
            const void* hit = std::memchr(data + pos, pat[0], limit - pos + 1);
            if (!hit) break;
            at = static_cast<size_t>(static_cast<const uint8_t*>(hit) - data);
        }
        bool ok = true;
        for (size_t i = 0; i < plen; ++i) {
            if (mask[i] != 0 && data[at + i] != pat[i]) {
                ok = false;
                break;
            }
        }
        if (ok) {
            out[found] = at;
            ++found;
            if (found >= cap) return found;
        }
        pos = at + 1;
    }
    return found;
}

uint32_t find_unique_rva(const uint8_t* data, size_t len, uint32_t base_rva, const uint8_t* pat,
                         const uint8_t* mask, size_t plen) {
    size_t offs[2]{};
    const size_t n = scan_pattern(data, len, pat, mask, plen, offs, 2);
    if (n != 1) return 0;
    return base_rva + static_cast<uint32_t>(offs[0]);
}

bool valid_ptr(uint64_t p) {
    return p >= 0x10000 && p < 0x00007FFFFFFE0000ULL;
}

bool range_readable(const void* p, size_t n) {
    if (!p || n == 0) return false;
    const uint8_t* b = static_cast<const uint8_t*>(p);
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(b, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return false;
    MEMORY_BASIC_INFORMATION tail{};
    if (VirtualQuery(b + n - 1, &tail, sizeof(tail)) != sizeof(tail)) return false;
    return tail.State == MEM_COMMIT && (tail.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0;
}

size_t mem_read_available(uintptr_t addr, void* out, size_t want) {
    if (!out || want == 0) return 0;
    uint8_t* dst = static_cast<uint8_t*>(out);
    size_t done = 0;
    while (done < want) {
        MEMORY_BASIC_INFORMATION mbi{};
        const uintptr_t here = addr + done;
        if (VirtualQuery(reinterpret_cast<LPCVOID>(here), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) break;
        const uintptr_t start = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t end = start + mbi.RegionSize;
        if (here < start || here >= end) break;
        const size_t take = std::min<size_t>(end - here, want - done);
        std::memcpy(dst + done, reinterpret_cast<const void*>(here), take);
        done += take;
    }
    return done;
}

bool mem_read(uintptr_t addr, void* out, size_t size) {
    return size != 0 && mem_read_available(addr, out, size) == size;
}

bool mem_read_u64(uintptr_t addr, uint64_t& v) {
    return mem_read(addr, &v, sizeof(v));
}

bool mem_read_u32(uintptr_t addr, uint32_t& v) {
    return mem_read(addr, &v, sizeof(v));
}

bool guid_valid(const char* t) {
    for (int i = 0; i < 36; ++i) {
        const char c = t[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

bool find_unique_in_sections(uint8_t* base, const uint8_t* needle, size_t nlen, uint32_t& rva, bool skip_exec) {
    if (!base || !needle || nlen == 0) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    const IMAGE_SECTION_HEADER* sh = IMAGE_FIRST_SECTION(nt);
    uint32_t first = 0;
    size_t matches = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sh) {
        if (sh->Misc.VirtualSize < nlen) continue;
        if (skip_exec && (sh->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) continue;
        const uint8_t* p = base + sh->VirtualAddress;
        const size_t len = sh->Misc.VirtualSize;
        if (!range_readable(p, len)) continue;
        size_t pos = 0;
        while (pos + nlen <= len) {
            const uint8_t* h = static_cast<const uint8_t*>(std::memchr(p + pos, needle[0], len - pos - nlen + 1));
            if (!h) break;
            const size_t at = static_cast<size_t>(h - p);
            if (std::memcmp(h, needle, nlen) == 0) {
                if (matches == 0) first = sh->VirtualAddress + static_cast<uint32_t>(at);
                ++matches;
                if (matches >= 2) break;
            }
            pos = at + 1;
        }
        if (matches >= 2) break;
    }
    if (matches != 1) return false;
    rva = first;
    return true;
}

profile::Service acknowledge_service(uint32_t idx) {
    switch (idx) {
    case 1: return profile::Service::Acknowledge1;
    case 2: return profile::Service::Acknowledge2;
    case 3: return profile::Service::Acknowledge3;
    case 4: return profile::Service::Acknowledge4;
    case 5: return profile::Service::Acknowledge5;
    case 6: return profile::Service::Acknowledge6;
    default: return profile::Service::Acknowledge7;
    }
}

profile::Service callback_service(uint32_t idx) {
    switch (idx) {
    case 1: return profile::Service::Callbacks1;
    case 2: return profile::Service::Callbacks2;
    case 3: return profile::Service::Callbacks3;
    case 4: return profile::Service::Callbacks4;
    case 5: return profile::Service::Callbacks5;
    default: return profile::Service::Callbacks6;
    }
}

size_t discover_rules(const uint8_t* text, size_t len, uint32_t text_rva, profile::Rule* out, size_t max_out) {
    static constexpr uint8_t kFault[] = {0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00};
    struct Tally {
        uint64_t target;
        size_t count;
    };
    struct Site {
        size_t off;
        uint64_t target;
    };
    if (!text || len < sizeof(kFault) || max_out == 0) return 0;
    std::vector<Tally> tally;
    std::vector<Site> sites;
    size_t pos = 0;
    const size_t plen = sizeof(kFault);
    while (pos + plen <= len) {
        const uint8_t* h = static_cast<const uint8_t*>(std::memchr(text + pos, 0xEB, len - pos - (plen - 1)));
        if (!h) break;
        const size_t j = static_cast<size_t>(h - text);
        if (std::memcmp(h, kFault, plen) == 0 && j >= 6 && text[j - 6] == 0xFF && text[j - 5] == 0x15) {
            int32_t disp = 0;
            std::memcpy(&disp, text + j - 4, 4);
            const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(text_rva) + static_cast<int64_t>(j) + disp);
            sites.push_back({j, tgt});
            bool seen = false;
            for (auto& t : tally) {
                if (t.target == tgt) {
                    ++t.count;
                    seen = true;
                    break;
                }
            }
            if (!seen) tally.push_back({tgt, 1});
        }
        pos = j + 1;
    }
    if (sites.empty() || tally.empty()) return 0;
    Tally best = tally[0];
    for (const auto& t : tally) {
        if (t.count > best.count) best = t;
    }
    if (best.count < 2 || best.count > max_out) return 0;

    size_t n = 0;
    uint32_t ack = 1, cb = 1, rec = 1;
    for (const auto& site : sites) {
        if (site.target != best.target) continue;
        if (n >= max_out) break;
        const size_t off = site.off;
        if (off < 24) continue;
        const uint8_t* pre = text + off - 24;
        int32_t fault = 0;
        uint32_t rcx = 0;
        bool req = false;
        if (pre[14] == 0x48 && pre[15] == 0x8D && pre[16] == 0x42 && pre[17] == 0xC9) {
            fault = -7;
        } else if (pre[11] == 0x48 && pre[12] == 0xC7 && pre[13] == 0xC0) {
            std::memcpy(&fault, pre + 14, 4);
        } else if (pre[14] == 0x48 && pre[15] == 0x8D && pre[16] == 0x42 && pre[17] == 0xF5) {
            fault = -11;
            if (pre[11] == 0x8D && pre[12] == 0x4A) {
                rcx = pre[13];
                req = true;
            }
        } else if (pre[14] == 0x49 && pre[15] == 0x8D && pre[16] == 0x41 && pre[17] == 0xF5) {
            fault = -11;
            if (pre[10] == 0x41 && pre[11] == 0x8D && pre[12] == 0x49) {
                rcx = pre[13];
                req = true;
            }
        }
        if (pre[11] == 0x48 && pre[12] == 0xC7 && pre[13] == 0xC0 && pre[14] == 0xF5 && pre[15] == 0xFF &&
            pre[16] == 0xFF && pre[17] == 0xFF && pre[6] == 0xB9) {
            std::memcpy(&rcx, pre + 7, 4);
            req = true;
        }

        profile::Rule r{};
        r.fault = fault;
        r.ret_rva = text_rva + static_cast<uint32_t>(off);
        r.rcx_match = rcx;
        r.rcx_required = req;
        r.ok_rax = 0;
        if (fault == -12) {
            r.service = profile::Service::Timing1;
        } else if (fault == -9) {
            r.service = profile::Service::Notice1;
        } else if (fault == -11 && rcx == 1) {
            r.service = profile::Service::Challenge1;
        } else if (fault == -11 && rcx == 5) {
            r.service = (rec <= 1) ? profile::Service::Records1 : profile::Service::Records2;
            ++rec;
        } else if (fault == -7 || (fault == -3 && cb == 5)) {
            r.service = callback_service(cb);
            ++cb;
            r.ok_rax = 0xD3A84AB4u;
        } else {
            r.service = acknowledge_service(ack);
            ++ack;
        }
        out[n++] = r;
    }
    return n;
}

bool job_is_heartbeat_ptr(uintptr_t job, uint32_t name_off) {
    if (!valid_ptr(job) || name_off == 0) return false;
    char buf[16]{};
    if (mem_read(job + name_off, buf, 10) && std::memcmp(buf, "Heartbeat", 9) == 0 && buf[9] == '\0') return true;
    uint64_t p = 0;
    if (mem_read_u64(job + name_off, p) && valid_ptr(p)) {
        char nb[10]{};
        if (mem_read(static_cast<uintptr_t>(p), nb, sizeof(nb)) && std::memcmp(nb, "Heartbeat", 9) == 0 &&
            nb[9] == 0) {
            return true;
        }
    }
    return false;
}

// Returns 1 on a heartbeat hit and writes the field offset the name was found at.
// Only aligned fields are considered and the inline form must be NUL-terminated,
// otherwise task names such as "HeartbeatHeapLua..." can masquerade as the job
// name and poison every downstream field offset.
int probe_job_heartbeat(uintptr_t job, uint32_t& name_off) {
    uint8_t buf[0x100];
    const size_t got = mem_read_available(job, buf, sizeof(buf));
    if (got < 16) return 0;
    for (size_t off = 8; off + 10 <= got; off += 8) {
        if (std::memcmp(buf + off, "Heartbeat", 9) == 0 && buf[off + 9] == 0) {
            name_off = static_cast<uint32_t>(off);
            return 1;
        }
    }
    for (size_t fo = 8; fo + 8 <= got; fo += 8) {
        uint64_t p = 0;
        std::memcpy(&p, buf + fo, 8);
        if (!valid_ptr(p)) continue;
        char nb[10]{};
        if (mem_read(static_cast<uintptr_t>(p), nb, sizeof(nb)) && std::memcmp(nb, "Heartbeat", 9) == 0 &&
            nb[9] == 0) {
            name_off = static_cast<uint32_t>(fo);
            return 1;
        }
    }
    return 0;
}

bool read_cstr_rva(uint8_t* base, uint32_t rva, char* out, size_t cap) {
    if (!base || !out || cap < 2 || rva == 0) return false;
    const size_t got = mem_read_available(reinterpret_cast<uintptr_t>(base) + rva, out, cap - 1);
    if (got == 0) return false;
    for (size_t i = 0; i < got; ++i) {
        if (out[i] == '\0') return i != 0;
    }
    out[cap - 1] = '\0';
    return false;
}

bool discover_imports(uint8_t* base, Layout& L) {
    if (!base) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    const IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return false;

    std::vector<ImportSite> sites;
    sites.reserve(1024);
    const uintptr_t img = reinterpret_cast<uintptr_t>(base);
    uint32_t last_slot = 0;
    for (size_t di = 0; di < 512; ++di) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        if (!mem_read(img + dir.VirtualAddress + di * sizeof(desc), &desc, sizeof(desc))) break;
        if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0) break;
        if (desc.Name == 0 || desc.FirstThunk == 0) continue;
        char module[64]{};
        if (!read_cstr_rva(base, desc.Name, module, sizeof(module))) continue;
        const uint32_t thunk_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        for (size_t idx = 0; idx < 4096 && sites.size() < MAX_IMPORT_SITES; ++idx) {
            uint64_t val = 0;
            if (!mem_read(img + thunk_rva + idx * 8, &val, sizeof(val))) break;
            if (val == 0) break;
            ImportSite site{};
            std::memcpy(site.module, module, sizeof(site.module) - 1);
            if ((val & IMAGE_ORDINAL_FLAG64) != 0) {
                const uint64_t ord = val & 0xFFFF;
                std::snprintf(site.symbol, sizeof(site.symbol), "#%llu", static_cast<unsigned long long>(ord));
            } else {
                const uint32_t name_rva = static_cast<uint32_t>(val & 0x7FFFFFFFULL);
                if (name_rva == 0 || !read_cstr_rva(base, name_rva + 2, site.symbol, sizeof(site.symbol))) continue;
            }
            site.slot_rva = desc.FirstThunk + static_cast<uint32_t>(idx * 8);
            if (site.slot_rva == last_slot) continue;
            last_slot = site.slot_rva;
            sites.push_back(site);
        }
    }
    // A packed bootstrap import table can contain only a handful of loader
    // entries. Replacing the full client manifest with that shorter table
    // would leave most client IAT slots unwrapped, so require a table with
    // real client scale before publishing it.
    if (sites.size() < 64) return false;
    bool has_device_io = false;
    bool has_get_proc = false;
    for (const auto& s : sites) {
        if (std::strcmp(s.symbol, "DeviceIoControl") == 0) has_device_io = true;
        if (std::strcmp(s.symbol, "GetProcAddress") == 0) has_get_proc = true;
    }
    if (!has_device_io || !has_get_proc) return false;
    AcquireSRWLockExclusive(&g_imports_lock);
    const size_t n = std::min(sites.size(), MAX_IMPORT_SITES);
    for (size_t i = 0; i < n; ++i) g_imports[i] = sites[i];
    g_import_count = n;
    ReleaseSRWLockExclusive(&g_imports_lock);

    L.discovered_mask |= src::IMPORTS;
    for (const auto& s : sites) {
        if (L.device_io_rva != profile::DEVICE_IO_RVA && L.getproc_rva != profile::GETPROC_RVA) break;
        if (std::strcmp(s.symbol, "DeviceIoControl") == 0) L.device_io_rva = s.slot_rva;
        if (std::strcmp(s.symbol, "GetProcAddress") == 0) L.getproc_rva = s.slot_rva;
    }
    return true;
}

uint32_t discover_proxy(const uint8_t* text, size_t len, uint32_t rva0, uint32_t image_size) {
    if (!text || len < sizeof(kProxyPat) || image_size == 0) return 0;
    size_t offs[2]{};
    const size_t found = scan_pattern(text, len, kProxyPat, kProxyMask, sizeof(kProxyPat), offs, 2);
    if (found != 1) return 0;
    int32_t disp = 0;
    std::memcpy(&disp, text + offs[0] + 3, 4);
    const int64_t tgt = static_cast<int64_t>(rva0) + static_cast<int64_t>(offs[0]) + 7 + disp;
    if (tgt < static_cast<int64_t>(rva0 + len) || tgt >= static_cast<int64_t>(image_size)) return 0;
    return static_cast<uint32_t>(tgt);
}

bool discover_challenge(uint8_t* base, const Layout& L, uint32_t& out_rva) {
    if (!base || !L.pe_parsed || L.image_size < 0x1000) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_SECTION_HEADER* sh = IMAGE_FIRST_SECTION(nt);
    uint32_t first = 0;
    size_t matches = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sh) {
        if ((sh->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) continue;
        const size_t len = sh->Misc.VirtualSize;
        if (len < sizeof(profile::CHALLENGE)) continue;
        const uint8_t* p = base + sh->VirtualAddress;
        if (!range_readable(p, len)) continue;
        size_t pos = 0;
        while (pos + sizeof(profile::CHALLENGE) <= len) {
            const uint8_t* h = static_cast<const uint8_t*>(
                std::memchr(p + pos, profile::CHALLENGE[0], len - pos - sizeof(profile::CHALLENGE) + 1));
            if (!h) break;
            const size_t at = static_cast<size_t>(h - p);
            if (std::memcmp(h, profile::CHALLENGE, sizeof(profile::CHALLENGE)) == 0) {
                if (matches == 0) first = sh->VirtualAddress + static_cast<uint32_t>(at);
                if (++matches >= 2) return false;
            }
            pos = at + 1;
        }
    }
    if (matches != 1) return false;
    out_rva = first;
    return true;
}

bool arbiter_chain_matches(uintptr_t arbiter, uint32_t off, uint32_t children_off, uint32_t ctx_off, uintptr_t ctx,
                           bool instance_path) {
    uint64_t native = 0;
    if (!mem_read_u64(arbiter + off, native) || !valid_ptr(native)) return false;
    if (instance_path && native > UINTPTR_MAX - off) return false;
    const uintptr_t base_ptr = static_cast<uintptr_t>(native) + (instance_path ? off : 0);
    uint64_t root = 0;
    if (!mem_read_u64(base_ptr + children_off, root) || !valid_ptr(root)) return false;
    uint64_t first_child = 0;
    if (!mem_read_u64(static_cast<uintptr_t>(root), first_child) || !valid_ptr(first_child)) return false;
    uint64_t found_ctx = 0;
    if (!mem_read_u64(static_cast<uintptr_t>(first_child) + ctx_off, found_ctx)) return false;
    return found_ctx == ctx;
}

bool discover_arbiter(uintptr_t base, uintptr_t arbiter, uintptr_t ctx, Structure& s) {
    if (!valid_ptr(arbiter) || !valid_ptr(ctx)) return false;
    const Layout L = layout_unlocked_copy();
    if (L.pe_parsed && arbiter >= base && arbiter < base + L.image_size) return false;

    if (s.arbiter_to_datamodel != 0 && s.children != 0 && s.script_context_from_child != 0) {
        if (arbiter_chain_matches(arbiter, s.arbiter_to_datamodel, s.children, s.script_context_from_child, ctx, true) ||
            arbiter_chain_matches(arbiter, s.arbiter_to_datamodel, s.children, s.script_context_from_child, ctx,
                                  false)) {
            s.discovered_mask |= src::S_ARBITER;
            return true;
        }
    }

    uint8_t abuf[0x400];
    const size_t agot = mem_read_available(arbiter, abuf, sizeof(abuf));
    if (agot < 16) return false;
    std::vector<uint32_t> offs;
    offs.reserve(32);
    for (size_t off = 8; off + 8 <= agot; off += 8) {
        uint64_t p = 0;
        std::memcpy(&p, abuf + off, 8);
        if (!valid_ptr(p)) continue;
        offs.push_back(static_cast<uint32_t>(off));
    }

    uint8_t cbuf[0x100];
    uint8_t child[0x800];
    for (uint32_t off : offs) {
        uint64_t native = 0;
        std::memcpy(&native, abuf + off, 8);
        if (!valid_ptr(native)) continue;
        for (int path = 0; path < 2; ++path) {
            const uintptr_t bptr = static_cast<uintptr_t>(native) + (path == 0 ? off : 0);
            const size_t cgot = mem_read_available(bptr, cbuf, sizeof(cbuf));
            if (cgot < 16) continue;
            for (size_t co = 8; co + 8 <= cgot; co += 8) {
                uint64_t root = 0;
                std::memcpy(&root, cbuf + co, 8);
                if (!valid_ptr(root)) continue;
                uint64_t first_child = 0;
                if (!mem_read_u64(static_cast<uintptr_t>(root), first_child) || !valid_ptr(first_child)) continue;
                const size_t fgot = mem_read_available(static_cast<uintptr_t>(first_child), child, sizeof(child));
                uint32_t seen_off = 0;
                size_t hits = 0;
                for (size_t fo = 0; fo + 8 <= fgot; fo += 8) {
                    uint64_t v = 0;
                    std::memcpy(&v, child + fo, 8);
                    if (v == ctx) {
                        seen_off = static_cast<uint32_t>(fo);
                        ++hits;
                    }
                }
                if (hits != 1) continue;
                s.arbiter_to_datamodel = off;
                s.children = static_cast<uint32_t>(co);
                s.script_context_from_child = seen_off;
                s.discovered_mask |= src::S_ARBITER;
                return true;
            }
        }
    }
    return false;
}

} // namespace

Layout layout() {
    return layout_unlocked_copy();
}

bool boot(uint8_t* base, const char*& reason) {
    if (!base) {
        reason = "null base";
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        reason = "dos header";
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        reason = "nt signature";
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        reason = "pe32+ magic";
        return false;
    }
    const auto& fh = nt->FileHeader;
    const auto& oh = nt->OptionalHeader;
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) {
        reason = "section count";
        return false;
    }
    if (oh.SizeOfImage < 0x10000 || oh.AddressOfEntryPoint == 0 || oh.AddressOfEntryPoint >= oh.SizeOfImage) {
        reason = "image shape";
        return false;
    }

    const IMAGE_SECTION_HEADER* sh = IMAGE_FIRST_SECTION(nt);
    const IMAGE_SECTION_HEADER* text = nullptr;
    const IMAGE_SECTION_HEADER* pdata = nullptr;
    const IMAGE_SECTION_HEADER* data = nullptr;
    const IMAGE_SECTION_HEADER* unnamed = nullptr;
    for (WORD i = 0; i < fh.NumberOfSections; ++i, ++sh) {
        if (win::section_name_eq(sh, ".text")) {
            text = sh;
        } else if (win::section_name_eq(sh, ".pdata")) {
            pdata = sh;
        } else if (win::section_name_eq(sh, ".data")) {
            data = sh;
        }
        if (sh->Name[0] == 0 && sh->Misc.VirtualSize > 0x10000 && unnamed == nullptr) unnamed = sh;
    }
    if (!text || text->VirtualAddress == 0 || text->Misc.VirtualSize == 0 ||
        static_cast<uint64_t>(text->VirtualAddress) + text->Misc.VirtualSize > oh.SizeOfImage) {
        reason = ".text shape";
        return false;
    }

    return update_layout([&](Layout& L) {
        L.image_size = oh.SizeOfImage;
        L.original_entry = oh.AddressOfEntryPoint;
        L.image_timestamp = fh.TimeDateStamp;
        L.text_rva = text->VirtualAddress;
        L.text_vsize = text->Misc.VirtualSize;
        if (data) {
            L.data_rva = data->VirtualAddress;
            L.data_size = data->Misc.VirtualSize;
        } else {
            L.data_rva = 0;
            L.data_size = 0;
        }
        if (unnamed) {
            const uint32_t pdata_vs = pdata ? pdata->Misc.VirtualSize : 0;
            const uint32_t unnamed_vs = static_cast<uint32_t>(unnamed->Misc.VirtualSize);
            const uint32_t use_vs = pdata_vs ? std::min<uint32_t>(pdata_vs, unnamed_vs) : unnamed_vs;
            L.unwind_rva = unnamed->VirtualAddress;
            L.unwind_count = use_vs / 12;
        } else if (pdata) {
            L.unwind_rva = pdata->VirtualAddress;
            L.unwind_count = pdata->Misc.VirtualSize / 12;
        } else {
            L.unwind_rva = 0;
            L.unwind_count = 0;
        }
        L.pe_parsed = true;
        return true;
    });
}

bool resolve_payload(const uint8_t* payload_data, size_t payload_len) {
    if (!payload_data || payload_len < 0x1000) return false;
    Layout L = layout_unlocked_copy();

    uint32_t text_rva = L.text_rva;
    uint32_t text_vsize = L.text_vsize;
    uint32_t image_size = L.image_size;
    uint32_t unwind_count = 0;
    uint32_t text_map = 0;
    bool ok = false;

    if (L.pe_parsed && L.unwind_count > 0 && L.unwind_count <= 0x100000 && text_vsize > 0) {
        const uint64_t tail = 8ULL + static_cast<uint64_t>(L.unwind_count) * 12ULL;
        if (payload_len > tail) {
            const uint64_t tm = payload_len - tail;
            if (tm >= text_vsize && tm <= image_size && tm < 0xFFFFFFFFULL) {
                uint64_t stored = 0;
                std::memcpy(&stored, payload_data + tm, 8);
                if (stored == L.unwind_count) {
                    text_map = static_cast<uint32_t>(tm);
                    unwind_count = L.unwind_count;
                    ok = true;
                }
            }
        }
    }
    if (!ok) {
        // Profile layout remains the manifest fallback; the stored unwind count
        // and payload length still have to agree with it.
        unwind_count = profile::UNWIND_COUNT;
        text_map = profile::TEXT_MAP;
        if (payload_len == profile::PAYLOAD_SIZE && profile::TEXT_MAP + 8 <= payload_len) {
            uint64_t stored = 0;
            std::memcpy(&stored, payload_data + profile::TEXT_MAP, 8);
            if (stored == unwind_count) {
                ok = true;
                if (!L.pe_parsed) {
                    text_rva = profile::TEXT_RVA;
                    text_vsize = profile::TEXT_VSIZE;
                    image_size = profile::IMAGE_SIZE;
                    L.unwind_rva = profile::UNWIND_RVA;
                }
            }
        }
    }
    if (!ok) return false;
    const uint64_t expected = static_cast<uint64_t>(text_map) + 8ULL + static_cast<uint64_t>(unwind_count) * 12ULL;
    if (expected != payload_len) return false;
    if (text_map < text_vsize) return false;

    L.text_rva = text_rva;
    L.text_vsize = text_vsize;
    L.text_map = text_map;
    L.text_pad = text_map - text_vsize;
    L.unwind_count = unwind_count;
    L.payload_size = static_cast<uint32_t>(payload_len);
    L.image_size = image_size;

    const uint8_t* text = payload_data;
    const size_t scan_len = std::min<size_t>(text_vsize, payload_len);
    const uint32_t rva0 = text_rva;

    auto site = [&](const uint8_t* pat, const uint8_t* mask, size_t plen) -> uint32_t {
        return find_unique_rva(text, scan_len, rva0, pat, mask, plen);
    };

    L.discovered_mask &= ~src::PAYLOAD;
    L.discovered_mask = (L.discovered_mask & ~(src::PNG | src::LUA | src::IDENTITY | src::TLS | src::WATERMARK |
                                               src::MUX | src::RULES)) |
                        (L.pe_parsed ? src::PAYLOAD : 0);

    uint32_t v = site(kPngPat, kPngMask, sizeof(kPngPat));
    L.png_rva = v ? v : profile::PNG_RVA;
    if (v) L.discovered_mask |= src::PNG;

    v = site(kLuaPat, kLuaMask, sizeof(kLuaPat));
    L.lua_rva = v ? v : profile::LUA_RVA;
    if (v) L.discovered_mask |= src::LUA;

    v = site(kIdPat, kIdMask, sizeof(kIdPat));
    L.identity_rva = v ? v : profile::IDENTITY_RVA;
    if (v) L.discovered_mask |= src::IDENTITY;

    {
        const uint32_t hit0 = site(kTls0Pat, kTls0Mask, sizeof(kTls0Pat));
        const uint32_t hit1 = site(kTls1Pat, kTls1Mask, sizeof(kTls1Pat));
        const uint32_t hit2 = site(kTls2Pat, kTls2Mask, sizeof(kTls2Pat));
        const uint32_t hit3 = site(kTls3Pat, kTls3Mask, sizeof(kTls3Pat));
        L.tls_rvas[0] = hit0 ? hit0 : profile::TLS_RVAS[0];
        L.tls_rvas[1] = hit1 ? hit1 : profile::TLS_RVAS[1];
        L.tls_rvas[2] = hit2 ? hit2 : profile::TLS_RVAS[2];
        L.tls_rvas[3] = hit3 ? hit3 : profile::TLS_RVAS[3];
        if (hit0 && hit1 && hit2 && hit3) L.discovered_mask |= src::TLS;
    }

    {
        const uint32_t wm = site(kWatermarkPat, kWatermarkMask, sizeof(kWatermarkPat));
        uint32_t restored = 0;
        if (wm != 0) {
            const size_t off = static_cast<size_t>(wm - rva0);
            if (off + sizeof(kWatermarkPat) <= scan_len) {
                int32_t disp = 0;
                std::memcpy(&disp, text + off + 15, 4);
                const int64_t tgt = static_cast<int64_t>(wm) + 19 + disp;
                if (tgt >= static_cast<int64_t>(text_rva) && tgt < static_cast<int64_t>(image_size)) {
                    restored = static_cast<uint32_t>(tgt);
                }
            }
        }
        if (wm != 0 && restored != 0) {
            L.watermark_entry = wm;
            L.restored_entry = restored;
            L.discovered_mask |= src::WATERMARK;
        } else {
            L.watermark_entry = profile::WATERMARK_ENTRY;
            L.restored_entry = profile::RESTORED_ENTRY;
        }
    }

    {
        const uint32_t mux_site = site(kMuxPat, kMuxMask, sizeof(kMuxPat));
        uint32_t mux_target = 0;
        if (mux_site != 0) {
            const size_t off = static_cast<size_t>(mux_site - rva0);
            if (off + sizeof(kMuxPat) <= scan_len) {
                int32_t disp = 0;
                std::memcpy(&disp, text + off + 8, 4);
                const int64_t tgt = static_cast<int64_t>(mux_site) + 12 + disp;
                if (tgt > 0 && tgt < static_cast<int64_t>(image_size)) mux_target = static_cast<uint32_t>(tgt);
            }
        }
        L.mux_rva = mux_target ? mux_target : profile::MUX_RVA;
        if (mux_target) L.discovered_mask |= src::MUX;
    }

    {
        const size_t rc = discover_rules(text, scan_len, rva0, L.rules, MAX_RULES);
        if (rc >= 2 && rc <= MAX_RULES) {
            L.rule_count = rc;
            L.discovered_mask |= src::RULES;
        } else {
            const size_t fallback = std::min(profile::RULE_COUNT, MAX_RULES);
            for (size_t i = 0; i < fallback; ++i) L.rules[i] = profile::RULES[i];
            L.rule_count = fallback;
        }
    }

    L.sites_discovered = true;
    L.payload_resolved = true;
    publish_layout(L);
    if (detlog::enabled() || detlog::active()) {
        detlog::trace_fmt("resolver: payload src png=%d lua=%d id=%d tls=%d wm=%d mux=%d rules=%d",
                          !!(L.discovered_mask & src::PNG), !!(L.discovered_mask & src::LUA),
                          !!(L.discovered_mask & src::IDENTITY), !!(L.discovered_mask & src::TLS),
                          !!(L.discovered_mask & src::WATERMARK), !!(L.discovered_mask & src::MUX),
                          !!(L.discovered_mask & src::RULES));
    }
    return true;
}

bool resolve_runtime(uint8_t* base) {
    if (!base) return false;
    Layout L = layout_unlocked_copy();
    L.discovered_mask &= ~(src::HEARTBEAT_NAME | src::RAW_TS | src::IMPORTS | src::PROXY | src::CHALLENGE);

    uint32_t hb = 0;
    if (find_unique_in_sections(base, kHeartbeatNeedle, sizeof(kHeartbeatNeedle), hb, true)) {
        L.heartbeat_name = hb;
        L.discovered_mask |= src::HEARTBEAT_NAME;
    }

    uint32_t raw_ts = 0;
    uint8_t* text = base + L.text_rva;
    const size_t tlen = L.text_vsize;
    if (L.heartbeat_name != 0 && range_readable(text, tlen)) {
        static constexpr uint8_t kPat[] = {0x48, 0x8D, 0x15, 0, 0, 0, 0, 0x48, 0x8B, 0x0D, 0, 0, 0, 0, 0xE8};
        static constexpr uint8_t kMask[] = {1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1};
        constexpr size_t kPlen = sizeof(kPat);
        size_t j = 0;
        while (j + kPlen <= tlen && raw_ts == 0) {
            const uint8_t* h = static_cast<const uint8_t*>(std::memchr(text + j, 0x48, tlen - j - (kPlen - 1)));
            if (!h) break;
            const size_t pos = static_cast<size_t>(h - text);
            bool match = true;
            for (size_t i = 0; i < kPlen; ++i) {
                if (kMask[i] != 0 && text[pos + i] != kPat[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                int32_t d1 = 0;
                std::memcpy(&d1, text + pos + 3, 4);
                const uint64_t str = static_cast<uint64_t>(L.text_rva) + pos + 7 + d1;
                if (str == L.heartbeat_name) {
                    int32_t d2 = 0;
                    std::memcpy(&d2, text + pos + 10, 4);
                    const int64_t tgt = static_cast<int64_t>(L.text_rva) + static_cast<int64_t>(pos) + 14 + d2;
                    if (tgt > 0 && tgt < static_cast<int64_t>(L.image_size)) raw_ts = static_cast<uint32_t>(tgt);
                }
            }
            j = pos + 1;
        }
    }

    if (raw_ts == 0) {
        uint32_t ts_job_rva = 0;
        if (find_unique_in_sections(base, kTaskJobNeedle, sizeof(kTaskJobNeedle), ts_job_rva, true) &&
            range_readable(text, tlen)) {
            const uint8_t* t = text;
            size_t j = 0;
            while (j + 7 <= tlen && raw_ts == 0) {
                const uint8_t* h = static_cast<const uint8_t*>(std::memchr(t + j, 0x48, tlen - j - 6));
                if (!h) break;
                const size_t pos = static_cast<size_t>(h - t);
                if (pos + 7 <= tlen && t[pos + 1] == 0x8D && t[pos + 2] == 0x15) {
                    int32_t d = 0;
                    std::memcpy(&d, t + pos + 3, 4);
                    const uint64_t str = static_cast<uint64_t>(L.text_rva) + pos + 7 + d;
                    if (str == ts_job_rva) {
                        size_t mark = SIZE_MAX;
                        for (size_t k = pos; k >= 2; --k) {
                            if (t[k - 2] == 0xCC && t[k - 1] == 0xCC) {
                                mark = k;
                                break;
                            }
                        }
                        if (mark != SIZE_MAX) {
                            size_t fs = mark;
                            while (fs < pos && t[fs] == 0xCC) ++fs;
                            const uint64_t fn_rva = static_cast<uint64_t>(L.text_rva) + fs;
                            size_t cj = 0;
                            while (cj + 5 <= tlen && raw_ts == 0) {
                                const uint8_t* eh =
                                    static_cast<const uint8_t*>(std::memchr(t + cj, 0xE8, tlen - cj - 4));
                                if (!eh) break;
                                const size_t e = static_cast<size_t>(eh - t);
                                if (e >= 7) {
                                    int32_t rel = 0;
                                    std::memcpy(&rel, t + e + 1, 4);
                                    const int64_t target = static_cast<int64_t>(L.text_rva) + static_cast<int64_t>(e) + 5 + rel;
                                    if (target == static_cast<int64_t>(fn_rva) && t[e - 7] == 0x48 && t[e - 6] == 0x8B &&
                                        t[e - 5] == 0x0D) {
                                        int32_t disp = 0;
                                        std::memcpy(&disp, t + e - 4, 4);
                                        const int64_t cand = static_cast<int64_t>(L.text_rva) + static_cast<int64_t>(e) + disp;
                                        if (cand > 0 && cand < static_cast<int64_t>(L.image_size)) {
                                            raw_ts = static_cast<uint32_t>(cand);
                                        }
                                    }
                                }
                                cj = e + 1;
                            }
                        }
                    }
                }
                j = pos + 1;
            }
        }
    }

    if (raw_ts != 0) {
        L.raw_taskscheduler = raw_ts;
        L.discovered_mask |= src::RAW_TS;
    }

    if (range_readable(text, tlen)) {
        const uint32_t proxy = discover_proxy(text, tlen, L.text_rva, L.image_size);
        if (proxy != 0) {
            L.proxy_rva = proxy;
            L.discovered_mask |= src::PROXY;
        }
    }

    if (discover_imports(base, L)) {
        detlog::trace("resolver: imports discovered");
    }

    uint32_t challenge_rva = 0;
    if (discover_challenge(base, L, challenge_rva)) {
        L.challenge_rva = challenge_rva;
        L.discovered_mask |= src::CHALLENGE;
    } else {
        L.challenge_rva = 0;
    }

    L.runtime_resolved = true;
    publish_layout(L);
    if (detlog::enabled() || detlog::active()) {
        detlog::trace_fmt("resolver: runtime src hb_name=%d raw_ts=%d imports=%d proxy=%d challenge=%d",
                          !!(L.discovered_mask & src::HEARTBEAT_NAME), !!(L.discovered_mask & src::RAW_TS),
                          !!(L.discovered_mask & src::IMPORTS), !!(L.discovered_mask & src::PROXY),
                          !!(L.discovered_mask & src::CHALLENGE));
    }
    return true;
}

bool discover_structure(uintptr_t base) {
    if (base == 0) return false;
    const Layout L = layout_unlocked_copy();
    if (L.raw_taskscheduler == 0) return false;
    uint64_t ts = 0;
    if (!mem_read_u64(base + L.raw_taskscheduler, ts) || !valid_ptr(ts)) return false;

    uint8_t sched[0x400];
    const size_t sgot = mem_read_available(static_cast<uintptr_t>(ts), sched, sizeof(sched));
    if (sgot < 16) return false;

    uint32_t best_off = 0, best_name = 0;
    int best_hits = 0;
    std::vector<uint64_t> best_jobs;
    for (size_t off = 0; off + 16 <= sgot; off += 8) {
        uint64_t begin = 0, end = 0;
        std::memcpy(&begin, sched + off, 8);
        std::memcpy(&end, sched + off + 8, 8);
        if (!valid_ptr(begin) || !valid_ptr(end) || end <= begin || ((end - begin) % 8) != 0) continue;
        const uint64_t count = (end - begin) / 8;
        if (count == 0 || count > 4096) continue;
        std::vector<uint64_t> entries(static_cast<size_t>(count));
        if (!mem_read(static_cast<uintptr_t>(begin), entries.data(), entries.size() * 8)) continue;

        std::vector<std::pair<uint32_t, int>> counts;
        for (uint64_t job : entries) {
            if (!valid_ptr(job)) continue;
            uint32_t found_off = 0;
            if (!probe_job_heartbeat(static_cast<uintptr_t>(job), found_off)) continue;
            auto it = std::find_if(counts.begin(), counts.end(),
                                   [&](const auto& c) { return c.first == found_off; });
            if (it == counts.end()) {
                counts.emplace_back(found_off, 1);
            } else {
                ++it->second;
            }
        }
        for (const auto& c : counts) {
            if (c.second <= best_hits) continue;
            best_hits = c.second;
            best_off = static_cast<uint32_t>(off);
            best_name = c.first;
            best_jobs = entries;
        }
    }
    if (best_off == 0) return false;

    Structure s = structure();
    s.job_start = best_off;
    s.job_name = best_name;
    s.discovered_mask |= src::S_JOB;
    const uint32_t lua_global = s.lua_global;
    const uint32_t det_flags = s.global_det_flags;

    uint64_t hb_job = 0;
    for (uint64_t job : best_jobs) {
        if (valid_ptr(job) && job_is_heartbeat_ptr(static_cast<uintptr_t>(job), best_name)) {
            hb_job = job;
            break;
        }
    }
    if (hb_job == 0) return false;

    struct CtxHit {
        uint32_t field_off = 0;
        uint32_t slot_a = 0;
        uint32_t slot_b = 0;
        uint64_t ctx = 0;
    } hit;

    std::vector<uint8_t> jobbuf(0x800);
    std::vector<uint8_t> ctxbuf(0x2000);
    auto probe_ctx_slots = [&](uint64_t cand, uint32_t& a, uint32_t& b) -> bool {
        if (!valid_ptr(cand)) return false;
        if (L.pe_parsed && cand >= base && cand < base + L.image_size) return false;
        const size_t cgot = mem_read_available(static_cast<uintptr_t>(cand), ctxbuf.data(), ctxbuf.size());
        if (cgot < 0x100) return false;
        a = 0;
        b = 0;
        struct SlotCand {
            uint32_t off;
            uint32_t flags;
        };
        std::vector<SlotCand> cands;
        cands.reserve(16);
        constexpr size_t kSlotScan = 0x2000;
        const size_t slot_end = std::min<size_t>(cgot, kSlotScan);
        for (size_t off = 0; off + 8 <= slot_end; off += 8) {
            uint32_t lo = 0, hi = 0;
            std::memcpy(&lo, ctxbuf.data() + off, 4);
            std::memcpy(&hi, ctxbuf.data() + off + 4, 4);
            if (lo == 0 && hi == 0) continue;
            const uintptr_t slot_addr = static_cast<uintptr_t>(cand) + off;
            const uint32_t key = static_cast<uint32_t>(slot_addr);
            const uint64_t st = (static_cast<uint64_t>(hi ^ key) << 32) | static_cast<uint32_t>(lo ^ key);
            if (!valid_ptr(st)) continue;
            uint64_t g = 0;
            if (!mem_read_u64(static_cast<uintptr_t>(st + lua_global), g) || !valid_ptr(g)) continue;
            uint32_t flags = 0;
            if (!mem_read_u32(static_cast<uintptr_t>(g + det_flags), flags)) continue;
            cands.push_back({static_cast<uint32_t>(off), flags});
            if (cands.size() >= 16) break;
        }
        if (cands.size() < 2) return false;
        // Guard bits live in the top nibble of the global flag word; prefer
        // slots that carry them so a random decrypt-chain collision cannot
        // outrank a live state slot.
        auto score = [](uint32_t flags) -> int {
            if (((flags >> 28) & 0x7u) != 0) return 2;
            return flags != 0 ? 1 : 0;
        };
        std::stable_sort(cands.begin(), cands.end(), [&](const SlotCand& x, const SlotCand& y) {
            return score(x.flags) > score(y.flags);
        });
        a = cands[0].off;
        b = cands[1].off;
        return true;
    };
    auto hb_field_is_pointer = [&](uint32_t field_off) -> bool {
        uint64_t p = 0;
        return field_off != 0 && mem_read_u64(static_cast<uintptr_t>(hb_job) + field_off, p) && valid_ptr(p);
    };

    // Prefer the verified field hint: many job classes carry a ScriptContext
    // pointer at different offsets, so a blind first match is ambiguous.
    if (s.job_script_context != 0 && hb_field_is_pointer(s.job_script_context)) {
        for (uint64_t job : best_jobs) {
            if (!valid_ptr(job)) continue;
            if (job_is_heartbeat_ptr(static_cast<uintptr_t>(job), best_name)) continue;
            uint64_t cand = 0;
            if (!mem_read_u64(static_cast<uintptr_t>(job) + s.job_script_context, cand)) continue;
            uint32_t a = 0, b = 0;
            if (probe_ctx_slots(cand, a, b)) {
                hit.field_off = s.job_script_context;
                hit.slot_a = a;
                hit.slot_b = b;
                hit.ctx = cand;
                break;
            }
        }
    }

    if (hit.field_off == 0) {
        std::vector<uint64_t> tested;
        for (uint64_t job : best_jobs) {
            if (hit.field_off != 0) break;
            if (!valid_ptr(job)) continue;
            // The heartbeat job stores its own timer object at the same field
            // offset as a real job's ScriptContext; it is never a ScriptContext.
            if (job_is_heartbeat_ptr(static_cast<uintptr_t>(job), best_name)) continue;
            const size_t jgot = mem_read_available(static_cast<uintptr_t>(job), jobbuf.data(), jobbuf.size());
            if (jgot < 16) continue;
            const size_t scan_end = std::min<size_t>(jgot, 0x400);
            for (size_t fo = 8; fo + 8 <= scan_end; fo += 8) {
                uint64_t cand = 0;
                std::memcpy(&cand, jobbuf.data() + fo, 8);
                if (!valid_ptr(cand)) continue;
                if (std::find(tested.begin(), tested.end(), cand) != tested.end()) continue;
                tested.push_back(cand);
                uint32_t a = 0, b = 0;
                if (!probe_ctx_slots(cand, a, b)) continue;
                if (!hb_field_is_pointer(static_cast<uint32_t>(fo))) continue;
                hit.field_off = static_cast<uint32_t>(fo);
                hit.slot_a = a;
                hit.slot_b = b;
                hit.ctx = cand;
                break;
            }
        }
    }
    if (hit.field_off == 0) return false;

    s.job_script_context = hit.field_off;
    s.lua_slots[0] = hit.slot_a;
    s.lua_slots[1] = hit.slot_b;
    s.discovered_mask |= src::S_JOB_SC | src::S_LUA_SLOTS;

    {
        const size_t cgot = mem_read_available(static_cast<uintptr_t>(hit.ctx), ctxbuf.data(), ctxbuf.size());
        uint32_t mode_off = s.state_mode;
        bool mode_ok = false;
        if (mode_off != 0 && static_cast<size_t>(mode_off) + 4 <= cgot) {
            uint32_t val = 0;
            std::memcpy(&val, ctxbuf.data() + mode_off, 4);
            if (val >= 1 && val <= 16) mode_ok = true;
        }
        if (!mode_ok && mode_off != 0 && cgot > 0x400) {
            const size_t hint = mode_off;
            auto unique_small = [&](size_t lo, size_t hi, uint32_t& out_off) -> bool {
                lo = std::max<size_t>(lo, 0x400);
                hi = std::min<size_t>(hi, cgot);
                if (lo >= hi) return false;
                uint32_t only = 0;
                int count = 0;
                for (size_t off = lo; off + 4 <= hi; off += 8) {
                    uint32_t val = 0;
                    std::memcpy(&val, ctxbuf.data() + off, 4);
                    if (val >= 1 && val <= 16) {
                        only = static_cast<uint32_t>(off);
                        if (++count > 1) return false;
                    }
                }
                if (count == 1) {
                    out_off = only;
                    return true;
                }
                return false;
            };
            uint32_t cand = 0;
            if (unique_small(hint > 0x100 ? hint - 0x100 : 0, hint + 0x100, cand) ||
                unique_small(hint > 0x400 ? hint - 0x400 : 0, hint + 0x400, cand) ||
                unique_small(0x400, cgot, cand)) {
                mode_off = cand;
                mode_ok = true;
            }
        }
        // Keep the verified hint when no localized replacement is found; a
        // transiently zero counter must not disable the repair path.
        s.state_mode = mode_ok ? mode_off : s.state_mode;
        if (mode_ok) s.discovered_mask |= src::S_STATE_MODE;
    }

    if (hb_job != 0) {
        const size_t hgot =
            mem_read_available(static_cast<uintptr_t>(hb_job), jobbuf.data(), jobbuf.size());
        // Sample the job twice. Heartbeat.interval is constant and
        // Heartbeat.last advances; requiring both observations filters out
        // unrelated doubles that merely share the value range.
        std::vector<uint8_t> jobbuf2(jobbuf.size(), 0);
        Sleep(60);
        const size_t hgot2 =
            mem_read_available(static_cast<uintptr_t>(hb_job), jobbuf2.data(), jobbuf2.size());
        auto read_d = [](const std::vector<uint8_t>& b, size_t got, size_t off, double& out) -> bool {
            if (off + 8 > got) return false;
            std::memcpy(&out, b.data() + off, 8);
            return std::isfinite(out);
        };
        auto valid_last = [](double v) { return std::isfinite(v) && v > 0.0 && v < 1e9; };
        auto valid_interval = [](double v) { return std::isfinite(v) && v > 0.001 && v < 1.0; };
        auto plausible_last = valid_last;
        auto plausible_interval = valid_interval;
        auto find_double = [&](uint32_t hint_off, bool want_last, uint32_t& out_off) -> bool {
            if (hint_off == 0 || hgot < 8) return false;
            uint32_t best_off = 0;
            uint64_t best_dist = UINT64_MAX;
            for (size_t off = 0; off + 8 <= hgot; off += 8) {
                double a = 0.0;
                if (!read_d(jobbuf, hgot, off, a)) continue;
                if (!(want_last ? valid_last(a) : valid_interval(a))) continue;
                double b = 0.0;
                const bool have_b = read_d(jobbuf2, hgot2, off, b);
                if (want_last) {
                    if (!have_b || !valid_last(b) || b < a) continue;
                } else if (have_b && (!valid_interval(b) || std::fabs(b - a) > 0.001)) {
                    continue;
                }
                const uint64_t dist = static_cast<uint64_t>(off > hint_off ? off - hint_off : hint_off - off);
                if (dist < best_dist) {
                    best_dist = dist;
                    best_off = static_cast<uint32_t>(off);
                }
            }
            if (best_off == 0) return false;
            out_off = best_off;
            return true;
        };

        double v = 0.0;
        const bool last_valid = s.hb_last != 0 && s.hb_last + 8 <= hgot &&
                                read_d(jobbuf, hgot, s.hb_last, v) && plausible_last(v);
        if (!last_valid) {
            uint32_t found_off = 0;
            if (find_double(s.hb_last, true, found_off)) {
                s.hb_last = found_off;
                s.discovered_mask |= src::S_HB_LAST;
            }
        } else {
            // A validated hint is never displaced by a nearby double that
            // merely happens to grow (frame-delta fields advance too). Use the
            // second sample only to confirm heartbeat accumulation.
            double v2 = 0.0;
            if (read_d(jobbuf2, hgot2, s.hb_last, v2) && valid_last(v2)) {
                if (v2 > v) s.discovered_mask |= src::S_HB_LAST;
            } else {
                s.discovered_mask |= src::S_HB_LAST;
            }
        }
        double iv = 0.0;
        const bool interval_valid = s.hb_interval != 0 && s.hb_interval + 8 <= hgot &&
                                    read_d(jobbuf, hgot, s.hb_interval, iv) && plausible_interval(iv);
        if (!interval_valid) {
            uint32_t found_off = 0;
            if (find_double(s.hb_interval, false, found_off)) {
                s.hb_interval = found_off;
                s.discovered_mask |= src::S_HB_INTERVAL;
            }
        } else {
            double iv2 = 0.0;
            if (read_d(jobbuf2, hgot2, s.hb_interval, iv2) && std::fabs(iv2 - iv) <= 0.001) {
                s.discovered_mask |= src::S_HB_INTERVAL;
            } else {
                uint32_t found_off = 0;
                if (find_double(s.hb_interval, false, found_off)) s.hb_interval = found_off;
            }
        }

        uint64_t seq_ctx = 0, seq = 0;
        bool seq_ok = false;
        if (s.job_script_context != 0 &&
            mem_read_u64(static_cast<uintptr_t>(hb_job) + s.job_script_context, seq_ctx) && valid_ptr(seq_ctx)) {
            uint8_t ctx_bytes[0x400];
            const size_t got =
                mem_read_available(static_cast<uintptr_t>(seq_ctx), ctx_bytes, sizeof(ctx_bytes));
            const bool hint_readable =
                s.hb_ctx_seq != 0 && static_cast<size_t>(s.hb_ctx_seq) + 8 <= got &&
                (std::memcpy(&seq, ctx_bytes + s.hb_ctx_seq, 8), true);
            // A small counter (including a not-yet-incremented zero at startup)
            // confirms the hint. Only a clearly non-counter value triggers a
            // localized search for a replacement.
            if (hint_readable && seq <= 0xFFFFFFFFULL) {
                seq_ok = true;
            } else if (s.hb_ctx_seq != 0 && got > 0) {
                const size_t hint = s.hb_ctx_seq;
                auto find_seq = [&](size_t lo, size_t hi, uint32_t& out_off) -> bool {
                    lo = std::max<size_t>(lo, 8);
                    hi = std::min<size_t>(hi, got);
                    uint32_t best = 0;
                    uint64_t best_dist = UINT64_MAX;
                    for (size_t off = lo; off + 8 <= hi; off += 8) {
                        uint64_t q = 0;
                        std::memcpy(&q, ctx_bytes + off, 8);
                        if (q == 0 || q > 0xFFFFFFFFULL) continue;
                        const uint64_t dist = static_cast<uint64_t>(off > hint ? off - hint : hint - off);
                        if (dist < best_dist) {
                            best_dist = dist;
                            best = static_cast<uint32_t>(off);
                        }
                    }
                    if (best != 0) {
                        out_off = best;
                        return true;
                    }
                    return false;
                };
                uint32_t seq_off = 0;
                const size_t lo = hint > 0x40 ? hint - 0x40 : 0;
                const size_t hi = hint + 0x48;
                if (find_seq(lo, hi, seq_off) || (!hint_readable && find_seq(8, got, seq_off))) {
                    s.hb_ctx_seq = seq_off;
                    seq_ok = true;
                }
            }
        }
        if (!seq_ok) {
            detlog::trace_fmt("resolver: heartbeat sequence unverified, keeping hint 0x%X", s.hb_ctx_seq);
        } else {
            s.discovered_mask |= src::S_HB_CTX_SEQ;
        }
    }

    s.discovered = true;
    set_structure(s);
    detlog::trace_fmt("resolver: struct job_start=0x%X job_name=0x%X job_sc=0x%X slots=0x%X/0x%X mode=0x%X",
                      s.job_start, s.job_name, s.job_script_context, s.lua_slots[0], s.lua_slots[1], s.state_mode);
    detlog::trace_fmt("resolver: struct hb last=0x%X interval=0x%X seq=0x%X", s.hb_last, s.hb_interval, s.hb_ctx_seq);
    detlog::trace_fmt("resolver: struct src job=%d job_sc=%d slots=%d mode=%d hb_last=%d hb_iv=%d hb_seq=%d",
                      !!(s.discovered_mask & src::S_JOB), !!(s.discovered_mask & src::S_JOB_SC),
                      !!(s.discovered_mask & src::S_LUA_SLOTS), !!(s.discovered_mask & src::S_STATE_MODE),
                      !!(s.discovered_mask & src::S_HB_LAST), !!(s.discovered_mask & src::S_HB_INTERVAL),
                      !!(s.discovered_mask & src::S_HB_CTX_SEQ));
    return true;
}

namespace {

bool guid_std_string_at(uintptr_t addr, char (&out)[37]) {
    uint64_t buf = 0, len = 0;
    if (!mem_read_u64(addr, buf) || !valid_ptr(buf)) return false;
    if (!mem_read_u64(addr + 0x10, len) || len != 36) return false;
    char text[36]{};
    if (!mem_read(static_cast<uintptr_t>(buf), text, sizeof(text)) || !guid_valid(text)) return false;
    std::memcpy(out, text, 36);
    out[36] = '\0';
    return true;
}

} // namespace

bool discover_ssid(uintptr_t base) {
    if (base == 0) return false;
    const Layout L = layout_unlocked_copy();
    if (!L.pe_parsed || L.data_rva == 0 || L.data_size < 0x100) return false;
    Structure s = structure();
    const uint32_t hint0 = s.ssid_string;
    const uint32_t hint1 = s.ssid_string_alt;
    uint32_t found[2]{0, 0};
    int count = 0;
    char guid[37]{};
    if (hint0 != 0 && guid_std_string_at(base + hint0, guid)) found[count++] = hint0;
    if (count == 1 && hint1 != 0 && guid_std_string_at(base + hint1, guid)) found[count++] = hint1;

    if (count < 2) {
        std::vector<uint32_t> hits;
        hits.reserve(16);
        constexpr size_t CHUNK = 0x100000;
        size_t pos = 0;
        std::vector<uint8_t> buf;
        while (pos < L.data_size && hits.size() < 32) {
            size_t want = std::min<size_t>(CHUNK, L.data_size - pos);
            if (want < L.data_size - pos) want = std::min<size_t>(want + 0x20, L.data_size - pos);
            buf.resize(want);
            const size_t got = mem_read_available(base + L.data_rva + pos, buf.data(), want);
            if (got >= 0x18) {
                for (size_t off = 0; off + 0x18 <= got; off += 8) {
                    uint64_t ptr = 0, len = 0;
                    std::memcpy(&ptr, buf.data() + off, 8);
                    std::memcpy(&len, buf.data() + off + 0x10, 8);
                    if (len != 36 || !valid_ptr(ptr)) continue;
                    char text[36]{};
                    if (!mem_read(static_cast<uintptr_t>(ptr), text, sizeof(text)) || !guid_valid(text)) continue;
                    const uint32_t rva = L.data_rva + static_cast<uint32_t>(pos + off);
                    if (std::find(hits.begin(), hits.end(), rva) == hits.end()) hits.push_back(rva);
                    if (hits.size() >= 32) break;
                }
            }
            if (want >= L.data_size - pos) break;
            pos += CHUNK;
        }
        auto pick_nearest = [&](uint32_t target) -> uint32_t {
            uint32_t best = 0;
            uint64_t best_dist = UINT64_MAX;
            for (uint32_t rva : hits) {
                if (rva == found[0]) continue;
                const uint64_t dist = rva > target ? static_cast<uint64_t>(rva - target)
                                                   : static_cast<uint64_t>(target - rva);
                if (dist < best_dist) {
                    best_dist = dist;
                    best = rva;
                }
            }
            return best;
        };
        while (count < 2) {
            const uint32_t target = count == 0 ? hint0 : (hint1 != 0 ? hint1 : hint0);
            const uint32_t pick = pick_nearest(target);
            if (pick == 0) break;
            found[count++] = pick;
        }
    }
    if (count == 0) return false;
    s.ssid_string = found[0];
    s.ssid_string_alt = count > 1 ? found[1] : 0;
    s.discovered_mask |= src::S_SSID;
    set_structure(s);
    detlog::trace_fmt("resolver: ssid offsets 0x%X 0x%X", s.ssid_string, s.ssid_string_alt);
    return true;
}

bool resolve_arbiter(uintptr_t base, uintptr_t ctx) {
    if (base == 0 || !valid_ptr(ctx)) return false;
    const Layout L = layout_unlocked_copy();
    if (L.raw_taskscheduler == 0) return false;
    uint64_t arbiter = 0;
    if (!mem_read_u64(base + L.raw_taskscheduler, arbiter) || !valid_ptr(arbiter)) return false;
    Structure s = structure();
    if (!discover_arbiter(base, arbiter, ctx, s)) return false;
    set_structure(s);
    detlog::trace_fmt("resolver: arbiter chain to_dm=0x%X children=0x%X ctx_from_child=0x%X",
                      s.arbiter_to_datamodel, s.children, s.script_context_from_child);
    return true;
}

size_t import_sites(ImportSite* out, size_t cap) {
    if (!out || cap == 0) return 0;
    AcquireSRWLockShared(&g_imports_lock);
    const size_t n = std::min(g_import_count, cap);
    for (size_t i = 0; i < n; ++i) out[i] = g_imports[i];
    ReleaseSRWLockShared(&g_imports_lock);
    return n;
}

Structure structure() {
    AcquireSRWLockShared(&g_structure_lock);
    Structure s = g_structure;
    ReleaseSRWLockShared(&g_structure_lock);
    return s;
}

void set_structure(const Structure& s) {
    AcquireSRWLockExclusive(&g_structure_lock);
    g_structure = s;
    ReleaseSRWLockExclusive(&g_structure_lock);
}

void reset_structure() {
    const Structure fresh;
    AcquireSRWLockExclusive(&g_structure_lock);
    g_structure = fresh;
    ReleaseSRWLockExclusive(&g_structure_lock);
}

void reset_all() {
    publish_layout(make_defaults());
    reset_structure();
    AcquireSRWLockExclusive(&g_imports_lock);
    g_import_count = 0;
    ReleaseSRWLockExclusive(&g_imports_lock);
}

} // namespace resolver
