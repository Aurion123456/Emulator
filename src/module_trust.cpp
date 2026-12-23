#include "module_trust.hpp"

#include "config.hpp"
#include "crypto.hpp"
#include "detlog.hpp"
#include "probes.hpp"
#include "state.hpp"
#include "win.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <vector>

namespace module_trust {

namespace {

constexpr size_t MAX_PATH_LEN = 512;
constexpr uint32_t WATCH_INTERVAL_MS = 5000;

std::atomic<uint32_t> g_claimed{0};
std::atomic<HANDLE> g_stop{nullptr};

struct CodeSpan {
    uintptr_t base = 0;
    size_t size = 0;
    uint8_t digest[32]{};
};

struct WatchContext {
    HMODULE module = nullptr;
    wchar_t path[MAX_PATH_LEN]{};
    uint8_t digest[32]{};
    size_t mem_size = 0;
    bool mem_baseline = false;
    std::vector<CodeSpan> code_spans;
    bool reported_mem = false;
    bool reported_perm = false;
};

bool readable_protect(DWORD protect) {
    const DWORD base = protect & 0xFFu;
    return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool writable_executable(DWORD protect) {
    if ((protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD base = protect & 0xFFu;
    return base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

HANDLE stop_event() {
    HANDLE existing = g_stop.load(std::memory_order_acquire);
    if (existing) return existing;
    HANDLE created = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!created) return nullptr;
    HANDLE expected = nullptr;
    if (g_stop.compare_exchange_strong(expected, created, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return created;
    }
    CloseHandle(created);
    return g_stop.load(std::memory_order_acquire);
}

int hex_value(wchar_t c) {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int>(c - L'A' + 10);
    return -1;
}

bool is_separator(wchar_t c) {
    return c == L',' || c == L';' || c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
}

DWORD WINAPI watcher(LPVOID param) {
    state::add_hidden_tid(GetCurrentThreadId());
    std::unique_ptr<WatchContext> ctx(static_cast<WatchContext*>(param));
    HANDLE stop = stop_event();
    for (;;) {
        if (stop && WaitForSingleObject(stop, WATCH_INTERVAL_MS) == WAIT_OBJECT_0) break;
        if (!stop) Sleep(WATCH_INTERVAL_MS);
        // The module is unlinked from the PEB and its header wiped after load,
        // so a loader lookup would fail on the very first tick. Ask the kernel
        // directly through the original NtQueryVirtualMemory trampoline;
        // VirtualQuery would be masked as MEM_FREE for our own hidden module.
        if (!ctx->module || !probes::query_committed_raw(ctx->module)) {
            break;
        }

        uint8_t now[32]{};
        if (!crypto::sha256_file(ctx->path, now, nullptr)) continue;
        if (std::memcmp(now, ctx->digest, 32) != 0) {
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Suspicious,
                        reinterpret_cast<uintptr_t>(ctx->module), 0, 0, 0, 0);
            detlog::fatal("module pin changed on disk");
            break;
        }

        if (ctx->mem_baseline && !ctx->reported_mem) {
            for (const auto& span : ctx->code_spans) {
                uint8_t mem_now[32]{};
                if (hash_module_memory(span.base, span.size, mem_now) &&
                    std::memcmp(mem_now, span.digest, 32) != 0) {
                    ctx->reported_mem = true;
                    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen,
                                detlog::DetVerdict::Suspicious, span.base, span.size, 0, 0, 0);
                    detlog::fatal("module executable memory hash changed");
                    break;
                }
            }
        }

        if (ctx->mem_size != 0 && !module_permissions_clean(reinterpret_cast<uintptr_t>(ctx->module), ctx->mem_size) &&
            !ctx->reported_perm) {
            ctx->reported_perm = true;
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Suspicious,
                        reinterpret_cast<uintptr_t>(ctx->module), 0, 0, 0, 0);
            detlog::fatal("module memory has writable-executable pages");
        }
    }
    return 0;
}

} // namespace

bool hash_module_memory(uintptr_t base, size_t size, uint8_t out[32]) {
    if (base == 0 || size == 0 || !out || size > (1ull << 30)) return false;
    if (base > UINTPTR_MAX - size) return false;
    const uintptr_t end = base + size;
    std::vector<uint8_t> bytes;
    bytes.reserve(size);
    uintptr_t cur = base;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t re = rb + mbi.RegionSize;
        if (re <= cur) return false;
        const uintptr_t next = re < end ? re : end;
        const size_t take = static_cast<size_t>(next - cur);
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 &&
            readable_protect(mbi.Protect)) {
            const size_t old = bytes.size();
            bytes.resize(old + take);
            std::memcpy(bytes.data() + old, reinterpret_cast<const void*>(cur), take);
        }
        cur = next;
    }
    if (bytes.empty()) return false;
    return crypto::sha256(bytes.data(), bytes.size(), out);
}

bool module_permissions_clean(uintptr_t base, size_t size) {
    if (base == 0 || size == 0 || base > UINTPTR_MAX - size) return false;
    const uintptr_t end = base + size;
    uintptr_t cur = base;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (mbi.RegionSize == 0) return false;
        const uintptr_t re = rb + mbi.RegionSize;
        if (re <= cur) return false;
        if (mbi.State == MEM_COMMIT && writable_executable(mbi.Protect)) return false;
        cur = re < end ? re : end;
    }
    return true;
}

bool parse_pins(const wchar_t* text, size_t len, uint8_t (*out)[32], size_t cap, size_t& count) {
    count = 0;
    if (!text) return true;
    size_t pos = 0;
    while (pos < len) {
        while (pos < len && is_separator(text[pos])) ++pos;
        if (pos >= len) break;
        size_t begin = pos;
        while (pos < len && !is_separator(text[pos])) ++pos;
        size_t token_len = pos - begin;
        if (token_len != 64 || count >= cap) return false;
        uint8_t digest[32]{};
        for (size_t i = 0; i < 32; ++i) {
            int hi = hex_value(text[begin + i * 2]);
            int lo = hex_value(text[begin + i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            digest[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        std::memcpy(out[count++], digest, 32);
    }
    return true;
}

bool try_claim(uint32_t count) {
    if (count == 0) return true;
    for (;;) {
        uint32_t cur = g_claimed.load(std::memory_order_acquire);
        if (cur > MAX_SLOTS || count > MAX_SLOTS - cur) return false;
        if (g_claimed.compare_exchange_weak(cur, cur + count, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
            return true;
        }
    }
}

uint32_t claimed() {
    return g_claimed.load(std::memory_order_acquire);
}

void reset() {
    g_claimed.store(0, std::memory_order_release);
    HANDLE stop = stop_event();
    if (stop) ResetEvent(stop);
}

bool allowed(const wchar_t* path) {
    if (!path) return false;
    const wchar_t* text = config::module_pins();
    size_t len = text ? wcslen(text) : 0;
    if (len == 0) {
        detlog::trace("module unpinned: load allowed");
        return true;
    }

    uint8_t pins[MAX_SLOTS][32]{};
    size_t count = 0;
    if (!parse_pins(text, len, pins, MAX_SLOTS, count) || count == 0) {
        detlog::fatal("module pin list invalid");
        return false;
    }

    uint8_t digest[32]{};
    uint64_t size = 0;
    if (!crypto::sha256_file(path, digest, &size) || size == 0) {
        detlog::fatal("module pin hash failed");
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (std::memcmp(digest, pins[i], 32) == 0) {
            detlog::trace("module pin matched");
            return true;
        }
    }
    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0, size, 0, 0);
    detlog::fatal("module pin mismatch");
    return false;
}

void watch(void* module, const wchar_t* path) {
    HMODULE mod = static_cast<HMODULE>(module);
    if (!mod || !path) return;

    auto* ctx = new WatchContext();
    ctx->module = mod;
    size_t n = wcslen(path);
    if (n >= MAX_PATH_LEN) n = MAX_PATH_LEN - 1;
    std::memcpy(ctx->path, path, n * sizeof(wchar_t));
    ctx->path[n] = L'\0';

    if (!crypto::sha256_file(ctx->path, ctx->digest, nullptr)) {
        detlog::fatal("module watcher initial hash failed");
        delete ctx;
        return;
    }
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(mod);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<uintptr_t>(mod) +
                                                                       dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage > 0x1000) {
                ctx->mem_size = nt->OptionalHeader.SizeOfImage;
                const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                    if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
                    size_t span = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
                    if (span == 0 || sec->VirtualAddress >= ctx->mem_size) continue;
                    if (span > ctx->mem_size - sec->VirtualAddress) span = ctx->mem_size - sec->VirtualAddress;
                    CodeSpan cs{};
                    cs.base = reinterpret_cast<uintptr_t>(mod) + sec->VirtualAddress;
                    cs.size = span;
                    if (hash_module_memory(cs.base, cs.size, cs.digest)) ctx->code_spans.push_back(cs);
                }
                ctx->mem_baseline = !ctx->code_spans.empty();
            }
        }
    }

    DWORD tid = 0;
    HANDLE thread = CreateThread(nullptr, 0, watcher, ctx, 0, &tid);
    if (!thread) {
        detlog::fatal("module watcher thread failed");
        delete ctx;
        return;
    }
    state::add_hidden_tid(tid);
    CloseHandle(thread);
}

void stop() {
    HANDLE stop = stop_event();
    if (stop) SetEvent(stop);
}

} // namespace module_trust
