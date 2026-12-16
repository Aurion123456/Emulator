// tools/rblx_dumper/offset_dumper.cpp
// Update-proof C++20 offset, RTTI vtable, and anchor dumper for decrypted RobloxPlayerBeta.exe.

#define NOMINMAX
#include <windows.h>
#include <capstone/capstone.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct PeSectionInfo {
    std::string name;
    std::uint32_t va = 0;
    std::uint32_t vsz = 0;
    std::uint32_t ra = 0;
    std::uint32_t rsz = 0;
};

struct CapstoneApi {
    HMODULE mod = nullptr;
    cs_err(CAPSTONE_API* open)(cs_arch, cs_mode, csh*) = nullptr;
    cs_err(CAPSTONE_API* close)(csh*) = nullptr;
    cs_err(CAPSTONE_API* option)(csh, cs_opt_type, size_t) = nullptr;
    size_t(CAPSTONE_API* disasm)(csh, const uint8_t*, size_t, uint64_t, size_t, cs_insn**) = nullptr;
    void(CAPSTONE_API* free)(cs_insn*, size_t) = nullptr;

    bool load() {
        mod = LoadLibraryA("capstone.dll");
        if (!mod) return false;
        open = reinterpret_cast<decltype(open)>(GetProcAddress(mod, "cs_open"));
        close = reinterpret_cast<decltype(close)>(GetProcAddress(mod, "cs_close"));
        option = reinterpret_cast<decltype(option)>(GetProcAddress(mod, "cs_option"));
        disasm = reinterpret_cast<decltype(disasm)>(GetProcAddress(mod, "cs_disasm"));
        free = reinterpret_cast<decltype(free)>(GetProcAddress(mod, "cs_free"));
        return open && close && option && disasm && free;
    }

    ~CapstoneApi() {
        if (mod) FreeLibrary(mod);
    }
};

struct RttiVtable {
    std::string demangled;
    std::uint32_t vtable_rva = 0;
    std::uint32_t col_rva = 0;
};

struct AnchorMatch {
    std::string name;
    std::uint32_t str_rva = 0;
    std::uint32_t xref_rva = 0;
    std::uint32_t func_rva = 0;
    std::vector<std::uint32_t> data_ptrs;
    std::vector<std::uint32_t> field_disps;
};

struct FFlagEntry {
    std::string name;
    std::uint32_t value_rva = 0;
};

bool is_valid_fflag_name(const char* s, std::size_t len) {
    if (len < 3 || len > 128) return false;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return false;
    for (std::size_t i = 1; i < len; ++i) {
        const char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return true;
}

std::vector<FFlagEntry> discover_fflags(const std::vector<std::uint8_t>& data,
                                        std::uint64_t img_base,
                                        const PeSectionInfo& rdata,
                                        const PeSectionInfo& data_sec) {
    std::map<std::string, std::uint32_t> found;
    const std::uint32_t r_start = rdata.va;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata.va + rdata.vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t d_start = data_sec.va;
    const std::uint32_t d_end = std::min<std::uint32_t>(data_sec.va + data_sec.vsz, static_cast<std::uint32_t>(data.size()));

    for (std::uint32_t pos = d_start + 8; pos + 16 <= d_end; pos += 8) {
        std::uint64_t ptr = 0, len = 0;
        std::memcpy(&ptr, data.data() + pos, 8);
        std::memcpy(&len, data.data() + pos + 8, 8);
        if (len < 3 || len > 128) continue;
        if (ptr < img_base + r_start || ptr >= img_base + r_end) continue;
        const std::uint32_t str_rva = static_cast<std::uint32_t>(ptr - img_base);
        if (str_rva + len + 1 > r_end) continue;
        const char* s = reinterpret_cast<const char*>(data.data() + str_rva);
        if (s[len] != '\0') continue;
        if (!is_valid_fflag_name(s, static_cast<std::size_t>(len))) continue;
        found.try_emplace(std::string(s, static_cast<std::size_t>(len)), pos - 8);
    }

    std::vector<FFlagEntry> out;
    out.reserve(found.size());
    for (auto& [nm, rva] : found) {
        out.push_back({nm, rva});
    }
    return out;
}

std::string demangle_msvc_rtti(const std::string& raw) {
    // raw is inside ".?AV<name>@@" -> e.g. "DataModel@RBX"
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= raw.size()) {
        std::size_t at = raw.find('@', start);
        if (at == std::string::npos) {
            if (start < raw.size()) parts.push_back(raw.substr(start));
            break;
        }
        if (at > start) parts.push_back(raw.substr(start, at - start));
        start = at + 1;
    }
    if (parts.empty()) return raw;
    std::reverse(parts.begin(), parts.end());
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out += "::";
        out += parts[i];
    }
    return out;
}

std::string sanitize_ident(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out;
}

bool parse_pe64(const std::vector<std::uint8_t>& data,
                std::uint64_t& img_base,
                std::uint32_t& ep,
                std::vector<PeSectionInfo>& secs,
                std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY>& funcs) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > data.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    img_base = nt->OptionalHeader.ImageBase;
    ep = nt->OptionalHeader.AddressOfEntryPoint;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    secs.clear();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char nm[9]{};
        std::memcpy(nm, sec[i].Name, 8);
        secs.push_back({nm, sec[i].VirtualAddress, sec[i].Misc.VirtualSize, sec[i].PointerToRawData, sec[i].SizeOfRawData});
    }

    funcs.clear();
    const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress != 0 && exc.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const std::uint32_t cnt = exc.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        for (std::uint32_t i = 0; i < cnt; ++i) {
            const std::size_t off = exc.VirtualAddress + i * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            if (off + sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) > data.size()) break;
            IMAGE_RUNTIME_FUNCTION_ENTRY rf{};
            std::memcpy(&rf, data.data() + off, sizeof(rf));
            funcs.push_back(rf);
        }
        std::sort(funcs.begin(), funcs.end(), [](const auto& a, const auto& b) {
            return a.BeginAddress < b.BeginAddress;
        });
    }
    return true;
}

std::uint32_t find_enclosing_func(const std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY>& funcs, std::uint32_t rva) {
    if (funcs.empty()) return 0;
    auto it = std::upper_bound(funcs.begin(), funcs.end(), rva, [](std::uint32_t v, const auto& rf) {
        return v < rf.BeginAddress;
    });
    if (it == funcs.begin()) return 0;
    --it;
    if (rva >= it->BeginAddress && rva < it->EndAddress) return it->BeginAddress;
    return 0;
}

std::vector<RttiVtable> discover_rtti_vtables(const std::vector<std::uint8_t>& data,
                                              std::uint64_t img_base,
                                              const PeSectionInfo& rdata,
                                              const PeSectionInfo& data_sec) {
    // Map TypeDescriptor RVA -> demangled name
    std::unordered_map<std::uint32_t, std::string> td_names;
    const std::uint32_t d_end = std::min<std::uint32_t>(data_sec.va + data_sec.vsz, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t pos = data_sec.va + 16; pos + 8 < d_end; ++pos) {
        if (data[pos] == '.' && data[pos + 1] == '?' && data[pos + 2] == 'A' &&
            (data[pos + 3] == 'V' || data[pos + 3] == 'U')) {
            const std::uint32_t td_rva = pos - 16;
            std::size_t len = 0;
            while (pos + 4 + len < d_end && len < 200) {
                if (data[pos + 4 + len] == '@' && pos + 5 + len < d_end && data[pos + 5 + len] == '@') {
                    break;
                }
                ++len;
            }
            if (len > 0 && len < 200) {
                std::string raw(reinterpret_cast<const char*>(data.data() + pos + 4), len);
                td_names.emplace(td_rva, demangle_msvc_rtti(raw));
            }
        }
    }

    // Scan .rdata for COLs (signature == 1, offset-based x64 RTTICompleteObjectLocator)
    // struct RTTICompleteObjectLocator { DWORD signature; DWORD offset; DWORD cdOffset; DWORD pTypeDescriptor; DWORD pClassDescriptor; DWORD pSelf; };
    std::unordered_map<std::uint64_t, std::pair<std::uint32_t, std::string>> col_va_to_name;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata.va + rdata.vsz, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t rva = rdata.va; rva + 24 <= r_end; rva += 4) {
        std::uint32_t sig = 0, td_rva = 0, p_self = 0;
        std::memcpy(&sig, data.data() + rva, 4);
        if (sig != 1) continue;
        std::memcpy(&td_rva, data.data() + rva + 12, 4);
        std::memcpy(&p_self, data.data() + rva + 20, 4);
        if (p_self != rva) continue;
        auto it = td_names.find(td_rva);
        if (it != td_names.end()) {
            col_va_to_name.emplace(img_base + rva, std::make_pair(rva, it->second));
        }
    }

    // Scan .rdata for vtable[-1] == col_va
    std::vector<RttiVtable> out;
    for (std::uint32_t rva = rdata.va; rva + 16 <= r_end; rva += 8) {
        std::uint64_t ptr = 0;
        std::memcpy(&ptr, data.data() + rva, 8);
        auto it = col_va_to_name.find(ptr);
        if (it != col_va_to_name.end()) {
            out.push_back({it->second.second, rva + 8, it->second.first});
        }
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path in_path = (argc > 1) ? fs::path(argv[1]) : fs::path("dump_out/RobloxPlayerBeta.exe.decrypted.exe");
    const fs::path out_dir = in_path.parent_path();
    const fs::path hpp_path = out_dir / "offsets.hpp";
    const fs::path json_path = out_dir / "offsets.json";

    CapstoneApi cs;
    if (!cs.load()) {
        std::cerr << "[!] Failed to load capstone.dll\n";
        return 1;
    }

    std::ifstream ifs(in_path, std::ios::binary);
    if (!ifs) {
        std::cerr << "[!] Failed to open: " << in_path.string() << "\n";
        return 1;
    }
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    std::uint64_t img_base = 0;
    std::uint32_t ep = 0;
    std::vector<PeSectionInfo> secs;
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> funcs;
    if (!parse_pe64(data, img_base, ep, secs, funcs)) {
        std::cerr << "[!] Invalid PE64\n";
        return 1;
    }

    const PeSectionInfo* text_sec = nullptr;
    const PeSectionInfo* rdata_sec = nullptr;
    const PeSectionInfo* data_sec = nullptr;
    for (const auto& s : secs) {
        if (s.name == ".text") text_sec = &s;
        else if (s.name == ".rdata") rdata_sec = &s;
        else if (s.name == ".data") data_sec = &s;
    }
    if (!text_sec || !rdata_sec || !data_sec) {
        std::cerr << "[!] Missing required PE sections (.text/.rdata/.data)\n";
        return 1;
    }

    std::cout << "[*] Loaded " << in_path.filename().string()
              << " | ImageBase=0x" << std::hex << img_base
              << " | EP=0x" << ep
              << " | .pdata=" << std::dec << funcs.size() << " funcs\n";

    // 1. Discover RTTI VTables & FFlags
    auto vtables = discover_rtti_vtables(data, img_base, *rdata_sec, *data_sec);
    std::cout << "[+] Discovered " << vtables.size() << " MSVC RTTI VTables.\n";
    auto fflags = discover_fflags(data, img_base, *rdata_sec, *data_sec);
    std::cout << "[+] Discovered " << fflags.size() << " FFlags.\n";

    // 2. Find exact anchor strings in .rdata
    const std::vector<std::string> anchor_names = {
        "VisualEngine", "RenderJob", "TaskScheduler", "DataModel", "Workspace",
        "LocalPlayer", "WalkSpeed", "JumpPower", "MaxHealth", "Health",
        "CFrame", "Primitive", "ScriptContext", "PlaceId", "GameId",
        "DisplayName", "CurrentCamera", "Team", "UserId", "RenderView",
        "ClassName", "Parent", "Name", "GraphicsMode", "VideoMemory"
    };

    std::unordered_map<std::uint32_t, std::string> target_str_rvas;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata_sec->va + rdata_sec->vsz, static_cast<std::uint32_t>(data.size()));
    for (const auto& s : anchor_names) {
        const std::size_t slen = s.size() + 1;
        for (std::uint32_t pos = rdata_sec->va; pos + slen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, s.c_str(), slen) == 0 &&
                (pos == rdata_sec->va || data[pos - 1] == 0)) {
                target_str_rvas.emplace(pos, s);
            }
        }
    }

    // 3. Scan .text for RIP-relative LEA/MOV pointing to target_str_rvas
    csh handle = 0;
    if (cs.open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        std::cerr << "[!] cs_open failed\n";
        return 1;
    }
    cs.option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    std::map<std::string, std::vector<AnchorMatch>> anchor_results;
    const std::uint32_t t_end = std::min<std::uint32_t>(text_sec->va + text_sec->vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t d_start = data_sec->va;
    const std::uint32_t d_end = data_sec->va + data_sec->vsz;

    for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
        // Fast filter: REX.W/REX.WR + LEA (8D) + ModRM rip-relative (mod==00, rm==101 -> (b & 0xC7) == 0x05)
        if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
            std::int32_t disp = 0;
            std::memcpy(&disp, data.data() + pos + 3, 4);
            const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
            if (tgt >= rdata_sec->va && tgt < r_end) {
                auto it = target_str_rvas.find(static_cast<std::uint32_t>(tgt));
                if (it != target_str_rvas.end()) {
                    auto& vec = anchor_results[it->second];
                    if (vec.size() >= 8) continue;

                    AnchorMatch am;
                    am.name = it->second;
                    am.str_rva = it->first;
                    am.xref_rva = pos;
                    am.func_rva = find_enclosing_func(funcs, pos);

                    // Disassemble window around xref to extract .data globals & struct field offsets
                    const std::uint32_t win_start = (pos > text_sec->va + 0x40) ? (pos - 0x40) : text_sec->va;
                    const std::uint32_t win_end = std::min<std::uint32_t>(pos + 0x80, t_end);
                    cs_insn* insns = nullptr;
                    const size_t cnt = cs.disasm(handle, data.data() + win_start, win_end - win_start, win_start, 0, &insns);
                    if (cnt > 0 && insns) {
                        for (size_t i = 0; i < cnt; ++i) {
                            const cs_insn& ins = insns[i];
                            if (!ins.detail) continue;
                            for (std::uint8_t op_i = 0; op_i < ins.detail->x86.op_count; ++op_i) {
                                const auto& op = ins.detail->x86.operands[op_i];
                                if (op.type == X86_OP_MEM) {
                                    if (op.mem.base == X86_REG_RIP) {
                                        const std::int64_t m_tgt = static_cast<std::int64_t>(ins.address) + ins.size + op.mem.disp;
                                        if (m_tgt >= d_start && m_tgt < d_end) {
                                            am.data_ptrs.push_back(static_cast<std::uint32_t>(m_tgt));
                                        }
                                    } else if (op.mem.base != X86_REG_RSP && op.mem.base != X86_REG_RBP &&
                                               op.mem.disp >= 0x10 && op.mem.disp <= 0x1000) {
                                        am.field_disps.push_back(static_cast<std::uint32_t>(op.mem.disp));
                                    }
                                }
                            }
                        }
                        cs.free(insns, cnt);
                    }
                    vec.push_back(std::move(am));
                }
            }
        }
    }
    cs.close(&handle);

    // Select key RBX VTables for offsets.hpp
    const std::vector<std::string> key_classes = {
        "RBX::DataModel", "RBX::Workspace", "RBX::Instance", "RBX::PVInstance",
        "RBX::Players", "RBX::Player", "RBX::Humanoid", "RBX::PartInstance",
        "RBX::Camera", "RBX::ScriptContext", "RBX::TaskScheduler",
        "RBX::Graphics::VisualEngine", "RBX::Lighting", "RBX::ReplicatedStorage",
        "RBX::RunService", "RBX::UserInputService", "RBX::GuiObject", "RBX::Mouse"
    };
    std::map<std::string, std::uint32_t> key_vtables;
    for (const auto& vt : vtables) {
        for (const auto& kc : key_classes) {
            if (vt.demangled == kc && !key_vtables.count(kc)) {
                key_vtables[kc] = vt.vtable_rva;
            }
        }
    }

    // Write offsets.hpp
    {
        std::ofstream hpp(hpp_path);
        hpp << "#pragma once\n#include <cstdint>\n\n";
        hpp << "// Auto-generated by offset_dumper.exe from " << in_path.filename().string() << "\n\n";
        hpp << "namespace Offsets {\n";
        hpp << "    constexpr std::uint64_t ImageBase = 0x" << std::hex << img_base << ";\n";
        hpp << "    constexpr std::uint32_t EntryPoint = 0x" << ep << ";\n\n";

        hpp << "    namespace VTables {\n";
        for (const auto& [cls, rva] : key_vtables) {
            hpp << "        constexpr std::uint32_t " << sanitize_ident(cls) << " = 0x" << rva << ";\n";
        }
        hpp << "    } // namespace VTables\n\n";

        hpp << "    namespace Anchors {\n";
        for (const auto& [name, matches] : anchor_results) {
            if (matches.empty()) continue;
            const auto& m = matches[0];
            hpp << "        // String \"" << name << "\" @ 0x" << m.str_rva
                << " (" << std::dec << matches.size() << " xrefs)\n";
            hpp << "        constexpr std::uint32_t " << name << "_Func = 0x" << std::hex
                << (m.func_rva ? m.func_rva : m.xref_rva) << ";\n";
            if (!m.data_ptrs.empty()) {
                hpp << "        constexpr std::uint32_t " << name << "_DataPtr = 0x" << m.data_ptrs[0] << ";\n";
            }
            if (!m.field_disps.empty()) {
                hpp << "        constexpr std::uint32_t " << name << "_FieldCand = 0x" << m.field_disps[0] << ";\n";
            }
        }
        hpp << "    } // namespace Anchors\n";
        hpp << "} // namespace Offsets\n";
    }

    // Write offsets.json (includes all key VTables + all anchor xrefs/data_ptrs/field_disps)
    {
        std::ofstream js(json_path);
        js << "{\n";
        js << "  \"image_base\": \"0x" << std::hex << img_base << "\",\n";
        js << "  \"entry_point\": \"0x" << ep << "\",\n";
        js << "  \"total_rtti_vtables\": " << std::dec << vtables.size() << ",\n";
        js << "  \"vtables\": {\n";
        std::size_t vi = 0;
        for (const auto& [cls, rva] : key_vtables) {
            js << "    \"" << cls << "\": \"0x" << std::hex << rva << "\""
               << (++vi < key_vtables.size() ? "," : "") << "\n";
        }
        js << "  },\n  \"anchors\": {\n";
        std::size_t ai = 0;
        for (const auto& [name, matches] : anchor_results) {
            js << "    \"" << name << "\": [\n";
            for (std::size_t mi = 0; mi < matches.size(); ++mi) {
                const auto& m = matches[mi];
                js << "      {\"str_rva\": \"0x" << std::hex << m.str_rva
                   << "\", \"xref_rva\": \"0x" << m.xref_rva
                   << "\", \"func_rva\": \"0x" << m.func_rva << "\", \"data_ptrs\": [";
                for (std::size_t di = 0; di < m.data_ptrs.size(); ++di) {
                    js << "\"0x" << m.data_ptrs[di] << "\"" << (di + 1 < m.data_ptrs.size() ? ", " : "");
                }
                js << "], \"field_disps\": [";
                for (std::size_t fi = 0; fi < m.field_disps.size(); ++fi) {
                    js << "\"0x" << m.field_disps[fi] << "\"" << (fi + 1 < m.field_disps.size() ? ", " : "");
                }
                js << "]}" << (mi + 1 < matches.size() ? "," : "") << "\n";
            }
            js << "    ]" << (++ai < anchor_results.size() ? "," : "") << "\n";
        }
        js << "  }\n}\n";
    }

    std::cout << "[+] Key RBX VTables matched: " << std::dec << key_vtables.size() << "\n";
    std::cout << "[+] String anchors with .text xrefs: " << anchor_results.size() << "\n";

    // Write fflags.hpp
    {
        const fs::path fflags_path = out_dir / "fflags.hpp";
        std::ofstream ffs(fflags_path);
        ffs << "#pragma once\n#include <cstdint>\n\n";
        ffs << "// Auto-generated by offset_dumper.exe (" << fflags.size() << " FFlags)\n\n";
        ffs << "namespace Offsets {\n    namespace FFlags {\n";
        for (const auto& ff : fflags) {
            ffs << "        inline constexpr std::uint32_t " << sanitize_ident(ff.name)
                << " = 0x" << std::hex << ff.value_rva << ";\n";
        }
        ffs << "    } // namespace FFlags\n} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << fflags_path.string() << " (" << std::dec << fflags.size() << " FFlags)\n";
    }

    // Write all RBX:: VTables to vtables.hpp
    {
        const fs::path vt_path = out_dir / "vtables.hpp";
        std::map<std::string, std::uint32_t> rbx_vts;
        for (const auto& vt : vtables) {
            if (vt.demangled.rfind("RBX::", 0) == 0) {
                rbx_vts.try_emplace(vt.demangled, vt.vtable_rva);
            }
        }
        std::ofstream vfs(vt_path);
        vfs << "#pragma once\n#include <cstdint>\n\n";
        vfs << "// Auto-generated by offset_dumper.exe (" << rbx_vts.size() << " RBX:: VTables)\n\n";
        vfs << "namespace Offsets {\n    namespace AllRbxVTables {\n";
        for (const auto& [cls, rva] : rbx_vts) {
            vfs << "        inline constexpr std::uint32_t " << sanitize_ident(cls)
                << " = 0x" << std::hex << rva << ";\n";
        }
        vfs << "    } // namespace AllRbxVTables\n} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << vt_path.string() << " (" << std::dec << rbx_vts.size() << " RBX VTables)\n";
    }

    std::cout << "[+] Wrote: " << hpp_path.string() << "\n";
    std::cout << "[+] Wrote: " << json_path.string() << "\n";
    return 0;
}
