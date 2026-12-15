#include "iat_rebuilder.h"

#include <Psapi.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <unordered_map>
#include <unordered_set>

namespace xenu {
namespace {

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

struct ExportSymbol {
    std::string dll_name;
    std::uint16_t ordinal = 0;
    std::string name;
};

struct LoadedModuleInfo {
    std::uintptr_t base = 0;
    std::uint32_t size = 0;
    std::string dll_name;       // basename, e.g. "KERNEL32.dll"
    std::string dll_lower;
    std::filesystem::path full_path;
    std::unordered_set<std::string> export_names;
    std::unordered_set<std::uint16_t> export_ordinals;
    // Maps export name -> (target_dll_lower, target_sym_lower) for forwarded exports.
    std::unordered_map<std::string, std::pair<std::string, std::string>> forwarders;
    // Reverse map: (target_dll_lower + "!" + target_sym_lower) -> export name on this DLL.
    std::unordered_map<std::string, std::string> reverse_forwarders;
};

// Parses the export directory of a loaded DLL from disk (or remote memory fallback)
// and registers every non-forwarded export VA in `addr_map`.
void index_module_exports(LoadedModuleInfo& mod,
                          std::unordered_map<std::uint64_t, std::vector<ExportSymbol>>& addr_map) {
    std::vector<std::uint8_t> raw;
    if (!read_file_bytes(mod.full_path, &raw)) return;
    PeInfo pe{};
    if (!parse_pe_headers(raw.data(), raw.size(), &pe)) return;

    const auto& exp_dd = pe.directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd.VirtualAddress == 0 || exp_dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return;

    std::uint64_t exp_off = 0;
    if (!rva_to_file_offset(pe, exp_dd.VirtualAddress, &exp_off) ||
        exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) > raw.size()) {
        return;
    }
    IMAGE_EXPORT_DIRECTORY exp{};
    std::memcpy(&exp, raw.data() + exp_off, sizeof(exp));

    std::uint64_t funcs_off = 0, names_off = 0, ords_off = 0;
    if (!rva_to_file_offset(pe, exp.AddressOfFunctions, &funcs_off) ||
        funcs_off + static_cast<std::uint64_t>(exp.NumberOfFunctions) * 4u > raw.size()) {
        return;
    }
    const bool has_names =
        exp.NumberOfNames > 0 &&
        rva_to_file_offset(pe, exp.AddressOfNames, &names_off) &&
        rva_to_file_offset(pe, exp.AddressOfNameOrdinals, &ords_off) &&
        names_off + static_cast<std::uint64_t>(exp.NumberOfNames) * 4u <= raw.size() &&
        ords_off + static_cast<std::uint64_t>(exp.NumberOfNames) * 2u <= raw.size();

    // Map function index -> name (if named).
    std::unordered_map<std::uint32_t, std::string> idx_to_name;
    if (has_names) {
        for (std::uint32_t i = 0; i < exp.NumberOfNames; ++i) {
            std::uint32_t name_rva = 0;
            std::uint16_t ord_idx = 0;
            std::memcpy(&name_rva, raw.data() + names_off + i * 4u, 4);
            std::memcpy(&ord_idx, raw.data() + ords_off + i * 2u, 2);
            std::uint64_t noff = 0;
            if (rva_to_file_offset(pe, name_rva, &noff) && noff < raw.size()) {
                const char* s = reinterpret_cast<const char*>(raw.data() + noff);
                std::size_t max_len = std::min<std::size_t>(256u, raw.size() - static_cast<std::size_t>(noff));
                std::size_t slen = ::strnlen(s, max_len);
                std::string nm(s, slen);
                if (!nm.empty() && idx_to_name.find(ord_idx) == idx_to_name.end()) {
                    idx_to_name.emplace(ord_idx, std::move(nm));
                }
            }
        }
    }

    const std::uint32_t exp_lo = exp_dd.VirtualAddress;
    const std::uint32_t exp_hi = exp_lo + exp_dd.Size;

    for (std::uint32_t i = 0; i < exp.NumberOfFunctions; ++i) {
        std::uint32_t fn_rva = 0;
        std::memcpy(&fn_rva, raw.data() + funcs_off + i * 4u, 4);
        if (fn_rva == 0) continue;

        const std::uint16_t ordinal = static_cast<std::uint16_t>(exp.Base + i);
        mod.export_ordinals.insert(ordinal);

        std::string name;
        if (auto it = idx_to_name.find(i); it != idx_to_name.end()) {
            name = it->second;
            mod.export_names.insert(name);
        }

        if (fn_rva >= exp_lo && fn_rva < exp_hi) {
            // Forwarder string inside export section (e.g. "NTDLL.RtlEnterCriticalSection").
            std::uint64_t foff = 0;
            if (!name.empty() && rva_to_file_offset(pe, fn_rva, &foff) && foff < raw.size()) {
                const char* fs = reinterpret_cast<const char*>(raw.data() + foff);
                std::size_t max_len = std::min<std::size_t>(256u, raw.size() - static_cast<std::size_t>(foff));
                std::string fwd(fs, ::strnlen(fs, max_len));
                const auto dot = fwd.find('.');
                if (dot != std::string::npos) {
                    std::string tdll = to_lower(fwd.substr(0, dot));
                    if (tdll.size() < 4 || tdll.substr(tdll.size() - 4) != ".dll") {
                        tdll += ".dll";
                    }
                    std::string tsym = to_lower(fwd.substr(dot + 1));
                    mod.forwarders[name] = {tdll, tsym};
                    mod.reverse_forwarders.emplace(tdll + "!" + tsym, name);
                }
            }
        } else {
            ExportSymbol sym{};
            sym.dll_name = mod.dll_name;
            sym.ordinal = ordinal;
            sym.name = name;
            addr_map[mod.base + fn_rva].push_back(std::move(sym));
        }
    }
}

bool match_k32_wrapper(std::uint64_t ptr, std::uintptr_t child_base,
                       const WrapperMap& w, std::string* out_name) {
    if (ptr < child_base) return false;
    const std::uint64_t rva = ptr - child_base;
    if (w.init_cs_rva && rva == w.init_cs_rva) {
        *out_name = "InitializeCriticalSection";
        return true;
    }
    if (w.init_cs_spin_rva && rva == w.init_cs_spin_rva) {
        *out_name = "InitializeCriticalSectionAndSpinCount";
        return true;
    }
    if (w.init_cs_ex_rva && rva == w.init_cs_ex_rva) {
        *out_name = "InitializeCriticalSectionEx";
        return true;
    }
    if (w.sleep_rva && rva == w.sleep_rva) {
        *out_name = "Sleep";
        return true;
    }
    if (w.get_proc_address_rva && rva == w.get_proc_address_rva) {
        *out_name = "GetProcAddress";
        return true;
    }
    return false;
}

}  // namespace

bool resolve_live_iat(HANDLE hChild, std::uintptr_t child_base,
                      const std::uint8_t* stock_rdata, std::size_t stock_rdata_len,
                      const std::uint8_t* live_rdata, std::size_t live_rdata_len,
                      std::uint32_t rdata_rva,
                      const WrapperMap& k32_wrappers,
                      IatResolveResult* out) {
    if (!hChild || !stock_rdata || !live_rdata || !out) return false;
    *out = IatResolveResult{};

    // 1. Dynamically detect the IAT region at the head of `.rdata`:
    //    On disk, Xenuine zeroes the entire IAT table; the first non-zero qword in
    //    stock `.rdata` marks the exact end of the IAT region.
    const std::size_t common_len = std::min(stock_rdata_len, live_rdata_len);
    std::size_t iat_end_off = 0;
    for (std::size_t off = 0; off + 8u <= common_len; off += 8u) {
        std::uint64_t stock_q = 0;
        std::memcpy(&stock_q, stock_rdata + off, 8);
        if (stock_q != 0) {
            iat_end_off = off;
            break;
        }
    }
    if (iat_end_off < 16u) {
        std::fprintf(stderr, "[iat] Could not locate zeroed IAT region at start of .rdata\n");
        return false;
    }
    out->iat_start_rva = rdata_rva;
    out->iat_size = static_cast<std::uint32_t>(iat_end_off);

    // 2. Enumerate every module loaded in the live child process and index all exports.
    std::vector<HMODULE> hmods(512);
    DWORD needed = 0;
    if (!::EnumProcessModulesEx(hChild, hmods.data(),
                                static_cast<DWORD>(hmods.size() * sizeof(HMODULE)),
                                &needed, LIST_MODULES_64BIT)) {
        std::fprintf(stderr, "[iat] EnumProcessModulesEx failed err=%lu\n",
                     static_cast<unsigned long>(::GetLastError()));
        return false;
    }
    hmods.resize(needed / sizeof(HMODULE));

    std::vector<LoadedModuleInfo> modules;
    std::unordered_map<std::string, std::size_t> mod_by_lower;
    std::unordered_map<std::uint64_t, std::vector<ExportSymbol>> addr_map;

    for (HMODULE hm : hmods) {
        const auto base = reinterpret_cast<std::uintptr_t>(hm);
        if (base == child_base) continue;

        MODULEINFO mi{};
        ::GetModuleInformation(hChild, hm, &mi, sizeof(mi));

        wchar_t path_w[MAX_PATH * 2]{};
        if (::GetModuleFileNameExW(hChild, hm, path_w, MAX_PATH * 2) == 0) continue;

        LoadedModuleInfo info{};
        info.base = base;
        info.size = mi.SizeOfImage;
        info.full_path = std::filesystem::path(path_w);
        info.dll_name = info.full_path.filename().string();
        info.dll_lower = to_lower(info.dll_name);
        index_module_exports(info, addr_map);

        mod_by_lower[info.dll_lower] = modules.size();
        modules.push_back(std::move(info));
    }

    std::printf("[iat] Indexed %zu loaded DLLs (%zu unique export addresses), IAT span %s+%s\n",
                modules.size(), addr_map.size(),
                hex_u32(out->iat_start_rva).c_str(), hex_u32(out->iat_size, 4).c_str());

    // 3. Split live `.rdata[0..iat_end_off)` into NULL-terminated thunk groups.
    struct RawSlot {
        std::uint32_t rva = 0;
        std::uint64_t ptr = 0;
    };
    std::vector<std::vector<RawSlot>> raw_groups;
    std::vector<RawSlot> cur;
    for (std::size_t off = 0; off + 8u <= iat_end_off; off += 8u) {
        std::uint64_t ptr = 0;
        std::memcpy(&ptr, live_rdata + off, 8);
        if (ptr == 0) {
            if (!cur.empty()) {
                raw_groups.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back({rdata_rva + static_cast<std::uint32_t>(off), ptr});
        }
    }
    if (!cur.empty()) raw_groups.push_back(std::move(cur));

    // 4. For each group, determine the canonical owning DLL dynamically by voting across
    //    all resolved slots (accounting for standard Windows forwarders: e.g. kernel32 ->
    //    kernelbase/ntdll, advapi32 -> sechost/kernelbase, ole32 -> combase, dbghelp -> dbgcore).
    for (const auto& grp : raw_groups) {
        std::unordered_map<std::string, int> votes;
        for (const auto& slot : grp) {
            std::string k32_name;
            if (match_k32_wrapper(slot.ptr, child_base, k32_wrappers, &k32_name)) {
                votes["kernel32.dll"] += 10;
                continue;
            }
            auto it = addr_map.find(slot.ptr);
            if (it == addr_map.end()) continue;

            // Track distinct DLLs that directly or via forwarding can export this VA.
            std::unordered_set<std::string> direct_dlls;
            for (const auto& sym : it->second) {
                direct_dlls.insert(to_lower(sym.dll_name));
            }
            for (const auto& d : direct_dlls) {
                // Direct hits get higher weight than forwarded hits; penalize low-level
                // forwarding targets (ntdll/kernelbase/ucrtbase/combase) slightly only when
                // a higher-level facade DLL also covers all slots in the group.
                votes[d] += 3;
            }
            // Also credit any loaded DLL that forwards to one of these symbols.
            for (const auto& mod : modules) {
                if (direct_dlls.count(mod.dll_lower)) continue;
                for (const auto& sym : it->second) {
                    if (sym.name.empty()) continue;
                    const std::string key = to_lower(sym.dll_name) + "!" + to_lower(sym.name);
                    if (mod.reverse_forwarders.count(key) || mod.export_names.count(sym.name)) {
                        votes[mod.dll_lower] += 1;
                        break;
                    }
                }
            }
        }

        // Choose the DLL that can actually export EVERY (or maximum) slot in this group.
        // Prefer the DLL with the highest coverage, breaking ties by direct votes.
        std::string best_dll;
        int best_covered = -1;
        int best_score = -1;

        auto try_resolve_slot = [&](const RawSlot& slot, const LoadedModuleInfo& mod,
                                    ResolvedImportEntry* entry) -> bool {
            std::string k32_name;
            if (match_k32_wrapper(slot.ptr, child_base, k32_wrappers, &k32_name)) {
                if (mod.export_names.count(k32_name)) {
                    entry->iat_rva = slot.rva;
                    entry->name = k32_name;
                    entry->by_ordinal = false;
                    entry->unwrapped_protector_hook = true;
                    return true;
                }
                return false;
            }
            auto it = addr_map.find(slot.ptr);
            if (it == addr_map.end()) return false;

            // (a) Direct export from `mod`.
            for (const auto& sym : it->second) {
                if (to_lower(sym.dll_name) == mod.dll_lower) {
                    entry->iat_rva = slot.rva;
                    if (!sym.name.empty() && mod.export_names.count(sym.name)) {
                        entry->name = sym.name;
                        entry->by_ordinal = false;
                        return true;
                    }
                    if (mod.export_ordinals.count(sym.ordinal)) {
                        entry->ordinal = sym.ordinal;
                        entry->by_ordinal = true;
                        return true;
                    }
                }
            }
            // (b) Explicit forwarder on `mod` -> (target_dll, target_sym).
            for (const auto& sym : it->second) {
                if (sym.name.empty()) continue;
                const std::string key = to_lower(sym.dll_name) + "!" + to_lower(sym.name);
                if (auto fit = mod.reverse_forwarders.find(key);
                    fit != mod.reverse_forwarders.end()) {
                    entry->iat_rva = slot.rva;
                    entry->name = fit->second;
                    entry->by_ordinal = false;
                    return true;
                }
            }
            // (c) Same-name export on `mod` (common for api-ms-win-* 2-hop forwards).
            for (const auto& sym : it->second) {
                if (!sym.name.empty() && mod.export_names.count(sym.name)) {
                    entry->iat_rva = slot.rva;
                    entry->name = sym.name;
                    entry->by_ordinal = false;
                    return true;
                }
            }
            // (d) 2-hop forwarder whose target symbol name matches `sym.name`.
            for (const auto& sym : it->second) {
                if (sym.name.empty()) continue;
                const std::string want = to_lower(sym.name);
                for (const auto& [exp_nm, tgt] : mod.forwarders) {
                    if (tgt.second == want) {
                        entry->iat_rva = slot.rva;
                        entry->name = exp_nm;
                        entry->by_ordinal = false;
                        return true;
                    }
                }
            }
            return false;
        };

        for (const auto& [cand_lower, vote_score] : votes) {
            auto mit = mod_by_lower.find(cand_lower);
            if (mit == mod_by_lower.end()) continue;
            const auto& mod = modules[mit->second];
            int covered = 0;
            for (const auto& slot : grp) {
                ResolvedImportEntry tmp{};
                if (try_resolve_slot(slot, mod, &tmp)) ++covered;
            }
            if (covered > best_covered ||
                (covered == best_covered && vote_score > best_score)) {
                best_covered = covered;
                best_score = vote_score;
                best_dll = cand_lower;
            }
        }

        if (best_dll.empty()) {
            out->unresolved_entries += grp.size();
            continue;
        }

        const auto& owner = modules[mod_by_lower[best_dll]];
        ResolvedImportGroup rg{};
        rg.dll_name = owner.dll_name;
        rg.first_thunk_rva = grp.front().rva;

        for (const auto& slot : grp) {
            ResolvedImportEntry e{};
            if (try_resolve_slot(slot, owner, &e)) {
                rg.entries.push_back(std::move(e));
                ++out->total_entries;
            } else {
                std::fprintf(stderr,
                             "[iat] WARN unresolved slot %s in %s (ptr=%s)\n",
                             hex_u32(slot.rva).c_str(), owner.dll_name.c_str(),
                             hex_u64(slot.ptr).c_str());
                ++out->unresolved_entries;
            }
        }
        out->groups.push_back(std::move(rg));
    }

    out->ok = (out->total_entries > 0 && out->unresolved_entries == 0);
    std::printf("[iat] Resolved %zu/%zu IAT entries across %zu import descriptors (unresolved=%zu)\n",
                out->total_entries, out->total_entries + out->unresolved_entries,
                out->groups.size(), out->unresolved_entries);
    return out->ok;
}

}  // namespace xenu
