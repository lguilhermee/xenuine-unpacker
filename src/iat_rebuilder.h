#pragma once

#include "scanner.h"

#include <cstdint>
#include <string>
#include <vector>

namespace xenu {

struct ResolvedImportEntry {
    std::uint32_t iat_rva = 0;
    std::string name;      // empty if imported by ordinal
    std::uint16_t ordinal = 0;
    bool by_ordinal = false;
    bool unwrapped_protector_hook = false;
};

struct ResolvedImportGroup {
    std::string dll_name;
    std::uint32_t first_thunk_rva = 0;
    std::vector<ResolvedImportEntry> entries;
};

struct IatResolveResult {
    bool ok = false;
    std::uint32_t iat_start_rva = 0;
    std::uint32_t iat_size = 0;
    std::size_t total_entries = 0;
    std::size_t unresolved_entries = 0;
    std::vector<ResolvedImportGroup> groups;
};

// Dynamically discovers the IAT bounds inside `.rdata`, enumerates all modules
// loaded in `hChild`, maps every live IAT pointer back to its owning DLL export
// (resolving API-set/DLL forwarders and unwrapping Xenuine's KERNEL32 IAT hooks
// using the dynamically scanned `WrapperMap`), and produces clean import groups.
bool resolve_live_iat(HANDLE hChild, std::uintptr_t child_base,
                      const std::uint8_t* stock_rdata, std::size_t stock_rdata_len,
                      const std::uint8_t* live_rdata, std::size_t live_rdata_len,
                      std::uint32_t rdata_rva,
                      const WrapperMap& k32_wrappers,
                      IatResolveResult* out);

}  // namespace xenu
