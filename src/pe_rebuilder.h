#pragma once

#include "iat_rebuilder.h"
#include "scanner.h"

#include <cstdint>
#include <filesystem>
#include <vector>

namespace xenu {

struct RebuildOptions {
    std::uint32_t oep_rva = 0;
    std::uint32_t tls_index_rva = 0;  // 0 = leave TLS.AddressOfIndex untouched
    std::uintptr_t live_image_base = 0;
};

struct RebuildStats {
    bool ok = false;
    std::uint64_t output_bytes = 0;
    std::uint32_t oep_rva = 0;
    std::uint32_t import_dir_rva = 0;
    std::uint32_t import_dir_size = 0;
    std::uint32_t reloc_dir_rva = 0;
    std::uint32_t reloc_dir_size = 0;
    std::size_t total_relocs = 0;
    std::size_t data_relocs = 0;
    std::size_t pointer_stub_slots = 0;
    std::uint32_t checksum = 0;
};

// Reconstructs a clean, runnable unpacked PE64 executable on disk from:
//   - `stock_file` (original PE headers + stock BaseRelocs + pristine `.rdata`)
//   - `live_image` (full virtual image dumped from the OEP-parked child, rebased to
//     `stock.image_base` where needed)
//   - `iat` (fully resolved import groups from the live child's loaded modules)
//
// Steps performed:
//   1. Rebases all relocated DIR64 pointers from `live_image_base` back to `stock.image_base`.
//   2. Locates and neutralizes Xenuine's `.rdata` pointer-encryption slots (pointing into
//      the protector code section) by redirecting them to a 4-byte identity stub
//      (`mov rax, rdx; ret`) inside the appended `.uimp` section.
//   3. Removes Xenuine's `TLS[0]` callback (preserving any remaining callbacks) and
//      restores UE4's `_tls_index` in the TLS directory, excluding zeroed slots from relocs.
//   4. Emits a complete Import Directory (descriptors, ILT, Hint/Name, DLL names) and
//      populates the FirstThunk slots in `.rdata`.
//   5. Builds a complete Base Relocation Table uniting stock relocs + pristine `.data`
//      image pointers + redirected `.rdata` stub slots + TLS directory pointers.
//   6. Sets `AddressOfEntryPoint` to the dynamically discovered OEP, strips the invalid
//      `SECURITY` directory, preserves `.pdata` / `.rsrc` / `LOAD_CONFIG`, recomputes the
//      PE `CheckSum` via `CheckSumMappedFile`, and writes the output PE.
bool rebuild_unpacked_pe(const std::vector<std::uint8_t>& stock_file,
                         const ScanReport& scan,
                         std::vector<std::uint8_t>& live_image,
                         const IatResolveResult& iat,
                         const RebuildOptions& opts,
                         const std::filesystem::path& output_path,
                         RebuildStats* out_stats);

}  // namespace xenu
