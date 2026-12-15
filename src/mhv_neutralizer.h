#pragma once

#include "scanner.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace xenu {

// Tracks one applied integrity compare-site patch in the child process.
struct AppliedIntegritySite {
    std::string name;
    std::uintptr_t va = 0;
    std::uint8_t len = 0;
    std::array<std::uint8_t, 6> orig{};
    std::array<std::uint8_t, 6> patched{};
};

struct MhvNeutralizeState {
    bool ok = false;
    std::uint32_t code_rva = 0;
    std::uint32_t code_size = 0;
    std::uint32_t mhv_len = 0;
    std::uint32_t boot_poly = 0;
    std::vector<std::uint8_t> stock_code;
    std::vector<AppliedIntegritySite> sites;

    bool crc_forged = false;
    std::uint32_t forge_rva = 0;
    std::uintptr_t forge_va = 0;
    std::uint32_t forge_dword = 0;
    std::array<std::uint8_t, 4> forge_orig{0xCCu, 0xCCu, 0xCCu, 0xCCu};
};

// Stage K1: applies all dynamically discovered MHV integrity compare/guard patches
// into the suspended child's primary protector code section, verifying exact stock
// bytes before writing each site.
bool apply_mhv_neutralizer(HANDLE hChild, std::uintptr_t child_base,
                           const ScanReport& scan, MhvNeutralizeState* out);

// Re-reads the live protector code section (after K1 + K2 + K3 + K6 + K7 + K9 + K10
// have all been written) and writes the unique GF(2)-forged 4-byte dword into the
// dead 0xCC padding slot so the combined image hashes to the exact stock CRC-32.
bool reforge_protector_crc(HANDLE hChild, std::uintptr_t child_base,
                           MhvNeutralizeState* state);

// Hard readback verification of every applied integrity site and the forged CRC slot.
bool verify_mhv_neutralizer(HANDLE hChild, const MhvNeutralizeState& state);

// Restores every modified site and the forged CRC dword in reverse order.
void rollback_mhv_neutralizer(HANDLE hChild, MhvNeutralizeState* state);

}  // namespace xenu
