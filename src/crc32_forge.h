#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace xenu {

// Reflected slicing-by-4 CRC-32 with an arbitrary polynomial and GF(2) inversion.
//
// Xenuine hashes each of its protected sections with a custom reflected slicing-by-4
// CRC-32 polynomial (discovered dynamically at scan time). Because the top bit of a
// valid reflected polynomial is 1, the zero-byte transition is a bijection over 0..255,
// letting us compute the exact 4-byte dword in a dead padding slot that restores the
// pre-patch digest after local edits.
class ReflectedCrc32 {
public:
    explicit ReflectedCrc32(std::uint32_t poly);

    // Computes the digest of `buf[0..len)` starting from `seed`.
    // Full little-endian dwords are processed first; a trailing partial dword is
    // zero-padded to 4 bytes.
    std::uint32_t digest(const std::uint8_t* buf, std::size_t len,
                         std::uint32_t seed) const;

    // Computes the unique LE dword at 4-byte-aligned `forge_offset` that makes
    // `patched` hash to the same digest as `stock` under `mhv_len` bytes.
    //
    // Why this does not need the per-section init seed:
    // For any two equal-length buffers A and B processed with the same seed,
    // the seed cancels out of the affine XOR difference, so the compensating
    // dword is identical for every seed value.
    std::uint32_t forge_dword(const std::uint8_t* stock,
                              const std::uint8_t* patched,
                              std::size_t mhv_len,
                              std::size_t forge_offset) const;

private:
    std::uint32_t poly_ = 0;
    std::array<std::array<std::uint32_t, 256>, 4> t_{};
    std::array<std::uint8_t, 256> inv_top_{};

    std::uint32_t step(std::uint32_t c, std::uint32_t dw) const;
    std::uint32_t inv_byte(std::uint32_t c) const;
    std::uint32_t inv_dw(std::uint32_t c, std::uint32_t dw) const;
};

}  // namespace xenu
