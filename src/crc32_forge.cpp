#include "crc32_forge.h"

#include <cstring>

namespace xenu {

ReflectedCrc32::ReflectedCrc32(std::uint32_t poly) : poly_(poly) {
    for (std::uint32_t i = 0; i < 256u; ++i) {
        std::uint32_t c = i;
        for (int bit = 0; bit < 8; ++bit) {
            c = (c & 1u) ? ((c >> 1u) ^ poly_) : (c >> 1u);
        }
        t_[0][i] = c;
    }
    for (std::size_t k = 1; k < 4; ++k) {
        for (std::size_t i = 0; i < 256u; ++i) {
            const std::uint32_t c = t_[k - 1][i];
            t_[k][i] = (c >> 8u) ^ t_[0][c & 0xFFu];
        }
    }
    for (std::uint32_t b = 0; b < 256u; ++b) {
        inv_top_[(t_[0][b] >> 24u) & 0xFFu] = static_cast<std::uint8_t>(b);
    }
}

std::uint32_t ReflectedCrc32::step(std::uint32_t c, std::uint32_t dw) const {
    const std::uint32_t r = ((~c) & 0xFFFFFFFFu) ^ dw;
    return (~(t_[0][(r >> 24u) & 0xFFu] ^ t_[1][(r >> 16u) & 0xFFu] ^
              t_[2][(r >> 8u) & 0xFFu] ^ t_[3][r & 0xFFu])) &
           0xFFFFFFFFu;
}

std::uint32_t ReflectedCrc32::digest(const std::uint8_t* buf, std::size_t len,
                                     std::uint32_t seed) const {
    std::uint32_t c = seed;
    const std::size_t n_full = len / 4u;
    for (std::size_t i = 0; i < n_full; ++i) {
        std::uint32_t dw = 0;
        std::memcpy(&dw, buf + i * 4u, sizeof(dw));
        c = step(c, dw);
    }
    if (const std::size_t rem = len & 3u) {
        std::uint8_t tail[4] = {0, 0, 0, 0};
        std::memcpy(tail, buf + n_full * 4u, rem);
        std::uint32_t dw = 0;
        std::memcpy(&dw, tail, sizeof(dw));
        c = step(c, dw);
    }
    return c;
}

std::uint32_t ReflectedCrc32::inv_byte(std::uint32_t c) const {
    const std::uint8_t b = inv_top_[(c >> 24u) & 0xFFu];
    return (((c ^ t_[0][b]) << 8u) | b) & 0xFFFFFFFFu;
}

std::uint32_t ReflectedCrc32::inv_dw(std::uint32_t c, std::uint32_t dw) const {
    std::uint32_t x = (~c) & 0xFFFFFFFFu;
    for (int i = 0; i < 4; ++i) x = inv_byte(x);
    return (~(x ^ dw)) & 0xFFFFFFFFu;
}

std::uint32_t ReflectedCrc32::forge_dword(const std::uint8_t* stock,
                                          const std::uint8_t* patched,
                                          std::size_t mhv_len,
                                          std::size_t forge_offset) const {
    // Because the seed cancels out of the difference between `patched` and `stock`,
    // working from seed 0 yields the exact compensating dword for any true seed.
    const std::size_t slot_dw = forge_offset / 4u;
    const std::size_t n_full = mhv_len / 4u;

    std::uint32_t fwd = 0u;
    for (std::size_t i = 0; i < slot_dw; ++i) {
        std::uint32_t dw = 0;
        std::memcpy(&dw, patched + i * 4u, sizeof(dw));
        fwd = step(fwd, dw);
    }

    std::uint32_t bwd = digest(stock, mhv_len, 0u);
    if (const std::size_t rem = mhv_len & 3u) {
        std::uint8_t tail[4] = {0, 0, 0, 0};
        std::memcpy(tail, patched + n_full * 4u, rem);
        std::uint32_t dw = 0;
        std::memcpy(&dw, tail, sizeof(dw));
        bwd = inv_dw(bwd, dw);
    }
    for (std::size_t i = n_full; i-- > slot_dw + 1u;) {
        std::uint32_t dw = 0;
        std::memcpy(&dw, patched + i * 4u, sizeof(dw));
        bwd = inv_dw(bwd, dw);
    }

    std::uint32_t x = (~bwd) & 0xFFFFFFFFu;
    for (int i = 0; i < 4; ++i) x = inv_byte(x);
    return ((~fwd) & 0xFFFFFFFFu) ^ x;
}

}  // namespace xenu
