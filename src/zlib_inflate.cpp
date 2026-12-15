#include "zlib_inflate.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace xenu {
namespace {

struct BitReader {
    const std::uint8_t* data = nullptr;
    std::size_t len = 0;
    std::size_t pos = 0;
    std::uint64_t bitbuf = 0;
    int bitcnt = 0;

    void fill() {
        while (bitcnt <= 56 && pos < len) {
            bitbuf |= static_cast<std::uint64_t>(data[pos++]) << bitcnt;
            bitcnt += 8;
        }
    }

    bool ensure(int n) {
        if (bitcnt < n) fill();
        return bitcnt >= n;
    }

    std::uint32_t read_bits(int n) {
        if (n == 0) return 0;
        if (bitcnt < n) fill();
        const std::uint32_t val =
            static_cast<std::uint32_t>(bitbuf & ((1ULL << n) - 1ULL));
        bitbuf >>= n;
        bitcnt -= n;
        return val;
    }

    void align_byte() {
        const int drop = bitcnt & 7;
        bitbuf >>= drop;
        bitcnt -= drop;
    }
};

struct HuffTable {
    static constexpr int kMaxBits = 15;
    static constexpr int kMaxSyms = 288;
    std::array<int, kMaxBits + 1> count{};
    std::array<std::uint16_t, kMaxSyms> symbols{};

    bool build(const int* lengths, int num_syms) {
        count.fill(0);
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] < 0 || lengths[i] > kMaxBits) return false;
            ++count[lengths[i]];
        }
        if (count[0] == num_syms) return true;

        int left = 1;
        for (int bits = 1; bits <= kMaxBits; ++bits) {
            left = (left << 1) - count[bits];
            if (left < 0) return false;
        }

        std::array<int, kMaxBits + 1> offs{};
        for (int bits = 1; bits < kMaxBits; ++bits) {
            offs[bits + 1] = offs[bits] + count[bits];
        }
        for (int sym = 0; sym < num_syms; ++sym) {
            if (lengths[sym] != 0) {
                symbols[offs[lengths[sym]]++] = static_cast<std::uint16_t>(sym);
            }
        }
        return true;
    }

    int decode(BitReader& br) const {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int bits = 1; bits <= kMaxBits; ++bits) {
            if (!br.ensure(1)) return -1;
            code |= static_cast<int>(br.read_bits(1));
            const int cnt = count[bits];
            if (code - cnt < first) {
                return symbols[index + (code - first)];
            }
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        return -1;
    }
};

constexpr std::uint16_t kLenBase[29] = {
    3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
    31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr std::uint8_t kLenExtra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
    2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};

constexpr std::uint16_t kDistBase[30] = {
    1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
    33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
constexpr std::uint8_t kDistExtra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
    6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

constexpr int kCodeLenOrder[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

void build_fixed_tables(HuffTable& litlen, HuffTable& dist) {
    int ll[288]{};
    for (int i = 0; i <= 143; ++i) ll[i] = 8;
    for (int i = 144; i <= 255; ++i) ll[i] = 9;
    for (int i = 256; i <= 279; ++i) ll[i] = 7;
    for (int i = 280; i <= 287; ++i) ll[i] = 8;
    litlen.build(ll, 288);

    int dl[32]{};
    for (int i = 0; i < 32; ++i) dl[i] = 5;
    dist.build(dl, 32);
}

bool decode_huffman_block(BitReader& br, const HuffTable& litlen, const HuffTable& dist,
                          std::size_t max_out, std::vector<std::uint8_t>& out) {
    while (true) {
        if (max_out != 0 && out.size() >= max_out) return true;
        const int sym = litlen.decode(br);
        if (sym < 0) return false;
        if (sym < 256) {
            out.push_back(static_cast<std::uint8_t>(sym));
        } else if (sym == 256) {
            return true;
        } else {
            const int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) return false;
            if (!br.ensure(kLenExtra[lidx])) return false;
            const std::size_t length = kLenBase[lidx] + br.read_bits(kLenExtra[lidx]);

            const int dsym = dist.decode(br);
            if (dsym < 0 || dsym >= 30) return false;
            if (!br.ensure(kDistExtra[dsym])) return false;
            const std::size_t distance = kDistBase[dsym] + br.read_bits(kDistExtra[dsym]);
            if (distance == 0 || distance > out.size()) return false;

            for (std::size_t i = 0; i < length; ++i) {
                const std::uint8_t b = out[out.size() - distance];
                out.push_back(b);
                if (max_out != 0 && out.size() >= max_out) return true;
            }
        }
    }
}

}  // namespace

bool zlib_inflate_prefix(const std::uint8_t* src, std::size_t src_len,
                         std::size_t max_output_bytes,
                         std::vector<std::uint8_t>* out) {
    if (!src || !out || src_len < 6) return false;
    out->clear();

    // RFC 1950 2-byte zlib header validation.
    const std::uint8_t cmf = src[0];
    const std::uint8_t flg = src[1];
    if ((cmf & 0x0Fu) != 8u) return false;  // deflate only
    if (((static_cast<std::uint32_t>(cmf) << 8u) | flg) % 31u != 0u) return false;
    if ((flg & 0x20u) != 0u) return false;  // preset dictionary unsupported

    BitReader br{};
    br.data = src + 2;
    br.len = src_len - 2;

    if (max_output_bytes != 0) {
        out->reserve(std::min<std::size_t>(max_output_bytes, 64u * 1024u * 1024u));
    }

    HuffTable fixed_ll{}, fixed_dist{};
    build_fixed_tables(fixed_ll, fixed_dist);

    bool is_final = false;
    while (!is_final) {
        if (max_output_bytes != 0 && out->size() >= max_output_bytes) return true;
        if (!br.ensure(3)) return false;
        is_final = (br.read_bits(1) != 0);
        const std::uint32_t btype = br.read_bits(2);

        if (btype == 0) {
            // Uncompressed stored block.
            br.align_byte();
            if (!br.ensure(32)) return false;
            const std::uint32_t len = br.read_bits(16);
            const std::uint32_t nlen = br.read_bits(16);
            if ((len ^ 0xFFFFu) != nlen) return false;
            for (std::uint32_t i = 0; i < len; ++i) {
                if (!br.ensure(8)) return false;
                out->push_back(static_cast<std::uint8_t>(br.read_bits(8)));
                if (max_output_bytes != 0 && out->size() >= max_output_bytes) return true;
            }
        } else if (btype == 1) {
            if (!decode_huffman_block(br, fixed_ll, fixed_dist, max_output_bytes, *out)) {
                return false;
            }
        } else if (btype == 2) {
            // Dynamic Huffman block.
            if (!br.ensure(14)) return false;
            const int hlit = static_cast<int>(br.read_bits(5)) + 257;
            const int hdist = static_cast<int>(br.read_bits(5)) + 1;
            const int hclen = static_cast<int>(br.read_bits(4)) + 4;
            if (hlit > 286 || hdist > 30) return false;

            int cl_lens[19]{};
            for (int i = 0; i < hclen; ++i) {
                if (!br.ensure(3)) return false;
                cl_lens[kCodeLenOrder[i]] = static_cast<int>(br.read_bits(3));
            }
            HuffTable cl_table{};
            if (!cl_table.build(cl_lens, 19)) return false;

            int lengths[286 + 30]{};
            const int total = hlit + hdist;
            int idx = 0;
            while (idx < total) {
                const int sym = cl_table.decode(br);
                if (sym < 0) return false;
                if (sym < 16) {
                    lengths[idx++] = sym;
                } else if (sym == 16) {
                    if (idx == 0 || !br.ensure(2)) return false;
                    const int rep = static_cast<int>(br.read_bits(2)) + 3;
                    const int prev = lengths[idx - 1];
                    if (idx + rep > total) return false;
                    for (int r = 0; r < rep; ++r) lengths[idx++] = prev;
                } else if (sym == 17) {
                    if (!br.ensure(3)) return false;
                    const int rep = static_cast<int>(br.read_bits(3)) + 3;
                    if (idx + rep > total) return false;
                    for (int r = 0; r < rep; ++r) lengths[idx++] = 0;
                } else if (sym == 18) {
                    if (!br.ensure(7)) return false;
                    const int rep = static_cast<int>(br.read_bits(7)) + 11;
                    if (idx + rep > total) return false;
                    for (int r = 0; r < rep; ++r) lengths[idx++] = 0;
                } else {
                    return false;
                }
            }

            HuffTable dyn_ll{}, dyn_dist{};
            if (!dyn_ll.build(lengths, hlit) || !dyn_dist.build(lengths + hlit, hdist)) {
                return false;
            }
            if (!decode_huffman_block(br, dyn_ll, dyn_dist, max_output_bytes, *out)) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

}  // namespace xenu
