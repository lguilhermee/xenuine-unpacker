#include "scanner.h"

#include "zlib_inflate.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <unordered_map>

namespace xenu {
namespace {

bool is_xenuine_exec_section(const SectionInfo& s) {
    if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) return false;
    if (s.name == ".text" || s.name == ".pubg0") return false;
    return s.raw_size > 0;
}

// Special pattern token: matches any RSP-based SIB byte (`0x24`/`0x64`/`0xA4`/`0xE4`,
// i.e. `(b & 0x3F) == 0x24`, where Xenuine randomizes dead scale bits `[7:6]`).
constexpr int kAny = -1;
constexpr int kSibRsp = -2;

// Decodes a byte-pattern with optional wildcards (`kAny` or `kSibRsp`).
struct MaskedPattern {
    const char* name;
    IntegrityPatchKind kind;
    std::uint8_t patch_len;
    std::uint8_t branch_offset;
    bool patch_all_matches;
    bool is_boot_crc;
    std::vector<int> bytes;  // 0..255 exact byte, kAny (-1) wildcard, kSibRsp (-2) RSP SIB
};

bool byte_matches_token(std::uint8_t b, int tok) {
    if (tok == kAny) return true;
    if (tok == kSibRsp) return (b & 0x3Fu) == 0x24u;
    return b == static_cast<std::uint8_t>(tok);
}

std::vector<std::size_t> search_masked(const std::uint8_t* data, std::size_t len,
                                       const std::vector<int>& pat) {
    std::vector<std::size_t> hits;
    const std::size_t plen = pat.size();
    if (plen == 0 || plen > len) return hits;

    // Anchor on the first exact byte for fast scanning.
    std::size_t anchor = 0;
    while (anchor < plen && pat[anchor] < 0) ++anchor;
    if (anchor == plen) return hits;
    const std::uint8_t anchor_byte = static_cast<std::uint8_t>(pat[anchor]);

    for (std::size_t i = 0; i + plen <= len; ++i) {
        if (data[i + anchor] != anchor_byte) continue;
        bool ok = true;
        for (std::size_t k = 0; k < plen; ++k) {
            if (!byte_matches_token(data[i + k], pat[k])) {
                ok = false;
                break;
            }
        }
        if (ok) hits.push_back(i);
    }
    return hits;
}

// Matches a 32-bit `mov reg32, imm32` (`B8..BF <imm32>` or `41 B8..BF <imm32>`)
// whose immediate starts at `imm_off`. Returns the instruction start offset in `*out_start`
// if matched.
bool match_mov_reg32_imm32(const std::uint8_t* data, std::size_t imm_off,
                           std::size_t* out_start) {
    if (imm_off < 1u) return false;
    const std::uint8_t op = data[imm_off - 1u];
    if (op < 0xB8u || op > 0xBFu) return false;
    if (imm_off >= 2u && data[imm_off - 2u] == 0x41u) {
        *out_start = imm_off - 2u;
    } else {
        *out_start = imm_off - 1u;
    }
    return true;
}

// Matches the 17-byte sled tail trampoline while tolerating randomized dead scale bits
// on the two RSP-based SIB bytes (`lea rsp, [rsp-8]` at [3] and `mov [rsp], rax` at [8]).
bool match_sled_tail(const std::uint8_t* p) {
    return p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x64u && (p[3] & 0x3Fu) == 0x24u &&
           p[4] == 0xF8u &&
           p[5] == 0x48u && p[6] == 0x89u && p[7] == 0x04u && (p[8] & 0x3Fu) == 0x24u &&
           p[9] == 0x48u && p[10] == 0x8Bu && p[11] == 0x41u && p[12] == 0x08u &&
           p[13] == 0x48u && p[14] == 0x8Bu && p[15] == 0x09u &&
           p[16] == 0xC3u;
}

bool contains_bytes(const std::uint8_t* data, std::size_t start, std::size_t end,
                    const std::uint8_t* needle, std::size_t nlen) {
    if (nlen == 0 || end < start || (end - start) < nlen) return false;
    for (std::size_t i = start; i + nlen <= end; ++i) {
        if (data[i] == needle[0] && std::memcmp(data + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

void build_integrity_patch(IntegrityPatchKind kind, std::uint8_t len,
                           const std::uint8_t* stock,
                           std::array<std::uint8_t, 6>* out) {
    out->fill(0x90u);
    if (kind == IntegrityPatchKind::NeverTakeNop) {
        return;  // all 0x90 NOPs -> fallthrough is pass
    }
    if (kind == IntegrityPatchKind::AlwaysPassRel8) {
        (*out)[0] = 0xEBu;
        (*out)[1] = stock[1];
        return;
    }
    // AlwaysPassRel32: `0F 8x <rel32>` -> `E9 <rel32+1> 90`
    std::int32_t rel = 0;
    std::memcpy(&rel, stock + 2, sizeof(rel));
    rel += 1;
    (*out)[0] = 0xE9u;
    std::memcpy(out->data() + 1, &rel, sizeof(rel));
    if (len >= 6u) (*out)[5] = 0x90u;
}

// Extracts a CRC-32 polynomial from a slicing-by-4 table builder function.
//   Type A: `test al, 1; jz +5; xor eax, <imm32>; shr eax, 1` -> poly = imm32 >> 1
//   Type B: cmov-unrolled `xor ecx, <poly>; ... xor edx, <poly>`
bool extract_crc_poly(const std::uint8_t* data, std::size_t len,
                      std::size_t builder_off, std::uint32_t* out_poly,
                      char* out_kind) {
    if (builder_off >= len) return false;
    const std::size_t limit = std::min(len, builder_off + 192u);

    for (std::size_t i = builder_off; i + 11u <= limit; ++i) {
        if (data[i] == 0xA8u && data[i + 1] == 0x01u &&
            data[i + 2] == 0x74u && data[i + 3] == 0x05u &&
            data[i + 4] == 0x35u &&
            data[i + 9] == 0xD1u && data[i + 10] == 0xE8u) {
            std::uint32_t imm = 0;
            std::memcpy(&imm, data + i + 5, sizeof(imm));
            *out_poly = imm >> 1u;
            *out_kind = 'A';
            return true;
        }
    }
    for (std::size_t i = builder_off; i + 26u <= limit; ++i) {
        if (data[i] == 0x81u && data[i + 1] == 0xF1u) {
            std::uint32_t poly = 0;
            std::memcpy(&poly, data + i + 2, sizeof(poly));
            const std::size_t end = std::min(limit, i + 28u);
            for (std::size_t j = i + 8u; j + 6u <= end; ++j) {
                if (data[j] == 0x81u && data[j + 1] == 0xF2u) {
                    std::uint32_t poly2 = 0;
                    std::memcpy(&poly2, data + j + 2, sizeof(poly2));
                    if (poly2 == poly) {
                        *out_poly = poly;
                        *out_kind = 'B';
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

// Xenuine byte-wise stream cipher used on packed PE sections before zlib inflation.
void decrypt_xenuine_stream(const std::uint8_t* src, std::uint8_t* dst,
                            std::size_t len, std::uint32_t seed) {
    std::uint32_t eax = seed;
    for (std::size_t i = 0; i < len; ++i) {
        const std::uint8_t b = src[i];
        const std::uint8_t dl = b & 0x0Fu;
        const std::uint8_t cl = static_cast<std::uint8_t>(b >> 4u);
        std::uint8_t r8 = static_cast<std::uint8_t>((cl & 0xFEu) | (cl << 4u));
        const std::uint8_t c2 = static_cast<std::uint8_t>(((dl >> 1u) | (dl << 3u)) & 0x0Fu);
        r8 = static_cast<std::uint8_t>((r8 << 3u) | c2);
        dst[i] = static_cast<std::uint8_t>(r8 - static_cast<std::uint8_t>(eax & 0xFFu));

        const std::uint8_t ecx = static_cast<std::uint8_t>((eax >> 3u) & 0xFFu);
        std::uint32_t r9d = static_cast<std::uint32_t>((((ecx >> 3u) | (ecx << 2u)) & 0x1Fu) << 3u);
        r9d ^= 0x29u;
        const std::uint8_t r8b = static_cast<std::uint8_t>((eax >> 1u) & 0xFFu);
        const std::uint32_t edx =
            static_cast<std::uint32_t>((static_cast<std::uint8_t>((r8b >> 2u) | (r8b << 3u)) >> 3u) & 3u);
        const std::uint32_t s = eax + (r9d ^ edx);
        eax = (s << 9u) | (s >> 23u);
    }
}

void scan_protector_code(const std::uint8_t* data, std::size_t len,
                         std::uint32_t sec_va, std::uint64_t sec_raw_off,
                         ScanReport& rep) {
    // 1. SEC_NO_CHANGE selector (K3) — order- & register-agnostic scan:
    //    `jcc/jmp/nop2` immediately before `mov reg32, 0x04400000|0x04000000`, followed
    //    within +4..+18 bytes by `mov reg32, 0x08400000|0x08000000` and within +4..+12
    //    bytes by `cmove/cmovne` (`0F 44` or `0F 45`).
    if (!rep.has_sec_no_change) {
        for (std::size_t i = 4u; i + 4u <= len; ++i) {
            if (data[i] != 0x00u || data[i + 1] != 0x00u ||
                (data[i + 2] != 0x40u && data[i + 2] != 0x00u) || data[i + 3] != 0x04u) {
                continue;
            }
            std::size_t mov1_start = 0;
            if (!match_mov_reg32_imm32(data, i, &mov1_start) || mov1_start < 2u) continue;

            const std::size_t jcc_off = mov1_start - 2u;
            const std::uint8_t j0 = data[jcc_off];
            const std::uint8_t j1 = data[jcc_off + 1u];
            const bool is_branch =
                (j0 == 0x74u || j0 == 0x75u || j0 == 0xEBu) && (j1 >= 0x0Bu && j1 <= 0x20u);
            const bool is_nop2 = (j0 == 0x90u && j1 == 0x90u);
            if (!is_branch && !is_nop2) continue;

            const std::size_t imm2_lo = i + 4u;
            const std::size_t imm2_hi = std::min(len, i + 19u);
            bool found_pair = false;
            for (std::size_t j = imm2_lo; j + 4u <= imm2_hi; ++j) {
                if (data[j] != 0x00u || data[j + 1] != 0x00u ||
                    (data[j + 2] != 0x40u && data[j + 2] != 0x00u) || data[j + 3] != 0x08u) {
                    continue;
                }
                std::size_t mov2_start = 0;
                if (!match_mov_reg32_imm32(data, j, &mov2_start) || mov2_start < i + 4u) continue;

                const std::size_t cmov_lo = j + 4u;
                const std::size_t cmov_hi = std::min(len, j + 13u);
                bool has_cmov = false;
                for (std::size_t k = cmov_lo; k + 2u <= cmov_hi; ++k) {
                    if (data[k] == 0x0Fu && (data[k + 1] == 0x44u || data[k + 1] == 0x45u)) {
                        has_cmov = true;
                        break;
                    }
                }
                if (!has_cmov) continue;

                const std::size_t span_len = (j + 4u) - jcc_off;
                if (span_len > kSecNoChangeMaxSpan) continue;

                rep.has_sec_no_change = true;
                rep.sec_no_change_rva = sec_va + static_cast<std::uint32_t>(jcc_off);
                rep.sec_no_change_file_off = sec_raw_off + jcc_off;
                rep.sec_no_change_len = static_cast<std::uint8_t>(span_len);
                std::memcpy(rep.sec_no_change_stock.data(), data + jcc_off, span_len);
                std::memcpy(rep.sec_no_change_patch.data(), data + jcc_off, span_len);
                rep.sec_no_change_patch[0] = 0x90u;
                rep.sec_no_change_patch[1] = 0x90u;
                rep.sec_no_change_patch[(i + 2u) - jcc_off] &= static_cast<std::uint8_t>(~0x40u);
                rep.sec_no_change_patch[(j + 2u) - jcc_off] &= static_cast<std::uint8_t>(~0x40u);
                rep.sec_no_change_already_patched =
                    (is_nop2 || j0 == 0xEBu) &&
                    ((data[i + 2u] & 0x40u) == 0u) &&
                    ((data[j + 2u] & 0x40u) == 0u);
                found_pair = true;
                break;
            }
            if (found_pair) break;
        }
    }

    // 2. Parent CreateProcessW indirect callsite:
    //    Primary: `44 89 8D <d0> 45 33 C9 44 89 95 <d1> 89 44 <sib_rsp> 20 FF 95 <d2>`
    //    with invariant frame offsets d0 == d2 and d1 == d0 + 4.
    //    Secondary fallback (register/order-agnostic): `FF 95 <d>` (`call [rbp+d]`) preceded
    //    within 110 bytes by both `<d>` and `<d+4>`, 32-bit stores to `[rsp+0x20]` & `[rsp+0x28]`,
    //    64-bit stores to `[rsp+0x40]` & `[rsp+0x48]`, and NO store to `[rsp+0x50]`.
    if (!rep.has_cp_callsite) {
        for (std::size_t i = 0; i + 27u <= len; ++i) {
            if (data[i] != 0x44u || data[i + 1] != 0x89u || data[i + 2] != 0x8Du) continue;
            if (data[i + 7] != 0x45u || data[i + 8] != 0x33u || data[i + 9] != 0xC9u ||
                data[i + 10] != 0x44u || data[i + 11] != 0x89u || data[i + 12] != 0x95u ||
                data[i + 17] != 0x89u || data[i + 18] != 0x44u ||
                (data[i + 19] & 0x3Fu) != 0x24u || data[i + 20] != 0x20u ||
                data[i + 21] != 0xFFu || data[i + 22] != 0x95u) {
                continue;
            }
            std::int32_t d0 = 0, d1 = 0, d2 = 0;
            std::memcpy(&d0, data + i + 3, sizeof(d0));
            std::memcpy(&d1, data + i + 13, sizeof(d1));
            std::memcpy(&d2, data + i + 23, sizeof(d2));
            if (d0 == d2 && d1 == d0 + 4) {
                rep.has_cp_callsite = true;
                rep.cp_callsite_rva = sec_va + static_cast<std::uint32_t>(i + 21u);
                rep.cp_rbp_disp = d2;
                break;
            }
        }
    }
    if (!rep.has_cp_callsite) {
        for (std::size_t i = 110u; i + 6u <= len; ++i) {
            if (data[i] != 0xFFu || data[i + 1] != 0x95u) continue;
            std::int32_t d = 0;
            std::memcpy(&d, data + i + 2, sizeof(d));
            if (d <= 0 || d > 0x10000) continue;
            const std::int32_t d_hi = d + 4;
            std::uint8_t d_bytes[4]{}, dhi_bytes[4]{};
            std::memcpy(d_bytes, &d, 4);
            std::memcpy(dhi_bytes, &d_hi, 4);

            const std::size_t win_lo = i - 110u;
            if (!contains_bytes(data, win_lo, i, d_bytes, 4u) ||
                !contains_bytes(data, win_lo, i, dhi_bytes, 4u)) {
                continue;
            }
            bool st32_20 = false, st32_28 = false;
            bool st64_40 = false, st64_48 = false, st_50 = false;
            for (std::size_t k = win_lo; k + 4u <= i; ++k) {
                if (data[k] != 0x89u) continue;
                if ((data[k + 1] & 0xC7u) != 0x44u || (data[k + 2] & 0x3Fu) != 0x24u) continue;
                const std::uint8_t disp8 = data[k + 3];
                const bool has_rex_w = (k > win_lo) && ((data[k - 1] & 0xF8u) == 0x48u);
                if (!has_rex_w) {
                    if (disp8 == 0x20u) st32_20 = true;
                    if (disp8 == 0x28u) st32_28 = true;
                } else {
                    if (disp8 == 0x40u) st64_40 = true;
                    if (disp8 == 0x48u) st64_48 = true;
                }
                if (disp8 == 0x50u) st_50 = true;
            }
            if (st32_20 && st32_28 && st64_40 && st64_48 && !st_50) {
                rep.has_cp_callsite = true;
                rep.cp_callsite_rva = sec_va + static_cast<std::uint32_t>(i);
                rep.cp_rbp_disp = d;
                break;
            }
        }
    }

    // 3. Direct-syscall 32-slot `0F 05 C3` sled + nearest backward 0xCC cave + Hook A.
    if (!rep.has_sled) {
        std::array<std::uint8_t, kSledSlotCount * kSledSlotStride> sled_pat{};
        for (std::size_t k = 0; k < kSledSlotCount; ++k) {
            sled_pat[k * 3u + 0u] = 0x0Fu;
            sled_pat[k * 3u + 1u] = 0x05u;
            sled_pat[k * 3u + 2u] = 0xC3u;
        }
        for (std::size_t i = 0; i + sled_pat.size() <= len; ++i) {
            if (data[i] != 0x0Fu || data[i + 1] != 0x05u || data[i + 2] != 0xC3u) continue;
            if (std::memcmp(data + i, sled_pat.data(), sled_pat.size()) != 0) continue;

            // Find closest >=5-byte 0xCC run within rel8 reach behind slot 0.
            const std::size_t max_back = std::min<std::size_t>(i, 78u);
            std::size_t cave_off = 0;
            bool found_cave = false;
            std::size_t cur = i - max_back;
            while (cur < i) {
                if (data[cur] == 0xCCu) {
                    std::size_t run_end = cur;
                    while (run_end < i && data[run_end] == 0xCCu) ++run_end;
                    if (run_end - cur >= 5u) {
                        cave_off = cur;
                        found_cave = true;
                    }
                    cur = run_end;
                } else {
                    ++cur;
                }
            }
            if (found_cave) {
                rep.has_sled = true;
                rep.sled_slot0_rva = sec_va + static_cast<std::uint32_t>(i);
                rep.sled_cave_rva = sec_va + static_cast<std::uint32_t>(cave_off);

                // Locate Hook A (17-byte sled tail immediately followed by E9 rel32).
                const std::size_t win_end = std::min(len, i + 0x200u);
                for (std::size_t t = i + sled_pat.size();
                     t + kSledTailLen + 5u <= win_end; ++t) {
                    if (match_sled_tail(data + t) && data[t + kSledTailLen] == 0xE9u) {
                        rep.hook_a_rva = sec_va + static_cast<std::uint32_t>(t);
                        std::memcpy(rep.hook_a_stock.data(), data + t, kSledTailLen);
                        rep.dispatch_entry_rva =
                            rep.hook_a_rva + static_cast<std::uint32_t>(kSledTailLen);
                        std::int32_t rel = 0;
                        std::memcpy(&rel, data + t + kSledTailLen + 1u, sizeof(rel));
                        rep.hook_b_rva = static_cast<std::uint32_t>(
                            static_cast<std::int64_t>(rep.dispatch_entry_rva + 5u) + rel);
                        break;
                    }
                }
                break;
            }
        }
    }

    // 4. Sled 32x3 byte-validator cluster (`not reg; cmp reg, ~0x0F / ~0x05 / ~0xC3; jne`).
    if (!rep.has_validators) {
        std::vector<std::size_t> h0f, h05, hc3;
        for (std::size_t i = 0; i + 12u <= len; ++i) {
            if (data[i] != 0xF7u || data[i + 1] < 0xD0u || data[i + 1] > 0xD7u) continue;
            const std::uint8_t reg = data[i + 1] & 7u;
            if (data[i + 2] == 0x83u &&
                data[i + 3] == static_cast<std::uint8_t>(0xF8u | reg) &&
                data[i + 4] == 0xF0u && data[i + 5] == 0x0Fu && data[i + 6] == 0x85u) {
                h0f.push_back(i);
            } else if (data[i + 2] == 0x83u &&
                       data[i + 3] == static_cast<std::uint8_t>(0xF8u | reg) &&
                       data[i + 4] == 0xFAu && data[i + 5] == 0x0Fu && data[i + 6] == 0x85u) {
                h05.push_back(i);
            } else if (data[i + 2] == 0x81u &&
                       data[i + 3] == static_cast<std::uint8_t>(0xF8u | reg) &&
                       data[i + 4] == 0x3Cu && data[i + 5] == 0xFFu &&
                       data[i + 6] == 0xFFu && data[i + 7] == 0xFFu &&
                       data[i + 8] == 0x75u) {
                hc3.push_back(i);
            }
        }
        if (h0f.size() >= kSledSlotCount) {
            for (std::size_t s = 0; s + kSledSlotCount <= h0f.size(); ++s) {
                const std::size_t first = h0f[s];
                const std::size_t last = h0f[s + kSledSlotCount - 1u];
                if (last - first > 0x10000u) continue;
                const std::size_t lo = (first > 0x200u) ? (first - 0x200u) : 0u;
                const std::size_t hi = std::min(len, last + 0x400u);

                std::size_t n0f = 0, n05 = 0, nc3 = 0;
                std::size_t min_off = len, max_off = 0;
                auto count_in = [&](const std::vector<std::size_t>& v, std::size_t tail,
                                    std::size_t& cnt) {
                    for (std::size_t off : v) {
                        if (off >= lo && off < hi) {
                            ++cnt;
                            min_off = std::min(min_off, off);
                            max_off = std::max(max_off, off + tail);
                        }
                    }
                };
                count_in(h0f, 11u, n0f);
                count_in(h05, 11u, n05);
                count_in(hc3, 10u, nc3);
                if (n0f == kSledSlotCount && n05 == kSledSlotCount && nc3 == kSledSlotCount &&
                    max_off > min_off) {
                    rep.has_validators = true;
                    rep.validator_start_rva = sec_va + static_cast<std::uint32_t>(min_off);
                    rep.validator_span_size = static_cast<std::uint32_t>((max_off - min_off) + 16u);
                    rep.validator_n0f = n0f;
                    rep.validator_n05 = n05;
                    rep.validator_nc3 = nc3;
                    break;
                }
            }
        }
    }

    // 5. K6 Runtime RWX trimmer verdict:
    //    Three consecutive conditional branches (`test cl,cl; jne`, `test al,al; je`,
    //    `test dl,dl; jne`) converging on the exact same "do not strip" exit target.
    if (!rep.has_trimmer) {
        for (std::size_t i = 0; i + 64u <= len; ++i) {
            if (data[i] != 0x84u || data[i + 1] != 0xC9u ||
                data[i + 2] != 0x0Fu || data[i + 3] != 0x85u) {
                continue;
            }
            std::int32_t rel1 = 0;
            std::memcpy(&rel1, data + i + 4, sizeof(rel1));
            const std::int64_t t1 = static_cast<std::int64_t>(i + 8u) + rel1;
            if (t1 <= static_cast<std::int64_t>(i + 32u) || t1 >= static_cast<std::int64_t>(len)) {
                continue;
            }
            bool matched_all = false;
            const std::size_t s2_end = std::min(len - 8u, i + 40u);
            for (std::size_t p2 = i + 8u; p2 < s2_end; ++p2) {
                if (data[p2] != 0x84u || data[p2 + 1] != 0xC0u ||
                    data[p2 + 2] != 0x0Fu || data[p2 + 3] != 0x84u) {
                    continue;
                }
                std::int32_t rel2 = 0;
                std::memcpy(&rel2, data + p2 + 4, sizeof(rel2));
                if (static_cast<std::int64_t>(p2 + 8u) + rel2 != t1) continue;

                const std::size_t s3_end = std::min(len - 8u, p2 + 32u);
                for (std::size_t p3 = p2 + 8u; p3 < s3_end; ++p3) {
                    if (data[p3] != 0x84u || data[p3 + 1] != 0xD2u ||
                        data[p3 + 2] != 0x0Fu || data[p3 + 3] != 0x85u) {
                        continue;
                    }
                    std::int32_t rel3 = 0;
                    std::memcpy(&rel3, data + p3 + 4, sizeof(rel3));
                    if (static_cast<std::int64_t>(p3 + 8u) + rel3 == t1) {
                        matched_all = true;
                        break;
                    }
                }
                if (matched_all) break;
            }
            if (matched_all) {
                rep.has_trimmer = true;
                rep.trimmer_rva = sec_va + static_cast<std::uint32_t>(i + 2u);
                std::memcpy(rep.trimmer_stock.data(), data + i + 2u, 6u);
                build_integrity_patch(IntegrityPatchKind::AlwaysPassRel32, 6u,
                                      rep.trimmer_stock.data(), &rep.trimmer_patch);
                break;
            }
        }
    }

    // 6. K7 ntdll inline-hook memcpy dispatch:
    //    `mov rcx, [rbp+d0]; add rcx, [rbp+d0+8]; mov r8, [rbp+d0+16]; mov rdx, [rbp+d0+24];
    //     jmp <memcpy_thunk>; lea rcx, [rbp+...]; jmp <dtor_thunk>`
    if (!rep.has_ntdll_hook_memcpy) {
        for (std::size_t i = 0; i + 45u <= len; ++i) {
            if (data[i] != 0x48u || data[i + 1] != 0x8Bu || data[i + 2] != 0x8Du) continue;
            if (data[i + 7] != 0x48u || data[i + 8] != 0x03u || data[i + 9] != 0x8Du ||
                data[i + 14] != 0x4Cu || data[i + 15] != 0x8Bu || data[i + 16] != 0x85u ||
                data[i + 21] != 0x48u || data[i + 22] != 0x8Bu || data[i + 23] != 0x95u ||
                data[i + 28] != 0xE9u ||
                data[i + 33] != 0x48u || data[i + 34] != 0x8Du || data[i + 35] != 0x8Du ||
                data[i + 40] != 0xE9u) {
                continue;
            }
            std::int32_t d0 = 0, d1 = 0, d2 = 0, d3 = 0;
            std::memcpy(&d0, data + i + 3, sizeof(d0));
            std::memcpy(&d1, data + i + 10, sizeof(d1));
            std::memcpy(&d2, data + i + 17, sizeof(d2));
            std::memcpy(&d3, data + i + 24, sizeof(d3));
            if (d1 == d0 + 8 && d2 == d0 + 16 && d3 == d0 + 24) {
                rep.has_ntdll_hook_memcpy = true;
                rep.ntdll_hook_memcpy_rva = sec_va + static_cast<std::uint32_t>(i + 28u);
                std::memcpy(rep.ntdll_hook_memcpy_stock.data(), data + i + 28u, 5u);
                break;
            }
        }
    }

    // 7. K9a ntdll-hook verifier early-exit branch:
    //    `mov rcx, [rax+0xF0]` followed within 96 bytes by `test r8b, r8b` + `je <rel32>`
    //    with a large forward skip (0x1000..0x8000) over the 8-shard verifier body.
    if (!rep.has_verifier_a) {
        const std::uint8_t kLoadF0[7] = {0x48, 0x8B, 0x88, 0xF0, 0x00, 0x00, 0x00};
        for (std::size_t i = 0; i + 104u <= len; ++i) {
            if (data[i] != 0x48u || std::memcmp(data + i, kLoadF0, sizeof(kLoadF0)) != 0) continue;
            for (std::size_t p = i + 7u; p + 9u <= i + 96u; ++p) {
                if (data[p] == 0x45u && data[p + 1] == 0x84u && data[p + 2] == 0xC0u) {
                    const std::size_t q_end = std::min(len, p + 16u);
                    for (std::size_t q = p + 3u; q + 6u <= q_end; ++q) {
                        if (data[q] == 0x0Fu && data[q + 1] == 0x84u) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, data + q + 2u, sizeof(rel));
                            if (rel >= 0x1000 && rel <= 0x8000) {
                                rep.has_verifier_a = true;
                                rep.verifier_a_rva = sec_va + static_cast<std::uint32_t>(q);
                                std::memcpy(rep.verifier_a_stock.data(), data + q, 6u);
                                build_integrity_patch(IntegrityPatchKind::AlwaysPassRel32, 6u,
                                                      rep.verifier_a_stock.data(),
                                                      &rep.verifier_a_patch);
                                break;
                            }
                        }
                    }
                    if (rep.has_verifier_a) break;
                }
            }
            if (rep.has_verifier_a) break;
        }
    }

    // 8. Discover Xenuine's 5 KERNEL32 IAT wrappers (InitCS, InitCSSpin, InitCSEx,
    //    Sleep, GetProcAddress) and derive K9b (Sleep-wrapper hook verifier bypass).
    {
        // Adjacent 16-byte-aligned critical-section forwarding stubs:
        //   xor r8d, r8d; xor edx, edx; jmp +0x16; cc*6
        //   xor r8d, r8d; jmp +0x08; cc*8
        //   jmp <InitCSEx body>
        const std::uint8_t kCsTriple[33] = {
            0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE9, 0x16, 0x00, 0x00, 0x00,
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0x45, 0x33, 0xC0, 0xE9, 0x08, 0x00, 0x00, 0x00,
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xE9,
        };
        for (std::size_t i = 0; i + sizeof(kCsTriple) <= len; ++i) {
            if (data[i] != 0x45u || std::memcmp(data + i, kCsTriple, sizeof(kCsTriple)) != 0) {
                continue;
            }
            rep.k32_wrappers.init_cs_rva = sec_va + static_cast<std::uint32_t>(i);
            rep.k32_wrappers.init_cs_spin_rva = rep.k32_wrappers.init_cs_rva + 0x10u;
            rep.k32_wrappers.init_cs_ex_rva = rep.k32_wrappers.init_cs_rva + 0x20u;

            // Find the IAT hook table builder that LEAs InitCS, InitCSEx, InitCSSpin,
            // Sleep, and GetProcAddress in order.
            for (std::size_t j = 0; j + 7u <= len; ++j) {
                if ((data[j] != 0x48u && data[j] != 0x4Cu) || data[j + 1] != 0x8Du ||
                    (data[j + 2] & 0xC7u) != 0x05u) {
                    continue;
                }
                std::int32_t rel = 0;
                std::memcpy(&rel, data + j + 3u, sizeof(rel));
                const std::uint32_t target =
                    static_cast<std::uint32_t>(static_cast<std::int64_t>(sec_va + j + 7u) + rel);
                if (target != rep.k32_wrappers.init_cs_rva) continue;

                std::vector<std::uint32_t> leas;
                const std::size_t scan_end = std::min(len - 7u, j + 0x600u);
                for (std::size_t k = j; k < scan_end; ++k) {
                    if ((data[k] != 0x48u && data[k] != 0x4Cu) || data[k + 1] != 0x8Du ||
                        (data[k + 2] & 0xC7u) != 0x05u) {
                        continue;
                    }
                    std::int32_t r2 = 0;
                    std::memcpy(&r2, data + k + 3u, sizeof(r2));
                    const std::uint32_t t2 = static_cast<std::uint32_t>(
                        static_cast<std::int64_t>(sec_va + k + 7u) + r2);
                    if (t2 + 0x400u >= rep.k32_wrappers.init_cs_rva &&
                        t2 <= rep.k32_wrappers.init_cs_rva + 0x2000u) {
                        leas.push_back(t2);
                    }
                }
                if (leas.size() >= 5u &&
                    leas[0] == rep.k32_wrappers.init_cs_rva &&
                    leas[1] == rep.k32_wrappers.init_cs_ex_rva &&
                    leas[2] == rep.k32_wrappers.init_cs_spin_rva) {
                    rep.k32_wrappers.sleep_rva = leas[3];
                    rep.k32_wrappers.get_proc_address_rva = leas[4];
                    break;
                }
            }
            break;
        }
    }

    // Derive K9b directly inside the Sleep wrapper (`mov rax, [rbx+0x38]; mov rdx, rax` ->
    // jump to `mov eax, [rbp+disp32]; cmp eax, -1; jne; ...; imul rax, rax, -10000`).
    if (!rep.has_verifier_b && rep.k32_wrappers.sleep_rva >= sec_va &&
        rep.k32_wrappers.sleep_rva < sec_va + len) {
        const std::size_t sleep_off = rep.k32_wrappers.sleep_rva - sec_va;
        const std::uint8_t kVerifierHead[7] = {0x48, 0x8B, 0x43, 0x38, 0x48, 0x8B, 0xD0};
        const std::uint8_t kDelayBody[24] = {
            0x83, 0xF8, 0xFF,                                            // cmp eax, -1
            0x75, 0x0C,                                                  // jne +12
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,  // movabs rax, INT64_MIN
            0xEB, 0x07,                                                  // jmp +7
            0x48, 0x69, 0xC0, 0xF0, 0xD8, 0xFF, 0xFF,                    // imul rax, rax, -10000
        };
        std::size_t head_off = 0;
        const std::size_t head_limit = std::min(len, sleep_off + 0x100u);
        for (std::size_t i = sleep_off; i + sizeof(kVerifierHead) <= head_limit; ++i) {
            if (std::memcmp(data + i, kVerifierHead, sizeof(kVerifierHead)) == 0) {
                head_off = i;
                break;
            }
        }
        std::size_t body_off = 0;
        const std::size_t body_limit = std::min(len, sleep_off + 0x5000u);
        for (std::size_t i = head_off + 7u; head_off != 0 && i + sizeof(kDelayBody) <= body_limit;
             ++i) {
            if (std::memcmp(data + i, kDelayBody, sizeof(kDelayBody)) == 0 && i >= 6u &&
                data[i - 6u] == 0x8Bu && data[i - 5u] == 0x85u) {
                body_off = i - 6u;
                break;
            }
        }
        if (head_off != 0 && body_off > head_off) {
            rep.has_verifier_b = true;
            rep.verifier_b_rva = sec_va + static_cast<std::uint32_t>(head_off);
            rep.verifier_b_target_rva = sec_va + static_cast<std::uint32_t>(body_off);
            std::memcpy(rep.verifier_b_stock.data(), data + head_off, 7u);
            const std::int32_t rel = static_cast<std::int32_t>(
                static_cast<std::int64_t>(rep.verifier_b_target_rva) -
                static_cast<std::int64_t>(rep.verifier_b_rva + 5u));
            rep.verifier_b_patch[0] = 0xE9u;
            std::memcpy(rep.verifier_b_patch.data() + 1, &rel, sizeof(rel));
            rep.verifier_b_patch[5] = 0x90u;
            rep.verifier_b_patch[6] = 0x90u;
        }
    }

    // 9. K10 DLL MEM_IMAGE -> MEM_MAPPED remapper commit short-circuit:
    //    Entry saves r14=rcx (`4C 8B F1`), rbx=r9 (`49 8B D9`), and [rax-0x40]=r15
    //    (`4C 89 78 C0`) in any scheduler order within 32 bytes before
    //    `movzx eax, byte [rcx+disp32]` (`0F B6 81 ?? ?? 00 00`).
    //    Cleanup tail restores r15 (`4C 8B BC <sib_rsp>`) within 36 bytes before
    //    `jz +8; mov rcx, r14; jmp`.
    if (!rep.has_dll_remap_skip) {
        const std::uint8_t kMovR14Rcx[3] = {0x4C, 0x8B, 0xF1};
        const std::uint8_t kMovRbxR9[3] = {0x49, 0x8B, 0xD9};
        const std::uint8_t kSaveR15[4] = {0x4C, 0x89, 0x78, 0xC0};
        const std::uint8_t kRemapTailAnchor[6] = {0x74, 0x08, 0x49, 0x8B, 0xCE, 0xE9};
        for (std::size_t i = 32u; i + 7u <= len; ++i) {
            if (data[i] != 0x0Fu || data[i + 1] != 0xB6u || data[i + 2] != 0x81u ||
                data[i + 5] != 0x00u || data[i + 6] != 0x00u) {
                continue;
            }
            const std::size_t pre = i - 32u;
            if (!contains_bytes(data, pre, i, kMovR14Rcx, sizeof(kMovR14Rcx)) ||
                !contains_bytes(data, pre, i, kMovRbxR9, sizeof(kMovRbxR9)) ||
                !contains_bytes(data, pre, i, kSaveR15, sizeof(kSaveR15))) {
                continue;
            }
            const std::size_t site_off = i;  // `0F B6 81 <disp32>` (7 bytes)
            const std::size_t tail_end = std::min(len - sizeof(kRemapTailAnchor), site_off + 0x3000u);
            for (std::size_t t = site_off + 0x200u; t < tail_end; ++t) {
                if (std::memcmp(data + t, kRemapTailAnchor, sizeof(kRemapTailAnchor)) != 0) continue;
                // Find `mov r15, [rsp+disp32]` (`4C 8B BC <sib_rsp>`, 8 bytes) within 36 bytes
                // before `jz +8`. If the compiler scheduled `test r12b, r12b` (`45 84 E4`) after
                // `mov r15`, advance the jump target past it (`test_off + 3`) so `or al, 1`'s
                // ZF=0 reaches `jz +8` unclobbered (`r15` is untouched before `site_off`).
                const std::size_t pre_lo = (t >= 36u) ? (t - 36u) : 0u;
                for (std::size_t p = pre_lo; p + 8u <= t; ++p) {
                    if (data[p] == 0x4Cu && data[p + 1] == 0x8Bu &&
                        data[p + 2] == 0xBCu && (data[p + 3] & 0x3Fu) == 0x24u) {
                        std::size_t target_off = p;
                        for (std::size_t q = p + 8u; q + 3u <= t; ++q) {
                            if (data[q] == 0x45u && data[q + 1] == 0x84u && data[q + 2] == 0xE4u) {
                                target_off = q + 3u;
                            }
                        }
                        // Sanity check: ensure no remaining `test r8, r8` (`[40..4F] 84 <modrm>`)
                        // sits between `target_off` and `t` (`74 08`) where it could clobber ZF.
                        bool has_zf_clobber = false;
                        for (std::size_t q = target_off; q + 2u <= t; ++q) {
                            if (data[q] == 0x84u && (data[q + 1] & 0xC0u) == 0xC0u) {
                                has_zf_clobber = true;
                                break;
                            }
                        }
                        if (has_zf_clobber || target_off >= t) continue;

                        rep.has_dll_remap_skip = true;
                        rep.dll_remap_skip_rva = sec_va + static_cast<std::uint32_t>(site_off);
                        rep.dll_remap_tail_rva = sec_va + static_cast<std::uint32_t>(target_off);
                        std::memcpy(rep.dll_remap_skip_stock.data(), data + site_off, 7u);
                        // Patch: `or al, 1` (sets ZF=0 so NtClose runs) + `jmp tail`
                        const std::int32_t rel = static_cast<std::int32_t>(
                            static_cast<std::int64_t>(rep.dll_remap_tail_rva) -
                            static_cast<std::int64_t>(rep.dll_remap_skip_rva + 7u));
                        rep.dll_remap_skip_patch[0] = 0x0Cu;
                        rep.dll_remap_skip_patch[1] = 0x01u;
                        rep.dll_remap_skip_patch[2] = 0xE9u;
                        std::memcpy(rep.dll_remap_skip_patch.data() + 3, &rel, sizeof(rel));
                        break;
                    }
                }
                if (rep.has_dll_remap_skip) break;
            }
            if (rep.has_dll_remap_skip) break;
        }
    }

    // 10. All 18 MHV integrity compare/guard sites (resolved purely by masked pattern scan).
    const std::vector<MaskedPattern> kIntegritySpecs = {
        {"boot_crc_compare", IntegrityPatchKind::AlwaysPassRel32, 6, 12, false, true,
         {0x32, 0x72, 0x81, 0xF1, 0x8D, 0x0B, 0xEF, 0xF6, 0xF7, 0xD1,
          0x3B, 0xD1, 0x0F, 0x84, kAny, kAny, kAny, kAny}},

        // Handles both `xor ecx, imm; not edx; cmp edx, ecx` and `not edx; xor ecx, imm; cmp edx, ecx`.
        {"periodic_page_compare", IntegrityPatchKind::AlwaysPassRel32, 6, 8, false, false,
         {0x81, 0xF1, 0xCB, 0xD3, 0xA0, 0x89, 0x3B, 0xD1, 0x0F, 0x84, kAny, kAny, kAny, kAny}},

        {"periodic_page_compare", IntegrityPatchKind::AlwaysPassRel32, 6, 10, false, false,
         {0x81, 0xF1, 0xCB, 0xD3, 0xA0, 0x89, 0xF7, 0xD2,
          0x3B, 0xD1, 0x0F, 0x84, kAny, kAny, kAny, kAny}},

        {"periodic_page_crosscheck", IntegrityPatchKind::AlwaysPassRel32, 6, 12, false, false,
         {0x81, 0xF1, 0x92, 0xA3, 0x43, 0x89, 0x41, 0xF7, 0xD1, 0x45,
          0x3B, 0xD1, 0x0F, 0x84, kAny, kAny, kAny, kAny}},

        {"periodic_rehash_gate_a", IntegrityPatchKind::AlwaysPassRel32, 6, 10, false, false,
         {0x81, 0xF1, 0xC2, 0x60, 0x63, 0x89, 0xF7, 0xD1, 0x85, 0xC9,
          0x0F, 0x89, kAny, kAny, kAny, kAny, 0x44, 0x8B, 0xC9, 0x4C}},

        {"periodic_rehash_gate_b", IntegrityPatchKind::AlwaysPassRel32, 6, 10, false, false,
         {0x81, 0xF1, 0xC2, 0x60, 0x63, 0x89, 0xF7, 0xD1, 0x85, 0xC9,
          0x0F, 0x89, 0x09, 0x01, 0x00, 0x00, 0x4C, 0x63, 0xC1}},

        {"helper_crc_compare", IntegrityPatchKind::AlwaysPassRel32, 6, 10, true, false,
         {0x81, 0xF1, 0xE3, 0xAB, 0xBF, 0x89, 0xF7, 0xD1,
          0x3B, 0xD1, 0x0F, 0x84, 0xE7, 0x00, 0x00, 0x00}},

        {"helper_crc_compare", IntegrityPatchKind::AlwaysPassRel32, 6, 12, true, false,
         {0x81, 0xF1, 0xE3, 0xAB, 0xBF, 0x89, 0xF7, 0xD1, 0xF7, 0xD2,
          0x3B, 0xD1, 0x0F, 0x84, 0xE7, 0x00, 0x00, 0x00}},

        {"helper_crc_status_gate", IntegrityPatchKind::NeverTakeNop, 6, 12, false, false,
         {0xF2, 0xB3, 0xF6, 0xF7, 0xD0, 0x85, 0xC0, 0x0F, 0x11, 0x44,
          kSibRsp, 0x58, 0x0F, 0x88, kAny, kAny, kAny, kAny}},

        {"helper_crc_cow_verdict", IntegrityPatchKind::NeverTakeNop, 6, 12, false, false,
         {0x36, 0x45, 0x89, 0x97, 0x2C, 0x12, 0x34, 0xDB, 0xF6, 0xD0,
          0x84, 0xC0, 0x0F, 0x85, kAny, kAny, kAny, kAny}},

        {"wslock_status_gate", IntegrityPatchKind::AlwaysPassRel32, 6, 12, false, false,
         {0xF2, 0xB3, 0xF6, 0xF7, 0xD1, 0x0F, 0x11, 0x44, kSibRsp, 0x20,
          0x85, 0xC9, 0x0F, 0x89, kAny, kAny, kAny, kAny}},

        {"wslock_bit22_assert", IntegrityPatchKind::AlwaysPassRel8, 2, 12, false, false,
         {0x24, 0x01, 0x34, 0xA8, 0xF6, 0xD0,
          0x34, 0xA8, 0xF6, 0xD0, 0x84, 0xC0, 0x75, kAny}},

        {"helper_crc_f05", IntegrityPatchKind::AlwaysPassRel32, 6, 10, false, false,
         {0x81, 0xF1, 0xB5, 0x9E, 0x4C, 0x89, 0xF7, 0xD1,
          0x3B, 0xCA, 0x0F, 0x84, 0xE3, 0x00, 0x00, 0x00}},

        {"orchestrator_f05_gate", IntegrityPatchKind::AlwaysPassRel32, 6, 9, false, false,
         {0x84, 0xC0, 0x48, 0x8B, 0x7C, kSibRsp, 0x58, 0x8B, 0xDF,
          0x0F, 0x85, kAny, kAny, kAny, kAny}},

        // Covers all 3 orchestrator F04/F03/F06 gates regardless of RSP SIB randomization.
        {"orchestrator_f04_f03_f06_gate", IntegrityPatchKind::AlwaysPassRel32, 6, 10, true, false,
         {0x48, 0x8B, 0x84, kSibRsp, 0xC0, 0x00, 0x00, 0x00, 0x84, 0xC0,
          0x0F, 0x85, kAny, kAny, kAny, kAny}},

        {"post_remap_e00_gate", IntegrityPatchKind::AlwaysPassRel32, 6, 9, false, false,
         {0x48, 0x81, 0x7C, kSibRsp, 0x08, 0xF0, 0x00, 0x00, 0x00,
          0x0F, 0x82, kAny, kAny, kAny, kAny}},
    };

    std::unordered_map<std::string, std::size_t> spec_counts;
    for (const auto& spec : kIntegritySpecs) {
        const auto hits = search_masked(data, len, spec.bytes);
        if (hits.empty()) continue;
        const std::size_t take = spec.patch_all_matches ? hits.size() : 1u;
        for (std::size_t k = 0; k < take; ++k) {
            const std::size_t br_off = hits[k] + spec.branch_offset;
            if (br_off + spec.patch_len > len) continue;
            const std::uint32_t rva = sec_va + static_cast<std::uint32_t>(br_off);
            const bool already_seen = std::any_of(
                rep.integrity_sites.begin(), rep.integrity_sites.end(),
                [rva](const IntegritySite& s) { return s.rva == rva; });
            if (already_seen) continue;
            IntegritySite site{};
            const std::size_t idx = ++spec_counts[spec.name];
            site.name = spec.patch_all_matches
                            ? (std::string(spec.name) + "#" + std::to_string(idx))
                            : std::string(spec.name);
            site.rva = rva;
            site.kind = spec.kind;
            site.patch_len = spec.patch_len;
            std::memcpy(site.stock_bytes.data(), data + br_off, spec.patch_len);
            build_integrity_patch(spec.kind, spec.patch_len, site.stock_bytes.data(),
                                  &site.patch_bytes);
            if (spec.is_boot_crc && rep.boot_crc_compare_rva == 0) {
                rep.boot_crc_compare_rva = site.rva;
            }
            rep.integrity_sites.push_back(std::move(site));
        }
    }

    // 11. Discover all lazy-init CRC-32 table builders (`75 12 49 8B (CD|CF) E8 <rel32> 41 B1 01 44 88 0D`)
    //     and identify the boot MHV polynomial dynamically by finding the builder called
    //     immediately before `boot_crc_compare_rva`.
    for (std::size_t i = 0; i + 16u <= len; ++i) {
        if (data[i] != 0x75u || data[i + 1] != 0x12u ||
            data[i + 2] != 0x49u || data[i + 3] != 0x8Bu ||
            (data[i + 4] != 0xCDu && data[i + 4] != 0xCFu) ||
            data[i + 5] != 0xE8u ||
            data[i + 10] != 0x41u || data[i + 11] != 0xB1u || data[i + 12] != 0x01u ||
            data[i + 13] != 0x44u || data[i + 14] != 0x88u || data[i + 15] != 0x0Du) {
            continue;
        }
        std::int32_t rel = 0;
        std::memcpy(&rel, data + i + 6u, sizeof(rel));
        const std::int64_t target = static_cast<std::int64_t>(i + 10u) + rel;
        if (target < 0 || static_cast<std::size_t>(target) >= len) continue;

        std::uint32_t poly = 0;
        char kind = '?';
        if (extract_crc_poly(data, len, static_cast<std::size_t>(target), &poly, &kind)) {
            DiscoveredCrcPoly d{};
            d.poly = poly;
            d.builder_rva = sec_va + static_cast<std::uint32_t>(target);
            d.caller_rva = sec_va + static_cast<std::uint32_t>(i + 5u);
            d.kind = kind;
            if (!rep.has_boot_crc_poly && rep.boot_crc_compare_rva > d.caller_rva &&
                (rep.boot_crc_compare_rva - d.caller_rva) < 0x400u) {
                rep.has_boot_crc_poly = true;
                rep.boot_crc_poly = d.poly;
                rep.boot_crc_builder_rva = d.builder_rva;
            }
            rep.crc_builders.push_back(d);
        }
    }

    // 12. Pick a dead 4-byte-aligned 0xCC forge slot strictly inside a >=8-byte 0xCC run
    //     within the hashed portion of the code section (non-zero tail length).
    std::size_t last_nz = len;
    while (last_nz > 0 && data[last_nz - 1] == 0x00u) --last_nz;
    rep.xenuine_code_mhv_len = static_cast<std::uint32_t>(last_nz);

    if (rep.forge_slot_rva == 0) {
        std::size_t i = 0;
        while (i < last_nz) {
            if (data[i] != 0xCCu) {
                ++i;
                continue;
            }
            std::size_t j = i;
            while (j < last_nz && data[j] == 0xCCu) ++j;
            if (j - i >= 8u) {
                const std::size_t aligned = (i + 3u) & ~std::size_t(3u);
                if (aligned > i && aligned + 4u <= j) {
                    rep.forge_slot_rva = sec_va + static_cast<std::uint32_t>(aligned);
                    break;
                }
            }
            i = j;
        }
    }

    // 13. Discover the stream cipher seed (`mov eax, <seed>; jz <rel>; ... xor r9d, 0x29 ... rol eax, 9`).
    if (!rep.has_stream_seed) {
        for (std::size_t i = 0; i + 160u <= len; ++i) {
            if (data[i] != 0xB8u || data[i + 5] != 0x0Fu || data[i + 6] != 0x84u) continue;
            bool has_xor29 = false;
            bool has_rol9 = false;
            for (std::size_t k = i + 11u; k + 4u <= i + 160u; ++k) {
                if (data[k] == 0x41u && data[k + 1] == 0x83u &&
                    data[k + 2] == 0xF1u && data[k + 3] == 0x29u) {
                    has_xor29 = true;
                }
                if (data[k] == 0xC1u && data[k + 1] == 0xC0u && data[k + 2] == 0x09u) {
                    has_rol9 = true;
                }
            }
            if (has_xor29 && has_rol9) {
                std::memcpy(&rep.stream_seed, data + i + 1u, sizeof(rep.stream_seed));
                rep.has_stream_seed = true;
                rep.stream_decryptor_rva = sec_va + static_cast<std::uint32_t>(i);
                break;
            }
        }
    }
}

}  // namespace

bool ScanReport::ready_for_neutralization() const {
    return pe.valid && xenuine_code_sec_index >= 0 && xenuine_stub_sec_index >= 0 &&
           has_sec_no_change && has_sled && has_hooks_ab && has_validators &&
           has_trimmer && has_ntdll_hook_memcpy && has_verifier_a && has_verifier_b &&
           has_dll_remap_skip && has_boot_crc_poly && forge_slot_rva != 0 &&
           !integrity_sites.empty();
}

bool find_oep_in_text(const std::uint8_t* text_bytes, std::size_t text_len,
                      std::uint32_t text_rva, std::uint32_t* out_oep_rva) {
    if (!text_bytes || !out_oep_rva || text_len < 0x100u) return false;
    // Standard MSVC x64 default GS security cookie loaded inside `__security_init_cookie`.
    constexpr std::uint64_t kMsvcDefaultCookie = 0x00002B992DDFA232ULL;
    std::uint8_t cookie_bytes[8]{};
    std::memcpy(cookie_bytes, &kMsvcDefaultCookie, sizeof(cookie_bytes));

    // MSVC `WinMainCRTStartup` / `mainCRTStartup` thunk:
    //   48 83 EC 28          sub rsp, 0x28
    //   E8 <rel32>           call __security_init_cookie
    //   48 83 C4 28          add rsp, 0x28
    //   E9 <rel32>           jmp  __scrt_common_main_seh
    for (std::size_t i = 0; i + 18u <= text_len; ++i) {
        if (text_bytes[i] != 0x48u || text_bytes[i + 1] != 0x83u ||
            text_bytes[i + 2] != 0xECu || text_bytes[i + 3] != 0x28u ||
            text_bytes[i + 4] != 0xE8u) {
            continue;
        }
        if (text_bytes[i + 9] != 0x48u || text_bytes[i + 10] != 0x83u ||
            text_bytes[i + 11] != 0xC4u || text_bytes[i + 12] != 0x28u ||
            text_bytes[i + 13] != 0xE9u) {
            continue;
        }
        std::int32_t rel = 0;
        std::memcpy(&rel, text_bytes + i + 5u, sizeof(rel));
        const std::int64_t target = static_cast<std::int64_t>(i + 9u) + rel;
        if (target < 0 || static_cast<std::size_t>(target) + 0x80u > text_len) continue;

        const std::uint8_t* fn = text_bytes + static_cast<std::size_t>(target);
        for (std::size_t k = 0; k + 8u <= 0x80u; ++k) {
            if (std::memcmp(fn + k, cookie_bytes, 8u) == 0) {
                *out_oep_rva = text_rva + static_cast<std::uint32_t>(i);
                return true;
            }
        }
    }
    return false;
}

bool find_tls_index_in_text(const std::uint8_t* text_bytes, std::size_t text_len,
                            std::uint32_t text_rva,
                            std::uint32_t data_rva, std::uint32_t data_vsize,
                            std::uint32_t* out_tls_index_rva) {
    if (!text_bytes || !out_tls_index_rva || text_len < 32u) return false;

    std::unordered_map<std::uint32_t, std::size_t> votes;
    for (std::size_t i = 0; i + 9u <= text_len; ++i) {
        // Match `mov reg64, gs:[0x58]` (`65 48 8B <modrm> 25 58 00 00 00`).
        if (text_bytes[i] != 0x65u || text_bytes[i + 1] != 0x48u || text_bytes[i + 2] != 0x8Bu) {
            continue;
        }
        if (text_bytes[i + 4] != 0x25u || text_bytes[i + 5] != 0x58u ||
            text_bytes[i + 6] != 0x00u || text_bytes[i + 7] != 0x00u ||
            text_bytes[i + 8] != 0x00u) {
            continue;
        }
        const std::size_t back_lo = (i > 20u) ? (i - 20u) : 0u;
        for (std::size_t k = back_lo; k + 6u <= i; ++k) {
            // `mov r32, dword ptr [rip+disp32]` (`8B <mod=00,rm=101> <disp32>`)
            if (text_bytes[k] == 0x8Bu && (text_bytes[k + 1] & 0xC7u) == 0x05u) {
                std::int32_t disp = 0;
                std::memcpy(&disp, text_bytes + k + 2u, sizeof(disp));
                const std::int64_t target =
                    static_cast<std::int64_t>(text_rva + k + 6u) + disp;
                if (target >= static_cast<std::int64_t>(data_rva) &&
                    target < static_cast<std::int64_t>(data_rva + data_vsize)) {
                    ++votes[static_cast<std::uint32_t>(target)];
                }
            }
        }
    }
    if (votes.empty()) return false;
    auto best = std::max_element(votes.begin(), votes.end(),
                                 [](const auto& a, const auto& b) { return a.second < b.second; });
    *out_tls_index_rva = best->first;
    return true;
}

bool scan_executable(const std::filesystem::path& exe_path, ScanReport* out) {
    if (!out) return false;
    *out = ScanReport{};

    std::ifstream ifs(exe_path, std::ios::binary);
    if (!ifs.is_open()) return false;

    std::array<std::uint8_t, 0x2000> hdr{};
    ifs.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
    const auto hdr_got = static_cast<std::size_t>(ifs.gcount());
    if (!parse_pe_headers(hdr.data(), hdr_got, &out->pe)) return false;

    // Identify standard sections by name.
    for (std::size_t i = 0; i < out->pe.sections.size(); ++i) {
        const auto& s = out->pe.sections[i];
        if (s.name == ".text" && out->text_sec_index < 0) out->text_sec_index = static_cast<int>(i);
        if (s.name == ".rdata" && out->rdata_sec_index < 0) out->rdata_sec_index = static_cast<int>(i);
        if (s.name == ".data" && out->data_sec_index < 0) out->data_sec_index = static_cast<int>(i);
        if (s.name == ".pdata" && out->pdata_sec_index < 0) out->pdata_sec_index = static_cast<int>(i);
    }

    // Parse TLS directory and locate TLS[0] callback (which sits inside Xenuine's primary code section).
    const auto& tls_dd = out->pe.directories[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dd.VirtualAddress != 0 && tls_dd.Size >= sizeof(IMAGE_TLS_DIRECTORY64)) {
        std::uint64_t tls_off = 0;
        if (rva_to_file_offset(out->pe, tls_dd.VirtualAddress, &tls_off)) {
            IMAGE_TLS_DIRECTORY64 tls{};
            ifs.clear();
            ifs.seekg(static_cast<std::streamoff>(tls_off), std::ios::beg);
            if (ifs.read(reinterpret_cast<char*>(&tls), sizeof(tls))) {
                out->tls_dir_rva = tls_dd.VirtualAddress;
                if (tls.AddressOfCallBacks >= out->pe.image_base &&
                    tls.AddressOfCallBacks < out->pe.image_base + out->pe.size_of_image) {
                    out->tls_callbacks_rva =
                        static_cast<std::uint32_t>(tls.AddressOfCallBacks - out->pe.image_base);
                    std::uint64_t cb_off = 0;
                    if (rva_to_file_offset(out->pe, out->tls_callbacks_rva, &cb_off)) {
                        std::uint64_t cb0 = 0;
                        ifs.clear();
                        ifs.seekg(static_cast<std::streamoff>(cb_off), std::ios::beg);
                        if (ifs.read(reinterpret_cast<char*>(&cb0), sizeof(cb0)) &&
                            cb0 >= out->pe.image_base &&
                            cb0 < out->pe.image_base + out->pe.size_of_image) {
                            out->has_tls_callback = true;
                            out->tls_callback0_rva =
                                static_cast<std::uint32_t>(cb0 - out->pe.image_base);
                        }
                    }
                }
            }
        }
    }

    // Rank executable non-.text/.pubg0 sections (preferring the section containing TLS[0], then by size).
    std::vector<int> candidates;
    for (std::size_t i = 0; i < out->pe.sections.size(); ++i) {
        if (is_xenuine_exec_section(out->pe.sections[i])) {
            candidates.push_back(static_cast<int>(i));
        }
    }
    const int tls_sec =
        out->has_tls_callback ? find_section_for_rva(out->pe, out->tls_callback0_rva) : -1;
    std::sort(candidates.begin(), candidates.end(), [&](int a, int b) {
        if (a == tls_sec) return true;
        if (b == tls_sec) return false;
        return out->pe.sections[a].raw_size > out->pe.sections[b].raw_size;
    });

    for (int idx : candidates) {
        const auto& s = out->pe.sections[idx];
        std::vector<std::uint8_t> buf(s.raw_size);
        ifs.clear();
        ifs.seekg(static_cast<std::streamoff>(s.raw_offset), std::ios::beg);
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<std::size_t>(ifs.gcount());
        if (got < 64u) continue;

        scan_protector_code(buf.data(), got, s.virtual_address, s.raw_offset, *out);
        if (out->has_sled && out->xenuine_code_sec_index < 0) {
            out->xenuine_code_sec_index = idx;
            out->xenuine_code_rva = s.virtual_address;
            out->xenuine_code_size = static_cast<std::uint32_t>(got);
            break;
        }
    }

    // Resolve Hook B stub section and continuation RVA by following the `E9 rel32` jump
    // at `dispatch_entry_rva` into the secondary protector stub section.
    if (out->hook_b_rva != 0) {
        const int stub_sec = find_section_for_rva(out->pe, out->hook_b_rva);
        if (stub_sec >= 0) {
            const auto& ss = out->pe.sections[stub_sec];
            out->xenuine_stub_sec_index = stub_sec;
            out->xenuine_stub_rva = ss.virtual_address;
            out->xenuine_stub_size = ss.virtual_size;

            std::uint64_t hb_off = 0;
            if (rva_to_file_offset(out->pe, out->hook_b_rva, &hb_off)) {
                std::array<std::uint8_t, 0x48> stub{};
                ifs.clear();
                ifs.seekg(static_cast<std::streamoff>(hb_off), std::ios::beg);
                if (ifs.read(reinterpret_cast<char*>(stub.data()),
                             static_cast<std::streamsize>(stub.size()))) {
                    std::memcpy(out->hook_b_stock.data(), stub.data(), out->hook_b_stock.size());
                    // Stub ends with `sub rsp, 0x210` (`48 81 EC 10 02 00 00`) + `E9 <rel32>`.
                    for (std::size_t i = 0; i + 12u <= stub.size(); ++i) {
                        if (stub[i] == 0x48u && stub[i + 1] == 0x81u && stub[i + 2] == 0xECu &&
                            stub[i + 3] == 0x10u && stub[i + 4] == 0x02u &&
                            stub[i + 5] == 0x00u && stub[i + 6] == 0x00u &&
                            stub[i + 7] == 0xE9u) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, stub.data() + i + 8u, sizeof(rel));
                            out->hook_b_cont_rva = static_cast<std::uint32_t>(
                                static_cast<std::int64_t>(out->hook_b_rva + i + 12u) + rel);
                            out->has_hooks_ab = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    // Resolve OEP offline when `.text` is packed and the stream cipher seed was discovered.
    if (out->text_sec_index >= 0) {
        const auto& ts = out->pe.sections[out->text_sec_index];
        if (out->pe.entry_point_rva != 0) {
            out->has_oep = true;
            out->oep_rva = out->pe.entry_point_rva;
        } else if (out->has_stream_seed && ts.raw_size > 0x1000u) {
            // Read up to 24 MB of compressed `.text` (enough to inflate ~64 MB of code,
            // covering WinMainCRTStartup) and progressively expand if needed.
            constexpr std::size_t kCompChunk = 24u * 1024u * 1024u;
            const std::size_t to_read = std::min<std::size_t>(ts.raw_size, kCompChunk);
            std::vector<std::uint8_t> comp(to_read);
            ifs.clear();
            ifs.seekg(static_cast<std::streamoff>(ts.raw_offset), std::ios::beg);
            ifs.read(reinterpret_cast<char*>(comp.data()), static_cast<std::streamsize>(to_read));
            const auto got = static_cast<std::size_t>(ifs.gcount());
            if (got > 64u) {
                std::vector<std::uint8_t> dec(got);
                decrypt_xenuine_stream(comp.data(), dec.data(), got, out->stream_seed);
                if (dec[0] == 0x78u && (dec[1] == 0x9Cu || dec[1] == 0x01u || dec[1] == 0xDAu)) {
                    std::vector<std::uint8_t> inflated;
                    constexpr std::size_t kInflateLimit = 64u * 1024u * 1024u;
                    if (zlib_inflate_prefix(dec.data(), dec.size(), kInflateLimit, &inflated)) {
                        std::uint32_t oep = 0;
                        if (find_oep_in_text(inflated.data(), inflated.size(), ts.virtual_address,
                                             &oep)) {
                            out->has_oep = true;
                            out->oep_rva = oep;
                        }
                    }
                }
            }
        }
    }

    return true;
}

void print_scan_report(const ScanReport& r) {
    std::printf("PE64 Image      : ImageBase=%s  SizeOfImage=%s  Sections=%zu\n",
                hex_u64(r.pe.image_base).c_str(),
                hex_u32(r.pe.size_of_image).c_str(),
                r.pe.sections.size());
    std::printf("Entry / TLS[0]  : PE.EP=%s  TLS[0]=%s  Discovered OEP=%s (%s)\n",
                hex_u32(r.pe.entry_point_rva).c_str(),
                r.has_tls_callback ? hex_u32(r.tls_callback0_rva).c_str() : "none",
                r.has_oep ? hex_u32(r.oep_rva).c_str() : "pending-live",
                r.has_oep ? "WinMainCRTStartup" : "resolved during unpack");
    std::printf("Protector code  : sec[%d] RVA=%s  Size=%s  MHVLen=%s\n",
                r.xenuine_code_sec_index,
                hex_u32(r.xenuine_code_rva).c_str(),
                hex_u32(r.xenuine_code_size).c_str(),
                hex_u32(r.xenuine_code_mhv_len).c_str());
    std::printf("Protector stubs : sec[%d] RVA=%s  Size=%s\n",
                r.xenuine_stub_sec_index,
                hex_u32(r.xenuine_stub_rva).c_str(),
                hex_u32(r.xenuine_stub_size).c_str());
    std::printf("\nDynamic Protection Targets (0 hardcoded RVAs):\n");
    std::printf("  [K3]  SEC_NO_CHANGE selector : %s (file=%s%s)\n",
                r.has_sec_no_change ? hex_u32(r.sec_no_change_rva).c_str() : "MISS",
                hex_u64(r.sec_no_change_file_off, 8).c_str(),
                r.sec_no_change_already_patched ? ", already-patched" : "");
    std::printf("  [CP]  CreateProcessW site    : %s (disp=[rbp+0x%X])\n",
                r.has_cp_callsite ? hex_u32(r.cp_callsite_rva).c_str() : "fallback-k32",
                static_cast<unsigned>(r.cp_rbp_disp));
    std::printf("  [P1]  32-slot syscall sled   : slot0=%s  cave=%s\n",
                r.has_sled ? hex_u32(r.sled_slot0_rva).c_str() : "MISS",
                r.has_sled ? hex_u32(r.sled_cave_rva).c_str() : "MISS");
    std::printf("  [P1]  96 sled validators     : %s (span=%s, counts=%zu/%zu/%zu)\n",
                r.has_validators ? hex_u32(r.validator_start_rva).c_str() : "MISS",
                hex_u32(r.validator_span_size, 4).c_str(),
                r.validator_n0f, r.validator_n05, r.validator_nc3);
    std::printf("  [K2]  Hook A / B / Cont      : A=%s  B=%s  Cont=%s\n",
                r.has_hooks_ab ? hex_u32(r.hook_a_rva).c_str() : "MISS",
                r.has_hooks_ab ? hex_u32(r.hook_b_rva).c_str() : "MISS",
                r.has_hooks_ab ? hex_u32(r.hook_b_cont_rva).c_str() : "MISS");
    std::printf("  [K6]  RWX memory trimmer     : %s\n",
                r.has_trimmer ? hex_u32(r.trimmer_rva).c_str() : "MISS");
    std::printf("  [K7]  ntdll-hook memcpy      : %s\n",
                r.has_ntdll_hook_memcpy ? hex_u32(r.ntdll_hook_memcpy_rva).c_str() : "MISS");
    std::printf("  [K9a] ntdll verifier A       : %s\n",
                r.has_verifier_a ? hex_u32(r.verifier_a_rva).c_str() : "MISS");
    std::printf("  [K9b] Sleep verifier B       : %s -> %s\n",
                r.has_verifier_b ? hex_u32(r.verifier_b_rva).c_str() : "MISS",
                r.has_verifier_b ? hex_u32(r.verifier_b_target_rva).c_str() : "MISS");
    std::printf("  [K10] DLL remapper skip      : %s -> %s\n",
                r.has_dll_remap_skip ? hex_u32(r.dll_remap_skip_rva).c_str() : "MISS",
                r.has_dll_remap_skip ? hex_u32(r.dll_remap_tail_rva).c_str() : "MISS");
    std::printf("  [CRC] Boot MHV polynomial    : %s (builder=%s, total builders=%zu)\n",
                r.has_boot_crc_poly ? hex_u32(r.boot_crc_poly).c_str() : "MISS",
                r.has_boot_crc_poly ? hex_u32(r.boot_crc_builder_rva).c_str() : "MISS",
                r.crc_builders.size());
    std::printf("  [CRC] Dead 0xCC forge slot   : %s\n",
                r.forge_slot_rva ? hex_u32(r.forge_slot_rva).c_str() : "MISS");
    std::printf("  [STR] Stream cipher seed     : %s (decryptor=%s)\n",
                r.has_stream_seed ? hex_u32(r.stream_seed).c_str() : "MISS",
                r.has_stream_seed ? hex_u32(r.stream_decryptor_rva).c_str() : "MISS");
    std::printf("  [IAT] KERNEL32 wrappers      : InitCS=%s  Spin=%s  Ex=%s  Sleep=%s  GPA=%s\n",
                hex_u32(r.k32_wrappers.init_cs_rva).c_str(),
                hex_u32(r.k32_wrappers.init_cs_spin_rva).c_str(),
                hex_u32(r.k32_wrappers.init_cs_ex_rva).c_str(),
                hex_u32(r.k32_wrappers.sleep_rva).c_str(),
                hex_u32(r.k32_wrappers.get_proc_address_rva).c_str());
    std::printf("  [K1]  MHV integrity sites    : %zu discovered\n", r.integrity_sites.size());
    for (std::size_t i = 0; i < r.integrity_sites.size(); ++i) {
        const auto& s = r.integrity_sites[i];
        std::printf("        #%02zu  %-26s  RVA=%s  len=%u\n",
                    i + 1u, s.name.c_str(), hex_u32(s.rva).c_str(),
                    static_cast<unsigned>(s.patch_len));
    }
    std::printf("\nStatus: %s\n",
                r.ready_for_neutralization() ? "READY (all protection stages resolved dynamically)"
                                             : "INCOMPLETE (one or more required targets missing)");
}

}  // namespace xenu
