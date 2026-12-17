#include "scanner.h"

#include "zlib_inflate.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

namespace xenu {
namespace {

bool is_xenuine_exec_section(const SectionInfo& s) {
    if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) return false;
    if (s.name == ".text" || s.name == ".pubg0") return false;
    return s.raw_size > 0;
}

std::uint32_t load_u32(const std::uint8_t* p) {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::int32_t load_i32(const std::uint8_t* p) {
    std::int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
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

bool contains_u32(const std::uint8_t* data, std::size_t start, std::size_t end,
                  std::uint32_t val) {
    std::uint8_t bytes[4]{};
    std::memcpy(bytes, &val, sizeof(bytes));
    return contains_bytes(data, start, end, bytes, sizeof(bytes));
}

std::vector<std::size_t> find_all_u32(const std::uint8_t* data, std::size_t len,
                                      std::uint32_t val) {
    std::vector<std::size_t> out;
    if (len < 4u) return out;
    const auto b0 = static_cast<std::uint8_t>(val & 0xFFu);
    const auto b1 = static_cast<std::uint8_t>((val >> 8u) & 0xFFu);
    const auto b2 = static_cast<std::uint8_t>((val >> 16u) & 0xFFu);
    const auto b3 = static_cast<std::uint8_t>((val >> 24u) & 0xFFu);
    for (std::size_t i = 0; i + 4u <= len; ++i) {
        if (data[i] == b0 && data[i + 1u] == b1 && data[i + 2u] == b2 && data[i + 3u] == b3) {
            out.push_back(i);
        }
    }
    return out;
}

// Checks whether `[start, end)` contains a register-to-register 32-bit `cmp`
// (`[40..4F]? (39|3B) <C0..FF>`).
bool contains_reg_cmp(const std::uint8_t* data, std::size_t start, std::size_t end) {
    for (std::size_t i = start; i + 2u <= end; ++i) {
        if ((data[i] == 0x39u || data[i] == 0x3Bu) && data[i + 1u] >= 0xC0u) {
            return true;
        }
    }
    return false;
}

// Checks whether `[start, end)` contains a 32-bit `not reg32` (`[40..4F]? F7 D0..D7`).
bool contains_not32(const std::uint8_t* data, std::size_t start, std::size_t end) {
    for (std::size_t i = start; i + 2u <= end; ++i) {
        if (data[i] == 0xF7u && data[i + 1u] >= 0xD0u && data[i + 1u] <= 0xD7u) {
            return true;
        }
    }
    return false;
}

// Checks whether `[start, end)` contains a 32-bit `test reg32, reg32` (`[40..4F]? 85 C0..FF`).
bool contains_test32(const std::uint8_t* data, std::size_t start, std::size_t end) {
    for (std::size_t i = start; i + 2u <= end; ++i) {
        if (data[i] == 0x85u && data[i + 1u] >= 0xC0u) {
            return true;
        }
    }
    return false;
}

// Matches a 32-bit `mov reg32, imm32` (`B8..BF <imm32>` or `[40..4F] B8..BF <imm32>`)
// whose immediate starts at `imm_off`. Returns the instruction start offset in `*out_start`.
bool match_mov_reg32_imm32(const std::uint8_t* data, std::size_t imm_off,
                           std::size_t* out_start) {
    if (imm_off < 1u) return false;
    const std::uint8_t op = data[imm_off - 1u];
    if (op < 0xB8u || op > 0xBFu) return false;
    if (imm_off >= 2u && data[imm_off - 2u] >= 0x40u && data[imm_off - 2u] <= 0x4Fu) {
        *out_start = imm_off - 2u;
    } else {
        *out_start = imm_off - 1u;
    }
    return true;
}

// Matches an 8-bit `test reg8, reg8` (`[40..4F]? 84 C0..FF`) immediately followed by
// `0F <jcc_op> <rel32>`. Returns instruction end, branch offset, and branch target.
bool match_test8_jcc32(const std::uint8_t* data, std::size_t len, std::size_t pos,
                       std::uint8_t jcc_op, std::size_t* out_end, std::size_t* out_branch,
                       std::int64_t* out_target) {
    std::size_t p = pos;
    if (p < len && data[p] >= 0x40u && data[p] <= 0x4Fu) {
        ++p;
    }
    if (p + 8u > len) return false;
    if (data[p] != 0x84u || data[p + 1u] < 0xC0u) return false;
    if (data[p + 2u] != 0x0Fu || data[p + 3u] != jcc_op) return false;
    const std::int32_t rel = load_i32(data + p + 4u);
    *out_branch = p + 2u;
    *out_end = p + 8u;
    *out_target = static_cast<std::int64_t>(p + 8u) + rel;
    return true;
}

// Matches a contiguous 8-byte flag-preserving `mov reg64, [rsp+disp32]`.
bool is_mov_reg64_rsp_disp32(const std::uint8_t* p) {
    return (p[0] == 0x48u || p[0] == 0x4Cu) &&
           p[1] == 0x8Bu &&
           (p[2] & 0xC7u) == 0x84u &&
           (p[3] & 0x3Fu) == 0x24u;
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

// Matches the 9-byte obfuscated head of the sec[13] dispatcher stub:
// `48 8D <mod=10> ?? ?? ?? ?? EB FA` (`lea reg64, [reg64 + imm32]; jmp $-6`).
bool match_disp2_head_9(const std::uint8_t* p) {
    return p[0] == 0x48u && p[1] == 0x8Du && (p[2] & 0xC0u) == 0x80u &&
           p[7] == 0xEBu && p[8] == 0xFAu;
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
    const std::int32_t rel = load_i32(stock + 2u) + 1;
    (*out)[0] = 0xE9u;
    std::memcpy(out->data() + 1u, &rel, sizeof(rel));
    if (len >= 6u) (*out)[5] = 0x90u;
}

void add_integrity_site(ScanReport& rep, const std::uint8_t* data, std::size_t len,
                        std::uint32_t sec_va, const std::string& name,
                        IntegrityPatchKind kind, std::uint8_t patch_len,
                        std::size_t br_off, bool is_boot_crc = false) {
    if (br_off + patch_len > len) return;
    const std::uint32_t rva = sec_va + static_cast<std::uint32_t>(br_off);
    const bool already_seen = std::any_of(
        rep.integrity_sites.begin(), rep.integrity_sites.end(),
        [rva](const IntegritySite& s) { return s.rva == rva; });
    if (already_seen) return;

    IntegritySite site{};
    site.name = name;
    site.rva = rva;
    site.kind = kind;
    site.patch_len = patch_len;
    std::memcpy(site.stock_bytes.data(), data + br_off, patch_len);
    build_integrity_patch(kind, patch_len, site.stock_bytes.data(), &site.patch_bytes);
    if (is_boot_crc && rep.boot_crc_compare_rva == 0) {
        rep.boot_crc_compare_rva = site.rva;
    }
    rep.integrity_sites.push_back(std::move(site));
}

// Extracts a CRC-32 polynomial from a slicing-by-4 table builder function.
//   Type A: `test al, 1; jz +5; xor eax, <imm32>; shr eax, 1` -> poly = imm32 >> 1
//   Type B: unrolled `[41]? 81 F0..F7 <poly>` / `35 <poly>` repeating >= 2 times
//           (and >= 6 times when scanning directly without a caller).
bool extract_crc_poly(const std::uint8_t* data, std::size_t len,
                      std::size_t builder_off, std::size_t min_type_b_repeats,
                      std::uint32_t* out_poly, char* out_kind) {
    if (builder_off >= len) return false;
    const std::size_t limit = std::min(len, builder_off + 192u);

    for (std::size_t i = builder_off; i + 11u <= limit; ++i) {
        if (data[i] == 0xA8u && data[i + 1u] == 0x01u &&
            data[i + 2u] == 0x74u && data[i + 3u] == 0x05u &&
            data[i + 4u] == 0x35u &&
            data[i + 9u] == 0xD1u && data[i + 10u] == 0xE8u) {
            const std::uint32_t imm = load_u32(data + i + 5u);
            if (out_poly) *out_poly = imm >> 1u;
            if (out_kind) *out_kind = 'A';
            return true;
        }
    }

    // Type B: count repeated `xor reg32, <poly>` immediates (`[41]? 81 F0..F7` or `35`).
    std::unordered_map<std::uint32_t, std::size_t> counts;
    for (std::size_t i = builder_off; i + 5u <= limit;) {
        std::uint32_t imm = 0;
        std::size_t step = 1u;
        bool matched = false;
        if (i + 7u <= limit && data[i] == 0x41u && data[i + 1u] == 0x81u &&
            data[i + 2u] >= 0xF0u && data[i + 2u] <= 0xF7u) {
            imm = load_u32(data + i + 3u);
            step = 7u;
            matched = true;
        } else if (i + 6u <= limit && data[i] == 0x81u &&
                   data[i + 1u] >= 0xF0u && data[i + 1u] <= 0xF7u) {
            imm = load_u32(data + i + 2u);
            step = 6u;
            matched = true;
        } else if (data[i] == 0x35u) {
            imm = load_u32(data + i + 1u);
            step = 5u;
            matched = true;
        }
        if (matched && imm != 0u && imm != 0xFFFFFFFFu) {
            const std::size_t c = ++counts[imm];
            if (c >= min_type_b_repeats) {
                if (out_poly) *out_poly = imm;
                if (out_kind) *out_kind = 'B';
                return true;
            }
        }
        i += step;
    }
    return false;
}

// Scans all 18 MHV integrity compare/guard sites using semantic anchor predicates
// with zero hardcoded `rel32` branch targets, zero hardcoded stack offsets, and
// order-/register-agnostic matching.
void scan_mhv_integrity_sites(const std::uint8_t* data, std::size_t len,
                              std::uint32_t sec_va, ScanReport& rep) {
    // 1. boot_crc_compare:
    //    `0x72326AEE` + `0xF6EF0B8D` within 16B + `not` + reg-reg `cmp` + `0F 84`.
    for (std::size_t pos : find_all_u32(data, len, 0x72326AEEu)) {
        const std::size_t w_lo = pos + 4u;
        const std::size_t w_hi = std::min(len, pos + 20u);
        std::size_t p2 = len;
        for (std::size_t k = w_lo; k + 4u <= w_hi; ++k) {
            if (load_u32(data + k) == 0xF6EF0B8Du) {
                p2 = k;
                break;
            }
        }
        if (p2 == len) continue;
        const std::size_t after = p2 + 4u;
        const std::size_t j_hi = std::min(len, after + 12u);
        for (std::size_t j = after; j + 6u <= j_hi; ++j) {
            if (data[j] == 0x0Fu && data[j + 1u] == 0x84u &&
                contains_not32(data, after, j) && contains_reg_cmp(data, after, j)) {
                add_integrity_site(rep, data, len, sec_va, "boot_crc_compare",
                                   IntegrityPatchKind::AlwaysPassRel32, 6u, j,
                                   /*is_boot_crc=*/true);
                break;
            }
        }
        if (rep.boot_crc_compare_rva != 0) break;
    }

    // 2. periodic_page_compare:
    //    `0x89D4740D` & `0x89A0D3CB` within 20B (any order/reg) + reg-reg `cmp` + `0F 84`.
    {
        bool found = false;
        for (std::size_t pos : find_all_u32(data, len, 0x89D4740Du)) {
            const std::size_t lo = (pos >= 20u) ? (pos - 20u) : 0u;
            const std::size_t hi = std::min(len, pos + 24u);
            std::size_t p2 = len;
            for (std::size_t k = lo; k + 4u <= hi; ++k) {
                if (load_u32(data + k) == 0x89A0D3CBu) {
                    p2 = k;
                    break;
                }
            }
            if (p2 == len) continue;
            const std::size_t after = std::max(pos, p2) + 4u;
            const std::size_t j_hi = std::min(len, after + 12u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] == 0x0Fu && data[j + 1u] == 0x84u &&
                    contains_reg_cmp(data, after, j)) {
                    add_integrity_site(rep, data, len, sec_va, "periodic_page_compare",
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
    }

    // 3. periodic_page_crosscheck:
    //    `0x8943A392` + `not` + reg-reg `cmp` + `0F 84 <rel32 >= 0x100>`.
    {
        bool found = false;
        for (std::size_t pos : find_all_u32(data, len, 0x8943A392u)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 14u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || data[j + 1u] != 0x84u) continue;
                const std::int32_t rel = load_i32(data + j + 2u);
                if (rel < 0x100 || rel > 0x1000) continue;
                if (contains_not32(data, after, j) && contains_reg_cmp(data, after, j)) {
                    add_integrity_site(rep, data, len, sec_va, "periodic_page_crosscheck",
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
    }

    // 4 & 5. periodic_rehash_gate_a & periodic_rehash_gate_b (2 sites):
    //    Anchor on `0x896360C2` + within 18B (`not` + `test` + `0F 89 <rel32 in 0x80..0x300>`)
    //    + fail body[:32] contains BOTH `44 8B C9` (`mov r9d, ecx`) AND `4C 63 C1`
    //    (`movsxd r8, ecx`) in any order, excluding `@pass[:16]` containing `44 8B CF`.
    {
        constexpr std::uint8_t kMovR9dEcx[3] = {0x44, 0x8B, 0xC9};
        constexpr std::uint8_t kMovsxdR8Ecx[3] = {0x4C, 0x63, 0xC1};
        constexpr std::uint8_t kExclMovR9dEdi[3] = {0x44, 0x8B, 0xCF};
        std::size_t rehash_idx = 0;
        for (std::size_t pos : find_all_u32(data, len, 0x896360C2u)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 18u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || data[j + 1u] != 0x89u) continue;
                const std::int32_t rel = load_i32(data + j + 2u);
                if (rel < 0x80 || rel > 0x300) continue;
                if (!contains_not32(data, after, j) || !contains_test32(data, after, j)) continue;

                const std::size_t fail_lo = j + 6u;
                const std::size_t fail_hi = std::min(len, fail_lo + 32u);
                if (!contains_bytes(data, fail_lo, fail_hi, kMovR9dEcx, sizeof(kMovR9dEcx)) ||
                    !contains_bytes(data, fail_lo, fail_hi, kMovsxdR8Ecx, sizeof(kMovsxdR8Ecx))) {
                    continue;
                }
                const std::int64_t tgt = static_cast<std::int64_t>(fail_lo) + rel;
                if (tgt < 0 || static_cast<std::size_t>(tgt) + 16u > len) continue;
                const auto pass_lo = static_cast<std::size_t>(tgt);
                if (contains_bytes(data, pass_lo, pass_lo + 16u, kExclMovR9dEdi,
                                   sizeof(kExclMovR9dEdi))) {
                    continue;
                }
                const std::string name =
                    (rehash_idx == 0u) ? "periodic_rehash_gate_a"
                    : (rehash_idx == 1u) ? "periodic_rehash_gate_b"
                    : ("periodic_rehash_gate#" + std::to_string(rehash_idx + 1u));
                ++rehash_idx;
                add_integrity_site(rep, data, len, sec_va, name,
                                   IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                break;
            }
        }
    }

    // 6..8. helper_crc_compare (3 sites):
    //    Anchor on `0x89BFABE3` + within 12B (`not` in any order + reg-reg `cmp` + `0F 84 <any rel32>`)
    //    + fail body[:24] has `mov ecx, 3` (`B9 03 00 00 00`) & `[rsp+disp32] = 0xCF5BF0F5`
    //    (`C7 84 <sib_rsp> <sdisp> F5 F0 5B CF`) + semantic pre/pass pair:
    //      - (`0x89F72790` in pre[-24..0] & `0xD8D26E57` in @pass[:28] & sdisp == 0x80) OR
    //      - (`0x894C9EB5` in pre[-24..0] & `0xD87F2F94` in @pass[:28] & `[rbp+0x1660]` (`85 60 16 00 00`) in @pass[:28]).
    {
        constexpr std::uint8_t kMovEcx3[5] = {0xB9, 0x03, 0x00, 0x00, 0x00};
        constexpr std::uint8_t kRbp1660[5] = {0x85, 0x60, 0x16, 0x00, 0x00};
        std::size_t hcrc_idx = 0;
        for (std::size_t pos : find_all_u32(data, len, 0x89BFABE3u)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 12u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || data[j + 1u] != 0x84u) continue;
                const std::int32_t rel = load_i32(data + j + 2u);
                if (rel <= 0 || rel > 0x400) continue;
                if (!contains_not32(data, after, j) || !contains_reg_cmp(data, after, j)) continue;

                const std::size_t fail_lo = j + 6u;
                const std::size_t fail_hi = std::min(len, fail_lo + 24u);
                if (!contains_bytes(data, fail_lo, fail_hi, kMovEcx3, sizeof(kMovEcx3))) {
                    continue;
                }

                bool has_store = false;
                std::int32_t sdisp = 0;
                for (std::size_t k = fail_lo; k + 11u <= fail_hi; ++k) {
                    if (data[k] == 0xC7u && data[k + 1u] == 0x84u &&
                        (data[k + 2u] & 0x3Fu) == 0x24u &&
                        load_u32(data + k + 7u) == 0xCF5BF0F5u) {
                        sdisp = load_i32(data + k + 3u);
                        has_store = true;
                        break;
                    }
                }
                if (!has_store) continue;

                const std::int64_t tgt = static_cast<std::int64_t>(fail_lo) + rel;
                if (tgt < 0 || static_cast<std::size_t>(tgt) + 28u > len) continue;
                const auto pass_lo = static_cast<std::size_t>(tgt);
                const std::size_t pass_hi = pass_lo + 28u;
                const std::size_t pre_lo = (pos >= 24u) ? (pos - 24u) : 0u;

                const bool pair_a =
                    contains_u32(data, pre_lo, pos, 0x89F72790u) &&
                    contains_u32(data, pass_lo, pass_hi, 0xD8D26E57u) &&
                    sdisp == 0x80;
                const bool pair_b =
                    contains_u32(data, pre_lo, pos, 0x894C9EB5u) &&
                    contains_u32(data, pass_lo, pass_hi, 0xD87F2F94u) &&
                    contains_bytes(data, pass_lo, pass_hi, kRbp1660, sizeof(kRbp1660));
                if (!pair_a && !pair_b) continue;

                ++hcrc_idx;
                add_integrity_site(rep, data, len, sec_va,
                                   "helper_crc_compare#" + std::to_string(hcrc_idx),
                                   IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                break;
            }
        }
    }

    // 9 & 11. helper_crc_status_gate (`0F 88` js -> NOP) & wslock_status_gate (`0F 89` jns -> jmp):
    //    Anchor on `0xF6B3F2FF` + within 20B (`not` + `test` + `movups` `0F 11` in ANY order,
    //    ANY stack offset) + `0F 88` / `0F 89`.
    {
        constexpr std::uint8_t kMovups[2] = {0x0F, 0x11};
        bool found_hcrc_status = false;
        bool found_wslock_status = false;
        for (std::size_t pos : find_all_u32(data, len, 0xF6B3F2FFu)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 22u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || (data[j + 1u] != 0x88u && data[j + 1u] != 0x89u)) {
                    continue;
                }
                if (!contains_not32(data, after, j) || !contains_test32(data, after, j) ||
                    !contains_bytes(data, after, j, kMovups, sizeof(kMovups))) {
                    continue;
                }
                if (data[j + 1u] == 0x88u && !found_hcrc_status) {
                    add_integrity_site(rep, data, len, sec_va, "helper_crc_status_gate",
                                       IntegrityPatchKind::NeverTakeNop, 6u, j);
                    found_hcrc_status = true;
                } else if (data[j + 1u] == 0x89u && !found_wslock_status) {
                    add_integrity_site(rep, data, len, sec_va, "wslock_status_gate",
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                    found_wslock_status = true;
                }
                break;
            }
            if (found_hcrc_status && found_wslock_status) break;
        }
    }

    // 10. helper_crc_cow_verdict:
    //    `0x97894536` (unique 1 hit in 12 MB) + within 14B `F6` (`not`) + `84` (`test`) + `0F 85`.
    {
        bool found = false;
        for (std::size_t pos : find_all_u32(data, len, 0x97894536u)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 16u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || data[j + 1u] != 0x85u) continue;
                bool has_not8 = false;
                bool has_test8 = false;
                for (std::size_t k = after; k + 2u <= j; ++k) {
                    if (data[k] == 0xF6u && data[k + 1u] >= 0xD0u && data[k + 1u] <= 0xD7u) {
                        has_not8 = true;
                    }
                    if (data[k] == 0x84u && data[k + 1u] >= 0xC0u) {
                        has_test8 = true;
                    }
                }
                if (has_not8 && has_test8) {
                    add_integrity_site(rep, data, len, sec_va, "helper_crc_cow_verdict",
                                       IntegrityPatchKind::NeverTakeNop, 6u, j);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
    }

    // 12. wslock_bit22_assert:
    //    `34 A8 F6 D0 34 A8 F6 D0` (unique) + `84 <C0..FF>` + (`75 rel8` or `0F 85 rel32`).
    {
        constexpr std::uint8_t kBit22Anchor[8] = {
            0x34, 0xA8, 0xF6, 0xD0, 0x34, 0xA8, 0xF6, 0xD0};
        for (std::size_t i = 0; i + sizeof(kBit22Anchor) + 4u <= len; ++i) {
            if (data[i] != 0x34u ||
                std::memcmp(data + i, kBit22Anchor, sizeof(kBit22Anchor)) != 0) {
                continue;
            }
            const std::size_t after = i + sizeof(kBit22Anchor);
            if (data[after] != 0x84u || data[after + 1u] < 0xC0u) continue;
            const std::size_t br = after + 2u;
            if (br + 2u <= len && data[br] == 0x75u) {
                add_integrity_site(rep, data, len, sec_va, "wslock_bit22_assert",
                                   IntegrityPatchKind::AlwaysPassRel8, 2u, br);
                break;
            }
            if (br + 6u <= len && data[br] == 0x0Fu && data[br + 1u] == 0x85u) {
                add_integrity_site(rep, data, len, sec_va, "wslock_bit22_assert",
                                   IntegrityPatchKind::AlwaysPassRel32, 6u, br);
                break;
            }
        }
    }

    // 13. helper_crc_f05:
    //    `0x894C9EB5` + within 12B (`not` + reg-reg `cmp` + `0F 84 <rel32 in 0x80..0x200>`)
    //    + `@pass[:24]` contains `mov esi, 0x20` (`BE 20 00 00 00`).
    {
        constexpr std::uint8_t kMovEsi20[5] = {0xBE, 0x20, 0x00, 0x00, 0x00};
        bool found = false;
        for (std::size_t pos : find_all_u32(data, len, 0x894C9EB5u)) {
            const std::size_t after = pos + 4u;
            const std::size_t j_hi = std::min(len, after + 12u);
            for (std::size_t j = after; j + 6u <= j_hi; ++j) {
                if (data[j] != 0x0Fu || data[j + 1u] != 0x84u) continue;
                const std::int32_t rel = load_i32(data + j + 2u);
                if (rel < 0x80 || rel > 0x200) continue;
                if (!contains_not32(data, after, j) || !contains_reg_cmp(data, after, j)) continue;
                const std::int64_t tgt = static_cast<std::int64_t>(j + 6u) + rel;
                if (tgt < 0 || static_cast<std::size_t>(tgt) + 24u > len) continue;
                const auto pass_lo = static_cast<std::size_t>(tgt);
                if (contains_bytes(data, pass_lo, pass_lo + 24u, kMovEsi20, sizeof(kMovEsi20))) {
                    add_integrity_site(rep, data, len, sec_va, "helper_crc_f05",
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, j);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
    }

    // 14..17. orchestrator_f05 / f04 / f03 / f06 aggregate gates (unified 4/4):
    //    Post-branch anchor `mov ecx, 0xAFCB4FF5` (`B9 F5 4F CB AF`) preceded within 20B
    //    by `test r9, r9; jne rel8` (`4D 85 C9 75 ??`), immediately preceded by `0F 85 <rel32>`.
    {
        constexpr std::uint8_t kMovEcxHash[5] = {0xB9, 0xF5, 0x4F, 0xCB, 0xAF};
        constexpr std::uint8_t kTestR9Jne[4] = {0x4D, 0x85, 0xC9, 0x75};
        std::size_t orch_idx = 0;
        for (std::size_t i = 20u; i + sizeof(kMovEcxHash) <= len; ++i) {
            if (data[i] != 0xB9u ||
                std::memcmp(data + i, kMovEcxHash, sizeof(kMovEcxHash)) != 0) {
                continue;
            }
            const std::size_t lo = (i >= 20u) ? (i - 20u) : 6u;
            for (std::size_t t = lo; t + sizeof(kTestR9Jne) < i; ++t) {
                if (std::memcmp(data + t, kTestR9Jne, sizeof(kTestR9Jne)) != 0) continue;
                if (t < 6u) continue;
                const std::size_t br = t - 6u;
                if (data[br] == 0x0Fu && data[br + 1u] == 0x85u) {
                    ++orch_idx;
                    add_integrity_site(rep, data, len, sec_va,
                                       "orchestrator_gate#" + std::to_string(orch_idx),
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, br);
                    break;
                }
            }
        }
    }

    // 18. post_remap_e00_gate:
    //    Unique post-branch constant `0xCF0FD015` preceded within 16B by `0F 82 <rel32>`.
    {
        bool found = false;
        for (std::size_t pos : find_all_u32(data, len, 0xCF0FD015u)) {
            const std::size_t lo = (pos >= 16u) ? (pos - 16u) : 0u;
            for (std::size_t br = pos; br >= lo + 6u; --br) {
                const std::size_t cand = br - 6u;
                if (data[cand] == 0x0Fu && data[cand + 1u] == 0x82u) {
                    add_integrity_site(rep, data, len, sec_va, "post_remap_e00_gate",
                                       IntegrityPatchKind::AlwaysPassRel32, 6u, cand);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
    }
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
    // 1. SEC_NO_CHANGE selector (K3) — symmetric, order- & register-agnostic scan:
    //    Matches `{0x04400000|0x04000000}` and `{0x08400000|0x08000000}` in EITHER order
    //    within 20B (both `[40..4F]? B8..BF <imm32>`), followed within +12B by `cmove/cmovne`
    //    (`0F 44` or `0F 45`), preceded by either a 2B (`74/75/EB/90 90`) or 6B (`0F 84/85 rel32`)
    //    branch.
    if (!rep.has_sec_no_change) {
        for (std::size_t i = 6u; i + 4u <= len; ++i) {
            const std::uint32_t imm1 = load_u32(data + i);
            const bool imm1_is_04 = (imm1 == 0x04400000u || imm1 == 0x04000000u);
            const bool imm1_is_08 = (imm1 == 0x08400000u || imm1 == 0x08000000u);
            if (!imm1_is_04 && !imm1_is_08) continue;

            std::size_t mov1_start = 0;
            if (!match_mov_reg32_imm32(data, i, &mov1_start) || mov1_start < 2u) continue;

            std::size_t jcc_off = 0;
            std::uint8_t jcc_len = 0;
            bool jcc_already_nop_or_jmp = false;

            // Check 2-byte short branch (`74/75/EB <rel8>`) or `90 90`.
            if (mov1_start >= 2u) {
                const std::uint8_t j0 = data[mov1_start - 2u];
                const std::uint8_t j1 = data[mov1_start - 1u];
                const bool is_br2 =
                    (j0 == 0x74u || j0 == 0x75u || j0 == 0xEBu) && (j1 >= 0x0Bu && j1 <= 0x24u);
                const bool is_nop2 = (j0 == 0x90u && j1 == 0x90u);
                if (is_br2 || is_nop2) {
                    jcc_off = mov1_start - 2u;
                    jcc_len = 2u;
                    jcc_already_nop_or_jmp = (is_nop2 || j0 == 0xEBu);
                }
            }
            // Check 6-byte near branch (`0F 84/85 <rel32>`) or 6x `90`.
            if (jcc_len == 0 && mov1_start >= 6u) {
                const std::size_t c6 = mov1_start - 6u;
                if (data[c6] == 0x0Fu && (data[c6 + 1u] == 0x84u || data[c6 + 1u] == 0x85u)) {
                    const std::int32_t rel = load_i32(data + c6 + 2u);
                    if (rel >= 0x0B && rel <= 0x40) {
                        jcc_off = c6;
                        jcc_len = 6u;
                    }
                } else if (data[c6] == 0x90u && data[c6 + 1u] == 0x90u &&
                           data[c6 + 2u] == 0x90u && data[c6 + 3u] == 0x90u &&
                           data[c6 + 4u] == 0x90u && data[c6 + 5u] == 0x90u) {
                    jcc_off = c6;
                    jcc_len = 6u;
                    jcc_already_nop_or_jmp = true;
                }
            }
            if (jcc_len == 0) continue;

            const std::size_t imm2_lo = i + 4u;
            const std::size_t imm2_hi = std::min(len, i + 24u);
            bool found_pair = false;
            for (std::size_t j = imm2_lo; j + 4u <= imm2_hi; ++j) {
                const std::uint32_t imm2 = load_u32(data + j);
                const bool partner_ok = imm1_is_04
                                            ? (imm2 == 0x08400000u || imm2 == 0x08000000u)
                                            : (imm2 == 0x04400000u || imm2 == 0x04000000u);
                if (!partner_ok) continue;

                std::size_t mov2_start = 0;
                if (!match_mov_reg32_imm32(data, j, &mov2_start) || mov2_start < i + 4u) continue;

                const std::size_t cmov_lo = j + 4u;
                const std::size_t cmov_hi = std::min(len, j + 16u);
                bool has_cmov = false;
                for (std::size_t k = cmov_lo; k + 2u <= cmov_hi; ++k) {
                    if (data[k] == 0x0Fu && (data[k + 1u] == 0x44u || data[k + 1u] == 0x45u)) {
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
                rep.sec_no_change_jcc_len = jcc_len;
                rep.sec_no_change_len = static_cast<std::uint8_t>(span_len);
                std::memcpy(rep.sec_no_change_stock.data(), data + jcc_off, span_len);
                std::memcpy(rep.sec_no_change_patch.data(), data + jcc_off, span_len);
                std::memset(rep.sec_no_change_patch.data(), 0x90, jcc_len);
                rep.sec_no_change_patch[(i + 2u) - jcc_off] &= static_cast<std::uint8_t>(~0x40u);
                rep.sec_no_change_patch[(j + 2u) - jcc_off] &= static_cast<std::uint8_t>(~0x40u);
                rep.sec_no_change_already_patched =
                    jcc_already_nop_or_jmp &&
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
            if (data[i] != 0x44u || data[i + 1u] != 0x89u || data[i + 2u] != 0x8Du) continue;
            if (data[i + 7u] != 0x45u || data[i + 8u] != 0x33u || data[i + 9u] != 0xC9u ||
                data[i + 10u] != 0x44u || data[i + 11u] != 0x89u || data[i + 12u] != 0x95u ||
                data[i + 17u] != 0x89u || data[i + 18u] != 0x44u ||
                (data[i + 19u] & 0x3Fu) != 0x24u || data[i + 20u] != 0x20u ||
                data[i + 21u] != 0xFFu || data[i + 22u] != 0x95u) {
                continue;
            }
            const std::int32_t d0 = load_i32(data + i + 3u);
            const std::int32_t d1 = load_i32(data + i + 13u);
            const std::int32_t d2 = load_i32(data + i + 23u);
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
            if (data[i] != 0xFFu || data[i + 1u] != 0x95u) continue;
            const std::int32_t d = load_i32(data + i + 2u);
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
                if ((data[k + 1u] & 0xC7u) != 0x44u || (data[k + 2u] & 0x3Fu) != 0x24u) continue;
                const std::uint8_t disp8 = data[k + 3u];
                const bool has_rex_w = (k > win_lo) && ((data[k - 1u] & 0xF8u) == 0x48u);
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

    // 3. Direct-syscall 32-slot `0F 05 C3` sled + nearest backward 0xCC cave (up to 120B back
    //    so dynamic `direct_slots` can chain all 32 slots via rel8 hops) + Hook A.
    if (!rep.has_sled) {
        std::array<std::uint8_t, kSledSlotCount * kSledSlotStride> sled_pat{};
        for (std::size_t k = 0; k < kSledSlotCount; ++k) {
            sled_pat[k * 3u + 0u] = 0x0Fu;
            sled_pat[k * 3u + 1u] = 0x05u;
            sled_pat[k * 3u + 2u] = 0xC3u;
        }
        for (std::size_t i = 0; i + sled_pat.size() <= len; ++i) {
            if (data[i] != 0x0Fu || data[i + 1u] != 0x05u || data[i + 2u] != 0xC3u) continue;
            if (std::memcmp(data + i, sled_pat.data(), sled_pat.size()) != 0) continue;

            // Find closest >=5-byte 0xCC run within rel8 reach behind slot 0 (up to 120B).
            const std::size_t max_back = std::min<std::size_t>(i, 120u);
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
                        const std::int32_t rel = load_i32(data + t + kSledTailLen + 1u);
                        rep.hook_b_rva = static_cast<std::uint32_t>(
                            static_cast<std::int64_t>(rep.dispatch_entry_rva + 5u) + rel);
                        break;
                    }
                }
                break;
            }
        }
    }

    // 4. Sled 32x3 byte-validator cluster (`[41]? not reg; [41]? cmp reg, ~0x0F/~0x05/~0xC3; jne`)
    //    supporting optional `0x41` REX prefix (matching `rex_b` + `reg` consistency) and both
    //    `75 rel8` and `0F 85 rel32` on the `~0xC3` check.
    if (!rep.has_validators) {
        struct ValidatorHit {
            std::size_t off = 0;
            std::size_t end = 0;
        };
        std::vector<ValidatorHit> h0f, h05, hc3;
        for (std::size_t i = 0; i + 10u <= len;) {
            std::size_t pos = i;
            const bool rex_not = (data[pos] == 0x41u);
            if (rex_not) ++pos;
            if (pos + 2u > len || data[pos] != 0xF7u ||
                data[pos + 1u] < 0xD0u || data[pos + 1u] > 0xD7u) {
                ++i;
                continue;
            }
            const std::uint8_t reg = data[pos + 1u] & 7u;
            std::size_t cpos = pos + 2u;
            const bool rex_cmp = (cpos < len && data[cpos] == 0x41u);
            if (rex_cmp) ++cpos;
            if (rex_cmp != rex_not || cpos + 5u > len) {
                ++i;
                continue;
            }
            if (data[cpos] == 0x83u &&
                data[cpos + 1u] == static_cast<std::uint8_t>(0xF8u | reg) &&
                cpos + 9u <= len && data[cpos + 3u] == 0x0Fu && data[cpos + 4u] == 0x85u) {
                if (data[cpos + 2u] == 0xF0u) {
                    h0f.push_back({i, cpos + 9u});
                    i = cpos + 9u;
                    continue;
                }
                if (data[cpos + 2u] == 0xFAu) {
                    h05.push_back({i, cpos + 9u});
                    i = cpos + 9u;
                    continue;
                }
            } else if (data[cpos] == 0x81u &&
                       data[cpos + 1u] == static_cast<std::uint8_t>(0xF8u | reg) &&
                       cpos + 8u <= len &&
                       data[cpos + 2u] == 0x3Cu && data[cpos + 3u] == 0xFFu &&
                       data[cpos + 4u] == 0xFFu && data[cpos + 5u] == 0xFFu) {
                if (data[cpos + 6u] == 0x75u) {
                    hc3.push_back({i, cpos + 8u});
                    i = cpos + 8u;
                    continue;
                }
                if (cpos + 12u <= len && data[cpos + 6u] == 0x0Fu && data[cpos + 7u] == 0x85u) {
                    hc3.push_back({i, cpos + 12u});
                    i = cpos + 12u;
                    continue;
                }
            }
            ++i;
        }
        if (h0f.size() >= kSledSlotCount) {
            for (std::size_t s = 0; s + kSledSlotCount <= h0f.size(); ++s) {
                const std::size_t first = h0f[s].off;
                const std::size_t last = h0f[s + kSledSlotCount - 1u].off;
                if (last - first > 0x10000u) continue;
                const std::size_t lo = (first > 0x200u) ? (first - 0x200u) : 0u;
                const std::size_t hi = std::min(len, last + 0x400u);

                std::size_t n0f = 0, n05 = 0, nc3 = 0;
                std::size_t min_off = len, max_off = 0;
                auto count_in = [&](const std::vector<ValidatorHit>& v, std::size_t& cnt) {
                    for (const auto& h : v) {
                        if (h.off >= lo && h.off < hi) {
                            ++cnt;
                            min_off = std::min(min_off, h.off);
                            max_off = std::max(max_off, h.end);
                        }
                    }
                };
                count_in(h0f, n0f);
                count_in(h05, n05);
                count_in(hc3, nc3);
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
    //    Three consecutive conditional branches (`test r8,r8; jne T`, `test r8,r8; je T`,
    //    `test r8,r8; jne T`) for ANY 8-bit register (`[40..4F]? 84 C0..FF`) converging on
    //    the exact same "do not strip" exit target.
    if (!rep.has_trimmer) {
        for (std::size_t i = 0; i + 64u <= len; ++i) {
            if (i > 0 && data[i - 1u] >= 0x40u && data[i - 1u] <= 0x4Fu && data[i] == 0x84u) {
                continue;  // already evaluated from its REX prefix
            }
            std::size_t end1 = 0, br1 = 0;
            std::int64_t t1 = 0;
            if (!match_test8_jcc32(data, len, i, 0x85u, &end1, &br1, &t1)) continue;
            if (t1 <= static_cast<std::int64_t>(i + 32u) || t1 >= static_cast<std::int64_t>(len)) {
                continue;
            }
            bool matched_all = false;
            const std::size_t s2_end = std::min(len, i + 44u);
            for (std::size_t p2 = end1; p2 < s2_end; ++p2) {
                std::size_t end2 = 0, br2 = 0;
                std::int64_t t2 = 0;
                if (!match_test8_jcc32(data, len, p2, 0x84u, &end2, &br2, &t2) || t2 != t1) {
                    continue;
                }
                const std::size_t s3_end = std::min(len, p2 + 36u);
                for (std::size_t p3 = end2; p3 < s3_end; ++p3) {
                    std::size_t end3 = 0, br3 = 0;
                    std::int64_t t3 = 0;
                    if (match_test8_jcc32(data, len, p3, 0x85u, &end3, &br3, &t3) && t3 == t1) {
                        matched_all = true;
                        break;
                    }
                }
                if (matched_all) break;
            }
            if (matched_all) {
                rep.has_trimmer = true;
                rep.trimmer_rva = sec_va + static_cast<std::uint32_t>(br1);
                std::memcpy(rep.trimmer_stock.data(), data + br1, 6u);
                build_integrity_patch(IntegrityPatchKind::AlwaysPassRel32, 6u,
                                      rep.trimmer_stock.data(), &rep.trimmer_patch);
                break;
            }
        }
    }

    // 6. K7 ntdll inline-hook memcpy dispatch:
    //    Anchor on `E9 <rel32>; lea rcx, [rbp+disp32]; E9 <rel32>` preceded within 28B by
    //    4 `[rbp+disp32]` ops whose sorted displacements form `{d0, d0+8, d0+16, d0+24}` in
    //    ANY scheduler order.
    if (!rep.has_ntdll_hook_memcpy) {
        for (std::size_t i = 28u; i + 17u <= len; ++i) {
            if (data[i] != 0xE9u ||
                data[i + 5u] != 0x48u || data[i + 6u] != 0x8Du || data[i + 7u] != 0x8Du ||
                data[i + 12u] != 0xE9u) {
                continue;
            }
            std::array<std::int32_t, 4> disps{};
            std::size_t count = 0;
            for (std::size_t k = i - 28u; k + 7u <= i && count < 4u;) {
                if ((data[k] == 0x48u || data[k] == 0x4Cu) &&
                    (data[k + 1u] == 0x8Bu || data[k + 1u] == 0x03u) &&
                    (data[k + 2u] & 0xC7u) == 0x85u) {
                    disps[count++] = load_i32(data + k + 3u);
                    k += 7u;
                } else {
                    ++k;
                }
            }
            if (count == 4u) {
                std::sort(disps.begin(), disps.end());
                if (disps[1] == disps[0] + 8 &&
                    disps[2] == disps[0] + 16 &&
                    disps[3] == disps[0] + 24) {
                    rep.has_ntdll_hook_memcpy = true;
                    rep.ntdll_hook_memcpy_rva = sec_va + static_cast<std::uint32_t>(i);
                    std::memcpy(rep.ntdll_hook_memcpy_stock.data(), data + i, 5u);
                    break;
                }
            }
        }
    }

    // 7. K9a ntdll-hook verifier early-exit branch:
    //    Relaxed `mov reg64, [reg64+0xF0]` (`48 8B [80..BF] F0 00 00 00`) followed within
    //    112 bytes by `test r8b, r8b` (`45 84 C0`) + `je <rel32>` (`rel in [0x800, 0x10000]`).
    if (!rep.has_verifier_a) {
        for (std::size_t i = 0; i + 120u <= len; ++i) {
            if (data[i] != 0x48u || data[i + 1u] != 0x8Bu ||
                data[i + 2u] < 0x80u || data[i + 2u] > 0xBFu ||
                data[i + 3u] != 0xF0u || data[i + 4u] != 0x00u ||
                data[i + 5u] != 0x00u || data[i + 6u] != 0x00u) {
                continue;
            }
            const std::size_t p_hi = std::min(len, i + 112u);
            for (std::size_t p = i + 7u; p + 9u <= p_hi; ++p) {
                if (data[p] != 0x45u || data[p + 1u] != 0x84u || data[p + 2u] != 0xC0u) {
                    continue;
                }
                const std::size_t q_hi = std::min(len, p + 16u);
                for (std::size_t q = p + 3u; q + 6u <= q_hi; ++q) {
                    if (data[q] == 0x0Fu && data[q + 1u] == 0x84u) {
                        const std::int32_t rel = load_i32(data + q + 2u);
                        if (rel >= 0x800 && rel <= 0x10000) {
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
            if (rep.has_verifier_a) break;
        }
    }

    // 8. Discover Xenuine's 5 KERNEL32 IAT wrappers (InitCS, InitCSSpin, InitCSEx,
    //    Sleep, GetProcAddress) for IAT reconstruction.
    {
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

            for (std::size_t j = 0; j + 7u <= len; ++j) {
                if ((data[j] != 0x48u && data[j] != 0x4Cu) || data[j + 1u] != 0x8Du ||
                    (data[j + 2u] & 0xC7u) != 0x05u) {
                    continue;
                }
                const std::int32_t rel = load_i32(data + j + 3u);
                const std::uint32_t target =
                    static_cast<std::uint32_t>(static_cast<std::int64_t>(sec_va + j + 7u) + rel);
                if (target != rep.k32_wrappers.init_cs_rva) continue;

                std::vector<std::uint32_t> leas;
                const std::size_t scan_end = std::min(len - 7u, j + 0x600u);
                for (std::size_t k = j; k < scan_end; ++k) {
                    if ((data[k] != 0x48u && data[k] != 0x4Cu) || data[k + 1u] != 0x8Du ||
                        (data[k + 2u] & 0xC7u) != 0x05u) {
                        continue;
                    }
                    const std::int32_t r2 = load_i32(data + k + 3u);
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

    // Derive K9b (Sleep-wrapper hook verifier bypass):
    //   Primary: inside the discovered `Sleep` wrapper if resolved.
    //   Direct fallback (independent of `kCsTriple` / IAT table order): anchor directly on
    //   `cmp eax, -1; jne ??; movabs rax, INT64_MIN; jmp ??; imul rax, rax, -10000`
    //   preceded by `mov eax, [rbp+disp32]` (`8B 85`) and search backward within `0x5000`
    //   for `mov rax, [rbx+0x38]; mov rdx, rax` (`48 8B 43 38 48 8B D0`).
    {
        constexpr std::uint8_t kVerifierHead[7] = {0x48, 0x8B, 0x43, 0x38, 0x48, 0x8B, 0xD0};
        constexpr std::uint8_t kInt64Min[10] = {
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80};
        constexpr std::uint8_t kImulNeg10k[7] = {0x48, 0x69, 0xC0, 0xF0, 0xD8, 0xFF, 0xFF};

        auto match_delay_body = [&](std::size_t off) -> bool {
            if (off < 6u || off + 24u > len) return false;
            return data[off - 6u] == 0x8Bu && data[off - 5u] == 0x85u &&
                   data[off] == 0x83u && data[off + 1u] == 0xF8u && data[off + 2u] == 0xFFu &&
                   data[off + 3u] == 0x75u &&
                   std::memcmp(data + off + 5u, kInt64Min, sizeof(kInt64Min)) == 0 &&
                   data[off + 15u] == 0xEBu &&
                   std::memcmp(data + off + 17u, kImulNeg10k, sizeof(kImulNeg10k)) == 0;
        };

        auto commit_k9b = [&](std::size_t head_off, std::size_t body_off) {
            rep.has_verifier_b = true;
            rep.verifier_b_rva = sec_va + static_cast<std::uint32_t>(head_off);
            rep.verifier_b_target_rva = sec_va + static_cast<std::uint32_t>(body_off);
            std::memcpy(rep.verifier_b_stock.data(), data + head_off, 7u);
            const std::int32_t rel = static_cast<std::int32_t>(
                static_cast<std::int64_t>(rep.verifier_b_target_rva) -
                static_cast<std::int64_t>(rep.verifier_b_rva + 5u));
            rep.verifier_b_patch[0] = 0xE9u;
            std::memcpy(rep.verifier_b_patch.data() + 1u, &rel, sizeof(rel));
            rep.verifier_b_patch[5] = 0x90u;
            rep.verifier_b_patch[6] = 0x90u;
        };

        if (!rep.has_verifier_b && rep.k32_wrappers.sleep_rva >= sec_va &&
            rep.k32_wrappers.sleep_rva < sec_va + len) {
            const std::size_t sleep_off = rep.k32_wrappers.sleep_rva - sec_va;
            std::size_t head_off = 0;
            const std::size_t head_limit = std::min(len, sleep_off + 0x100u);
            for (std::size_t i = sleep_off; i + sizeof(kVerifierHead) <= head_limit; ++i) {
                if (std::memcmp(data + i, kVerifierHead, sizeof(kVerifierHead)) == 0) {
                    head_off = i;
                    break;
                }
            }
            if (head_off != 0) {
                const std::size_t body_limit = std::min(len, sleep_off + 0x5000u);
                for (std::size_t i = head_off + 7u; i + 24u <= body_limit; ++i) {
                    if (match_delay_body(i)) {
                        commit_k9b(head_off, i - 6u);
                        break;
                    }
                }
            }
        }

        // Direct fallback anchored on `imul rax, rax, -10000` (unique across section).
        if (!rep.has_verifier_b) {
            for (std::size_t i = 23u; i + sizeof(kImulNeg10k) <= len; ++i) {
                if (data[i] != 0x48u ||
                    std::memcmp(data + i, kImulNeg10k, sizeof(kImulNeg10k)) != 0) {
                    continue;
                }
                const std::size_t cmp_off = i - 17u;
                if (!match_delay_body(cmp_off)) continue;
                const std::size_t body_off = cmp_off - 6u;
                const std::size_t lo = (body_off >= 0x5000u) ? (body_off - 0x5000u) : 0u;
                for (std::size_t h = body_off; h >= lo + sizeof(kVerifierHead); --h) {
                    const std::size_t cand = h - sizeof(kVerifierHead);
                    if (std::memcmp(data + cand, kVerifierHead, sizeof(kVerifierHead)) == 0) {
                        commit_k9b(cand, body_off);
                        break;
                    }
                }
                if (rep.has_verifier_b) break;
            }
        }
    }

    // 9. K10 DLL MEM_IMAGE -> MEM_MAPPED remapper commit short-circuit:
    //    Prologue requires `mov r14, rcx` (`4C 8B F1`) and `mov rbx, r9` (`49 8B D9`)
    //    within 40B before `movzx eax, byte [rcx+disp32]` (`0F B6 81 ?? ?? 00 00`) — no
    //    fragile `[rax-0x40]` stack-offset assumption. Cleanup tail walks backward from
    //    `74 08 49 8B CE E9` across contiguous 8-byte flag-preserving `mov reg64, [rsp+disp32]`
    //    restores so no interleaved `test` can ever clobber `ZF=0` from `or al, 1`.
    if (!rep.has_dll_remap_skip) {
        constexpr std::uint8_t kMovR14Rcx[3] = {0x4C, 0x8B, 0xF1};
        constexpr std::uint8_t kMovRbxR9[3] = {0x49, 0x8B, 0xD9};
        constexpr std::uint8_t kRemapTailAnchor[6] = {0x74, 0x08, 0x49, 0x8B, 0xCE, 0xE9};
        for (std::size_t i = 40u; i + 7u <= len; ++i) {
            if (data[i] != 0x0Fu || data[i + 1u] != 0xB6u || data[i + 2u] != 0x81u ||
                data[i + 5u] != 0x00u || data[i + 6u] != 0x00u) {
                continue;
            }
            const std::size_t pre = i - 40u;
            if (!contains_bytes(data, pre, i, kMovR14Rcx, sizeof(kMovR14Rcx)) ||
                !contains_bytes(data, pre, i, kMovRbxR9, sizeof(kMovRbxR9))) {
                continue;
            }
            const std::size_t site_off = i;  // `0F B6 81 <disp32>` (7 bytes)
            const std::size_t tail_end =
                std::min(len - sizeof(kRemapTailAnchor), site_off + 0x3000u);
            for (std::size_t t = site_off + 0x200u; t < tail_end; ++t) {
                if (std::memcmp(data + t, kRemapTailAnchor, sizeof(kRemapTailAnchor)) != 0) {
                    continue;
                }
                const std::size_t pre_lo = (t >= 48u) ? (t - 48u) : 0u;
                bool has_r15_restore = false;
                for (std::size_t p = pre_lo; p + 8u <= t; ++p) {
                    if (data[p] == 0x4Cu && data[p + 1u] == 0x8Bu &&
                        data[p + 2u] == 0xBCu && (data[p + 3u] & 0x3Fu) == 0x24u) {
                        has_r15_restore = true;
                        break;
                    }
                }
                if (!has_r15_restore) continue;

                // Walk backward from `74 08` across contiguous flag-preserving
                // `mov reg64, [rsp+disp32]` restores (`rsi` + `rdi` must be restored).
                std::size_t target_off = t;
                bool restores_rsi = false;
                bool restores_rdi = false;
                while (target_off >= pre_lo + 8u &&
                       is_mov_reg64_rsp_disp32(data + target_off - 8u)) {
                    target_off -= 8u;
                    const std::uint8_t* ins = data + target_off;
                    if (ins[0] == 0x48u && ins[2] == 0xB4u) restores_rsi = true;
                    if (ins[0] == 0x48u && ins[2] == 0xBCu) restores_rdi = true;
                }
                if (target_off == t || !restores_rsi || !restores_rdi) continue;

                rep.has_dll_remap_skip = true;
                rep.dll_remap_skip_rva = sec_va + static_cast<std::uint32_t>(site_off);
                rep.dll_remap_tail_rva = sec_va + static_cast<std::uint32_t>(target_off);
                std::memcpy(rep.dll_remap_skip_stock.data(), data + site_off, 7u);
                // Patch: `or al, 1` (sets ZF=0 so NtClose runs) + `jmp target_off`
                const std::int32_t rel = static_cast<std::int32_t>(
                    static_cast<std::int64_t>(rep.dll_remap_tail_rva) -
                    static_cast<std::int64_t>(rep.dll_remap_skip_rva + 7u));
                rep.dll_remap_skip_patch[0] = 0x0Cu;
                rep.dll_remap_skip_patch[1] = 0x01u;
                rep.dll_remap_skip_patch[2] = 0xE9u;
                std::memcpy(rep.dll_remap_skip_patch.data() + 3u, &rel, sizeof(rel));
                break;
            }
            if (rep.has_dll_remap_skip) break;
        }
    }

    // 10. All 18 MHV integrity compare/guard sites (semantic anchors, zero hardcoded rel32/stack).
    scan_mhv_integrity_sites(data, len, sec_va, rep);

    // 11. Discover CRC-32 table builders directly (zero caller-stub register assumptions) and
    //     structurally bind the boot MHV polynomial (P3) via any `E8` call within
    //     `[boot_crc_compare - 0x400, boot_crc_compare]` targeting a CRC builder.
    {
        std::unordered_set<std::uint32_t> seen_builders;

        // First: structural P3 binding directly from `boot_crc_compare` neighborhood.
        if (!rep.has_boot_crc_poly && rep.boot_crc_compare_rva >= sec_va &&
            rep.boot_crc_compare_rva < sec_va + len) {
            const std::size_t boot_off = rep.boot_crc_compare_rva - sec_va;
            const std::size_t call_lo = (boot_off >= 0x400u) ? (boot_off - 0x400u) : 0u;
            for (std::size_t k = boot_off; k > call_lo; --k) {
                const std::size_t pos = k - 1u;
                if (data[pos] != 0xE8u || pos + 5u > boot_off) continue;
                const std::int32_t rel = load_i32(data + pos + 1u);
                const std::int64_t target = static_cast<std::int64_t>(pos + 5u) + rel;
                if (target < 0 || static_cast<std::size_t>(target) >= len) continue;
                std::uint32_t poly = 0;
                char kind = '?';
                if (extract_crc_poly(data, len, static_cast<std::size_t>(target), 2u, &poly,
                                     &kind)) {
                    DiscoveredCrcPoly d{};
                    d.poly = poly;
                    d.builder_rva = sec_va + static_cast<std::uint32_t>(target);
                    d.caller_rva = sec_va + static_cast<std::uint32_t>(pos);
                    d.kind = kind;
                    rep.has_boot_crc_poly = true;
                    rep.boot_crc_poly = d.poly;
                    rep.boot_crc_builder_rva = d.builder_rva;
                    seen_builders.insert(d.builder_rva);
                    rep.crc_builders.push_back(d);
                    break;
                }
            }
        }

        // Second: direct unrolled-loop scan over the section for all Type-A and Type-B builders.
        for (std::size_t i = 0; i + 11u <= len;) {
            // Type A: `A8 01 74 05 35 <imm32> D1 E8` repeating >= 2 times within 128B.
            if (data[i] == 0xA8u && data[i + 1u] == 0x01u &&
                data[i + 2u] == 0x74u && data[i + 3u] == 0x05u &&
                data[i + 4u] == 0x35u &&
                data[i + 9u] == 0xD1u && data[i + 10u] == 0xE8u) {
                const std::size_t end = std::min(len, i + 128u);
                if (contains_bytes(data, i + 11u, end, data + i, 11u)) {
                    const std::uint32_t poly = load_u32(data + i + 5u) >> 1u;
                    const std::uint32_t brva = sec_va + static_cast<std::uint32_t>(i);
                    if (seen_builders.insert(brva).second) {
                        rep.crc_builders.push_back({poly, brva, 0u, 'A'});
                    }
                    i += 192u;
                    continue;
                }
            }
            // Type B: `[41]? 81 F0..F7 <poly>` repeating >= 6 times within 160B.
            std::size_t op_off = i;
            if (data[op_off] == 0x41u && op_off + 7u <= len) ++op_off;
            if (op_off + 6u <= len && data[op_off] == 0x81u &&
                data[op_off + 1u] >= 0xF0u && data[op_off + 1u] <= 0xF7u) {
                const std::uint32_t poly = load_u32(data + op_off + 2u);
                if (poly != 0u && poly != 0xFFFFFFFFu) {
                    std::size_t repeats = 0;
                    const std::size_t end = std::min(len, i + 160u);
                    for (std::size_t k = i; k + 5u <= end;) {
                        if (k + 7u <= end && data[k] == 0x41u && data[k + 1u] == 0x81u &&
                            data[k + 2u] >= 0xF0u && data[k + 2u] <= 0xF7u &&
                            load_u32(data + k + 3u) == poly) {
                            ++repeats;
                            k += 7u;
                        } else if (k + 6u <= end && data[k] == 0x81u &&
                                   data[k + 1u] >= 0xF0u && data[k + 1u] <= 0xF7u &&
                                   load_u32(data + k + 2u) == poly) {
                            ++repeats;
                            k += 6u;
                        } else if (data[k] == 0x35u && load_u32(data + k + 1u) == poly) {
                            ++repeats;
                            k += 5u;
                        } else {
                            ++k;
                        }
                    }
                    if (repeats >= 6u) {
                        const std::uint32_t brva = sec_va + static_cast<std::uint32_t>(i);
                        const bool dup_nearby = std::any_of(
                            rep.crc_builders.begin(), rep.crc_builders.end(),
                            [brva, poly](const DiscoveredCrcPoly& d) {
                                return d.poly == poly &&
                                       ((brva >= d.builder_rva && brva - d.builder_rva < 0x100u) ||
                                        (d.builder_rva >= brva && d.builder_rva - brva < 0x100u));
                            });
                        if (!dup_nearby && seen_builders.insert(brva).second) {
                            rep.crc_builders.push_back({poly, brva, 0u, 'B'});
                        }
                        i += 192u;
                        continue;
                    }
                }
            }
            ++i;
        }
    }

    // 12. Pick a dead 4-byte-aligned 0xCC forge slot strictly inside a >=8-byte 0xCC run
    //     within the hashed portion of the code section (non-zero tail length).
    std::size_t last_nz = len;
    while (last_nz > 0 && data[last_nz - 1u] == 0x00u) --last_nz;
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

    // 13. Discover the stream cipher seed (relaxed register & branch encoding):
    //     `B8..BF <seed>` + (`0F 84/85 rel32` or `74/75 rel8`) + within 180B
    //     `83 F0..F7 29` (`xor reg32, 0x29`) + `C1 C0..C7 09` (`rol reg32, 9`).
    if (!rep.has_stream_seed) {
        for (std::size_t i = 0; i + 180u <= len; ++i) {
            if (data[i] < 0xB8u || data[i] > 0xBFu) continue;
            std::size_t body_start = 0;
            if (data[i + 5u] == 0x0Fu && (data[i + 6u] == 0x84u || data[i + 6u] == 0x85u)) {
                body_start = i + 11u;
            } else if (data[i + 5u] == 0x74u || data[i + 5u] == 0x75u) {
                body_start = i + 7u;
            } else {
                continue;
            }
            bool has_xor29 = false;
            bool has_rol9 = false;
            const std::size_t win_end = std::min(len, i + 180u);
            for (std::size_t k = body_start; k + 3u <= win_end; ++k) {
                if (data[k] == 0x83u && data[k + 1u] >= 0xF0u && data[k + 1u] <= 0xF7u &&
                    data[k + 2u] == 0x29u) {
                    has_xor29 = true;
                }
                if (data[k] == 0xC1u && data[k + 1u] >= 0xC0u && data[k + 1u] <= 0xC7u &&
                    data[k + 2u] == 0x09u) {
                    has_rol9 = true;
                }
            }
            if (has_xor29 && has_rol9) {
                rep.stream_seed = load_u32(data + i + 1u);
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
    //   48 83 EC <imm8>      sub rsp, imm8
    //   E8 <rel32>           call __security_init_cookie
    //   48 83 C4 <imm8>      add rsp, imm8   (same stack frame delta)
    //   E9 <rel32>           jmp  __scrt_common_main_seh
    // Requires a single unique candidate matching the default GS cookie.
    std::size_t match_count = 0;
    std::uint32_t matched_rva = 0;
    for (std::size_t i = 0; i + 18u <= text_len; ++i) {
        if (text_bytes[i] != 0x48u || text_bytes[i + 1u] != 0x83u ||
            text_bytes[i + 2u] != 0xECu || text_bytes[i + 4u] != 0xE8u) {
            continue;
        }
        if (text_bytes[i + 9u] != 0x48u || text_bytes[i + 10u] != 0x83u ||
            text_bytes[i + 11u] != 0xC4u || text_bytes[i + 12u] != text_bytes[i + 3u] ||
            text_bytes[i + 13u] != 0xE9u) {
            continue;
        }
        const std::int32_t rel = load_i32(text_bytes + i + 5u);
        const std::int64_t target = static_cast<std::int64_t>(i + 9u) + rel;
        if (target < 0 || static_cast<std::size_t>(target) + 0x80u > text_len) continue;

        const std::uint8_t* fn = text_bytes + static_cast<std::size_t>(target);
        bool has_cookie = false;
        for (std::size_t k = 0; k + 8u <= 0x80u; ++k) {
            if (std::memcmp(fn + k, cookie_bytes, 8u) == 0) {
                has_cookie = true;
                break;
            }
        }
        if (has_cookie) {
            matched_rva = text_rva + static_cast<std::uint32_t>(i);
            ++match_count;
            if (match_count > 1u) return false;
        }
    }
    if (match_count == 1u) {
        *out_oep_rva = matched_rva;
        return true;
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
        if (text_bytes[i] != 0x65u || text_bytes[i + 1u] != 0x48u || text_bytes[i + 2u] != 0x8Bu) {
            continue;
        }
        if (text_bytes[i + 4u] != 0x25u || text_bytes[i + 5u] != 0x58u ||
            text_bytes[i + 6u] != 0x00u || text_bytes[i + 7u] != 0x00u ||
            text_bytes[i + 8u] != 0x00u) {
            continue;
        }
        const std::size_t back_lo = (i > 20u) ? (i - 20u) : 0u;
        for (std::size_t k = back_lo; k + 6u <= i; ++k) {
            // `mov r32, dword ptr [rip+disp32]` (`8B <mod=00,rm=101> <disp32>`)
            if (text_bytes[k] == 0x8Bu && (text_bytes[k + 1u] & 0xC7u) == 0x05u) {
                const std::int32_t disp = load_i32(text_bytes + k + 2u);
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

    // Resolve Hook B stub section, dynamic `sub rsp, imm32` frame size, and continuation RVA
    // by following the `E9 rel32` jump at `dispatch_entry_rva` into the secondary stub section.
    if (out->hook_b_rva != 0) {
        const int stub_sec = find_section_for_rva(out->pe, out->hook_b_rva);
        if (stub_sec >= 0) {
            const auto& ss = out->pe.sections[stub_sec];
            out->xenuine_stub_sec_index = stub_sec;
            out->xenuine_stub_rva = ss.virtual_address;
            out->xenuine_stub_size = ss.virtual_size;

            std::uint64_t hb_off = 0;
            if (rva_to_file_offset(out->pe, out->hook_b_rva, &hb_off)) {
                std::array<std::uint8_t, 0x60> stub{};
                ifs.clear();
                ifs.seekg(static_cast<std::streamoff>(hb_off), std::ios::beg);
                ifs.read(reinterpret_cast<char*>(stub.data()),
                         static_cast<std::streamsize>(stub.size()));
                const auto stub_got = static_cast<std::size_t>(ifs.gcount());
                if (stub_got >= 0x20u && match_disp2_head_9(stub.data())) {
                    std::memcpy(out->hook_b_stock.data(), stub.data(), out->hook_b_stock.size());
                    // Scan `sub rsp, <imm32>; jmp <rel32>` (`48 81 EC <imm32> E9 <rel32>`),
                    // validating that the continuation begins with `51 48 B9` (`push rcx; movabs rcx`).
                    for (std::size_t i = 0; i + 12u <= stub_got; ++i) {
                        if (stub[i] != 0x48u || stub[i + 1u] != 0x81u || stub[i + 2u] != 0xECu ||
                            stub[i + 7u] != 0xE9u) {
                            continue;
                        }
                        const std::uint32_t frame_sz = load_u32(stub.data() + i + 3u);
                        if (frame_sz == 0u || frame_sz > 0x10000u || (frame_sz & 7u) != 0u) {
                            continue;
                        }
                        const std::int32_t rel = load_i32(stub.data() + i + 8u);
                        const std::uint32_t cont_rva = static_cast<std::uint32_t>(
                            static_cast<std::int64_t>(out->hook_b_rva + i + 12u) + rel);
                        std::uint64_t cont_off = 0;
                        std::uint8_t cont_head[3]{};
                        if (!rva_to_file_offset(out->pe, cont_rva, &cont_off)) continue;
                        ifs.clear();
                        ifs.seekg(static_cast<std::streamoff>(cont_off), std::ios::beg);
                        if (!ifs.read(reinterpret_cast<char*>(cont_head), sizeof(cont_head))) {
                            continue;
                        }
                        if (cont_head[0] == 0x51u && cont_head[1] == 0x48u &&
                            cont_head[2] == 0xB9u) {
                            out->hook_b_frame_size = frame_sz;
                            out->hook_b_cont_rva = cont_rva;
                            out->has_hooks_ab = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    // Resolve OEP offline when `.text` is packed and the stream cipher seed was discovered.
    // Progressive chunked inflate fallback: 64 MB (fast path) -> 128 MB -> full `.text`.
    if (out->text_sec_index >= 0) {
        const auto& ts = out->pe.sections[out->text_sec_index];
        if (out->pe.entry_point_rva != 0) {
            out->has_oep = true;
            out->oep_rva = out->pe.entry_point_rva;
        } else if (out->has_stream_seed && ts.raw_size > 0x1000u) {
            struct InflateTier {
                std::size_t comp_limit;
                std::size_t out_limit;
            };
            const std::size_t full_out =
                std::max<std::size_t>(ts.virtual_size, ts.raw_size);
            const std::array<InflateTier, 3> tiers = {{
                {24u * 1024u * 1024u, 64u * 1024u * 1024u},
                {64u * 1024u * 1024u, 128u * 1024u * 1024u},
                {ts.raw_size, full_out},
            }};

            std::vector<std::uint8_t> comp;
            std::vector<std::uint8_t> dec;
            std::vector<std::uint8_t> inflated;

            for (const auto& tier : tiers) {
                const std::size_t to_read = std::min<std::size_t>(ts.raw_size, tier.comp_limit);
                if (to_read <= comp.size() && !comp.empty()) {
                    // Already read full compressed stream in a previous tier; only increase inflate cap.
                } else {
                    comp.resize(to_read);
                    ifs.clear();
                    ifs.seekg(static_cast<std::streamoff>(ts.raw_offset), std::ios::beg);
                    ifs.read(reinterpret_cast<char*>(comp.data()),
                             static_cast<std::streamsize>(to_read));
                    const auto got = static_cast<std::size_t>(ifs.gcount());
                    comp.resize(got);
                    if (got <= 64u) break;
                    dec.resize(got);
                    decrypt_xenuine_stream(comp.data(), dec.data(), got, out->stream_seed);
                    if (dec[0] != 0x78u || (dec[1] != 0x9Cu && dec[1] != 0x01u && dec[1] != 0xDAu)) {
                        break;
                    }
                }
                if (zlib_inflate_prefix(dec.data(), dec.size(), tier.out_limit, &inflated)) {
                    std::uint32_t oep = 0;
                    if (find_oep_in_text(inflated.data(), inflated.size(), ts.virtual_address,
                                         &oep)) {
                        out->has_oep = true;
                        out->oep_rva = oep;
                        break;
                    }
                }
                if (to_read >= ts.raw_size && tier.out_limit >= full_out) break;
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
    std::printf("  [K3]  SEC_NO_CHANGE selector : %s (file=%s, jcc=%uB%s)\n",
                r.has_sec_no_change ? hex_u32(r.sec_no_change_rva).c_str() : "MISS",
                hex_u64(r.sec_no_change_file_off, 8).c_str(),
                static_cast<unsigned>(r.sec_no_change_jcc_len),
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
    std::printf("  [K2]  Hook A / B / Cont      : A=%s  B=%s  Cont=%s (frame=0x%X)\n",
                r.has_hooks_ab ? hex_u32(r.hook_a_rva).c_str() : "MISS",
                r.has_hooks_ab ? hex_u32(r.hook_b_rva).c_str() : "MISS",
                r.has_hooks_ab ? hex_u32(r.hook_b_cont_rva).c_str() : "MISS",
                static_cast<unsigned>(r.hook_b_frame_size));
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
