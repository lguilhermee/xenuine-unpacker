#include "mhv_neutralizer.h"

#include "crc32_forge.h"

#include <cstdio>
#include <cstring>

namespace xenu {
namespace {

bool read_remote(HANDLE hProc, std::uintptr_t va, void* dst, std::size_t len) {
    SIZE_T got = 0;
    return ::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(va), dst, len, &got) != FALSE &&
           got == len;
}

bool write_remote_exec(HANDLE hProc, std::uintptr_t va, const void* src, std::size_t len) {
    DWORD old_prot = 0;
    if (!::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(va), len,
                            PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    SIZE_T put = 0;
    const BOOL ok = ::WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(va), src, len, &put);
    DWORD dummy = 0;
    ::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(va), len, old_prot, &dummy);
    ::FlushInstructionCache(hProc, reinterpret_cast<LPCVOID>(va), len);
    return ok != FALSE && put == len;
}

}  // namespace

bool apply_mhv_neutralizer(HANDLE hChild, std::uintptr_t child_base,
                           const ScanReport& scan, MhvNeutralizeState* out) {
    if (!hChild || child_base == 0 || !out || !scan.ready_for_neutralization()) {
        return false;
    }
    *out = MhvNeutralizeState{};
    out->code_rva = scan.xenuine_code_rva;
    out->code_size = scan.xenuine_code_size;
    out->mhv_len = scan.xenuine_code_mhv_len;
    out->boot_poly = scan.boot_crc_poly;
    out->forge_rva = scan.forge_slot_rva;

    // Snapshot the pristine protector code section before any patches are applied.
    out->stock_code.resize(out->code_size);
    if (!read_remote(hChild, child_base + out->code_rva, out->stock_code.data(),
                     out->stock_code.size())) {
        std::fprintf(stderr, "[mhv] Failed to read protector code section at %s\n",
                     hex_u64(child_base + out->code_rva).c_str());
        return false;
    }

    for (const auto& site : scan.integrity_sites) {
        const std::uintptr_t va = child_base + site.rva;
        std::array<std::uint8_t, 6> live{};
        if (!read_remote(hChild, va, live.data(), site.patch_len) ||
            std::memcmp(live.data(), site.stock_bytes.data(), site.patch_len) != 0) {
            std::fprintf(stderr, "[mhv] Stock byte mismatch at %s (%s)\n",
                         site.name.c_str(), hex_u32(site.rva).c_str());
            rollback_mhv_neutralizer(hChild, out);
            return false;
        }
        if (!write_remote_exec(hChild, va, site.patch_bytes.data(), site.patch_len)) {
            std::fprintf(stderr, "[mhv] Write failed at %s (%s)\n",
                         site.name.c_str(), hex_u32(site.rva).c_str());
            rollback_mhv_neutralizer(hChild, out);
            return false;
        }
        AppliedIntegritySite rec{};
        rec.name = site.name;
        rec.va = va;
        rec.len = site.patch_len;
        rec.orig = site.stock_bytes;
        rec.patched = site.patch_bytes;
        out->sites.push_back(std::move(rec));
    }

    out->ok = true;
    std::printf("[mhv] Neutralized %zu integrity compare/guard sites in protector code section\n",
                out->sites.size());
    return true;
}

bool reforge_protector_crc(HANDLE hChild, std::uintptr_t child_base,
                           MhvNeutralizeState* state) {
    if (!hChild || child_base == 0 || !state || !state->ok || state->stock_code.empty() ||
        state->forge_rva < state->code_rva) {
        return false;
    }

    const std::size_t forge_off = state->forge_rva - state->code_rva;
    if (forge_off + 4u > state->mhv_len || (forge_off % 4u) != 0u) {
        std::fprintf(stderr, "[mhv] Invalid CRC forge slot offset %zu\n", forge_off);
        return false;
    }

    std::vector<std::uint8_t> live(state->code_size);
    if (!read_remote(hChild, child_base + state->code_rva, live.data(), live.size())) {
        std::fprintf(stderr, "[mhv] Failed to re-read protector code section for CRC forge\n");
        return false;
    }

    const ReflectedCrc32 crc(state->boot_poly);
    const std::uint32_t stock_digest = crc.digest(state->stock_code.data(), state->mhv_len, 0u);
    const std::uint32_t cur_digest = crc.digest(live.data(), state->mhv_len, 0u);

    const std::uint32_t forged =
        crc.forge_dword(state->stock_code.data(), live.data(), state->mhv_len, forge_off);

    std::array<std::uint8_t, 4> fbytes{};
    std::memcpy(fbytes.data(), &forged, sizeof(forged));
    if (!state->crc_forged) {
        std::memcpy(state->forge_orig.data(), state->stock_code.data() + forge_off, 4u);
    }

    state->forge_va = child_base + state->forge_rva;
    if (!write_remote_exec(hChild, state->forge_va, fbytes.data(), fbytes.size())) {
        std::fprintf(stderr, "[mhv] Failed to write forged CRC dword at %s\n",
                     hex_u64(state->forge_va).c_str());
        return false;
    }

    std::memcpy(live.data() + forge_off, fbytes.data(), 4u);
    const std::uint32_t final_digest = crc.digest(live.data(), state->mhv_len, 0u);
    if (final_digest != stock_digest) {
        std::fprintf(stderr, "[mhv] CRC forge verification mismatch (%s != %s)\n",
                     hex_u32(final_digest).c_str(), hex_u32(stock_digest).c_str());
        return false;
    }

    state->crc_forged = true;
    state->forge_dword = forged;
    std::printf("[mhv] Forged CRC-32 (poly=%s) at RVA=%s dword=%s (%s -> %s EXACT)\n",
                hex_u32(state->boot_poly).c_str(),
                hex_u32(state->forge_rva).c_str(),
                hex_u32(forged).c_str(),
                hex_u32(cur_digest).c_str(),
                hex_u32(final_digest).c_str());
    return true;
}

bool verify_mhv_neutralizer(HANDLE hChild, const MhvNeutralizeState& state) {
    if (!hChild || !state.ok) return false;
    for (const auto& s : state.sites) {
        std::array<std::uint8_t, 6> cur{};
        if (!read_remote(hChild, s.va, cur.data(), s.len) ||
            std::memcmp(cur.data(), s.patched.data(), s.len) != 0) {
            std::fprintf(stderr, "[mhv] Readback mismatch at %s (%s)\n",
                         s.name.c_str(), hex_u64(s.va).c_str());
            return false;
        }
    }
    if (state.crc_forged && state.forge_va != 0) {
        std::uint32_t live_dw = 0;
        if (!read_remote(hChild, state.forge_va, &live_dw, sizeof(live_dw)) ||
            live_dw != state.forge_dword) {
            std::fprintf(stderr, "[mhv] Readback mismatch at forged CRC slot %s\n",
                         hex_u64(state.forge_va).c_str());
            return false;
        }
    }
    return true;
}

void rollback_mhv_neutralizer(HANDLE hChild, MhvNeutralizeState* state) {
    if (!hChild || !state) return;
    if (state->crc_forged && state->forge_va != 0) {
        write_remote_exec(hChild, state->forge_va, state->forge_orig.data(),
                          state->forge_orig.size());
        state->crc_forged = false;
    }
    for (auto it = state->sites.rbegin(); it != state->sites.rend(); ++it) {
        write_remote_exec(hChild, it->va, it->orig.data(), it->len);
    }
    state->sites.clear();
    state->ok = false;
}

}  // namespace xenu
