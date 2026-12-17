#include "protector_neutralizer.h"

#include <cstdio>
#include <cstring>

namespace xenu {
namespace {

// Verified 0x400-byte dispatcher stub code (Hook A @ 0x000, Hook B @ 0x340,
// Hook C @ 0x3E0). All RIP-relative displacements are baked against
// kShotDataOff=0x440, kMvRingIdx=0x9C0, kWinIdx=0xC30, kWin=0xC40.
// It intercepts NtCreateSection / NtMapViewOfSection / NtProtectVirtualMemory /
// NtOpenFile / NtFreeVirtualMemory to strip SEC_NO_CHANGE and upgrade execute
// protections, and replays sec[9] self-heal patches during P5's disk restore.
constexpr std::uint8_t kStubCode[0x400] = {
    0x48, 0x8D, 0x64, 0x24, 0xF8, 0x48, 0x89, 0x04, 0xE4, 0x48, 0x8B, 0x41, 0x08, 0x48, 0x8B, 0x09,
    0xF0, 0xFF, 0x05, 0x29, 0x04, 0x00, 0x00, 0x3B, 0x05, 0x5B, 0x04, 0x00, 0x00, 0x0F, 0x84, 0x35,
    0x00, 0x00, 0x00, 0x3B, 0x05, 0x53, 0x04, 0x00, 0x00, 0x0F, 0x84, 0x70, 0x02, 0x00, 0x00, 0x3B,
    0x05, 0x4B, 0x04, 0x00, 0x00, 0x0F, 0x84, 0x39, 0x01, 0x00, 0x00, 0x3B, 0x05, 0x43, 0x04, 0x00,
    0x00, 0x0F, 0x84, 0xA0, 0x01, 0x00, 0x00, 0x3B, 0x05, 0x53, 0x0A, 0x00, 0x00, 0x0F, 0x84, 0x26,
    0x02, 0x00, 0x00, 0xE9, 0xDD, 0x02, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0xE5, 0x03, 0x00, 0x00, 0x50,
    0x51, 0x41, 0x52, 0x53, 0x8B, 0x05, 0xC6, 0x0B, 0x00, 0x00, 0x83, 0xF8, 0x08, 0x0F, 0x83, 0x42,
    0x00, 0x00, 0x00, 0xC1, 0xE0, 0x07, 0x4C, 0x8D, 0x1D, 0xC3, 0x0B, 0x00, 0x00, 0x49, 0x01, 0xC3,
    0x48, 0x89, 0xE1, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x19, 0x49, 0x89, 0x1B, 0x48, 0x83,
    0xC1, 0x08, 0x49, 0x83, 0xC3, 0x08, 0xFF, 0xC8, 0x0F, 0x85, 0xEA, 0xFF, 0xFF, 0xFF, 0x8B, 0x05,
    0x8C, 0x0B, 0x00, 0x00, 0x83, 0xF8, 0x08, 0x0F, 0x83, 0x08, 0x00, 0x00, 0x00, 0xFF, 0xC0, 0x89,
    0x05, 0x7B, 0x0B, 0x00, 0x00, 0x5B, 0x41, 0x5A, 0x59, 0x58, 0x83, 0x3D, 0x77, 0x0B, 0x00, 0x00,
    0x00, 0x0F, 0x85, 0x41, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x67, 0x0B, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x44, 0x8B, 0x5C, 0x24, 0x30, 0x45, 0x85, 0xDB, 0x0F, 0x84, 0x1F, 0x00, 0x00, 0x00, 0x41,
    0x81, 0xFB, 0x80, 0x00, 0x00, 0x00, 0x0F, 0x87, 0x12, 0x00, 0x00, 0x00, 0x44, 0x8B, 0x5C, 0x24,
    0x38, 0x41, 0xF7, 0xC3, 0x00, 0x00, 0x00, 0x0E, 0x0F, 0x85, 0x0A, 0x00, 0x00, 0x00, 0xC7, 0x05,
    0x2C, 0x0B, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x83, 0x3D, 0x25, 0x0B, 0x00, 0x00, 0x00, 0x0F,
    0x85, 0x20, 0x02, 0x00, 0x00, 0x81, 0x64, 0x24, 0x38, 0xFF, 0xFF, 0xBF, 0xFF, 0xF0, 0xFF, 0x05,
    0x24, 0x03, 0x00, 0x00, 0x83, 0x7C, 0x24, 0x40, 0x00, 0x0F, 0x85, 0x06, 0x02, 0x00, 0x00, 0xF7,
    0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x01, 0x0F, 0x85, 0xF8, 0x01, 0x00, 0x00, 0x44, 0x8B, 0x5C,
    0x24, 0x30, 0x41, 0x83, 0xFB, 0x20, 0x0F, 0x84, 0x14, 0x00, 0x00, 0x00, 0x41, 0x83, 0xFB, 0x02,
    0x0F, 0x84, 0x0A, 0x00, 0x00, 0x00, 0x41, 0x83, 0xFB, 0x04, 0x0F, 0x85, 0xD5, 0x01, 0x00, 0x00,
    0xC7, 0x44, 0x24, 0x30, 0x40, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0xDD, 0x02, 0x00, 0x00, 0xE9,
    0xC1, 0x01, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0xD5, 0x02, 0x00, 0x00, 0x50, 0x51, 0x8B, 0x05, 0x3D,
    0x08, 0x00, 0x00, 0x83, 0xF8, 0x32, 0x0F, 0x83, 0x17, 0x00, 0x00, 0x00, 0x4C, 0x8D, 0x1D, 0x3D,
    0x08, 0x00, 0x00, 0x8B, 0x4C, 0x24, 0x60, 0x41, 0x89, 0x0C, 0x83, 0xFF, 0xC0, 0x89, 0x05, 0x1D,
    0x08, 0x00, 0x00, 0x59, 0x58, 0x83, 0x3D, 0x88, 0x0A, 0x00, 0x00, 0x00, 0x0F, 0x85, 0x83, 0x01,
    0x00, 0x00, 0x81, 0x64, 0x24, 0x50, 0xFF, 0xFF, 0xBF, 0xFF, 0x44, 0x8B, 0x5C, 0x24, 0x58, 0x41,
    0x83, 0xFB, 0x20, 0x0F, 0x84, 0x0A, 0x00, 0x00, 0x00, 0x41, 0x83, 0xFB, 0x04, 0x0F, 0x85, 0x62,
    0x01, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x58, 0x40, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0x72, 0x02,
    0x00, 0x00, 0xE9, 0x4E, 0x01, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0x6A, 0x02, 0x00, 0x00, 0x4D, 0x85,
    0xC0, 0x0F, 0x84, 0x3E, 0x01, 0x00, 0x00, 0x4D, 0x8B, 0x58, 0x10, 0x4D, 0x85, 0xDB, 0x0F, 0x84,
    0x31, 0x01, 0x00, 0x00, 0x51, 0x41, 0x0F, 0xB7, 0x0B, 0x83, 0xF9, 0x16, 0x0F, 0x82, 0x61, 0x00,
    0x00, 0x00, 0x4D, 0x8B, 0x5B, 0x08, 0x4D, 0x85, 0xDB, 0x0F, 0x84, 0x54, 0x00, 0x00, 0x00, 0x49,
    0x01, 0xCB, 0x50, 0x49, 0x8B, 0x4B, 0xF8, 0x48, 0xB8, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20,
    0x00, 0x48, 0x09, 0xC1, 0x48, 0xB8, 0x2E, 0x00, 0x65, 0x00, 0x78, 0x00, 0x65, 0x00, 0x48, 0x39,
    0xC1, 0x0F, 0x85, 0x2B, 0x00, 0x00, 0x00, 0x49, 0x8B, 0x4B, 0xEA, 0x48, 0xB8, 0x20, 0x00, 0x20,
    0x00, 0x20, 0x00, 0x20, 0x00, 0x48, 0x09, 0xC1, 0x48, 0xB8, 0x74, 0x00, 0x73, 0x00, 0x6C, 0x00,
    0x67, 0x00, 0x48, 0x39, 0xC1, 0x0F, 0x85, 0x07, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0xEA, 0x01,
    0x00, 0x00, 0x58, 0x59, 0xE9, 0xBC, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0x05, 0x24, 0x08, 0x00, 0x00,
    0x48, 0x85, 0xD2, 0x0F, 0x84, 0xAC, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0x1A, 0x4C, 0x89, 0x1D, 0x15,
    0x08, 0x00, 0x00, 0x44, 0x89, 0x0D, 0x16, 0x08, 0x00, 0x00, 0xE9, 0x96, 0x00, 0x00, 0x00, 0xF0,
    0xFF, 0x05, 0xBA, 0x01, 0x00, 0x00, 0x48, 0x85, 0xD2, 0x0F, 0x84, 0x36, 0x00, 0x00, 0x00, 0x4D,
    0x85, 0xC0, 0x0F, 0x84, 0x2D, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0x1A, 0x4C, 0x3B, 0x1D, 0xE6, 0x01,
    0x00, 0x00, 0x0F, 0x83, 0x1D, 0x00, 0x00, 0x00, 0x4D, 0x03, 0x18, 0x4C, 0x3B, 0x1D, 0xCE, 0x01,
    0x00, 0x00, 0x0F, 0x86, 0x0D, 0x00, 0x00, 0x00, 0x41, 0xB9, 0x40, 0x00, 0x00, 0x00, 0xF0, 0xFF,
    0x05, 0xCF, 0x01, 0x00, 0x00, 0x49, 0x83, 0xFA, 0xFF, 0x0F, 0x85, 0x46, 0x00, 0x00, 0x00, 0x48,
    0x85, 0xD2, 0x0F, 0x84, 0x3D, 0x00, 0x00, 0x00, 0x4D, 0x85, 0xC0, 0x0F, 0x84, 0x34, 0x00, 0x00,
    0x00, 0x41, 0x83, 0xF9, 0x40, 0x0F, 0x85, 0x2A, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0x1A, 0x4C, 0x3B,
    0x1D, 0x7B, 0x01, 0x00, 0x00, 0x0F, 0x83, 0x1A, 0x00, 0x00, 0x00, 0x4D, 0x03, 0x18, 0x4C, 0x3B,
    0x1D, 0x63, 0x01, 0x00, 0x00, 0x0F, 0x86, 0x0A, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x2F, 0x01, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x83, 0x3D, 0x1D, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x84, 0x7E, 0x00, 0x00, 0x00, 0x50, 0x31, 0xC0,
    0x87, 0x05, 0x0E, 0x01, 0x00, 0x00, 0x85, 0xC0, 0x0F, 0x84, 0x6C, 0x00, 0x00, 0x00, 0x9C, 0xFC,
    0x51, 0x52, 0x56, 0x57, 0x53, 0x8B, 0x1D, 0x45, 0x01, 0x00, 0x00, 0x85, 0xDB, 0x0F, 0x84, 0x51,
    0x00, 0x00, 0x00, 0x48, 0x8D, 0x15, 0x3E, 0x01, 0x00, 0x00, 0x83, 0x7A, 0x0C, 0x00, 0x0F, 0x84,
    0x2D, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x3A, 0x8B, 0x4A, 0x08, 0x48, 0x85, 0xFF, 0x0F, 0x84, 0x1E,
    0x00, 0x00, 0x00, 0x85, 0xC9, 0x0F, 0x84, 0x16, 0x00, 0x00, 0x00, 0x83, 0xF9, 0x18, 0x0F, 0x87,
    0x0D, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x72, 0x10, 0xF3, 0xA4, 0xF0, 0xFF, 0x05, 0xBB, 0x00, 0x00,
    0x00, 0x48, 0x83, 0xC2, 0x28, 0xFF, 0xCB, 0x0F, 0x85, 0xBD, 0xFF, 0xFF, 0xFF, 0xF0, 0xFF, 0x05,
    0xA4, 0x00, 0x00, 0x00, 0x5B, 0x5F, 0x5E, 0x5A, 0x59, 0x9D, 0x58, 0x48, 0x81, 0xEC, 0x10, 0x02,
    0x00, 0x00, 0xFF, 0x25, 0xC0, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x9C, 0xF0, 0xFF, 0x05, 0x8C, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x7E, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x9D, 0xE9, 0x08, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
};

// Park trap at kShotOepTrapOff (0x420): sets `oep_reached = 1` and spins with PAUSE.
// Never returns, letting the unpacker dump the image at the exact OEP boundary.
constexpr std::uint8_t kOepTrapCode[14] = {
    0xC7, 0x05, 0x8A, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,  // mov dword [rip+0x68A], 1
    0xF3, 0x90,                                                  // pause
    0xEB, 0xFC,                                                  // jmp -4 (to pause)
};

// Offset inside `kStubCode` (Hook B @ 0x340) of the 4-byte `sub rsp, imm32` frame
// immediate (`48 81 EC <imm32>` starts at 0x3CB, immediate sits at 0x3CE).
constexpr std::uintptr_t kShotHookBSubRspImmOff = 0x3CEu;

bool rd(HANDLE h, std::uintptr_t va, void* dst, std::size_t n) {
    SIZE_T got = 0;
    return ::ReadProcessMemory(h, reinterpret_cast<LPCVOID>(va), dst, n, &got) != FALSE &&
           got == n;
}

bool wr(HANDLE h, std::uintptr_t va, const void* src, std::size_t n) {
    SIZE_T put = 0;
    return ::WriteProcessMemory(h, reinterpret_cast<LPVOID>(va), src, n, &put) != FALSE &&
           put == n;
}

bool wr_exec(HANDLE h, std::uintptr_t va, const void* src, std::size_t n) {
    DWORD old = 0;
    if (!::VirtualProtectEx(h, reinterpret_cast<LPVOID>(va), n, PAGE_EXECUTE_READWRITE, &old)) {
        return false;
    }
    const bool ok = wr(h, va, src, n);
    DWORD dummy = 0;
    ::VirtualProtectEx(h, reinterpret_cast<LPVOID>(va), n, old, &dummy);
    ::FlushInstructionCache(h, reinterpret_cast<LPCVOID>(va), n);
    return ok;
}

std::uint32_t ssn_of(const char* export_name) {
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0xFFFFFFFFu;
    const auto* p = reinterpret_cast<const std::uint8_t*>(
        ::GetProcAddress(nt, export_name));
    if (!p) return 0xFFFFFFFFu;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        std::uint32_t ssn = 0;
        std::memcpy(&ssn, p + 4, sizeof(ssn));
        return ssn;
    }
    return 0xFFFFFFFFu;
}

std::uintptr_t find_child_ldr_load_dll(HANDLE hChild, std::uintptr_t ntdll_base) {
    if (!hChild || !ntdll_base) return 0;
    IMAGE_DOS_HEADER dos{};
    if (!rd(hChild, ntdll_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) {
        return 0;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!rd(hChild, ntdll_base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return 0;
    }
    const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;

    IMAGE_EXPORT_DIRECTORY exp{};
    if (!rd(hChild, ntdll_base + dir.VirtualAddress, &exp, sizeof(exp)) ||
        exp.NumberOfNames == 0 || exp.NumberOfNames > 20000) {
        return 0;
    }
    const std::size_t count = exp.NumberOfNames;
    std::vector<std::uint32_t> names(count);
    std::vector<std::uint16_t> ords(count);
    std::vector<std::uint32_t> funcs(std::max<std::uint32_t>(exp.NumberOfFunctions, 1u));
    if (!rd(hChild, ntdll_base + exp.AddressOfNames, names.data(), count * sizeof(std::uint32_t)) ||
        !rd(hChild, ntdll_base + exp.AddressOfNameOrdinals, ords.data(),
            count * sizeof(std::uint16_t)) ||
        !rd(hChild, ntdll_base + exp.AddressOfFunctions, funcs.data(),
            funcs.size() * sizeof(std::uint32_t))) {
        return 0;
    }
    for (std::size_t i = 0; i < count; ++i) {
        char name[64]{};
        if (!rd(hChild, ntdll_base + names[i], name, sizeof(name) - 1)) continue;
        if (std::strcmp(name, "LdrLoadDll") != 0) continue;
        if (ords[i] >= funcs.size() || funcs[ords[i]] == 0) return 0;
        return ntdll_base + funcs[ords[i]];
    }
    return 0;
}

std::uintptr_t alloc_near(HANDLE hChild, std::uintptr_t child_base, std::uintptr_t anchor,
                          std::uintptr_t other1, std::uintptr_t other2) {
    const std::uintptr_t after = anchor + 6;
    for (std::int64_t step = 1; step <= 0x6000; ++step) {
        for (const int dir : {-1, 1}) {
            const auto cand = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(after) + dir * step * 0x10000);
            if (dir > 0 && cand < after) continue;
            if (cand >= child_base && cand < child_base + 0x20000000u) continue;
            const auto delta = static_cast<std::int64_t>(cand) - static_cast<std::int64_t>(after);
            if (delta > 0x7FFF0000 || delta < -0x7FFF0000) continue;
            bool ok_reach = true;
            for (const std::uintptr_t other : {other1, other2}) {
                const auto dd =
                    static_cast<std::int64_t>(cand) - static_cast<std::int64_t>(other);
                if (dd > 0x7FFF0000 || dd < -0x7FFF0000) {
                    ok_reach = false;
                    break;
                }
            }
            if (!ok_reach) continue;
            void* got = ::VirtualAllocEx(hChild, reinterpret_cast<LPVOID>(cand), kShotPageSize,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (got) return reinterpret_cast<std::uintptr_t>(got);
        }
    }
    return 0;
}

bool push_patch_record(HANDLE hChild, NeutralizeState* st, std::uintptr_t va,
                       const std::uint8_t* orig, const std::uint8_t* patched,
                       std::size_t len, bool in_code, bool owned = true) {
    if (st->patches.size() >= kMaxPatchRecords) return false;
    SelfHealRecord rec{};
    rec.va = va;
    rec.len = static_cast<std::uint32_t>(len);
    rec.in_code = in_code ? 1u : 0u;
    rec.owned = owned;
    if (orig) std::memcpy(rec.orig.data(), orig, len);
    if (patched) std::memcpy(rec.patched.data(), patched, len);

    if (in_code && st->shot_page != 0) {
        // Mirror into the child's replay table for Hook B (P5 disk-restore self-heal).
        std::array<std::uint8_t, kPatchRecordSize> raw{};
        std::memcpy(raw.data(), &rec.va, sizeof(rec.va));
        std::memcpy(raw.data() + 8, &rec.len, sizeof(rec.len));
        std::memcpy(raw.data() + 12, &rec.in_code, sizeof(rec.in_code));
        if (patched) std::memcpy(raw.data() + kPatchRecordBytesOff, patched, len);
        const std::uintptr_t slot =
            st->shot_page + kShotDataOff + kDPatchTable + st->code_records * kPatchRecordSize;
        if (!wr(hChild, slot, raw.data(), raw.size())) return false;
        ++st->code_records;
        if (!wr(hChild, st->shot_page + kShotDataOff + kDPatchCount, &st->code_records,
                sizeof(st->code_records))) {
            return false;
        }
    }
    st->patches.push_back(rec);
    return true;
}

bool patch_site(HANDLE hChild, NeutralizeState* st, std::uintptr_t va,
                const std::uint8_t* expect, const std::uint8_t* patched,
                std::size_t len, bool in_code, const char* label) {
    std::uint8_t cur[24]{};
    if (!rd(hChild, va, cur, len)) {
        std::fprintf(stderr, "[xkill] %s read failed at %s\n", label, hex_u64(va).c_str());
        return false;
    }
    if (expect && std::memcmp(cur, expect, len) != 0) {
        std::fprintf(stderr, "[xkill] %s unexpected bytes at %s\n", label, hex_u64(va).c_str());
        return false;
    }
    if (!push_patch_record(hChild, st, va, cur, patched, len, in_code)) return false;
    return wr_exec(hChild, va, patched, len);
}

}  // namespace

bool install_protector_neutralizer(HANDLE hChild, std::uintptr_t child_base, DWORD child_pid,
                                   const ScanReport& scan, bool skip_ntdll_hooks,
                                   NeutralizeState* out) {
    if (!hChild || child_base == 0 || !out || !scan.ready_for_neutralization()) return false;
    *out = NeutralizeState{};
    out->child_base = child_base;
    out->child_pid = child_pid;
    out->hook_a_rva = scan.hook_a_rva;
    out->hook_b_rva = scan.hook_b_rva;
    out->hook_b_cont_rva = scan.hook_b_cont_rva;
    out->sec_no_change_rva = scan.sec_no_change_rva;
    out->sec9_lo = child_base + scan.xenuine_code_rva;
    out->sec9_hi = out->sec9_lo + scan.xenuine_code_size;

    const std::uintptr_t hook_a_va = child_base + out->hook_a_rva;
    const std::uintptr_t hook_b_va = child_base + out->hook_b_rva;
    const std::uintptr_t disp_cont_va = child_base + out->hook_b_cont_rva;
    const std::uintptr_t dispatch_entry_va = hook_a_va + kSledTailLen;

    // Resolve child ntdll!LdrLoadDll from the child's own ntdll export table.
    const std::uintptr_t ntdll_base =
        reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
    const std::uintptr_t child_ldr_va = find_child_ldr_load_dll(hChild, ntdll_base);
    out->ntdll_ldr_va = child_ldr_va;

    // Verify the dispatch entry jumps to the dynamically discovered Hook B.
    std::uint8_t ejmp[5]{};
    if (!rd(hChild, dispatch_entry_va, ejmp, sizeof(ejmp)) || ejmp[0] != 0xE9u) {
        std::fprintf(stderr, "[xkill] Dispatcher jmp missing at %s\n",
                     hex_u64(dispatch_entry_va).c_str());
        return false;
    }
    std::int32_t ejmp_rel = 0;
    std::memcpy(&ejmp_rel, ejmp + 1, sizeof(ejmp_rel));
    const auto decoded_hook_b = static_cast<std::uintptr_t>(
        static_cast<std::int64_t>(dispatch_entry_va + 5) + ejmp_rel);
    if (decoded_hook_b != hook_b_va) {
        std::fprintf(stderr, "[xkill] Hook B target mismatch (%s != %s)\n",
                     hex_u64(decoded_hook_b).c_str(), hex_u64(hook_b_va).c_str());
        return false;
    }

    // Verify the Hook B stub continuation head starts with `push rcx; movabs rcx, ...`.
    std::uint8_t cont_head[3]{};
    if (!rd(hChild, disp_cont_va, cont_head, sizeof(cont_head)) ||
        cont_head[0] != 0x51u || cont_head[1] != 0x48u || cont_head[2] != 0xB9u) {
        std::fprintf(stderr, "[xkill] Hook B continuation head unexpected at %s\n",
                     hex_u64(disp_cont_va).c_str());
        return false;
    }

    // Allocate the RWX shot page within +-2 GB of Hook A, Hook B, and its continuation.
    out->shot_page = alloc_near(hChild, child_base, hook_a_va, hook_b_va, disp_cont_va);
    if (!out->shot_page) {
        std::fprintf(stderr, "[xkill] Failed to allocate shot page near %s\n",
                     hex_u64(hook_a_va).c_str());
        return false;
    }

    const std::uint32_t ssn_cs = ssn_of("NtCreateSection");
    const std::uint32_t ssn_pv = ssn_of("NtProtectVirtualMemory");
    const std::uint32_t ssn_mv = ssn_of("NtMapViewOfSection");
    const std::uint32_t ssn_open = ssn_of("NtOpenFile");
    const std::uint32_t ssn_free = ssn_of("NtFreeVirtualMemory");
    if (ssn_cs == 0xFFFFFFFFu || ssn_pv == 0xFFFFFFFFu || ssn_mv == 0xFFFFFFFFu ||
        ssn_open == 0xFFFFFFFFu || ssn_free == 0xFFFFFFFFu) {
        std::fprintf(stderr, "[xkill] Failed to resolve local ntdll SSNs\n");
        ::VirtualFreeEx(hChild, reinterpret_cast<LPVOID>(out->shot_page), 0, MEM_RELEASE);
        out->shot_page = 0;
        return false;
    }

    std::vector<std::uint8_t> page(kShotPageSize, 0x00);
    std::memcpy(page.data(), kStubCode, sizeof(kStubCode));
    std::memcpy(page.data() + kShotOepTrapOff, kOepTrapCode, sizeof(kOepTrapCode));

    // Dynamically patch the Hook B dispatcher stack frame size (`sub rsp, imm32`)
    // discovered from the target's stub section instead of relying on the baked default.
    if (scan.hook_b_frame_size != 0) {
        if (page[kShotHookBSubRspImmOff - 3u] != 0x48u ||
            page[kShotHookBSubRspImmOff - 2u] != 0x81u ||
            page[kShotHookBSubRspImmOff - 1u] != 0xECu) {
            std::fprintf(stderr, "[xkill] Shot stub sub rsp, imm32 opcode mismatch\n");
            ::VirtualFreeEx(hChild, reinterpret_cast<LPVOID>(out->shot_page), 0, MEM_RELEASE);
            out->shot_page = 0;
            return false;
        }
        std::memcpy(page.data() + kShotHookBSubRspImmOff, &scan.hook_b_frame_size,
                    sizeof(scan.hook_b_frame_size));
    }

    auto put32 = [&](std::uintptr_t off, std::uint32_t v) {
        std::memcpy(page.data() + kShotDataOff + off, &v, sizeof(v));
    };
    auto put64 = [&](std::uintptr_t off, std::uint64_t v) {
        std::memcpy(page.data() + kShotDataOff + off, &v, sizeof(v));
    };
    put32(kDSsnCreateSection, ssn_cs);
    put32(kDSsnProtectVm, ssn_pv);
    put32(kDSsnMapView, ssn_mv);
    put32(kDSsnOpenFile, ssn_open);
    put32(kDSsnFreeVm, ssn_free);
    put64(kDSec9Lo, out->sec9_lo);
    put64(kDSec9Hi, out->sec9_hi);
    put64(kDDisp2Cont, disp_cont_va);
    put64(kDShotLo, out->shot_page);
    put64(kDShotHi, out->shot_page + kShotPageSize);

    // Drive CreateProcessW/SEC_NO_CHANGE attribute forces if requested; hook A/B always
    // strip SEC_NO_CHANGE and force execute protections on anonymous sections.
    if (!wr(hChild, out->shot_page, page.data(), page.size())) {
        std::fprintf(stderr, "[xkill] Failed to write shot page\n");
        ::VirtualFreeEx(hChild, reinterpret_cast<LPVOID>(out->shot_page), 0, MEM_RELEASE);
        out->shot_page = 0;
        return false;
    }
    out->oep_reached_va = out->shot_page + kShotDataOff + kDOepReached;

    // --- K2 Hook A: patch 17-byte sled tail -> E9 shot+0x000 + NOP padding
    {
        std::uint8_t patch[kSledTailLen];
        std::memset(patch, 0x90, sizeof(patch));
        const auto rel = static_cast<std::int32_t>(
            static_cast<std::int64_t>(out->shot_page + kShotHookAOff) -
            static_cast<std::int64_t>(hook_a_va + 5));
        patch[0] = 0xE9;
        std::memcpy(patch + 1, &rel, sizeof(rel));
        if (!patch_site(hChild, out, hook_a_va, scan.hook_a_stock.data(), patch, sizeof(patch),
                        true, "K2-A")) {
            rollback_neutralizer(hChild, out);
            return false;
        }
    }

    // --- K2 Hook B: patch 9-byte sec[13] stub -> E9 shot+0x340 + NOPs
    {
        std::uint8_t patch[9];
        std::memset(patch, 0x90, sizeof(patch));
        const auto rel = static_cast<std::int32_t>(
            static_cast<std::int64_t>(out->shot_page + kShotHookBOff) -
            static_cast<std::int64_t>(hook_b_va + 5));
        patch[0] = 0xE9;
        std::memcpy(patch + 1, &rel, sizeof(rel));
        if (!patch_site(hChild, out, hook_b_va, scan.hook_b_stock.data(), patch, sizeof(patch),
                        false, "K2-B")) {
            rollback_neutralizer(hChild, out);
            return false;
        }
    }

    // --- K3 SEC_NO_CHANGE selector: NOP `je` and clean attribute immediates.
    {
        const std::uintptr_t sel_va = child_base + out->sec_no_change_rva;
        if (scan.sec_no_change_len == 0 || scan.sec_no_change_len > kPatchRecordMaxLen ||
            !patch_site(hChild, out, sel_va, scan.sec_no_change_stock.data(),
                        scan.sec_no_change_patch.data(), scan.sec_no_change_len, true, "K3")) {
            rollback_neutralizer(hChild, out);
            return false;
        }
    }

    // --- K6 Runtime RWX trimmer kill.
    {
        const std::uintptr_t va = child_base + scan.trimmer_rva;
        if (!patch_site(hChild, out, va, scan.trimmer_stock.data(), scan.trimmer_patch.data(), 6,
                        true, "K6")) {
            rollback_neutralizer(hChild, out);
            return false;
        }
    }

    // --- K7 + K9a + K9b + K10: skip Xenuine ntdll hooks & DLL remapping.
    if (skip_ntdll_hooks) {
        {
            const std::uintptr_t va = child_base + scan.ntdll_hook_memcpy_rva;
            const std::uint8_t nop5[5] = {0x90, 0x90, 0x90, 0x90, 0x90};
            if (!patch_site(hChild, out, va, scan.ntdll_hook_memcpy_stock.data(), nop5, 5, true,
                            "K7")) {
                rollback_neutralizer(hChild, out);
                return false;
            }
        }
        {
            const std::uintptr_t va = child_base + scan.verifier_a_rva;
            if (!patch_site(hChild, out, va, scan.verifier_a_stock.data(),
                            scan.verifier_a_patch.data(), 6, true, "K9a")) {
                rollback_neutralizer(hChild, out);
                return false;
            }
        }
        {
            const std::uintptr_t va = child_base + scan.verifier_b_rva;
            if (!patch_site(hChild, out, va, scan.verifier_b_stock.data(),
                            scan.verifier_b_patch.data(), 7, true, "K9b")) {
                rollback_neutralizer(hChild, out);
                return false;
            }
        }
        {
            const std::uintptr_t va = child_base + scan.dll_remap_skip_rva;
            if (!patch_site(hChild, out, va, scan.dll_remap_skip_stock.data(),
                            scan.dll_remap_skip_patch.data(), 7, true, "K10")) {
                rollback_neutralizer(hChild, out);
                return false;
            }
        }
    }

    // --- K4 First-instruction chain on child ntdll!LdrLoadDll:
    //     copy parent's 27-byte trampoline into shot+0x400 and redirect
    //     LdrLoadDll to shot+0x3E0 via an absolute FF 25 jump.
    if (child_ldr_va != 0) {
        std::uint8_t tramp[27]{};
        if (!rd(hChild, child_ldr_va, tramp, sizeof(tramp))) {
            rollback_neutralizer(hChild, out);
            return false;
        }
        // Parent trampoline pushes two 64-bit pointers via two 13-byte sequences and a RET.
        const bool shape_ok = tramp[0] == 0x68 && tramp[5] == 0xC7 && tramp[6] == 0x44 &&
                              tramp[7] == 0x24 && tramp[8] == 0x04 && tramp[13] == 0x68 &&
                              tramp[18] == 0xC7 && tramp[19] == 0x44 && tramp[20] == 0x24 &&
                              tramp[21] == 0x04 && tramp[26] == 0xC3;
        if (!shape_ok) {
            std::fprintf(stderr, "[xkill] Parent LdrLoadDll trampoline shape unexpected\n");
            rollback_neutralizer(hChild, out);
            return false;
        }
        std::uint32_t lo0 = 0, hi0 = 0, lo1 = 0, hi1 = 0;
        std::memcpy(&lo0, tramp + 1, 4);
        std::memcpy(&hi0, tramp + 9, 4);
        std::memcpy(&lo1, tramp + 14, 4);
        std::memcpy(&hi1, tramp + 22, 4);
        const auto pushed_ret = static_cast<std::uintptr_t>(lo0) |
                                (static_cast<std::uintptr_t>(hi0) << 32);
        const auto pushed_target = static_cast<std::uintptr_t>(lo1) |
                                   (static_cast<std::uintptr_t>(hi1) << 32);
        if (pushed_ret != child_ldr_va || pushed_target < out->sec9_lo ||
            pushed_target >= out->sec9_hi) {
            std::fprintf(stderr, "[xkill] LdrLoadDll trampoline targets are unexpected\n");
            rollback_neutralizer(hChild, out);
            return false;
        }
        out->ldr_entry_rva = static_cast<std::uint32_t>(pushed_target - child_base);

        if (!wr(hChild, out->shot_page + kShotParentTrampOff, tramp, sizeof(tramp))) {
            rollback_neutralizer(hChild, out);
            return false;
        }
        std::uint8_t chain[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        const std::uint64_t target = out->shot_page + kShotHookCOff;
        std::memcpy(chain + 6, &target, sizeof(target));
        if (!patch_site(hChild, out, child_ldr_va, tramp, chain, sizeof(chain), false, "K4")) {
            rollback_neutralizer(hChild, out);
            return false;
        }
    }

    std::printf("[xkill] Shot page=%s  ssn(4A/50/28/33/1E)=(0x%X,0x%X,0x%X,0x%X,0x%X)\n",
                hex_u64(out->shot_page).c_str(), ssn_cs, ssn_pv, ssn_mv, ssn_open, ssn_free);
    std::printf("[xkill] Hook A=%s  Hook B=%s  Cont=%s  LdrEntry=%s\n",
                hex_u32(out->hook_a_rva).c_str(), hex_u32(out->hook_b_rva).c_str(),
                hex_u32(out->hook_b_cont_rva).c_str(), hex_u32(out->ldr_entry_rva).c_str());

    out->installed = true;
    out->ok = true;
    return true;
}

bool neutralize_child(HANDLE hChild, std::uintptr_t child_base, DWORD child_pid,
                      const ScanReport& scan, bool skip_ntdll_hooks,
                      NeutralizeState* out) {
    if (!out) return false;
    *out = NeutralizeState{};

    // Step 1 (K1): Neutralize all integrity compare/guard sites before touching sec[9].
    MhvNeutralizeState mhv_state{};
    if (!apply_mhv_neutralizer(hChild, child_base, scan, &mhv_state)) return false;

    // Step 2 (K2/K3/K4/K6/K7/K9/K10): Install protector patches & hooks.
    if (!install_protector_neutralizer(hChild, child_base, child_pid, scan, skip_ntdll_hooks,
                                       out)) {
        rollback_mhv_neutralizer(hChild, &mhv_state);
        return false;
    }
    out->mhv = std::move(mhv_state);

    // Step 3: Register every MHV site and the CRC forge slot for Hook B's P5 replay.
    for (const auto& s : out->mhv.sites) {
        if (!push_patch_record(hChild, out, s.va, nullptr, s.patched.data(), s.len, true,
                               /*owned=*/false)) {
            rollback_neutralizer(hChild, out);
            rollback_mhv_neutralizer(hChild, &out->mhv);
            return false;
        }
    }
    if (out->mhv.forge_rva != 0) {
        std::array<std::uint8_t, 4> placeholder{0xCCu, 0xCCu, 0xCCu, 0xCCu};
        if (!push_patch_record(hChild, out, child_base + out->mhv.forge_rva, nullptr,
                               placeholder.data(), 4, true, /*owned=*/false)) {
            rollback_neutralizer(hChild, out);
            rollback_mhv_neutralizer(hChild, &out->mhv);
            return false;
        }
    }

    // Step 4: Re-forge the protector code section CRC-32 over the combined image.
    if (!reforge_protector_crc(hChild, child_base, &out->mhv)) {
        rollback_neutralizer(hChild, out);
        rollback_mhv_neutralizer(hChild, &out->mhv);
        return false;
    }
    // Fill in the real forged dword into the replay table slot for the forge site.
    if (out->mhv.crc_forged && out->mhv.forge_va != 0) {
        for (auto& rec : out->patches) {
            if (rec.va == out->mhv.forge_va) {
                std::memcpy(rec.patched.data(), &out->mhv.forge_dword, 4);
            }
        }
        for (std::uint32_t i = 0; i < out->code_records; ++i) {
            const std::uintptr_t slot =
                out->shot_page + kShotDataOff + kDPatchTable + i * kPatchRecordSize;
            std::uint64_t rva_va = 0;
            if (rd(hChild, slot, &rva_va, sizeof(rva_va)) && rva_va == out->mhv.forge_va) {
                wr(hChild, slot + kPatchRecordBytesOff, &out->mhv.forge_dword, 4);
            }
        }
    }

    return verify_mhv_neutralizer(hChild, out->mhv);
}

bool verify_neutralizer(HANDLE hChild, const NeutralizeState& state) {
    if (!hChild || !state.installed) return false;
    for (const auto& rec : state.patches) {
        if (rec.va == state.mhv.forge_va && rec.len == 4) {
            // Replay-table placeholder gets overwritten by the real forged dword;
            // verify_mhv_neutralizer already checked the live slot.
            continue;
        }
        std::array<std::uint8_t, kPatchRecordMaxLen> cur{};
        if (!rd(hChild, rec.va, cur.data(), rec.len) ||
            std::memcmp(cur.data(), rec.patched.data(), rec.len) != 0) {
            std::fprintf(stderr, "[xkill] Readback mismatch at %s\n", hex_u64(rec.va).c_str());
            return false;
        }
    }
    if (state.shot_page != 0) {
        std::uint32_t child_count = 0;
        if (!rd(hChild, state.shot_page + kShotDataOff + kDPatchCount, &child_count,
                sizeof(child_count)) ||
            child_count != state.code_records) {
            std::fprintf(stderr, "[xkill] Replay table count mismatch (%u != %u)\n",
                         child_count, state.code_records);
            return false;
        }
    }
    return true;
}

void rollback_neutralizer(HANDLE hChild, NeutralizeState* state) {
    if (!hChild || !state) return;
    for (auto it = state->patches.rbegin(); it != state->patches.rend(); ++it) {
        if (!it->owned || it->va == 0 || it->len == 0) continue;
        wr_exec(hChild, it->va, it->orig.data(), it->len);
    }
    if (state->shot_page != 0) {
        ::VirtualFreeEx(hChild, reinterpret_cast<LPVOID>(state->shot_page), 0, MEM_RELEASE);
        state->shot_page = 0;
    }
    state->patches.clear();
    state->installed = false;
    state->ok = false;
}

}  // namespace xenu
