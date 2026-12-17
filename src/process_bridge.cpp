#include "process_bridge.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

namespace xenu {
namespace {

// Verified 0x218-byte parent interception payload (handles both direct-syscall sled
// NtCreateUserProcess/NtResumeThread and ntdll!NtResumeThread inline hook).
constexpr std::uintptr_t kHookSledOff = 0x000u;
constexpr std::uintptr_t kHookNtdllOff = 0x18Du;
constexpr std::uintptr_t kHookDataOff = 0x218u;
constexpr std::size_t kHookPageSize = 0x1000u;

constexpr std::uintptr_t kDataBypassAll = 0x00;
constexpr std::uintptr_t kDataLock = 0x04;
constexpr std::uintptr_t kDataReady = 0x08;
constexpr std::uintptr_t kDataDone = 0x0C;
constexpr std::uintptr_t kDataKind = 0x10;
constexpr std::uintptr_t kDataOrigThreadFlags = 0x14;
constexpr std::uintptr_t kDataHProc = 0x18;
constexpr std::uintptr_t kDataHThread = 0x20;
constexpr std::uintptr_t kDataSavedProcPtr = 0x28;
constexpr std::uintptr_t kDataSavedThreadPtr = 0x30;
constexpr std::uintptr_t kDataSavedRax = 0x38;
constexpr std::uintptr_t kDataSeenCreate = 0x40;
constexpr std::uintptr_t kDataSeenResumeSled = 0x44;
constexpr std::uintptr_t kDataSeenResumeNtdll = 0x48;
constexpr std::uintptr_t kDataSeenTotalSled = 0x4C;
constexpr std::uintptr_t kDataLastStatus = 0x50;
constexpr std::uintptr_t kDataWasSuspended = 0x54;
constexpr std::uintptr_t kDataSsnCreate = 0x58;
constexpr std::uintptr_t kDataSsnResume = 0x5C;

constexpr std::uint8_t kHookCode[0x218] = {
    0x83, 0x3D, 0x11, 0x02, 0x00, 0x00, 0x00, 0x75, 0x1B, 0xF0, 0xFF, 0x05, 0x54, 0x02, 0x00, 0x00,
    0x3B, 0x05, 0x5A, 0x02, 0x00, 0x00, 0x74, 0x0F, 0x3B, 0x05, 0x56, 0x02, 0x00, 0x00, 0x0F, 0x84,
    0xEB, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0xF0, 0xFF, 0x05, 0x2A, 0x02, 0x00, 0x00, 0x41, 0xBB,
    0x01, 0x00, 0x00, 0x00, 0x44, 0x87, 0x1D, 0xE1, 0x01, 0x00, 0x00, 0x45, 0x85, 0xDB, 0x74, 0x04,
    0xF3, 0x90, 0xEB, 0xEA, 0x83, 0x3D, 0xCD, 0x01, 0x00, 0x00, 0x00, 0x74, 0x0C, 0xC7, 0x05, 0xC5,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEB, 0xCB, 0x4C, 0x89, 0x15, 0xE0, 0x01, 0x00, 0x00,
    0x48, 0x89, 0x15, 0xE1, 0x01, 0x00, 0x00, 0x44, 0x8B, 0x5C, 0x24, 0x40, 0x44, 0x89, 0x1D, 0xB9,
    0x01, 0x00, 0x00, 0x83, 0x4C, 0x24, 0x40, 0x01, 0x0F, 0x05, 0x48, 0x89, 0x05, 0xCF, 0x01, 0x00,
    0x00, 0x89, 0x05, 0xE1, 0x01, 0x00, 0x00, 0x44, 0x8B, 0x1D, 0x9E, 0x01, 0x00, 0x00, 0x44, 0x89,
    0x5C, 0x24, 0x40, 0x85, 0xC0, 0x78, 0x66, 0x45, 0x31, 0xDB, 0x4C, 0x89, 0x1D, 0x8F, 0x01, 0x00,
    0x00, 0x4C, 0x89, 0x1D, 0x90, 0x01, 0x00, 0x00, 0x48, 0x8B, 0x0D, 0x91, 0x01, 0x00, 0x00, 0x48,
    0x85, 0xC9, 0x74, 0x0A, 0x4C, 0x8B, 0x19, 0x4C, 0x89, 0x1D, 0x72, 0x01, 0x00, 0x00, 0x48, 0x8B,
    0x0D, 0x83, 0x01, 0x00, 0x00, 0x48, 0x85, 0xC9, 0x74, 0x0A, 0x4C, 0x8B, 0x19, 0x4C, 0x89, 0x1D,
    0x64, 0x01, 0x00, 0x00, 0xC7, 0x05, 0x4A, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xC7, 0x05,
    0x3C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x2E, 0x01, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0xF3, 0x90, 0x83, 0x3D, 0x29, 0x01, 0x00, 0x00, 0x00, 0x74, 0xF5, 0x48, 0x8B, 0x05,
    0x4C, 0x01, 0x00, 0x00, 0xC7, 0x05, 0x0E, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC3, 0xF0,
    0xFF, 0x05, 0x46, 0x01, 0x00, 0x00, 0x41, 0xBB, 0x01, 0x00, 0x00, 0x00, 0x44, 0x87, 0x1D, 0xF9,
    0x00, 0x00, 0x00, 0x45, 0x85, 0xDB, 0x74, 0x04, 0xF3, 0x90, 0xEB, 0xEA, 0x83, 0x3D, 0xE5, 0x00,
    0x00, 0x00, 0x00, 0x74, 0x0F, 0xC7, 0x05, 0xDD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE9,
    0xE0, 0xFE, 0xFF, 0xFF, 0x45, 0x31, 0xDB, 0x4C, 0x89, 0x1D, 0xE2, 0x00, 0x00, 0x00, 0x4C, 0x89,
    0x15, 0xE3, 0x00, 0x00, 0x00, 0xC7, 0x05, 0xC9, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xC7,
    0x05, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x05, 0xAD, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0xF3, 0x90, 0x83, 0x3D, 0xA8, 0x00, 0x00, 0x00, 0x00, 0x74, 0xF5, 0xC7, 0x05,
    0x94, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE9, 0x97, 0xFE, 0xFF, 0xFF, 0x49, 0x89, 0xCA,
    0x8B, 0x05, 0xDE, 0x00, 0x00, 0x00, 0x83, 0x3D, 0x7B, 0x00, 0x00, 0x00, 0x00, 0x75, 0x76, 0xF0,
    0xFF, 0x05, 0xBA, 0x00, 0x00, 0x00, 0x41, 0xBB, 0x01, 0x00, 0x00, 0x00, 0x44, 0x87, 0x1D, 0x69,
    0x00, 0x00, 0x00, 0x45, 0x85, 0xDB, 0x74, 0x04, 0xF3, 0x90, 0xEB, 0xEA, 0x83, 0x3D, 0x55, 0x00,
    0x00, 0x00, 0x00, 0x74, 0x0C, 0xC7, 0x05, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEB,
    0x44, 0x45, 0x31, 0xDB, 0x4C, 0x89, 0x1D, 0x55, 0x00, 0x00, 0x00, 0x4C, 0x89, 0x15, 0x56, 0x00,
    0x00, 0x00, 0xC7, 0x05, 0x3C, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x2E, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x05, 0x20, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0xF3, 0x90, 0x83, 0x3D, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x74, 0xF5, 0xC7, 0x05, 0x07, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
};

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

bool set_u32(HANDLE h, std::uintptr_t va, std::uint32_t v) {
    return wr(h, va, &v, sizeof(v));
}

std::uint32_t resolve_local_ssn(const char* name) {
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0xFFFFFFFFu;
    const auto* p = reinterpret_cast<const std::uint8_t*>(::GetProcAddress(nt, name));
    if (!p || p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1 || p[3] != 0xB8) return 0xFFFFFFFFu;
    std::uint32_t ssn = 0;
    std::memcpy(&ssn, p + 4, sizeof(ssn));
    return ssn;
}

std::uintptr_t read_process_image_base(HANDLE hProc) {
    using NtQueryInfoProcFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    struct Pbi {
        PVOID reserved1;
        PVOID peb_base;
        PVOID reserved2[2];
        ULONG_PTR unique_pid;
        PVOID reserved3;
    } pbi{};
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    auto fn = nt ? reinterpret_cast<NtQueryInfoProcFn>(
                       ::GetProcAddress(nt, "NtQueryInformationProcess"))
                 : nullptr;
    if (!fn || fn(hProc, 0, &pbi, sizeof(pbi), nullptr) < 0 || !pbi.peb_base) return 0;
    std::uintptr_t base = 0;
    if (!rd(hProc, reinterpret_cast<std::uintptr_t>(pbi.peb_base) + 0x10, &base,
            sizeof(base))) {
        return 0;
    }
    return base;
}

std::uintptr_t alloc_near_parent(HANDLE hProc, std::uintptr_t anchor) {
    const std::uintptr_t after = anchor + 6;
    for (std::int64_t step = 1; step <= 0x4000; ++step) {
        for (const int dir : {-1, 1}) {
            const auto cand = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(anchor) + dir * step * 0x10000);
            if (dir > 0 && cand < anchor) continue;
            void* got = ::VirtualAllocEx(hProc, reinterpret_cast<LPVOID>(cand), kHookPageSize,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (got) {
                const auto d = static_cast<std::int64_t>(
                    reinterpret_cast<std::uintptr_t>(got)) - static_cast<std::int64_t>(after);
                if (d <= 0x7FFF0000 && d >= -0x7FFF0000) {
                    return reinterpret_cast<std::uintptr_t>(got);
                }
                ::VirtualFreeEx(hProc, got, 0, MEM_RELEASE);
            }
        }
    }
    return 0;
}

bool nop_sled_validators(HANDLE hProc, std::uintptr_t base, const ScanReport& scan) {
    if (!scan.has_validators || scan.validator_span_size == 0) return false;
    const std::uintptr_t va = base + scan.validator_start_rva;
    std::vector<std::uint8_t> buf(scan.validator_span_size);
    if (!rd(hProc, va, buf.data(), buf.size())) return false;

    for (std::size_t i = 0; i + 10u <= buf.size();) {
        std::size_t pos = i;
        const bool rex_not = (buf[pos] == 0x41u);
        if (rex_not) ++pos;
        if (pos + 2u > buf.size() || buf[pos] != 0xF7u ||
            buf[pos + 1u] < 0xD0u || buf[pos + 1u] > 0xD7u) {
            ++i;
            continue;
        }
        const std::uint8_t reg = buf[pos + 1u] & 7u;
        std::size_t cpos = pos + 2u;
        const bool rex_cmp = (cpos < buf.size() && buf[cpos] == 0x41u);
        if (rex_cmp) ++cpos;
        if (rex_cmp != rex_not || cpos + 5u > buf.size()) {
            ++i;
            continue;
        }
        if (buf[cpos] == 0x83u && buf[cpos + 1u] == static_cast<std::uint8_t>(0xF8u | reg) &&
            (buf[cpos + 2u] == 0xF0u || buf[cpos + 2u] == 0xFAu) &&
            cpos + 9u <= buf.size() &&
            buf[cpos + 3u] == 0x0Fu && buf[cpos + 4u] == 0x85u) {
            std::memset(buf.data() + cpos + 3u, 0x90, 6);
            i = cpos + 9u;
            continue;
        }
        if (buf[cpos] == 0x81u && buf[cpos + 1u] == static_cast<std::uint8_t>(0xF8u | reg) &&
            cpos + 8u <= buf.size() &&
            buf[cpos + 2u] == 0x3Cu && buf[cpos + 3u] == 0xFFu &&
            buf[cpos + 4u] == 0xFFu && buf[cpos + 5u] == 0xFFu) {
            if (buf[cpos + 6u] == 0x75u) {
                std::memset(buf.data() + cpos + 6u, 0x90, 2);
                i = cpos + 8u;
                continue;
            }
            if (cpos + 12u <= buf.size() && buf[cpos + 6u] == 0x0Fu && buf[cpos + 7u] == 0x85u) {
                std::memset(buf.data() + cpos + 6u, 0x90, 6);
                i = cpos + 12u;
                continue;
            }
        }
        ++i;
    }
    return wr_exec(hProc, va, buf.data(), buf.size());
}

struct ParentHook {
    std::uintptr_t page = 0;
    std::uintptr_t shared = 0;
    bool sled_armed = false;
    bool ntdll_armed = false;
    std::array<std::uint8_t, 14> orig_ntdll{};
};

bool install_parent_hook(HANDLE hProc, std::uintptr_t parent_base, const ScanReport& scan,
                         ParentHook* out) {
    *out = ParentHook{};
    if (!scan.has_sled) return false;

    const std::uintptr_t entry_va = parent_base + scan.sled_cave_rva;
    const std::uintptr_t slot0_va = parent_base + scan.sled_slot0_rva;

    out->page = alloc_near_parent(hProc, entry_va);
    if (!out->page) return false;
    out->shared = out->page + kHookDataOff;

    std::vector<std::uint8_t> page(kHookPageSize, 0x00);
    std::memcpy(page.data() + kHookSledOff, kHookCode, sizeof(kHookCode));

    const std::uint32_t ssn_create = resolve_local_ssn("NtCreateUserProcess");
    const std::uint32_t ssn_resume = resolve_local_ssn("NtResumeThread");
    if (ssn_create == 0xFFFFFFFFu || ssn_resume == 0xFFFFFFFFu) return false;
    std::memcpy(page.data() + kHookDataOff + kDataSsnCreate, &ssn_create, 4);
    std::memcpy(page.data() + kHookDataOff + kDataSsnResume, &ssn_resume, 4);

    if (!wr(hProc, out->page, page.data(), page.size())) return false;

    // Hook ntdll!NtResumeThread in the parent with FF 25 absolute jump.
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    const auto ntdll_resume_va = nt
        ? reinterpret_cast<std::uintptr_t>(::GetProcAddress(nt, "NtResumeThread"))
        : 0u;
    if (ntdll_resume_va != 0 && rd(hProc, ntdll_resume_va, out->orig_ntdll.data(),
                                    out->orig_ntdll.size()) &&
        out->orig_ntdll[0] == 0x4C && out->orig_ntdll[1] == 0x8B &&
        out->orig_ntdll[2] == 0xD1 && out->orig_ntdll[3] == 0xB8) {
        std::uint8_t jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        const std::uint64_t dst = out->page + kHookNtdllOff;
        std::memcpy(jmp + 6, &dst, sizeof(dst));
        if (wr_exec(hProc, ntdll_resume_va, jmp, sizeof(jmp))) {
            out->ntdll_armed = true;
        }
    }

    // Neutralize sled validators and redirect all 32 sled slots + entry cave to stub.
    // Compute how many leading slots reach `entry_va` directly via signed rel8 (`-128..-1`);
    // remaining slots hop backward by a valid stride into an earlier slot.
    nop_sled_validators(hProc, parent_base, scan);

    if (slot0_va <= entry_va || (slot0_va - entry_va) > 126u) return false;
    const std::size_t cave_dist = static_cast<std::size_t>(slot0_va - entry_va);
    const std::size_t direct_slots =
        std::min<std::size_t>(kSledSlotCount, (126u - cave_dist) / kSledSlotStride + 1u);
    if (direct_slots == 0u) return false;

    std::uint8_t patch[kSledSlotCount * kSledSlotStride]{};
    for (std::size_t k = 0; k < kSledSlotCount; ++k) {
        const std::uintptr_t slot_va = slot0_va + k * kSledSlotStride;
        std::int64_t target = 0;
        if (k < direct_slots) {
            target = static_cast<std::int64_t>(entry_va);
        } else {
            const std::size_t hop_slots = std::min<std::size_t>(k, 42u);  // 42*3 = 126 <= 128
            target = static_cast<std::int64_t>(slot0_va + (k - hop_slots) * kSledSlotStride);
        }
        const std::int64_t delta = target - static_cast<std::int64_t>(slot_va + 2);
        if (delta < -128 || delta > 127) return false;
        const auto rel = static_cast<std::int8_t>(delta);
        patch[k * kSledSlotStride + 0u] = 0xEBu;
        patch[k * kSledSlotStride + 1u] = static_cast<std::uint8_t>(rel);
        patch[k * kSledSlotStride + 2u] = 0x90u;
    }
    const auto rel32 = static_cast<std::int32_t>(
        static_cast<std::int64_t>(out->page) - static_cast<std::int64_t>(entry_va + 5));
    std::uint8_t jmp[5] = {0xE9u};
    std::memcpy(jmp + 1, &rel32, 4);

    const std::size_t span = (slot0_va + sizeof(patch)) - entry_va;
    DWORD old_prot = 0;
    if (!::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(entry_va), span,
                            PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    const bool ok = wr(hProc, entry_va, jmp, sizeof(jmp)) &&
                    wr(hProc, slot0_va, patch, sizeof(patch));
    DWORD dummy = 0;
    ::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(entry_va), span, old_prot, &dummy);
    ::FlushInstructionCache(hProc, reinterpret_cast<LPCVOID>(entry_va), span);
    if (!ok) return false;
    out->sled_armed = true;
    return true;
}

}  // namespace

bool launch_neutralized(const LaunchOptions& opts, const ScanReport& scan,
                        LaunchedChild* out) {
    if (!out) return false;
    *out = LaunchedChild{};

    std::wstring cmdline = L"\"" + opts.exe_path.wstring() + L"\"";
    if (!opts.extra_args.empty()) {
        cmdline += L" ";
        cmdline.append(opts.extra_args.begin(), opts.extra_args.end());
    }
    std::wstring workdir = opts.working_dir.empty() ? opts.exe_path.parent_path().wstring()
                                                    : opts.working_dir.wstring();

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    const DWORD create_flags = CREATE_SUSPENDED;
    if (!::CreateProcessW(opts.exe_path.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                          create_flags, nullptr, workdir.c_str(), &si, &pi)) {
        std::fprintf(stderr, "[launch] CreateProcessW failed (err=%lu)\n",
                     static_cast<unsigned long>(::GetLastError()));
        return false;
    }

    out->hParent = pi.hProcess;
    out->parent_pid = pi.dwProcessId;
    const std::uintptr_t parent_base = read_process_image_base(pi.hProcess);
    if (!parent_base) {
        std::fprintf(stderr, "[launch] Cannot resolve parent image base\n");
        ::TerminateProcess(pi.hProcess, 1);
        return false;
    }

    // Pre-patch the parent's SEC_NO_CHANGE selector (for any parent-side remaps).
    if (scan.has_sec_no_change && scan.sec_no_change_len > 0) {
        wr_exec(pi.hProcess, parent_base + scan.sec_no_change_rva,
                scan.sec_no_change_patch.data(), scan.sec_no_change_len);
    }

    ParentHook phook{};
    if (!install_parent_hook(pi.hProcess, parent_base, scan, &phook)) {
        std::fprintf(stderr, "[launch] Failed to arm parent NtResumeThread hook\n");
        ::TerminateProcess(pi.hProcess, 1);
        return false;
    }
    out->parent_stub_page = phook.page;

    ::ResumeThread(pi.hThread);
    ::CloseHandle(pi.hThread);

    // Wait for parent to intercept NtResumeThread (kind 2 = sled, kind 3 = ntdll).
    // Note: the sled also intercepts NtCreateUserProcess (kind 1) first — we release
    // kind 1 immediately so the parent writes its 27-byte LdrLoadDll trampoline into
    // the suspended child, then hold at kind 2/3 (Gate B, pre-resume)!
    const ULONGLONG t0 = ::GetTickCount64();
    bool ready_seen = false;
    std::uint32_t sh_kind = 0;
    std::uint64_t sh_h_proc = 0;
    std::uint64_t sh_h_thread = 0;
    while ((::GetTickCount64() - t0) < 30000ULL) {
        std::uint32_t ready = 0;
        if (!rd(pi.hProcess, phook.shared + kDataReady, &ready, sizeof(ready))) {
            if (::WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) break;
            ::Sleep(5);
            continue;
        }
        if (ready != 0) {
            set_u32(pi.hProcess, phook.shared + kDataReady, 0u);
            rd(pi.hProcess, phook.shared + kDataKind, &sh_kind, sizeof(sh_kind));
            rd(pi.hProcess, phook.shared + kDataHProc, &sh_h_proc, sizeof(sh_h_proc));
            rd(pi.hProcess, phook.shared + kDataHThread, &sh_h_thread, sizeof(sh_h_thread));
            if (sh_kind == 1u) {
                // NtCreateUserProcess (Gate A): let the parent finish writing its
                // LdrLoadDll trampoline and reach NtResumeThread (Gate B).
                set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
                continue;
            }
            ready_seen = true;
            break;
        }
        ::Sleep(2);
    }

    if (!ready_seen || sh_h_thread == 0) {
        std::fprintf(stderr, "[launch] Timed out waiting for parent NtResumeThread hold\n");
        return false;
    }

    // Duplicate child thread handle with full context access.
    HANDLE hDupThread = nullptr;
    if (!::DuplicateHandle(pi.hProcess,
                           reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(sh_h_thread)),
                           ::GetCurrentProcess(), &hDupThread,
                           THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                               THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
                           FALSE, 0)) {
        std::fprintf(stderr, "[launch] DuplicateHandle(child thread) failed err=%lu\n",
                     static_cast<unsigned long>(::GetLastError()));
        set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
        return false;
    }

    const DWORD child_pid = ::GetProcessIdOfThread(hDupThread);
    HANDLE hChild = ::OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                      PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE |
                                      SYNCHRONIZE,
                                  FALSE, child_pid);
    if (!hChild) {
        std::fprintf(stderr, "[launch] OpenProcess(child %lu) failed err=%lu\n",
                     static_cast<unsigned long>(child_pid),
                     static_cast<unsigned long>(::GetLastError()));
        ::CloseHandle(hDupThread);
        set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
        return false;
    }

    const std::uintptr_t child_base = read_process_image_base(hChild);
    if (!child_base) {
        std::fprintf(stderr, "[launch] Cannot resolve child image base\n");
        ::CloseHandle(hChild);
        ::CloseHandle(hDupThread);
        set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
        return false;
    }

    std::printf("[launch] Gate B hold: child PID=%lu base=%s (parent PID=%lu)\n",
                static_cast<unsigned long>(child_pid), hex_u64(child_base).c_str(),
                static_cast<unsigned long>(pi.dwProcessId));

    // Neutralize every protector stage in the suspended child.
    NeutralizeState nstate{};
    if (!neutralize_child(hChild, child_base, child_pid, scan, opts.skip_ntdll_hooks,
                          &nstate) ||
        !verify_neutralizer(hChild, nstate)) {
        std::fprintf(stderr, "[launch] Gate-B neutralization failed; terminating child\n");
        rollback_neutralizer(hChild, &nstate);
        rollback_mhv_neutralizer(hChild, &nstate.mhv);
        ::TerminateProcess(hChild, 9);
        ::CloseHandle(hChild);
        ::CloseHandle(hDupThread);
        set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
        return false;
    }

    // Redirect the suspended thread's initial RCX from child_base (EP=0) to either
    // the discovered OEP or the shot-page park trap.
    std::uintptr_t redirect_va = 0;
    if (opts.park_at_oep) {
        redirect_va = nstate.shot_page + kShotOepTrapOff;
    } else if (scan.has_oep) {
        redirect_va = child_base + scan.oep_rva;
    } else {
        std::fprintf(stderr, "[launch] No OEP discovered; using park trap\n");
        redirect_va = nstate.shot_page + kShotOepTrapOff;
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
    if (::GetThreadContext(hDupThread, &ctx)) {
        std::printf("[launch] Redirecting initial RCX: %s -> %s\n",
                    hex_u64(ctx.Rcx).c_str(), hex_u64(redirect_va).c_str());
        ctx.Rcx = redirect_va;
        ::SetThreadContext(hDupThread, &ctx);
    }

    // Release the parent's NtResumeThread so the child begins execution.
    set_u32(pi.hProcess, phook.shared + kDataDone, 1u);
    set_u32(pi.hProcess, phook.shared + kDataBypassAll, 1u);

    // Restore ntdll!NtResumeThread and clear parent hook overhead once resumed.
    if (phook.ntdll_armed) {
        HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
        const auto ntdll_resume_va = nt
            ? reinterpret_cast<std::uintptr_t>(::GetProcAddress(nt, "NtResumeThread"))
            : 0u;
        if (ntdll_resume_va != 0) {
            wr_exec(pi.hProcess, ntdll_resume_va, phook.orig_ntdll.data(),
                    phook.orig_ntdll.size());
        }
    }

    out->hChild = hChild;
    out->child_pid = child_pid;
    out->child_base = child_base;
    out->state = nstate;
    out->oep_parked = opts.park_at_oep;
    (void)sh_kind;
    (void)sh_h_proc;
    ::CloseHandle(hDupThread);
    return true;
}

bool wait_for_oep_park(const LaunchedChild& child, DWORD timeout_ms) {
    if (!child.hChild || child.state.oep_reached_va == 0) return false;
    const ULONGLONG t0 = ::GetTickCount64();
    while ((::GetTickCount64() - t0) < static_cast<ULONGLONG>(timeout_ms)) {
        std::uint32_t reached = 0;
        if (rd(child.hChild, child.state.oep_reached_va, &reached, sizeof(reached)) &&
            reached != 0) {
            return true;
        }
        if (::WaitForSingleObject(child.hChild, 0) == WAIT_OBJECT_0) return false;
        ::Sleep(10);
    }
    return false;
}

void close_launched_child(LaunchedChild* child, bool terminate) {
    if (!child) return;
    if (terminate) {
        if (child->hChild) ::TerminateProcess(child->hChild, 0);
        if (child->hParent) ::TerminateProcess(child->hParent, 0);
    }
    if (child->hChild) ::CloseHandle(child->hChild);
    if (child->hParent) ::CloseHandle(child->hParent);
    child->hChild = nullptr;
    child->hParent = nullptr;
}

}  // namespace xenu
