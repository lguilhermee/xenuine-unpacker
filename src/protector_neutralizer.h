#pragma once

#include "mhv_neutralizer.h"
#include "scanner.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace xenu {

// Shared layout of the single RWX shot page allocated near the child's protector
// sections (within +-2 GB of both Hook A and Hook B).
inline constexpr std::size_t kShotPageSize = 0x1000u;
inline constexpr std::uintptr_t kShotHookAOff = 0x000u;
inline constexpr std::uintptr_t kShotHookBOff = 0x340u;
inline constexpr std::uintptr_t kShotHookCOff = 0x3E0u;
inline constexpr std::uintptr_t kShotParentTrampOff = 0x400u;  // 27 bytes -> ends 0x41B
inline constexpr std::uintptr_t kShotOepTrapOff = 0x420u;     // 14 bytes -> ends 0x42E
inline constexpr std::uintptr_t kShotDataOff = 0x440u;

// ShotData field offsets (relative to kShotDataOff).
inline constexpr std::uintptr_t kDTotalDispatches = 0x00;
inline constexpr std::uintptr_t kDCsSeen = 0x04;
inline constexpr std::uintptr_t kDCsStripped = 0x08;
inline constexpr std::uintptr_t kDCsUpgraded = 0x0C;
inline constexpr std::uintptr_t kDMvSeen = 0x10;
inline constexpr std::uintptr_t kDMvStripped = 0x14;
inline constexpr std::uintptr_t kDOfSeen = 0x18;
inline constexpr std::uintptr_t kDOfTslgame = 0x1C;
inline constexpr std::uintptr_t kDProtSeen = 0x20;
inline constexpr std::uintptr_t kDP5Pending = 0x24;
inline constexpr std::uintptr_t kDSelfHeals = 0x28;
inline constexpr std::uintptr_t kDReappliedSites = 0x2C;
inline constexpr std::uintptr_t kDFirstInstrSeen = 0x30;
inline constexpr std::uintptr_t kDLdrHits = 0x34;
inline constexpr std::uintptr_t kDSsnCreateSection = 0x38;
inline constexpr std::uintptr_t kDSsnProtectVm = 0x3C;
inline constexpr std::uintptr_t kDSsnMapView = 0x40;
inline constexpr std::uintptr_t kDSsnOpenFile = 0x44;
inline constexpr std::uintptr_t kDSec9Lo = 0x48;
inline constexpr std::uintptr_t kDSec9Hi = 0x50;
inline constexpr std::uintptr_t kDDisp2Cont = 0x58;
inline constexpr std::uintptr_t kDShotLo = 0x60;
inline constexpr std::uintptr_t kDShotHi = 0x68;
inline constexpr std::uintptr_t kDPatchCount = 0x70;
inline constexpr std::uintptr_t kDProtForced = 0x74;
inline constexpr std::uintptr_t kDPatchTable = 0x78;
inline constexpr std::uintptr_t kDSsnFreeVm = 0x660;
inline constexpr std::uintptr_t kDFreeSeen = 0x664;
inline constexpr std::uintptr_t kDFreeBase = 0x668;
inline constexpr std::uintptr_t kDFreeType = 0x670;
inline constexpr std::uintptr_t kDOepReached = 0x674;  // volatile u32 signaled by OEP park trap

inline constexpr std::size_t kMaxPatchRecords = 32u;
inline constexpr std::size_t kPatchRecordSize = 40u;
inline constexpr std::size_t kPatchRecordBytesOff = 0x10u;
inline constexpr std::size_t kPatchRecordMaxLen = 24u;

struct SelfHealRecord {
    std::uintptr_t va = 0;
    std::uint32_t len = 0;
    std::uint32_t in_code = 0;
    bool owned = true;
    std::array<std::uint8_t, kPatchRecordMaxLen> orig{};
    std::array<std::uint8_t, kPatchRecordMaxLen> patched{};
};

struct NeutralizeState {
    bool ok = false;
    bool installed = false;
    std::uintptr_t child_base = 0;
    DWORD child_pid = 0;
    std::uintptr_t shot_page = 0;

    std::uint32_t hook_a_rva = 0;
    std::uint32_t hook_b_rva = 0;
    std::uint32_t hook_b_cont_rva = 0;
    std::uint32_t sec_no_change_rva = 0;
    std::uint32_t ldr_entry_rva = 0;

    MhvNeutralizeState mhv;
    std::vector<SelfHealRecord> patches;
    std::uint32_t code_records = 0;
    std::uintptr_t sec9_lo = 0;
    std::uintptr_t sec9_hi = 0;
    std::uintptr_t ntdll_ldr_va = 0;

    // RVA of the OEP park trap inside the shot page when `park_at_oep` is set.
    std::uintptr_t oep_reached_va = 0;
};

// Stage K0 + K2 + K3 + K4 + K6 + K7 + K9a + K9b + K10:
// installs all dynamic protector neutralization patches into `hChild` while it is
// suspended at Gate B. If `skip_ntdll_hooks` is true, Xenuine installs 0 ntdll hooks
// and all 34 system DLLs remain stock MEM_IMAGE.
bool install_protector_neutralizer(HANDLE hChild, std::uintptr_t child_base, DWORD child_pid,
                                   const ScanReport& scan, bool skip_ntdll_hooks,
                                   NeutralizeState* out);

// Full sequence: K1 (MHV compare sites) -> Gate-B neutralizer -> CRC re-forge -> readback.
bool neutralize_child(HANDLE hChild, std::uintptr_t child_base, DWORD child_pid,
                      const ScanReport& scan, bool skip_ntdll_hooks,
                      NeutralizeState* out);

// Verifies every applied patch and the forged CRC slot in the child.
bool verify_neutralizer(HANDLE hChild, const NeutralizeState& state);

// Restores all patched bytes and frees the shot page (used on failure before resume).
void rollback_neutralizer(HANDLE hChild, NeutralizeState* state);

}  // namespace xenu
