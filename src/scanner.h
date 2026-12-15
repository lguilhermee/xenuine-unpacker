#pragma once

#include "pe_utils.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace xenu {

inline constexpr std::size_t kSledSlotCount = 32u;
inline constexpr std::size_t kSledSlotStride = 3u;
inline constexpr std::size_t kSledDirectBackSlots = 17u;

// Canonical SEC_NO_CHANGE selector sequence inside Xenuine's remap helper:
//   +0x00: 45 84 C9              test r9b, r9b
//   +0x03: 74 11                 je   +0x11              -> 90 90 (NOP escape)
//   +0x05: 41 BF 00 00 40 04     mov  r15d, 0x04400000   -> 0x04000000
//   +0x0B: B8 00 00 40 08        mov  eax,  0x08400000   -> 0x08000000
//   +0x10: 84 C9                 test cl, cl
inline constexpr std::uint8_t kSecNoChangeStock[18] = {
    0x45, 0x84, 0xC9,
    0x74, 0x11,
    0x41, 0xBF, 0x00, 0x00, 0x40, 0x04,
    0xB8, 0x00, 0x00, 0x40, 0x08,
    0x84, 0xC9,
};

inline constexpr std::uint8_t kSecNoChangePatched[18] = {
    0x45, 0x84, 0xC9,
    0x90, 0x90,
    0x41, 0xBF, 0x00, 0x00, 0x00, 0x04,
    0xB8, 0x00, 0x00, 0x00, 0x08,
    0x84, 0xC9,
};

// Sled tail trampoline (17 bytes immediately preceding the `E9 rel32` dispatcher entry).
inline constexpr std::uint8_t kSledTailStock[17] = {
    0x48, 0x8D, 0x64, 0x24, 0xF8,  // lea rsp, [rsp-8]
    0x48, 0x89, 0x04, 0xE4,        // mov [rsp], rax
    0x48, 0x8B, 0x41, 0x08,        // mov rax, [rcx+8]
    0x48, 0x8B, 0x09,              // mov rcx, [rcx]
    0xC3,                          // ret
};

struct DiscoveredCrcPoly {
    std::uint32_t poly = 0;
    std::uint32_t builder_rva = 0;
    std::uint32_t caller_rva = 0;
    char kind = '?';  // 'A' = shifted (imm >> 1), 'B' = standard reflected
};

enum class IntegrityPatchKind : std::uint8_t {
    AlwaysPassRel32,   // 0F 8x <rel32> -> E9 <rel32+1> 90
    AlwaysPassRel8,    // 7x <rel8>     -> EB <rel8>
    NeverTakeNop,      // 0F 8x <rel32> -> 90 90 90 90 90 90
};

struct IntegritySite {
    std::string name;
    std::uint32_t rva = 0;
    IntegrityPatchKind kind = IntegrityPatchKind::AlwaysPassRel32;
    std::uint8_t patch_len = 0;
    std::array<std::uint8_t, 6> stock_bytes{};
    std::array<std::uint8_t, 6> patch_bytes{};
};

struct WrapperMap {
    std::uint32_t init_cs_rva = 0;
    std::uint32_t init_cs_spin_rva = 0;
    std::uint32_t init_cs_ex_rva = 0;
    std::uint32_t sleep_rva = 0;
    std::uint32_t get_proc_address_rva = 0;
};

// Complete result of dynamically scanning a Xenuine-protected executable.
// Every RVA, section index, polynomial, and patch site is resolved from the binary
// itself without any build-specific hardcoded offsets.
struct ScanReport {
    PeInfo pe;

    // Discovered key sections
    int text_sec_index = -1;
    int rdata_sec_index = -1;
    int data_sec_index = -1;
    int pdata_sec_index = -1;
    int xenuine_code_sec_index = -1;  // primary protector code section (e.g. sec[9])
    int xenuine_stub_sec_index = -1;  // secondary protector stubs section (e.g. sec[13])

    std::uint32_t xenuine_code_rva = 0;
    std::uint32_t xenuine_code_size = 0;
    std::uint32_t xenuine_code_mhv_len = 0;  // trailing-zero-trimmed length hashed by boot MHV
    std::uint32_t xenuine_stub_rva = 0;
    std::uint32_t xenuine_stub_size = 0;

    // TLS[0] protector entry
    bool has_tls_callback = false;
    std::uint32_t tls_dir_rva = 0;
    std::uint32_t tls_callbacks_rva = 0;
    std::uint32_t tls_callback0_rva = 0;

    // 1. SEC_NO_CHANGE selector (K3)
    bool has_sec_no_change = false;
    bool sec_no_change_already_patched = false;
    std::uint32_t sec_no_change_rva = 0;
    std::uint64_t sec_no_change_file_off = 0;

    // 2. Parent CreateProcessW indirect callsite
    bool has_cp_callsite = false;
    std::uint32_t cp_callsite_rva = 0;
    std::int32_t cp_rbp_disp = 0;

    // 3. Direct-syscall 32-slot sled + backward 0xCC cave + Hook A / Hook B / continuation
    bool has_sled = false;
    std::uint32_t sled_slot0_rva = 0;
    std::uint32_t sled_cave_rva = 0;
    bool has_hooks_ab = false;
    std::uint32_t hook_a_rva = 0;          // 17-byte sled tail in code section
    std::uint32_t dispatch_entry_rva = 0;  // E9 rel32 -> hook_b_rva
    std::uint32_t hook_b_rva = 0;          // target in stub section
    std::uint32_t hook_b_cont_rva = 0;     // post-stub continuation back in code section
    std::array<std::uint8_t, 9> hook_b_stock{};

    // 4. 32x3 sled byte-validator cluster
    bool has_validators = false;
    std::uint32_t validator_start_rva = 0;
    std::uint32_t validator_span_size = 0;
    std::size_t validator_n0f = 0;
    std::size_t validator_n05 = 0;
    std::size_t validator_nc3 = 0;

    // 5. Runtime protections (K6, K7, K9a, K9b, K10)
    bool has_trimmer = false;
    std::uint32_t trimmer_rva = 0;
    std::array<std::uint8_t, 6> trimmer_stock{};
    std::array<std::uint8_t, 6> trimmer_patch{};

    bool has_ntdll_hook_memcpy = false;
    std::uint32_t ntdll_hook_memcpy_rva = 0;
    std::array<std::uint8_t, 5> ntdll_hook_memcpy_stock{};

    bool has_verifier_a = false;
    std::uint32_t verifier_a_rva = 0;
    std::array<std::uint8_t, 6> verifier_a_stock{};
    std::array<std::uint8_t, 6> verifier_a_patch{};

    bool has_verifier_b = false;
    std::uint32_t verifier_b_rva = 0;
    std::uint32_t verifier_b_target_rva = 0;
    std::array<std::uint8_t, 7> verifier_b_stock{};
    std::array<std::uint8_t, 7> verifier_b_patch{};

    bool has_dll_remap_skip = false;
    std::uint32_t dll_remap_skip_rva = 0;
    std::uint32_t dll_remap_tail_rva = 0;
    std::array<std::uint8_t, 7> dll_remap_skip_stock{};
    std::array<std::uint8_t, 7> dll_remap_skip_patch{};

    // 6. MHV integrity compare/guard sites + CRC-32 builders + dead 0xCC forge slot
    std::vector<IntegritySite> integrity_sites;
    std::uint32_t boot_crc_compare_rva = 0;
    bool has_boot_crc_poly = false;
    std::uint32_t boot_crc_poly = 0;
    std::uint32_t boot_crc_builder_rva = 0;
    std::vector<DiscoveredCrcPoly> crc_builders;
    std::uint32_t forge_slot_rva = 0;

    // 7. Dynamically discovered KERNEL32 IAT wrappers (for clean IAT reconstruction)
    WrapperMap k32_wrappers;

    // 8. Stream cipher seed (discovered from protector code; used for optional offline OEP scan)
    bool has_stream_seed = false;
    std::uint32_t stream_seed = 0;
    std::uint32_t stream_decryptor_rva = 0;

    // 9. Dynamically discovered real OEP (WinMainCRTStartup) when available
    bool has_oep = false;
    std::uint32_t oep_rva = 0;

    // Returns true if every site required for Gate-B neutralization was resolved.
    bool ready_for_neutralization() const;
};

// Runs the full offline dynamic scan against an executable on disk.
// If `resolve_oep_offline` is true and the stream cipher seed was found, it also
// decrypts/inflates the start of `.text` in memory to confirm the real OEP offline.
bool scan_executable(const std::filesystem::path& exe_path, ScanReport* out);

// Scans a decrypted `.text` buffer for MSVC `WinMainCRTStartup`
// (`sub rsp, 0x28; call __security_init_cookie; add rsp, 0x28; jmp __scrt_common_main_seh`)
// where `__security_init_cookie` references the standard GS default cookie `0x00002B992DDFA232`.
bool find_oep_in_text(const std::uint8_t* text_bytes, std::size_t text_len,
                      std::uint32_t text_rva, std::uint32_t* out_oep_rva);

// Finds the dominant UE4/MSVC `_tls_index` global inside `.data` by cross-referencing
// `mov reg32, [rip+disp32]` instructions immediately preceding `gs:[0x58]` TLS loads in `.text`.
bool find_tls_index_in_text(const std::uint8_t* text_bytes, std::size_t text_len,
                            std::uint32_t text_rva,
                            std::uint32_t data_rva, std::uint32_t data_vsize,
                            std::uint32_t* out_tls_index_rva);

// Prints a readable summary table of all dynamically discovered targets.
void print_scan_report(const ScanReport& report);

}  // namespace xenu
