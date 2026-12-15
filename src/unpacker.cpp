#include "unpacker.h"

#include "iat_rebuilder.h"
#include "pe_rebuilder.h"
#include "pe_utils.h"
#include "process_bridge.h"
#include "scanner.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace xenu {
namespace {

using NtSuspendProcessFn = LONG(NTAPI*)(HANDLE);

void suspend_process_best_effort(HANDLE hProc) {
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    if (!nt) return;
    auto fn = reinterpret_cast<NtSuspendProcessFn>(::GetProcAddress(nt, "NtSuspendProcess"));
    if (fn) fn(hProc);
}

// Reads the child's full virtual image page-by-page (skipping unreadable/uncommitted
// guard pages cleanly rather than failing the whole read).
bool dump_remote_image(HANDLE hProc, std::uintptr_t base, std::size_t size_of_image,
                       std::vector<std::uint8_t>* out) {
    out->assign(size_of_image, 0x00);
    constexpr std::size_t kChunk = 1024u * 1024u;  // 1 MB chunks
    std::size_t total_ok = 0;

    for (std::size_t off = 0; off < size_of_image; off += kChunk) {
        const std::size_t want = std::min(kChunk, size_of_image - off);
        SIZE_T got = 0;
        if (::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(base + off), out->data() + off,
                                want, &got) &&
            got == want) {
            total_ok += got;
            continue;
        }
        // Fallback: read page-by-page inside any chunk that touches a guard/unmapped page.
        for (std::size_t p = 0; p < want; p += 0x1000u) {
            const std::size_t pw = std::min<std::size_t>(0x1000u, want - p);
            SIZE_T pgot = 0;
            if (::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(base + off + p),
                                    out->data() + off + p, pw, &pgot)) {
                total_ok += pgot;
            }
        }
    }
    return total_ok > size_of_image / 2u;
}

}  // namespace

bool unpack_executable(const UnpackConfig& cfg) {
    std::printf("[unpack] Phase 1/5: Dynamic offline scan of %s\n",
                cfg.input_exe.string().c_str());
    ScanReport scan{};
    if (!scan_executable(cfg.input_exe, &scan) || !scan.ready_for_neutralization()) {
        std::fprintf(stderr, "[unpack] Dynamic scan failed or incomplete\n");
        return false;
    }

    std::printf("[unpack] Loading stock executable bytes from disk...\n");
    std::vector<std::uint8_t> stock_file;
    if (!read_file_bytes(cfg.input_exe, &stock_file)) {
        std::fprintf(stderr, "[unpack] Failed to read stock file %s\n",
                     cfg.input_exe.string().c_str());
        return false;
    }

    std::printf("[unpack] Phase 2/5: Launching under dynamic Gate-B neutralizer (OEP park armed)\n");
    LaunchOptions lopts{};
    lopts.exe_path = cfg.input_exe;
    lopts.working_dir = cfg.working_dir.empty() ? cfg.input_exe.parent_path() : cfg.working_dir;
    lopts.skip_ntdll_hooks = true;
    lopts.park_at_oep = true;

    LaunchedChild child{};
    if (!launch_neutralized(lopts, scan, &child)) {
        std::fprintf(stderr, "[unpack] Failed to launch & neutralize child process\n");
        close_launched_child(&child, true);
        return false;
    }

    std::printf("[unpack] Waiting for Xenuine to finish unpacking and hit OEP park trap...\n");
    if (!wait_for_oep_park(child, cfg.timeout_ms)) {
        std::fprintf(stderr, "[unpack] Timed out waiting for OEP park trap (%u ms)\n",
                     cfg.timeout_ms);
        close_launched_child(&child, true);
        return false;
    }

    // Freeze the child cleanly right before WinMainCRTStartup executes instruction #1.
    suspend_process_best_effort(child.hChild);
    std::printf("[unpack] Child PID=%lu parked cleanly at OEP (0 game instructions executed)!\n",
                static_cast<unsigned long>(child.child_pid));

    // Phase 3: Dump full unpacked image from live child memory.
    std::printf("[unpack] Phase 3/5: Dumping %u-byte unpacked image from %s\n",
                scan.pe.size_of_image, hex_u64(child.child_base).c_str());
    std::vector<std::uint8_t> live_image;
    if (!dump_remote_image(child.hChild, child.child_base, scan.pe.size_of_image, &live_image)) {
        std::fprintf(stderr, "[unpack] Failed to dump unpacked image from child\n");
        close_launched_child(&child, true);
        return false;
    }

    // Dynamically discover OEP and UE4 `_tls_index` directly from the live unpacked `.text`!
    std::uint32_t oep_rva = scan.has_oep ? scan.oep_rva : 0u;
    std::uint32_t tls_index_rva = 0u;
    if (scan.text_sec_index >= 0) {
        const auto& ts = scan.pe.sections[scan.text_sec_index];
        const std::uint8_t* text_ptr = live_image.data() + ts.virtual_address;
        const std::size_t text_len =
            std::min<std::size_t>(ts.virtual_size, live_image.size() - ts.virtual_address);

        std::uint32_t live_oep = 0;
        if (find_oep_in_text(text_ptr, text_len, ts.virtual_address, &live_oep)) {
            oep_rva = live_oep;
            std::printf("[unpack] Dynamically resolved live OEP (WinMainCRTStartup): %s\n",
                        hex_u32(oep_rva).c_str());
        }
        if (scan.data_sec_index >= 0) {
            const auto& ds = scan.pe.sections[scan.data_sec_index];
            if (find_tls_index_in_text(text_ptr, text_len, ts.virtual_address,
                                       ds.virtual_address, ds.virtual_size, &tls_index_rva)) {
                std::printf("[unpack] Dynamically resolved UE4 _tls_index in .data: %s\n",
                            hex_u32(tls_index_rva).c_str());
            }
        }
    }
    if (oep_rva == 0) {
        std::fprintf(stderr, "[unpack] Failed to dynamically discover real OEP\n");
        close_launched_child(&child, true);
        return false;
    }

    // Phase 4: Resolve live IAT from loaded child DLLs before terminating the child.
    std::printf("[unpack] Phase 4/5: Resolving live IAT against loaded DLL exports...\n");
    if (scan.rdata_sec_index < 0) {
        std::fprintf(stderr, "[unpack] Missing .rdata section in PE\n");
        close_launched_child(&child, true);
        return false;
    }
    const auto& rd = scan.pe.sections[scan.rdata_sec_index];
    const std::uint8_t* stock_rdata = stock_file.data() + rd.raw_offset;
    const std::size_t stock_rdata_len =
        std::min<std::size_t>(rd.raw_size, stock_file.size() - rd.raw_offset);
    const std::uint8_t* live_rdata = live_image.data() + rd.virtual_address;
    const std::size_t live_rdata_len =
        std::min<std::size_t>(rd.virtual_size, live_image.size() - rd.virtual_address);

    IatResolveResult iat{};
    const bool iat_ok = resolve_live_iat(child.hChild, child.child_base,
                                         stock_rdata, stock_rdata_len,
                                         live_rdata, live_rdata_len,
                                         rd.virtual_address, scan.k32_wrappers, &iat);

    // Child process is no longer needed; terminate it cleanly before writing disk output.
    close_launched_child(&child, true);

    if (!iat_ok) {
        std::fprintf(stderr, "[unpack] IAT resolution failed (%zu unresolved entries)\n",
                     iat.unresolved_entries);
        return false;
    }

    // Phase 5: Reconstruct runnable PE on disk.
    std::printf("[unpack] Phase 5/5: Rebuilding runnable PE -> %s\n",
                cfg.output_exe.string().c_str());
    RebuildOptions ropts{};
    ropts.oep_rva = oep_rva;
    ropts.tls_index_rva = tls_index_rva;
    ropts.live_image_base = child.child_base;

    RebuildStats rstats{};
    if (!rebuild_unpacked_pe(stock_file, scan, live_image, iat, ropts, cfg.output_exe, &rstats)) {
        std::fprintf(stderr, "[unpack] PE reconstruction failed\n");
        return false;
    }

    std::printf("[unpack] DONE! Unpacked executable is ready at %s\n",
                cfg.output_exe.string().c_str());
    return true;
}

}  // namespace xenu
