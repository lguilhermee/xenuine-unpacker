#include "pe_rebuilder.h"

#include <ImageHlp.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

namespace xenu {
namespace {

void append_u16(std::vector<std::uint8_t>& v, std::uint16_t x) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&x);
    v.insert(v.end(), p, p + 2);
}

void append_u32(std::vector<std::uint8_t>& v, std::uint32_t x) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&x);
    v.insert(v.end(), p, p + 4);
}

void append_u64(std::vector<std::uint8_t>& v, std::uint64_t x) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&x);
    v.insert(v.end(), p, p + 8);
}

void pad_align(std::vector<std::uint8_t>& v, std::size_t align) {
    const std::size_t rem = v.size() % align;
    if (rem != 0) v.resize(v.size() + (align - rem), 0);
}

// Collects all IMAGE_REL_BASED_DIR64 RVAs from the stock PE's Base Relocation directory.
void collect_stock_relocs(const std::vector<std::uint8_t>& stock_file,
                          const PeInfo& pe,
                          std::set<std::uint32_t>& out_rvas) {
    const auto& dd = pe.directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dd.VirtualAddress == 0 || dd.Size < sizeof(IMAGE_BASE_RELOCATION)) return;

    std::uint64_t off = 0;
    if (!rva_to_file_offset(pe, dd.VirtualAddress, &off)) return;
    if (off + dd.Size > stock_file.size()) return;

    std::size_t pos = 0;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= dd.Size) {
        IMAGE_BASE_RELOCATION blk{};
        std::memcpy(&blk, stock_file.data() + off + pos, sizeof(blk));
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + blk.SizeOfBlock > dd.Size) {
            break;
        }
        const std::size_t count = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2u;
        for (std::size_t i = 0; i < count; ++i) {
            std::uint16_t entry = 0;
            std::memcpy(&entry, stock_file.data() + off + pos + sizeof(blk) + i * 2u, 2);
            const std::uint16_t type = entry >> 12u;
            const std::uint16_t delta = entry & 0x0FFFu;
            if (type == IMAGE_REL_BASED_DIR64) {
                out_rvas.insert(blk.VirtualAddress + delta);
            }
        }
        pos += blk.SizeOfBlock;
    }
}

}  // namespace

bool rebuild_unpacked_pe(const std::vector<std::uint8_t>& stock_file,
                         const ScanReport& scan,
                         std::vector<std::uint8_t>& live_image,
                         const IatResolveResult& iat,
                         const RebuildOptions& opts,
                         const std::filesystem::path& output_path,
                         RebuildStats* out_stats) {
    if (!out_stats) return false;
    *out_stats = RebuildStats{};
    const PeInfo& pe = scan.pe;
    if (!pe.valid || live_image.size() < pe.size_of_image || opts.oep_rva == 0) {
        return false;
    }

    const std::uint64_t target_base = pe.image_base;
    const std::uint64_t live_base = opts.live_image_base;
    const std::uint32_t img_size = pe.size_of_image;

    // 1. Copy stock PE headers and stock `.rdata` (un-relocated, pristine constants,
    //    no live ASLR drift) — we will write the rebuilt FirstThunk table into `.rdata`
    //    shortly, and preserve the unpacked `.text`, `.data`, `.pdata`, `.rodata`, `_RDATA`.
    std::memcpy(live_image.data(), stock_file.data(),
                std::min<std::size_t>(pe.size_of_headers, stock_file.size()));

    if (scan.rdata_sec_index >= 0) {
        const auto& rd = pe.sections[scan.rdata_sec_index];
        const std::size_t n = std::min<std::size_t>(rd.raw_size, rd.virtual_size);
        if (rd.raw_offset + n <= stock_file.size() && rd.virtual_address + n <= live_image.size()) {
            std::memcpy(live_image.data() + rd.virtual_address,
                        stock_file.data() + rd.raw_offset, n);
        }
    }

    // Also copy non-packed stock sections (e.g. .pubg0, .rsrc, protector metadata/TLS/relocs)
    // verbatim from disk so any ASLR-relocated live pointers in those sections are restored
    // cleanly to `target_base` without double-rebasing.
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        const auto& s = pe.sections[i];
        // Keep the live unpacked contents for `.text`, `.data`, `.pdata`, `.rodata`, `_RDATA`.
        if (s.name == ".text" || s.name == ".data" || s.name == ".pdata" ||
            s.name == ".rodata" || s.name == "_RDATA" || s.name == ".rdata") {
            continue;
        }
        const std::size_t n = std::min<std::size_t>(s.raw_size, s.virtual_size);
        if (n > 0 && static_cast<std::size_t>(s.raw_offset) + n <= stock_file.size() &&
            static_cast<std::size_t>(s.virtual_address) + n <= live_image.size()) {
            std::memcpy(live_image.data() + s.virtual_address,
                        stock_file.data() + s.raw_offset, n);
        }
    }

    // 2. Collect stock DIR64 relocations and rebase live unpacked `.data` pointers
    //    from `live_base` back to `target_base` (and record every `.data` image pointer
    //    in the rebuilt relocation set).
    std::set<std::uint32_t> reloc_rvas;
    collect_stock_relocs(stock_file, pe, reloc_rvas);

    std::size_t data_relocs = 0;
    if (scan.data_sec_index >= 0) {
        const auto& ds = pe.sections[scan.data_sec_index];
        const std::int64_t rebase_delta =
            static_cast<std::int64_t>(target_base) - static_cast<std::int64_t>(live_base);
        for (std::uint32_t off = 0; off + 8u <= ds.virtual_size; off += 8u) {
            const std::uint32_t rva = ds.virtual_address + off;
            std::uint64_t v = 0;
            std::memcpy(&v, live_image.data() + rva, 8);
            if (live_base != 0 && v >= live_base && v < live_base + img_size) {
                const std::uint64_t rebased =
                    static_cast<std::uint64_t>(static_cast<std::int64_t>(v) + rebase_delta);
                std::memcpy(live_image.data() + rva, &rebased, 8);
                reloc_rvas.insert(rva);
                ++data_relocs;
            } else if (live_base == target_base && v >= target_base && v < target_base + img_size) {
                reloc_rvas.insert(rva);
                ++data_relocs;
            }
        }
    }

    // 3. Dynamically locate all Xenuine pointer-encryption slots inside `.rdata`:
    //    every 8-byte slot in `.rdata` whose stock value points inside Xenuine's primary
    //    code section (`[target_base + xenuine_code_rva, +xenuine_code_size)`).
    std::vector<std::uint32_t> ptr_stub_slots;
    if (scan.rdata_sec_index >= 0 && scan.xenuine_code_size > 0) {
        const auto& rd = pe.sections[scan.rdata_sec_index];
        const std::uint64_t code_lo = target_base + scan.xenuine_code_rva;
        const std::uint64_t code_hi = code_lo + scan.xenuine_code_size;
        for (std::uint32_t off = 0; off + 8u <= rd.virtual_size; off += 8u) {
            const std::uint32_t rva = rd.virtual_address + off;
            std::uint64_t v = 0;
            std::memcpy(&v, live_image.data() + rva, 8);
            if (v >= code_lo && v < code_hi) {
                ptr_stub_slots.push_back(rva);
                reloc_rvas.insert(rva);
            }
        }
    }

    // 4. Clean TLS directory: strip Xenuine's TLS[0] callback (keeping any subsequent
    //    callbacks intact by shifting them down, or zeroing the terminator) and restore
    //    UE4's real `_tls_index`.
    if (scan.tls_dir_rva != 0 &&
        static_cast<std::size_t>(scan.tls_dir_rva) + sizeof(IMAGE_TLS_DIRECTORY64) <=
            live_image.size()) {
        for (std::uint32_t off : {0u, 8u, 16u, 24u}) {
            reloc_rvas.insert(scan.tls_dir_rva + off);
        }
        if (opts.tls_index_rva != 0) {
            const std::uint64_t idx_va = target_base + opts.tls_index_rva;
            std::memcpy(live_image.data() + scan.tls_dir_rva +
                            offsetof(IMAGE_TLS_DIRECTORY64, AddressOfIndex),
                        &idx_va, sizeof(idx_va));
        }
        if (scan.has_tls_callback && scan.tls_callbacks_rva != 0 &&
            static_cast<std::size_t>(scan.tls_callbacks_rva) + 8u <= live_image.size()) {
            // Read all existing callbacks after TLS[0] and shift them left by one slot.
            std::vector<std::uint64_t> remaining;
            for (std::size_t idx = 1; idx < 32; ++idx) {
                const std::size_t slot_rva = scan.tls_callbacks_rva + idx * 8u;
                if (slot_rva + 8u > live_image.size()) break;
                std::uint64_t cb = 0;
                std::memcpy(&cb, live_image.data() + slot_rva, 8);
                if (cb == 0) break;
                remaining.push_back(cb);
            }
            for (std::size_t idx = 0; idx < remaining.size(); ++idx) {
                const std::uint32_t slot_rva =
                    scan.tls_callbacks_rva + static_cast<std::uint32_t>(idx * 8u);
                std::memcpy(live_image.data() + slot_rva, &remaining[idx], 8);
                reloc_rvas.insert(slot_rva);
            }
            // Write NULL terminator and remove its RVA from BaseRelocs so ASLR never
            // corrupts the zero terminator into a bogus callback pointer!
            const std::uint32_t term_rva =
                scan.tls_callbacks_rva + static_cast<std::uint32_t>(remaining.size() * 8u);
            const std::uint64_t zero = 0;
            std::memcpy(live_image.data() + term_rva, &zero, 8);
            reloc_rvas.erase(term_rva);
        }
    }

    // 5. Build appended `.uimp` section containing:
    //    - 4-byte identity stub (`mov rax, rdx; ret`) at `.uimp + 0`
    //    - Import Directory (`IMAGE_IMPORT_DESCRIPTOR[]`, DLL names, Hint/Name, ILT)
    //    - Complete page-grouped Base Relocation Table
    const std::uint32_t uimp_rva = align_up(img_size, 0x1000u);
    const std::uint64_t stub_va = target_base + uimp_rva;
    for (std::uint32_t rva : ptr_stub_slots) {
        std::memcpy(live_image.data() + rva, &stub_va, 8);
    }

    std::vector<std::uint8_t> uimp(0x10, 0x00);
    // `mov rax, rdx; ret` — transparent identity stub for pointer-encryption slots.
    uimp[0] = 0x48u;
    uimp[1] = 0x89u;
    uimp[2] = 0xD0u;
    uimp[3] = 0xC3u;

    const std::size_t desc_off = uimp.size();
    const std::size_t num_groups = iat.groups.size();
    uimp.resize(desc_off + (num_groups + 1u) * sizeof(IMAGE_IMPORT_DESCRIPTOR), 0x00);
    pad_align(uimp, 16u);

    for (std::size_t gi = 0; gi < num_groups; ++gi) {
        const auto& grp = iat.groups[gi];

        const std::size_t dll_name_off = uimp.size();
        uimp.insert(uimp.end(), grp.dll_name.begin(), grp.dll_name.end());
        uimp.push_back(0);
        pad_align(uimp, 2u);

        std::vector<std::uint64_t> thunk_vals;
        thunk_vals.reserve(grp.entries.size());
        for (const auto& e : grp.entries) {
            if (!e.by_ordinal && !e.name.empty()) {
                const std::size_t hn_off = uimp.size();
                append_u16(uimp, 0u);  // Hint
                uimp.insert(uimp.end(), e.name.begin(), e.name.end());
                uimp.push_back(0);
                pad_align(uimp, 2u);
                thunk_vals.push_back(static_cast<std::uint64_t>(uimp_rva + hn_off));
            } else {
                thunk_vals.push_back((1ULL << 63u) | static_cast<std::uint64_t>(e.ordinal));
            }
        }

        pad_align(uimp, 8u);
        const std::size_t ilt_off = uimp.size();
        for (std::uint64_t tv : thunk_vals) append_u64(uimp, tv);
        append_u64(uimp, 0ULL);

        // Populate FirstThunk (IAT) in `.rdata` with matching ILT values.
        for (std::size_t ei = 0; ei < grp.entries.size(); ++ei) {
            const std::uint32_t slot_rva = grp.entries[ei].iat_rva;
            if (static_cast<std::size_t>(slot_rva) + 8u <= live_image.size()) {
                std::memcpy(live_image.data() + slot_rva, &thunk_vals[ei], 8);
            }
        }

        IMAGE_IMPORT_DESCRIPTOR desc{};
        desc.OriginalFirstThunk = uimp_rva + static_cast<std::uint32_t>(ilt_off);
        desc.Name = uimp_rva + static_cast<std::uint32_t>(dll_name_off);
        desc.FirstThunk = grp.first_thunk_rva;
        std::memcpy(uimp.data() + desc_off + gi * sizeof(IMAGE_IMPORT_DESCRIPTOR), &desc,
                    sizeof(desc));
    }

    const std::uint32_t import_dir_rva = uimp_rva + static_cast<std::uint32_t>(desc_off);
    const std::uint32_t import_dir_size =
        static_cast<std::uint32_t>((num_groups + 1u) * sizeof(IMAGE_IMPORT_DESCRIPTOR));

    // Page-grouped BaseRelocs.
    pad_align(uimp, 0x1000u);
    const std::size_t reloc_off = uimp.size();

    std::map<std::uint32_t, std::vector<std::uint16_t>> reloc_pages;
    for (std::uint32_t rva : reloc_rvas) {
        reloc_pages[rva & ~0xFFFu].push_back(static_cast<std::uint16_t>(rva & 0xFFFu));
    }
    for (auto& [page_rva, offs] : reloc_pages) {
        const bool need_pad = (offs.size() & 1u) != 0u;
        const std::uint32_t blk_size =
            static_cast<std::uint32_t>(8u + 2u * (offs.size() + (need_pad ? 1u : 0u)));
        append_u32(uimp, page_rva);
        append_u32(uimp, blk_size);
        for (std::uint16_t o : offs) {
            append_u16(uimp, static_cast<std::uint16_t>((IMAGE_REL_BASED_DIR64 << 12u) | o));
        }
        if (need_pad) append_u16(uimp, 0u);  // IMAGE_REL_BASED_ABSOLUTE padding
    }

    const std::uint32_t reloc_dir_rva = uimp_rva + static_cast<std::uint32_t>(reloc_off);
    const std::uint32_t reloc_dir_size = static_cast<std::uint32_t>(uimp.size() - reloc_off);

    const std::uint32_t uimp_vsize = static_cast<std::uint32_t>(uimp.size());
    pad_align(uimp, 0x1000u);
    const std::uint32_t uimp_rsize = static_cast<std::uint32_t>(uimp.size());

    // 6. Assemble flat page-aligned PE image (`PointerToRawData == VirtualAddress`).
    live_image.resize(uimp_rva, 0x00);
    live_image.insert(live_image.end(), uimp.begin(), uimp.end());

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(live_image.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(live_image.data() + dos->e_lfanew);
    const std::size_t sec_off = static_cast<std::size_t>(dos->e_lfanew) +
                                offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                nt->FileHeader.SizeOfOptionalHeader;
    const std::uint16_t old_num_secs = nt->FileHeader.NumberOfSections;

    // Ensure there is room in the header for one additional section header.
    if (sec_off + (static_cast<std::size_t>(old_num_secs) + 1u) * sizeof(IMAGE_SECTION_HEADER) >
        0x1000u) {
        std::fprintf(stderr, "[rebuild] Not enough header slack for .uimp section header\n");
        return false;
    }

    auto* secs = reinterpret_cast<IMAGE_SECTION_HEADER*>(live_image.data() + sec_off);
    for (std::uint16_t i = 0; i < old_num_secs; ++i) {
        const std::uint32_t aligned_vs = align_up(secs[i].Misc.VirtualSize, 0x1000u);
        secs[i].PointerToRawData = secs[i].VirtualAddress;
        secs[i].SizeOfRawData = aligned_vs;
    }

    // Append `.uimp` section header.
    IMAGE_SECTION_HEADER new_sec{};
    std::memcpy(new_sec.Name, ".uimp", 5);
    new_sec.Misc.VirtualSize = uimp_vsize;
    new_sec.VirtualAddress = uimp_rva;
    new_sec.SizeOfRawData = uimp_rsize;
    new_sec.PointerToRawData = uimp_rva;
    new_sec.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA |
                              IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    secs[old_num_secs] = new_sec;
    nt->FileHeader.NumberOfSections = static_cast<std::uint16_t>(old_num_secs + 1u);

    // Update Optional Header fields and Data Directories.
    nt->OptionalHeader.AddressOfEntryPoint = opts.oep_rva;
    nt->OptionalHeader.ImageBase = target_base;
    nt->OptionalHeader.FileAlignment = 0x1000u;
    nt->OptionalHeader.SizeOfHeaders = 0x1000u;
    nt->OptionalHeader.SizeOfImage = uimp_rva + uimp_rsize;
    nt->OptionalHeader.CheckSum = 0u;

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {import_dir_rva,
                                                                      import_dir_size};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] = {0u, 0u};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {reloc_dir_rva,
                                                                         reloc_dir_size};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = {iat.iat_start_rva, iat.iat_size};

    // Recompute valid PE checksum via ImageHlp::CheckSumMappedFile.
    DWORD hdr_sum = 0;
    DWORD chk_sum = 0;
    if (::CheckSumMappedFile(live_image.data(), static_cast<DWORD>(live_image.size()), &hdr_sum,
                             &chk_sum) != nullptr) {
        nt->OptionalHeader.CheckSum = chk_sum;
    }

    if (!write_file_bytes(output_path, live_image)) {
        std::fprintf(stderr, "[rebuild] Failed to write output PE to %s\n",
                     output_path.string().c_str());
        return false;
    }

    out_stats->ok = true;
    out_stats->output_bytes = live_image.size();
    out_stats->oep_rva = opts.oep_rva;
    out_stats->import_dir_rva = import_dir_rva;
    out_stats->import_dir_size = import_dir_size;
    out_stats->reloc_dir_rva = reloc_dir_rva;
    out_stats->reloc_dir_size = reloc_dir_size;
    out_stats->total_relocs = reloc_rvas.size();
    out_stats->data_relocs = data_relocs;
    out_stats->pointer_stub_slots = ptr_stub_slots.size();
    out_stats->checksum = nt->OptionalHeader.CheckSum;

    std::printf("[rebuild] Wrote runnable PE: %s (%llu bytes)\n",
                output_path.string().c_str(),
                static_cast<unsigned long long>(out_stats->output_bytes));
    std::printf("[rebuild]   OEP=%s  Imports=%s+%s  Relocs=%zu (data=%zu)  PtrStubs=%zu  CheckSum=%s\n",
                hex_u32(out_stats->oep_rva).c_str(),
                hex_u32(out_stats->import_dir_rva).c_str(),
                hex_u32(out_stats->import_dir_size, 4).c_str(),
                out_stats->total_relocs, out_stats->data_relocs,
                out_stats->pointer_stub_slots,
                hex_u32(out_stats->checksum).c_str());
    return true;
}

}  // namespace xenu
