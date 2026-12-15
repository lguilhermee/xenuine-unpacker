#include "pe_utils.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace xenu {

bool parse_pe_headers(const std::uint8_t* data, std::size_t len, PeInfo* out) {
    if (!data || !out || len < sizeof(IMAGE_DOS_HEADER)) return false;
    *out = PeInfo{};

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 ||
        static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > len) {
        return false;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const std::size_t sec_off = static_cast<std::size_t>(dos->e_lfanew) +
                                offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                nt->FileHeader.SizeOfOptionalHeader;
    const std::size_t sec_count = nt->FileHeader.NumberOfSections;
    if (sec_count == 0 || sec_count > 128 ||
        sec_off + sec_count * sizeof(IMAGE_SECTION_HEADER) > len) {
        return false;
    }

    out->valid = true;
    out->image_base = nt->OptionalHeader.ImageBase;
    out->size_of_image = nt->OptionalHeader.SizeOfImage;
    out->size_of_headers = nt->OptionalHeader.SizeOfHeaders;
    out->entry_point_rva = nt->OptionalHeader.AddressOfEntryPoint;
    out->file_alignment = nt->OptionalHeader.FileAlignment;
    out->section_alignment = nt->OptionalHeader.SectionAlignment;
    out->checksum = nt->OptionalHeader.CheckSum;
    out->dos_lfanew = static_cast<std::uint32_t>(dos->e_lfanew);
    for (std::size_t i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) {
        out->directories[i] = nt->OptionalHeader.DataDirectory[i];
    }

    const std::size_t hdr_len = std::min<std::size_t>(len, out->size_of_headers);
    out->header_bytes.assign(data, data + hdr_len);

    out->sections.clear();
    out->sections.reserve(sec_count);
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + sec_off);
    for (std::size_t i = 0; i < sec_count; ++i) {
        SectionInfo s{};
        char name[9]{};
        std::memcpy(name, secs[i].Name, 8);
        s.name = name;
        s.virtual_address = secs[i].VirtualAddress;
        s.virtual_size = secs[i].Misc.VirtualSize;
        s.raw_offset = secs[i].PointerToRawData;
        s.raw_size = secs[i].SizeOfRawData;
        s.characteristics = secs[i].Characteristics;
        out->sections.push_back(std::move(s));
    }
    return true;
}

bool read_file_bytes(const std::filesystem::path& path, std::vector<std::uint8_t>* out) {
    if (!out) return false;
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) return false;
    const std::streamsize size = ifs.tellg();
    if (size <= 0) return false;
    ifs.seekg(0, std::ios::beg);
    out->resize(static_cast<std::size_t>(size));
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(out->data()), size));
}

bool write_file_bytes(const std::filesystem::path& path, const std::vector<std::uint8_t>& data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

bool rva_to_file_offset(const PeInfo& pe, std::uint32_t rva, std::uint64_t* out_offset) {
    if (!out_offset) return false;
    for (const auto& s : pe.sections) {
        const std::uint64_t span = std::max<std::uint64_t>(s.virtual_size, s.raw_size);
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            *out_offset = static_cast<std::uint64_t>(s.raw_offset) + (rva - s.virtual_address);
            return true;
        }
    }
    if (rva < pe.size_of_headers) {
        *out_offset = rva;
        return true;
    }
    return false;
}

int find_section_for_rva(const PeInfo& pe, std::uint32_t rva) {
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        const auto& s = pe.sections[i];
        const std::uint32_t span = std::max(s.virtual_size, s.raw_size);
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

std::string hex_u32(std::uint32_t v, int width) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%0*X", width, v);
    return buf;
}

std::string hex_u64(std::uint64_t v, int width) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%0*llX", width,
                  static_cast<unsigned long long>(v));
    return buf;
}

}  // namespace xenu
