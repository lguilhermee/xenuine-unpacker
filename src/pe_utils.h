#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace xenu {

// Describes one PE section loaded or parsed from disk/memory.
struct SectionInfo {
    std::string name;
    std::uint32_t virtual_address = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t characteristics = 0;
};

// Lightweight parsed PE64 header + section table.
struct PeInfo {
    bool valid = false;
    std::uint64_t image_base = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t entry_point_rva = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t checksum = 0;
    std::uint32_t dos_lfanew = 0;
    std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES> directories{};
    std::vector<SectionInfo> sections;
    std::vector<std::uint8_t> header_bytes;  // raw header bytes up to SizeOfHeaders
};

// Parses PE64 headers from a raw buffer (must contain at least the DOS/NT headers and section table).
bool parse_pe_headers(const std::uint8_t* data, std::size_t len, PeInfo* out);

// Reads the full PE file from disk into a byte vector.
bool read_file_bytes(const std::filesystem::path& path, std::vector<std::uint8_t>* out);

// Writes a byte vector to disk.
bool write_file_bytes(const std::filesystem::path& path, const std::vector<std::uint8_t>& data);

// Maps an RVA to a file offset using parsed section headers.
bool rva_to_file_offset(const PeInfo& pe, std::uint32_t rva, std::uint64_t* out_offset);

// Returns the index of the section containing `rva`, or -1.
int find_section_for_rva(const PeInfo& pe, std::uint32_t rva);

// Align helpers.
inline std::uint32_t align_up(std::uint32_t v, std::uint32_t a) {
    return (a == 0) ? v : ((v + a - 1u) & ~(a - 1u));
}
inline std::size_t align_up_sz(std::size_t v, std::size_t a) {
    return (a == 0) ? v : ((v + a - 1u) & ~(a - 1u));
}

// Hex formatting helper.
std::string hex_u32(std::uint32_t v, int width = 8);
std::string hex_u64(std::uint64_t v, int width = 16);

}  // namespace xenu
