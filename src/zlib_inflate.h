#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace xenu {

// Minimal self-contained RFC 1950 (zlib) + RFC 1951 (DEFLATE) inflater.
// Supports early stopping once `max_output_bytes` have been inflated (useful for
// locating early `.text` symbols such as `WinMainCRTStartup` without allocating
// the entire decompressed section).
bool zlib_inflate_prefix(const std::uint8_t* src, std::size_t src_len,
                         std::size_t max_output_bytes,
                         std::vector<std::uint8_t>* out);

}  // namespace xenu
