#pragma once

#include <filesystem>
#include <string>

namespace xenu {

struct UnpackConfig {
    std::filesystem::path input_exe;
    std::filesystem::path output_exe;
    std::filesystem::path working_dir;
    std::uint32_t timeout_ms = 45000u;
};

// Launches `input_exe` under the dynamic Gate-B neutralizer with the OEP park trap,
// waits until Xenuine finishes unpacking all sections and resolving the live IAT,
// suspends the child before `WinMainCRTStartup` executes a single instruction, dumps
// the decrypted image, rebuilds a clean runnable PE at `output_exe`, and terminates
// the parked process cleanly.
bool unpack_executable(const UnpackConfig& cfg);

}  // namespace xenu
