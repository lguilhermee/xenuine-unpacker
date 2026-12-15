#pragma once

#include "protector_neutralizer.h"
#include "scanner.h"

#include <cstdint>
#include <string>
#include <vector>

namespace xenu {

struct LaunchOptions {
    std::filesystem::path exe_path;
    std::filesystem::path working_dir;
    std::string extra_args;       // e.g. "-nosplash -windowed -ResX=1280 -ResY=720"
    bool skip_ntdll_hooks = true; // keep ntdll stock and all DLLs MEM_IMAGE
    bool park_at_oep = false;     // if true, trap thread at OEP park stub instead of running game
};

struct LaunchedChild {
    HANDLE hParent = nullptr;
    HANDLE hChild = nullptr;
    DWORD parent_pid = 0;
    DWORD child_pid = 0;
    std::uintptr_t child_base = 0;
    NeutralizeState state;
    std::uintptr_t parent_stub_page = 0;
    bool oep_parked = false;
};

// Launches `exe_path` suspended, lets Xenuine's first stage spawn the child process,
// intercepts `NtResumeThread` before the child executes any instruction, installs
// the full Gate-B neutralizer into the child, optionally redirects the initial
// thread's RCX to either the discovered OEP or the OEP park trap, and resumes.
bool launch_neutralized(const LaunchOptions& opts, const ScanReport& scan,
                        LaunchedChild* out);

// Polls the child's OEP park flag until set or timeout (ms) elapses.
bool wait_for_oep_park(const LaunchedChild& child, DWORD timeout_ms);

// Signals the parked child (if any) and terminates parent/child cleanly.
void close_launched_child(LaunchedChild* child, bool terminate = true);

}  // namespace xenu
