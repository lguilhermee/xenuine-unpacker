#include "process_bridge.h"
#include "scanner.h"
#include "unpacker.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>

namespace {

void print_usage(const char* argv0) {
    std::printf(
        "xenuine-unpacker — Dynamic Xenuine Protector Neutralizer & Automatic PE Unpacker\n\n"
        "Usage:\n"
        "  %s scan   <target.exe>\n"
        "  %s launch <target.exe> [--no-skip-ntdll] [-- <game args...>]\n"
        "  %s unpack <target.exe> -o <output_unpacked.exe> [--timeout <ms>]\n\n"
        "Commands:\n"
        "  scan    Run the offline dynamic scanner and report every resolved target (0 hardcoded RVAs).\n"
        "  launch  Launch target with Xenuine neutralized in memory (0 ntdll hooks, 0 SEC_NO_CHANGE).\n"
        "  unpack  Automatically unpack target into a standalone runnable PE with rebuilt IAT & relocs.\n",
        argv0, argv0, argv0);
}

int cmd_scan(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "Error: missing <target.exe> argument.\n");
        return 1;
    }
    const std::filesystem::path exe = argv[2];
    xenu::ScanReport rep{};
    if (!xenu::scan_executable(exe, &rep)) {
        std::fprintf(stderr, "Error: failed to parse PE file %s\n", exe.string().c_str());
        return 2;
    }
    xenu::print_scan_report(rep);
    return rep.ready_for_neutralization() ? 0 : 3;
}

int cmd_launch(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "Error: missing <target.exe> argument.\n");
        return 1;
    }
    xenu::LaunchOptions opts{};
    opts.exe_path = argv[2];
    opts.working_dir = opts.exe_path.parent_path();
    opts.skip_ntdll_hooks = true;
    opts.park_at_oep = false;

    bool pass_through = false;
    for (int i = 3; i < argc; ++i) {
        const std::string arg = argv[i];
        if (!pass_through && arg == "--") {
            pass_through = true;
            continue;
        }
        if (!pass_through && arg == "--no-skip-ntdll") {
            opts.skip_ntdll_hooks = false;
            continue;
        }
        if (!opts.extra_args.empty()) opts.extra_args += " ";
        opts.extra_args += arg;
    }

    xenu::ScanReport scan{};
    if (!xenu::scan_executable(opts.exe_path, &scan) || !scan.ready_for_neutralization()) {
        std::fprintf(stderr, "Error: dynamic scan failed or incomplete.\n");
        return 2;
    }
    if (opts.skip_ntdll_hooks && !scan.has_oep) {
        std::fprintf(stderr, "Error: OEP could not be resolved offline for --skip-ntdll launch.\n");
        return 2;
    }

    xenu::LaunchedChild child{};
    if (!xenu::launch_neutralized(opts, scan, &child)) {
        xenu::close_launched_child(&child, true);
        return 4;
    }

    std::printf("[launch] Child PID=%lu is running with Xenuine neutralized.\n",
                static_cast<unsigned long>(child.child_pid));
    xenu::close_launched_child(&child, /*terminate=*/false);
    return 0;
}

int cmd_unpack(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "Error: missing <target.exe> argument.\n");
        return 1;
    }
    xenu::UnpackConfig cfg{};
    cfg.input_exe = argv[2];
    for (int i = 3; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            cfg.output_exe = argv[++i];
        } else if (arg == "--timeout" && i + 1 < argc) {
            cfg.timeout_ms = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (arg == "--workdir" && i + 1 < argc) {
            cfg.working_dir = argv[++i];
        }
    }
    if (cfg.output_exe.empty()) {
        cfg.output_exe = cfg.input_exe.parent_path() /
                         (cfg.input_exe.stem().string() + "_unpacked.exe");
    }
    return xenu::unpack_executable(cfg) ? 0 : 5;
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    const std::string cmd = argv[1];
    if (cmd == "scan") return cmd_scan(argc, argv);
    if (cmd == "launch") return cmd_launch(argc, argv);
    if (cmd == "unpack") return cmd_unpack(argc, argv);
    if (cmd == "-h" || cmd == "--help") {
        print_usage(argv[0]);
        return 0;
    }
    std::fprintf(stderr, "Unknown command: %s\n\n", cmd.c_str());
    print_usage(argv[0]);
    return 1;
}
