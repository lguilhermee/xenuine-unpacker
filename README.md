# xenuine-unpacker

A standalone, 100% dynamic C++20 usermode tool for analyzing, neutralizing, and automatically unpacking **Xenuine**-protected 64-bit Windows executables (such as `TslGame.exe`) into clean, runnable PE64 binaries.

- **Zero hardcoded RVAs or build offsets.** Every section, syscall sled, hook site, integrity guard, CRC-32 polynomial, stream-cipher seed, wrapper table, TLS index, and original entry point (`WinMainCRTStartup`) is discovered dynamically from the input binary.
- **Pure usermode.** No kernel drivers, no on-disk modifications to the original executable, and no external third-party runtime dependencies.
- **Automatic runnable PE reconstruction.** Launches the target under a pre-resume neutralizer, parks execution at the exact OEP boundary before instruction #1 of `WinMainCRTStartup` runs, dumps the decrypted virtual image, rebuilds the full Import Table & Base Relocation Table from live module exports, strips the protector's `TLS[0]` callback, and recomputes the PE checksum.

---

## Architecture

```
  stock target.exe (on disk, unmodified)
         │
         ▼
  [1] Dynamic Scanner (scanner.cpp)
      • PE section classification via TLS[0] & E9 dispatch target
      • Structural / masked pattern discovery (0 hardcoded RVAs)
      • Boot CRC-32 polynomial extraction + dead 0xCC forge slot
      • Offline stream-cipher + RFC 1950 inflate for WinMainCRTStartup OEP
         │
         ▼
  [2] Gate-B Pre-Resume Neutralizer (process_bridge.cpp, protector_neutralizer.cpp, mhv_neutralizer.cpp)
      • Parent launches suspended child & writes its LdrLoadDll trampoline
      • Parent NtResumeThread intercepted before child executes instruction #1
      • Neutralizes all 18 integrity compare/guard sites + GF(2) CRC-32 re-forge
      • Installs syscall-tail detour (strips SEC_NO_CHANGE) + cross-section P5 self-heal
      • Neutralizes RWX trimmer, ntdll inline-hook memcpy, hook verifiers, and DLL remapper
      • Redirects initial thread RCX to discovered OEP (launch) or shot-page park trap (unpack)
         │
         ▼
  [3] Live Image Dump & PE Rebuilder (unpacker.cpp, iat_rebuilder.cpp, pe_rebuilder.cpp)
      • Parks child immediately after TLS[0] unpack completes (pristine .data)
      • Dumps decrypted .text / .data / .pdata / .rodata / _RDATA
      • Enumerates loaded DLLs & resolves 100% of IAT thunks (incl. forwarders & wrappers)
      • Redirects protector pointer-encryption slots in .rdata to an identity stub
      • Strips TLS[0], restores _tls_index, rebuilds .uimp (Imports + BaseRelocs), updates CheckSum
         │
         ▼
  target_unpacked.exe (standalone runnable PE64, zero protector execution)
```

### Defeated Protection Stages

| Stage | Protection | Dynamic Neutralization |
|---|---|---|
| **P1** | Direct-syscall 32-slot `0F 05 C3` sled & 96 byte-validators | All 32 slots stay stock in the child; Hook A detours the unchecked 17-byte sled tail. |
| **P2** | Early `ntdll.dll` inline hooking (24 hooks) & 34-DLL `MEM_IMAGE -> MEM_MAPPED` remapping | K7 NOPs the staged `ntdll` hook `memcpy`; K9a/K9b bypass post-install hook verifiers while preserving `Sleep`/`NtDelayExecution`; K10 short-circuits the DLL remapper commit routine. Leaves `ntdll.dll` 100% stock and all system DLLs `MEM_IMAGE`. |
| **P4** | `SEC_NO_CHANGE` (`0x00400000`) section sealing | K3 NOPs the selector branch and clears attribute immediates; Hook A strips `SEC_NO_CHANGE` from `NtCreateSection` and `NtMapViewOfSection` while preserving `SEC_IMAGE` status expectations. |
| **P5** | Full on-disk image restore overwriting the protector code section | Hook A detects `NtProtectVirtualMemory(..., RWX)` on the protector code section and arms `p5_pending`; Hook B (in the secondary stub section) atomically replays every code-section patch before the section turns read-only again. |
| **K6** | Post-boot executable-page RWX trimmer sweep | Forces the stock "do not strip" exit inside the per-MBI callback. |
| **MHV** | Boot 12-section CRC-32, periodic per-page `.text` CRC-32, CoW & working-set lock guards | Forces all 18 integrity compare/guard branches to their pass continuations and GF(2)-forges a 4-byte dead `0xCC` slot so the boot CRC-32 matches stock bit-for-bit (seed-independent). |

---

## Project Layout

| File | Responsibility |
|---|---|
| `src/main.cpp` | CLI entry point (`scan`, `launch`, `unpack`) |
| `src/pe_utils.{h,cpp}` | PE64 header parser, RVA/file-offset mapping, file I/O |
| `src/zlib_inflate.{h,cpp}` | Self-contained RFC 1950 / RFC 1951 (zlib/DEFLATE) prefix inflater |
| `src/scanner.{h,cpp}` | 100% dynamic target scanner, OEP finder, and `_tls_index` resolver |
| `src/crc32_forge.{h,cpp}` | Reflected slicing-by-4 CRC-32 and seed-independent GF(2) dword forger |
| `src/mhv_neutralizer.{h,cpp}` | Stage K1 integrity compare-site neutralizer & combined CRC-32 re-forger |
| `src/protector_neutralizer.{h,cpp}` | Gate-B shot page, Hook A/B/C, K3/K6/K7/K9a/K9b/K10 patches & readback |
| `src/process_bridge.{h,cpp}` | Suspended parent launch, `NtResumeThread` Gate-B hold, and OEP park trap |
| `src/iat_rebuilder.{h,cpp}` | Live loaded-module export indexer, forwarder resolver, and wrapper unwrapper |
| `src/pe_rebuilder.{h,cpp}` | Flat PE64 rebuilder (`.uimp` imports, full BaseRelocs, TLS cleanup, checksum) |
| `src/unpacker.{h,cpp}` | End-to-end automatic unpack pipeline orchestration |
| `scripts/build.ps1` | MSVC x64 CMake + Ninja release/debug build helper |

---

## Building

Requires Windows 10/11 x64, Visual Studio 2022+ (MSVC C++20), CMake 3.24+, and Ninja.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Config Release
```

Output binary: `build\Release\xenuine-unpacker.exe` (compiles cleanly under `/W4 /WX`).

---

## Usage

### 1. Offline Dynamic Scan

Inspects a protected PE on disk and prints every dynamically resolved target:

```powershell
.\build\Release\xenuine-unpacker.exe scan "C:\path\to\TslGame.exe"
```

### 2. Automatic Unpack to Runnable PE

Launches the target under the dynamic neutralizer, parks at OEP before the game initializes, dumps decrypted sections, rebuilds the Import Directory and Base Relocations, strips `TLS[0]`, and writes a standalone runnable executable:

```powershell
.\build\Release\xenuine-unpacker.exe unpack "C:\path\to\TslGame.exe" -o "C:\path\to\TslGame_unpacked.exe"
```

### 3. Direct Neutralized Launch

Launches the target directly with Xenuine neutralized in memory (`0` `ntdll` hooks, `0` `SEC_NO_CHANGE`, `0` DLL remapping, `0` integrity traps):

```powershell
.\build\Release\xenuine-unpacker.exe launch "C:\path\to\TslGame.exe" -- -nosplash -windowed
```

Pass `--no-skip-ntdll` before `--` to keep Xenuine's original `ntdll` hooks while still neutralizing `SEC_NO_CHANGE` and integrity checks.

---

## Legal & Research Notice

This project is provided strictly for educational, interoperability, and defensive binary-analysis research. Do not use it to violate software terms of service or applicable law.

## License

MIT License — see [LICENSE](LICENSE).
