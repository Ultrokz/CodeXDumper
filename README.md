<div align="center">

# CodeXDumper

**Multi-Architecture Native ELF32/ELF64, DWARF, and IL2CPP Binary Dumper**

[![Language](https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust)](Cargo.toml)
[![Launchers](https://img.shields.io/badge/Launchers-POSIX%20sh%20%7C%20Windows%20cmd-blue?style=flat-square)](#usage)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-green?style=flat-square)](#building-from-source)
[![Architectures](https://img.shields.io/badge/ELF%20Arch-ARM64%20%7C%20ARM32%20%7C%20x86__64%20%7C%20x86-lightgrey?style=flat-square)](#supported-architectures)

[Overview](#overview) · [Installation](#installation) · [Architecture](#architecture) · [Supported Architectures](#supported-architectures) · [Usage](#usage) · [CLI Reference](#cli-reference) · [Output Artifacts](#output-artifacts) · [Build](#building-from-source)

</div>

---

## Overview

**CodeXDumper** pairs a cross-platform native Rust analyzer ([`CodeXDumper.so`](Dumpers/CodeXDumper.so) / `CodeXDumper` / `CodeXDumper.exe`) with interactive launchers for **macOS, Linux, Android/Termux** ([`Auto.sh`](Auto.sh)) and **Windows** ([`Auto.bat`](Auto.bat)).

### Core Capabilities

- **Cross-Platform Native Engine** — Zero external crate dependencies; uses POSIX `mmap` on macOS/Linux/Android, Win32 file mapping (`CreateFileMappingW` / `MapViewOfFile`) on Windows, and standard-library terminal detection (`std::io::IsTerminal`).
- **Multi-Architecture ELF32/ELF64 Support** — Validates and analyzes little-endian `arm64`, `arm32`, `x86_64`, and `x86` shared objects from any host OS, with optional strict architecture enforcement (`--arch`).
- **Three Analysis Modes** — Supports IL2CPP `global-metadata.dat` dumping, external DWARF reference `.so` layout matching, and metadata-free standalone ELF inspection without fabricating missing metadata.
- **Resilient Memory & Disk ELF Handling** — Combines embedded DWARF (`.debug_info` / `.debug_abbrev`), `.eh_frame` FDE function bounds, `.dynsym` / `.symtab` symbol tables, Itanium C++ demangling, RTTI vtables, `.init_array`, and relocations.
- **Android `noexec` Aware Launcher** — Automatically stages the native binary into an executable workspace directory (`$HOME`, `$TMPDIR`, `/data/local/tmp`, or MT Manager paths) while isolating each run inside sequential `Dump0`, `Dump1`, ... directories.
- **Non-Destructive Output Policy** — Refuses to overwrite existing dump artifacts in a destination folder unless `--overwrite` is explicitly specified.

---

## Installation

### Linux / macOS / Android (Termux)

```sh
# Pipe install (registers `codexdumper` and `CodeXDumper` on PATH)
curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.sh | sh

# Or download, execute, and clean up installer
curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.sh -o install.sh && sh install.sh && rm install.sh

# Install and launch immediately
curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.sh | sh -s -- --run
```

> Uses the bundled Android `aarch64` binary directly on compatible Termux hosts. On **Linux** and **macOS** (`arm64` Apple Silicon / `x86_64`), checks matching GitHub Releases or compiles natively from source via `cargo` (`git` or `tar`).

### Windows (Command Prompt / CMD)

```bat
:: Download, install, and remove temporary installer
curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.cmd -o install.cmd && install.cmd && del install.cmd

:: Install and launch immediately
curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.cmd -o install.cmd && install.cmd --run && del install.cmd
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.ps1 | iex
```

> Downloads a published `CodeXDumper.exe` release asset if available, or builds `CodeXDumper.exe` automatically from source when Rust (`cargo`) and `git` are installed.

### Installed Commands & Paths

| Platform | Install Location | Wrapper / `PATH` Location | Commands Registered |
| :--- | :--- | :--- | :--- |
| **Android (Termux)** | `$HOME/.codexdumper` | `$PREFIX/bin` | `codexdumper`, `CodeXDumper` |
| **macOS** | `$HOME/.codexdumper` | `/opt/homebrew/bin`, `/usr/local/bin`, or `~/.local/bin` | `codexdumper`, `CodeXDumper` |
| **Linux** | `$HOME/.codexdumper` | `/usr/local/bin` or `~/.local/bin` | `codexdumper`, `CodeXDumper` |
| **Windows** | `%LOCALAPPDATA%\CodeXDumper` | `%LOCALAPPDATA%\CodeXDumper\bin` (User `PATH`) | `codexdumper.cmd`, `CodeXDumper.cmd` |

**Installer Flags:**
- `--run` (or `-Run` in PowerShell / `CODEX_RUN=1`): launch interactive UI (`Auto.sh` / `Auto.bat`) immediately after installation.
- `--build` (or `-Build` in PowerShell): force native source compilation via `cargo build --release --locked`.

Once installed, launch from any directory with:

```sh
codexdumper
```

---

## Architecture

```mermaid
flowchart LR
    Input["Auto.sh / Direct CLI"] --> Parse["parse_cli"]
    Parse --> ELF["validate_supported_elf"]
    ELF --> Base["Base VA Resolution"]
    Base --> Dispatch{"Metadata Input"}

    Dispatch -->|"global-metadata.dat (0xFAB11BAF)"| IL2CPP["Il2CppBinary::load + Executor"]
    Dispatch -->|"External DWARF Reference (.so)"| DwarfRef["run_dwarf_to_elf_dump"]
    Dispatch -->|"Omitted / --no-meta"| Standalone["run_standalone_elf_dump"]

    IL2CPP --> FullOut["dump.cs · il2cpp.h · script.json · stringliteral.json · DummyDll/"]
    DwarfRef --> NativeOut["dump.cs · il2cpp.h · script.json · stringliteral.json"]
    Standalone --> NativeOut
```

---

## Supported Architectures

Architecture checking defaults to `auto` (read from the target ELF header) or can be pinned explicitly in [`Auto.sh`](Auto.sh) or via `--arch`:

| Architecture | CLI Flag Value | Accepted Aliases | ELF Format | `e_machine` |
| :--- | :--- | :--- | :--- | :--- |
| **Auto-Detect** | `auto` | `""` | Little-endian ELF32 / ELF64 | Any supported |
| **ARM64** | `arm64` | `aarch64`, `arm64-v8a` | `ELF64` (`EI_CLASS = 2`) | `183` (`EM_AARCH64`) |
| **ARM32** | `arm32` | `arm`, `armeabi-v7a`, `armeabi` | `ELF32` (`EI_CLASS = 1`) | `40` (`EM_ARM`) |
| **x86_64** | `x86_64` | `x64`, `amd64` | `ELF64` (`EI_CLASS = 2`) | `62` (`EM_X86_64`) |
| **x86** | `x86` | `i386`, `i686` | `ELF32` (`EI_CLASS = 1`) | `3` (`EM_386`) |

> [!NOTE]
> When an explicit architecture is selected, `CodeXDumper.so` verifies both `EI_CLASS` and `e_machine` prior to loading and exits with status `1` on mismatch.

---

## Analysis Modes Comparison

| Feature | IL2CPP Metadata Mode | External DWARF Mode | Metadata-Free ELF Mode |
| :--- | :---: | :---: | :---: |
| **Trigger** | `global-metadata.dat` | DWARF reference `.so` | `--no-meta`, `""`, `-`, `none`, `skip` |
| **`dump.cs` / `il2cpp.h`** | Yes | Yes | Yes |
| **`script.json` / `stringliteral.json`** | Yes | Yes | Yes |
| **`DummyDll/` (.NET PE stubs)** | Yes (unless `--no-dummydll`) | No | No |
| **Embedded DWARF / FDE / RTTI / Symbols** | Optional binary context | Full cross-matching | Yes |

---

## Usage

### 1. Local Interactive Launchers (`Auto.sh` / `Auto.bat`)

```sh
# macOS / Linux / Android Termux
sh Auto.sh
```

```bat
:: Windows (Command Prompt / Windows Terminal)
Auto.bat
```

On Android, `/storage/emulated/0` is mounted `noexec`, so `Auto.sh` stages `CodeXDumper.so` into a writable executable directory before running; on Linux and macOS, runnable binaries execute directly in place without unnecessary copying. On Windows, `Auto.bat` automatically locates `Dumpers\CodeXDumper.exe` (or `CodeXDumper.exe` / `CodeXDumper-windows-x86_64.exe`). Both launchers walk through 5 direct steps without auto-selecting external files:

1. **Target Architecture (`[1/5]`)** — Select `[0]` Auto-Detect, `[1]` `arm64`, `[2]` `arm32`, `[3]` `x86_64`, or `[4]` `x86`.
2. **Metadata / DWARF Reference (`[2/5]`)** — Provide a `global-metadata.dat` or DWARF `.so` path, or press `ENTER` (`-`, `none`, `skip`) to run metadata-free.
3. **Target Library (`[3/5]`)** — Provide the target `.so` path (automatically detects hex-prefixed filenames such as `70001000_libtarget.so`).
4. **Base Virtual Address (`[4/5]`)** — Enter a hexadecimal address (e.g., `0x70001000`) or press `ENTER` for auto-detection.
5. **Output Workspace (`[5/5]`)** — Allocates the next unused `DumpN` directory (`Dump0`, `Dump1`, ...) under `DUMP_ROOT` (`/storage/emulated/0/Il2CppDump` on Android, `~/Il2CppDump` on macOS/Linux, `%SCRIPT_DIR%Il2CppDump` on Windows) and saves console logs to `dump_log.txt`.

### 2. Non-Interactive Shell / Batch Invocation

```sh
# Syntax:
# sh Auto.sh "<metadata_or_empty>" "<target.so>" "<dump_root>" "<base_hex_or_empty>" "<arch>"

# Metadata-free x86_64 dump with auto base VA (Unix / Termux)
sh Auto.sh "" /path/to/libtarget_x86_64.so /storage/emulated/0/Il2CppDump "" x86_64

# IL2CPP arm64 dump with explicit metadata and base address (Unix / Termux)
sh Auto.sh /path/to/global-metadata.dat /path/to/libil2cpp.so /storage/emulated/0/Il2CppDump 0x70001000 arm64
```

```bat
:: Windows positional arguments mirror Auto.sh identically:
Auto.bat "" C:\dumps\libtarget_x86_64.so C:\dumps\out "" x86_64
Auto.bat C:\dumps\global-metadata.dat C:\dumps\libil2cpp.so C:\dumps\out 0x70001000 arm64
```

### 3. Direct Native Invocation (`CodeXDumper.so` / `CodeXDumper.exe`)

```sh
# Unix / Termux
./CodeXDumper.so --no-meta /path/to/target.so --arch x86_64 --out ./dump_out
./CodeXDumper.so /path/to/global-metadata.dat /path/to/libil2cpp.so --base 0x70001000 --arch arm64 --out ./dump_out
./CodeXDumper.so /path/to/unstripped_ref.so /path/to/stripped_target.so --out ./dump_out
```

```bat
:: Windows
CodeXDumper.exe --no-meta C:\dumps\target.so --arch x86_64 --out C:\dumps\dump_out
CodeXDumper.exe C:\dumps\global-metadata.dat C:\dumps\libil2cpp.so --base 0x70001000 --arch arm64 --out C:\dumps\dump_out
CodeXDumper.exe C:\dumps\unstripped_ref.so C:\dumps\stripped_target.so --out C:\dumps\dump_out
```

---

## CLI Reference

```text
Usage:
  CodeXDumper.so [metadata] <library.so> [output_dir] [options]
  CodeXDumper.so --no-meta <library.so> [options]
```

### Options

| Option | Argument | Default | Description |
| :--- | :--- | :--- | :--- |
| `--meta` | `<FILE>` | `None` | Metadata (`global-metadata.dat`) or DWARF `.so` reference; empty/`-`/`none`/`skip` disables metadata |
| `--arch` | `<ARCH>` | `auto` | Architecture constraint: `auto`, `arm64`, `arm32`, `x86_64`, `x86` |
| `--base` | `<0xADDRESS>` | `auto` | Base virtual address in hex (supports `0x` prefix), or `""` / `auto` to auto-detect |
| `--out` | `<DIRECTORY>` | `.` | Target output directory (created automatically if missing) |
| `--no-meta` | — | `false` | Explicitly run metadata-free standalone ELF analysis |
| `--no-dummydll` | — | `false` | Skip `DummyDll/` generation in IL2CPP metadata mode |
| `--overwrite` | — | `false` | Allow overwriting pre-existing output artifacts in `--out` |
| `-h`, `--help` | — | — | Print usage summary and exit `0` |

### Base Address Precedence

1. Explicit `--base <0xADDRESS>` command-line flag
2. Piped non-TTY stdin hex line
3. Filename hex prefix (`>= 6` hex digits followed by `_`, e.g., `70001000_libtarget.so`)
4. Automatic ELF `PT_LOAD` / memory-dump base resolution

### Exit Codes

| Exit Code | Category | Meaning |
| :---: | :--- | :--- |
| `0` | Success | Analysis completed or `--help` displayed |
| `1` | Runtime Error | Inaccessible file, invalid ELF/metadata magic, `--arch` mismatch, or overwrite policy violation |
| `2` | CLI Error | Missing required library path, invalid hex `--base`, unknown `--arch`, or malformed flag syntax |

---

## Output Artifacts

| File / Directory | Mode(s) | Description |
| :--- | :--- | :--- |
| `dump.cs` | All | Reconstructed classes, methods, fields, enums, and offsets in C#-style pseudocode |
| `il2cpp.h` | All | C/C++ type and struct header definitions for IDA / Ghidra |
| `script.json` | All | Symbol addresses, method signatures, and metadata RVA map |
| `stringliteral.json` | All | Extracted string literal offsets (empty array when metadata is omitted) |
| `DummyDll/` | IL2CPP | Generated managed `.dll` metadata stubs (skipped when `--no-dummydll` is passed) |
| `dump_log.txt` | `Auto.sh` | Timestamped terminal execution log saved inside each `DumpN` directory |

---

## Building from Source

### Linux & macOS (`x86_64` / `arm64`)

Requires Rust (`rustup` or Homebrew `rust`) and the system C linker (`cc` / Xcode Command Line Tools on macOS):

```sh
cargo test --locked --manifest-path Cargo.toml
cargo build --release --locked --manifest-path Cargo.toml
cp target/release/CodeXDumper Dumpers/CodeXDumper
sh -n Auto.sh install.sh
```

### Windows (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnu`)

Requires the Rust toolchain (`rustup` + MSVC Build Tools or MinGW-w64):

```bat
cargo test --locked --manifest-path Cargo.toml
cargo build --release --locked --manifest-path Cargo.toml
copy /Y target\release\CodeXDumper.exe Dumpers\CodeXDumper.exe
```

### Termux / Android ARM64

Compile outside `/storage/emulated/0` by pointing `CARGO_TARGET_DIR` to Termux internal storage (`$HOME`) so Cargo links and executes binaries natively:

```sh
export CARGO_TARGET_DIR="$HOME/.cache/codm_target"

# 1. Run unit tests
cargo test --manifest-path Cargo.toml

# 2. Build optimized stripped release binary (opt-level=3, LTO=thin, panic=abort)
cargo build --release --manifest-path Cargo.toml

# 3. Install updated binary for Auto.sh
cp "$CARGO_TARGET_DIR/release/CodeXDumper" Dumpers/CodeXDumper.so

# 4. Validate shell launcher syntax
sh -n Auto.sh
```

---

## Project Structure

```text
.
├── .gitattributes           # Line-ending rules (CRLF for .bat/.ps1, LF for .sh/.rs)
├── Auto.bat                 # Windows cmd launcher & sequential DumpN workspace manager
├── Auto.sh                  # POSIX /bin/sh terminal UI and workspace manager
├── install.cmd              # Windows cmd one-line installer (`curl ... && install.cmd && del install.cmd`)
├── install.ps1              # Windows PowerShell one-line installer (`irm ... | iex`)
├── install.sh               # Linux / macOS / Android Termux one-line installer (`curl ... | sh`)
├── Cargo.toml               # Rust crate configuration (codex_dumper -> CodeXDumper)
├── Cargo.lock
├── Dumpers/
│   ├── CodeXDumper.so       # Prebuilt Android aarch64 release binary
│   └── extansion.p0k0
└── src/
    ├── main.rs              # CLI parser, ELF/arch validation, dispatcher, unit tests
    ├── codex_metadata.rs    # Cross-platform mmap/MapViewOfFile & IL2CPP loader
    ├── dwarf_dumper.rs      # Multi-arch ELF32/ELF64, DWARF, FDE, RTTI & standalone engine
    ├── decompiler.rs        # dump.cs, il2cpp.h, script.json, stringliteral.json emitters
    ├── dummy_dll.rs         # Managed PE / DummyDll generator
    ├── main.cpp             # C++ reference sources & headers
    ├── codex_metadata.hpp
    ├── dwarf_dumper.hpp
    ├── decompiler.hpp
    ├── dummy_dll.hpp
    └── Makefile
```

---

## Maintainer & Community

- **GitHub:** [Ultrokz](https://github.com/Ultrokz)
- **Telegram:** [KokushiboModz Official](https://t.me/+LSE52Ip9_NhiMWJl) · [@CodeXOIX](https://t.me/CodeXOIX)
- **YouTube:** [@Kokushibomodz-GG](https://youtube.com/@Kokushibomodz-GG)
