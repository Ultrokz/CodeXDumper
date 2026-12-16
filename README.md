# CodeXDumper

> **Multi-Architecture Native ELF32/ELF64, DWARF & IL2CPP Dumper (`CodeXDumper.so` + `Auto.sh`)**  
> Maintained by [CodeX (@CodeXOIX)](https://t.me/+LSE52Ip9_NhiMWJl) · [GitHub (@Ultrokz)](https://github.com/Ultrokz) · [YouTube](https://youtube.com/@Kokushibomodz-GG)

`CodeXDumper` is a native Android/Termux binary analyzer compiled in Rust (`CodeXDumper.so`) with a responsive POSIX `/bin/sh` terminal UI (`Auto.sh`). It supports **IL2CPP metadata dumping** (`global-metadata.dat`), **external DWARF cross-version matching** (reference `.so`), and **metadata-free native ELF analysis** across `arm64`, `arm32`, `x86_64`, and `x86` shared objects.

---

## Architecture & Execution Pipeline

```mermaid
flowchart LR
    U["User / Auto.sh / CLI"] --> P["parse_cli & Arg Validation"]
    P --> ARCH["validate_supported_elf (EI_CLASS + e_machine)"]
    ARCH --> BASE["Base VA Resolution (--base / stdin / hex_prefix / PT_LOAD)"]
    BASE --> META{"Metadata / Ref Mode"}

    META -->|"global-metadata.dat (0xFAB11BAF)"| IL["Il2CppBinary::load + Executor"]
    IL --> OUT1["dump.cs, il2cpp.h, script.json, stringliteral.json, DummyDll/"]

    META -->|"External DWARF .so (ELF)"| DW["run_dwarf_to_elf_dump (DWARF + FDE + RTTI + Symbols)"]
    DW --> OUT2["dump.cs, il2cpp.h, script.json, stringliteral.json"]

    META -->|"Ignored / Empty (--no-meta / '' / - / none / skip)"| NF["run_standalone_elf_dump (Embedded DWARF / Symbols / FDE / RTTI)"]
    NF --> OUT2
```

---

## Supported Architectures

Architecture checking can be left on `auto` (read directly from the ELF header) or strictly enforced via `Auto.sh` Step 1 / `--arch`:

| CLI Value | Accepted Aliases | ELF Class | `e_machine` | Typical Target |
| :--- | :--- | :--- | :--- | :--- |
| `auto` | `""` | ELF32 / ELF64 (LE) | Any supported | Auto-detect from ELF header (default) |
| `arm64` | `aarch64`, `arm64-v8a` | `ELF64` (`EI_CLASS=2`) | `183` (`EM_AARCH64`) | Modern Android 64-bit libraries |
| `arm32` | `arm`, `armeabi-v7a`, `armeabi` | `ELF32` (`EI_CLASS=1`) | `40` (`EM_ARM`) | Legacy Android 32-bit libraries |
| `x86_64` | `x64`, `amd64` | `ELF64` (`EI_CLASS=2`) | `62` (`EM_X86_64`) | 64-bit emulator / Android x86_64 targets |
| `x86` | `i386`, `i686` | `ELF32` (`EI_CLASS=1`) | `3` (`EM_386`) | 32-bit emulator / Android x86 targets |

If `--arch` does not match the target library header, `CodeXDumper.so` aborts safely with exit code `1` before parsing.

---

## Dumping Modes

1. **IL2CPP Metadata Mode (`global-metadata.dat`)**
   - Loads `global-metadata.dat` (header magic `0xFAB11BAF`), locates `CodeRegistration` & `MetadataRegistration`, and generates `dump.cs`, `il2cpp.h`, `script.json`, `stringliteral.json`, and C# stub assemblies in `DummyDll/` (unless `--no-dummydll` is set).
2. **External DWARF Reference Mode (`.so`)**
   - Uses an unstripped DWARF reference `.so` (`run_dwarf_to_elf_dump`) combined with `.eh_frame` FDEs, `.dynsym`/`.symtab`, RTTI vtables, and relocations to reconstruct layouts on a stripped target `.so`.
3. **Metadata-Free Native ELF Mode (`--no-meta` / Empty Input)**
   - Runs `run_standalone_elf_dump` with zero fabricated metadata. Automatically extracts embedded DWARF (`.debug_info` / `.debug_abbrev`) when present, and falls back gracefully to symbol tables, `.eh_frame` FDE function bounds, Itanium C++ demangling, RTTI vtables, `.init_array`, and relocations.

---

## Quick Start with `Auto.sh`

Android shared storage (`/storage/emulated/0`) is mounted `noexec`, so `Auto.sh` automatically copies `Dumpers/CodeXDumper.so` into a writable executable path (`$HOME`, `$TMPDIR`, `/data/local/tmp`, or MT Manager directories), assigns `chmod 755`, and writes outputs + `dump_log.txt` into sequential `Dump0`, `Dump1`, ... folders.

### Interactive Terminal UI

```sh
sh Auto.sh
```

`Auto.sh` guides you through 5 direct steps (no auto-scanning of external files):

| Step | Prompt | Behavior |
| :--- | :--- | :--- |
| `[1/5]` | **Target Architecture** | Choose `[0]` Auto-Detect, `[1]` `arm64`, `[2]` `arm32`, `[3]` `x86_64`, or `[4]` `x86` |
| `[2/5]` | **Metadata / DWARF (Optional)** | Enter path to `global-metadata.dat` or DWARF `.so`, or press `ENTER` / `-` / `none` / `skip` to ignore |
| `[3/5]` | **Target Library (`.so`)** | Path to target ELF32/ELF64 shared library (auto-extracts hex prefix if named like `70001000_libfoo.so`) |
| `[4/5]` | **Base Address** | Hex virtual address (e.g. `0x70001000`), or `ENTER` for auto-detect / filename prefix |
| `[5/5]` | **Output Folder** | Automatically creates next available `Dump0`, `Dump1`, ... inside `DUMP_ROOT` (`/storage/emulated/0/Il2CppDump`) |

### Non-Interactive Positional CLI

```sh
# Syntax:
# sh Auto.sh "<metadata_or_empty>" "<target.so>" "<dump_root>" "<base_hex_or_empty>" "<arch>"

# Metadata-free x86_64 dump with auto base VA:
sh Auto.sh "" /path/to/libx86_64.so /storage/emulated/0/Il2CppDump "" x86_64

# IL2CPP dump with explicit base VA on arm64:
sh Auto.sh /path/to/global-metadata.dat /path/to/libil2cpp.so /storage/emulated/0/Il2CppDump 0x7743a4d000 arm64
```

You can also override the default root via environment variable:

```sh
DUMP_ROOT=/sdcard/MyDumps sh Auto.sh
```

---

## Direct Native CLI (`CodeXDumper.so`)

### Usage

```text
Usage:
  CodeXDumper.so [metadata] <library.so> [output_dir] [options]
  CodeXDumper.so --no-meta <library.so> [options]
```

### Options

| Flag | Description |
| :--- | :--- |
| `--meta <FILE>` | Explicit `global-metadata.dat` or DWARF `.so` path (`""`, `-`, `none`, `skip` switches to metadata-free mode) |
| `--arch <ARCH>` | Enforce target architecture: `auto`, `arm64`, `arm32`, `x86_64`, `x86` (default: `auto`) |
| `--base <0xADDRESS>` | Base virtual address in hex, or `""` / `auto` to auto-detect |
| `--out <DIRECTORY>` | Output directory for generated artifacts (default: `.`) |
| `--no-meta` | Explicitly ignore metadata / DWARF reference |
| `--no-dummydll` | Skip `DummyDll/` assembly generation in IL2CPP metadata mode |
| `--overwrite` | Permit overwriting existing output artifacts inside the target directory |
| `-h`, `--help` | Show CLI usage and exit `0` |

### Base Address Resolution Order

1. Explicit `--base <0xADDRESS>` flag
2. Piped stdin hex line (non-TTY batch workflows)
3. Filename hex prefix (`>= 6` hex characters before `_`, e.g. `7743a4d000_libfoo.so`)
4. ELF `PT_LOAD` auto-detection (`0x0` for on-disk `.so` or memory dump base heuristics)

### Direct Examples

```sh
# 1. Metadata-free native ELF dump (arm64 / x86_64 / arm32 / x86)
./CodeXDumper.so --no-meta /path/to/target.so --arch x86_64 --out ./out_dump

# 2. IL2CPP dump with global-metadata.dat and custom base VA
./CodeXDumper.so /path/to/global-metadata.dat /path/to/libil2cpp.so --base 0x7743a4d000 --arch arm64 --out ./out_il2cpp

# 3. External DWARF reference matching (stripped target + DWARF reference .so)
./CodeXDumper.so /path/to/unstripped_ref.so /path/to/stripped_target.so --out ./out_dwarf
```

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (dump completed or `--help` displayed) |
| `1` | Runtime error (missing/unreadable file, ELF/metadata format error, `--arch` mismatch, or overwrite policy collision) |
| `2` | CLI argument syntax error (missing target library, malformed `--base` hex, unknown `--arch`, or invalid option) |

---

## Output Artifacts & Safety Policy

- **Generated files**: `dump.cs`, `il2cpp.h`, `script.json`, `stringliteral.json`, plus `DummyDll/` (IL2CPP mode unless `--no-dummydll`) and `dump_log.txt` (created by `Auto.sh`).
- **Non-destructive default**: `CodeXDumper.so` validates the destination directory via `validate_output_dir_policy` and refuses to overwrite pre-existing output artifacts unless `--overwrite` is explicitly passed.

---

## Repository Layout

```text
.
├── Auto.sh                 # Responsive POSIX /bin/sh interactive & CLI launcher
├── Cargo.toml              # Rust package manifest (codex_dumper -> CodeXDumper)
├── Cargo.lock
├── Dumpers/
│   ├── CodeXDumper.so      # Prebuilt release binary (Android aarch64)
│   └── extansion.p0k0
└── src/
    ├── main.rs             # CLI parser, ELF/arch validation, mode dispatcher & unit tests
    ├── codex_metadata.rs   # Memory-mapped IL2CPP metadata & binary loader
    ├── dwarf_dumper.rs     # Multi-arch ELF32/ELF64, DWARF, FDE, RTTI & standalone dumper
    ├── decompiler.rs       # dump.cs, il2cpp.h, script.json, stringliteral.json generators
    ├── dummy_dll.rs        # .NET PE metadata / DummyDll emitter
    ├── main.cpp            # Legacy C++ reference sources & headers (*.hpp, Makefile)
    ├── codex_metadata.hpp
    ├── dwarf_dumper.hpp
    ├── decompiler.hpp
    ├── dummy_dll.hpp
    └── Makefile
```

---

## Building from Source (Termux / Android ARM64)

Build outside shared storage (`/storage/emulated/0`) by setting `CARGO_TARGET_DIR` inside Termux `$HOME` (`execve` + hardlink friendly):

```sh
export CARGO_TARGET_DIR="$HOME/.cache/codm_target"

# Run unit tests
cargo test --manifest-path Cargo.toml

# Build optimized stripped release binary (opt-level=3, LTO thin, strip symbols, panic=abort)
cargo build --release --manifest-path Cargo.toml

# Update bundled launcher binary
cp "$CARGO_TARGET_DIR/release/CodeXDumper" Dumpers/CodeXDumper.so
```

<details>
<summary>Verify shell script syntax after editing Auto.sh</summary>

```sh
sh -n Auto.sh
```

</details>
