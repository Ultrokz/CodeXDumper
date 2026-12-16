# CodeXDumper

Native ELF32/ELF64, DWARF, and IL2CPP dumper CLI (`CodeXDumper.so`) paired with an interactive Termux / Android POSIX shell launcher (`Auto.sh`).

## Features

- **Multi-Architecture ELF32/ELF64 Support**: `arm64`, `arm32`, `x86_64`, `x86`, and `auto` detection from the target ELF header.
- **Flexible Metadata Modes**:
  - **IL2CPP Metadata Mode** (`global-metadata.dat`): generates `dump.cs`, `il2cpp.h`, `script.json`, `stringliteral.json`, and optional `DummyDll`.
  - **External DWARF Reference Mode**: accepts a DWARF `.so` reference for cross-version ELF layout matching.
  - **Metadata-Free Native ELF Mode** (`--no-meta` or empty selection): parses embedded DWARF (`.debug_info` / `.debug_abbrev`), FDEs, `.dynsym`, `.symtab`, RTTI vtables, and relocations directly from the target `.so`.
- **Interactive Shell Launcher (`Auto.sh`)**:
  1. Target architecture selector (`[0] Auto-Detect`, `[1] arm64`, `[2] arm32`, `[3] x86_64`, `[4] x86`)
  2. Optional metadata / DWARF input (empty ignores metadata)
  3. Target `.so` library input
  4. Optional base virtual address (`0xADDRESS` or auto-detect / filename hex prefix)
  5. Sequential `Dump0`, `Dump1`, ... workspace management with `dump_log.txt`

## Usage

### Interactive / CLI Shell Wrapper

```sh
# Interactive mode
sh Auto.sh

# Non-interactive positional usage:
# sh Auto.sh "<metadata_or_empty>" "<target.so>" "<dump_root>" "<base_hex_or_empty>" "<arch>"
sh Auto.sh "" /path/to/lib.so /storage/emulated/0/Il2CppDump "" x86_64
```

### Direct Binary (`CodeXDumper.so`)

```text
Usage:
  CodeXDumper.so [metadata] <library.so> [output_dir] [options]
  CodeXDumper.so --no-meta <library.so> [options]

Options:
  --meta <FILE>         Explicit metadata or DWARF reference path (empty ignores)
  --arch <ARCH>         Target arch: auto, arm64, arm32, x86_64, x86 (default: auto)
  --base <0xADDRESS>    Base virtual address in hex, or empty/auto (default: auto-detect)
  --out <DIRECTORY>     Output directory for generated files
  --no-meta             Explicitly ignore metadata / DWARF reference
  --no-dummydll         Skip DummyDll generation in IL2CPP metadata mode
  --overwrite           Allow overwriting existing output files in target directory
  -h, --help            Display this help message
```

## Build from Source (Termux / Android ARM64)

```sh
CARGO_TARGET_DIR="$HOME/.cache/codm_target" cargo test --manifest-path Cargo.toml
CARGO_TARGET_DIR="$HOME/.cache/codm_target" cargo build --release --manifest-path Cargo.toml
cp "$HOME/.cache/codm_target/release/CodeXDumper" Dumpers/CodeXDumper.so
```
