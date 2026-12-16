mod codex_metadata;
mod decompiler;
mod dummy_dll;
mod dwarf_dumper;

use std::env;
use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Read};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use crate::codex_metadata::{read_u16_le, read_u32_le, Il2CppBinary, Metadata};
use crate::decompiler::{generate_dump_cs, generate_il2cpp_h_and_scripts, Executor};
use crate::dummy_dll::generate_dummy_dlls;
use crate::dwarf_dumper::{
    check_output_dir_policy, elf_arch_name, run_dwarf_to_elf_dump, run_standalone_elf_dump,
    validate_output_dir_policy,
};

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Run(CliConfig),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetArch {
    Auto,
    Arm64,
    Arm32,
    X86_64,
    X86,
}

impl TargetArch {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "arm64" | "aarch64" | "arm64-v8a" => Ok(Self::Arm64),
            "arm32" | "arm" | "armeabi-v7a" | "armeabi" => Ok(Self::Arm32),
            "x86_64" | "x64" | "amd64" => Ok(Self::X86_64),
            "x86" | "i386" | "i686" => Ok(Self::X86),
            other => Err(format!(
                "Unsupported --arch '{other}' (expected auto, arm64, arm32, x86_64, or x86)"
            )),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto-Detect",
            Self::Arm64 => "AArch64 (ARM64)",
            Self::Arm32 => "ARM32 (armeabi-v7a)",
            Self::X86_64 => "x86_64",
            Self::X86 => "x86",
        }
    }

    fn matches(self, ei_class: u8, e_machine: u16) -> bool {
        match self {
            Self::Auto => true,
            Self::Arm64 => ei_class == 2 && e_machine == 183,
            Self::Arm32 => ei_class == 1 && e_machine == 40,
            Self::X86_64 => ei_class == 2 && e_machine == 62,
            Self::X86 => ei_class == 1 && e_machine == 3,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CliConfig {
    meta_path: Option<String>,
    elf_path: String,
    out_dir: String,
    base_addr: u64,
    has_explicit_base: bool,
    gen_dummy_dll: bool,
    overwrite: bool,
    arch: TargetArch,
}

#[derive(Debug, PartialEq, Eq)]
enum MetaKind {
    Il2CppDat,
    DwarfElf,
}

enum AppError {
    Cli(String),
    Runtime(String),
}

/// Strictly parses a hexadecimal address (with optional `0x`/`0X` prefix).
fn parse_hex_u64_strict(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("Empty hexadecimal address".to_string());
    }
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid hexadecimal address: '{s}'"));
    }
    u64::from_str_radix(hex_part, 16)
        .map_err(|_| format!("Hexadecimal address out of 64-bit range: '{s}'"))
}

/// Legacy tolerant hex parser used for optional piped stdin compatibility.
fn parse_hex_u64(s: &str) -> u64 {
    parse_hex_u64_strict(s).unwrap_or(0)
}

fn extract_base_from_filename(path: &str) -> u64 {
    let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return 0;
    };
    let Some(us) = base.find('_') else {
        return 0;
    };
    if us < 6 {
        return 0;
    }
    let prefix = &base[..us];
    if !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return 0;
    }
    parse_hex_u64(prefix)
}

fn is_skip_or_empty(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t == "-"
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("skip")
}

fn print_usage(prog: &str) {
    println!("Usage:");
    println!("  {prog} [metadata] <library.so> [output_dir] [options]");
    println!("  {prog} --no-meta <library.so> [options]");
    println!();
    println!("Arguments:");
    println!("  metadata              Optional global-metadata.dat, DWARF reference .so, or ''/'-' to ignore");
    println!("  library.so            Any little-endian ELF32/ELF64 library (.so)");
    println!("  output_dir            Optional output directory (default: current directory)");
    println!();
    println!("Options:");
    println!("  --meta <FILE>         Explicit metadata or DWARF reference path (empty ignores)");
    println!("  --arch <ARCH>         Target arch: auto, arm64, arm32, x86_64, x86 (default: auto)");
    println!("  --base <0xADDRESS>    Base virtual address in hex, or empty/auto (default: auto-detect)");
    println!("  --out <DIRECTORY>     Output directory for generated files");
    println!("  --no-meta             Explicitly ignore metadata / DWARF reference");
    println!("  --no-dummydll         Skip DummyDll generation in IL2CPP metadata mode");
    println!("  --overwrite           Allow overwriting existing output files in target directory");
    println!("  -h, --help            Display this help message");
}

fn read_file_header(path: &str) -> Result<[u8; 20], String> {
    let p = Path::new(path);
    if !p.exists() {
        return Err(format!("File not found: {path}"));
    }
    if p.is_dir() {
        return Err(format!("Expected a file, but got a directory: {path}"));
    }
    let mut f = File::open(p).map_err(|e| format!("Cannot open file '{path}': {e}"))?;
    let mut hdr = [0u8; 20];
    let n = f
        .read(&mut hdr)
        .map_err(|e| format!("Failed reading header of '{path}': {e}"))?;
    if n < 4 {
        return Err(format!("File too small or empty: {path}"));
    }
    Ok(hdr)
}

fn is_elf_file(path: &str) -> bool {
    read_file_header(path).map_or(false, |h| &h[0..4] == b"\x7fELF")
}

fn validate_supported_elf(path: &str, role: &str, expected_arch: TargetArch) -> Result<(), String> {
    let hdr = read_file_header(path)?;
    if &hdr[0..4] != b"\x7fELF" {
        let magic = read_u32_le(&hdr, 0);
        if magic == 0xFAB1_1BAF {
            return Err(format!(
                "{role} appears to be global-metadata.dat without a target library: {path}"
            ));
        }
        return Err(format!("{role} is not a valid ELF binary: {path}"));
    }
    if (hdr[4] != 1 && hdr[4] != 2) || hdr[5] != 1 {
        return Err(format!(
            "Unsupported ELF format for {role} (expected little-endian ELF32/ELF64): {path}"
        ));
    }
    let e_machine = read_u16_le(&hdr, 18);
    if !expected_arch.matches(hdr[4], e_machine) {
        return Err(format!(
            "Architecture mismatch for {role}: expected {}, got {} (ELF{}, e_machine={e_machine}): {path}",
            expected_arch.label(),
            elf_arch_name(e_machine, hdr[4] == 2),
            if hdr[4] == 2 { 64 } else { 32 }
        ));
    }
    Ok(())
}

fn validate_metadata_file(path: &str) -> Result<MetaKind, String> {
    let hdr = read_file_header(path)?;
    if &hdr[0..4] == b"\x7fELF" {
        validate_supported_elf(path, "DWARF reference", TargetArch::Auto)?;
        return Ok(MetaKind::DwarfElf);
    }
    let magic = read_u32_le(&hdr, 0);
    if magic == 0xFAB1_1BAF {
        return Ok(MetaKind::Il2CppDat);
    }
    Err(format!(
        "Unsupported metadata format in '{path}' (expected global-metadata.dat or DWARF ELF .so)"
    ))
}

/// Parses command-line arguments supporting optional/empty metadata and flexible flags.
fn parse_cli(args: &[String]) -> Result<CliAction, String> {
    if args.len() <= 1 {
        return Err("Missing required arguments.".to_string());
    }

    let mut out_dir = ".".to_string();
    let mut has_explicit_out = false;
    let mut base_addr = 0u64;
    let mut has_explicit_base = false;
    let mut gen_dummy_dll = true;
    let mut no_meta = false;
    let mut explicit_meta: Option<String> = None;
    let mut overwrite = false;
    let mut arch = TargetArch::Auto;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            return Ok(CliAction::Help);
        } else if a == "--arch" {
            if i + 1 >= args.len() {
                return Err("Option '--arch' requires an architecture argument.".to_string());
            }
            i += 1;
            arch = TargetArch::parse(&args[i])?;
        } else if let Some(val) = a.strip_prefix("--arch=") {
            arch = TargetArch::parse(val)?;
        } else if a == "--meta" {
            if i + 1 >= args.len() {
                return Err("Option '--meta' requires a file path argument.".to_string());
            }
            i += 1;
            if is_skip_or_empty(&args[i]) {
                explicit_meta = None;
                no_meta = true;
            } else {
                explicit_meta = Some(args[i].clone());
                no_meta = false;
            }
        } else if let Some(val) = a.strip_prefix("--meta=") {
            if is_skip_or_empty(val) {
                explicit_meta = None;
                no_meta = true;
            } else {
                explicit_meta = Some(val.to_string());
                no_meta = false;
            }
        } else if a == "--base" {
            if i + 1 >= args.len() {
                return Err("Option '--base' requires a hexadecimal address argument.".to_string());
            }
            i += 1;
            let val = args[i].trim();
            if val.is_empty() || val.eq_ignore_ascii_case("auto") {
                base_addr = 0;
                has_explicit_base = false;
            } else {
                base_addr = parse_hex_u64_strict(val)?;
                has_explicit_base = true;
            }
        } else if let Some(val) = a.strip_prefix("--base=") {
            let t = val.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                base_addr = 0;
                has_explicit_base = false;
            } else {
                base_addr = parse_hex_u64_strict(t)?;
                has_explicit_base = true;
            }
        } else if a == "--out" {
            if i + 1 >= args.len() {
                return Err("Option '--out' requires a directory path argument.".to_string());
            }
            i += 1;
            if args[i].trim().is_empty() {
                return Err("Output directory path cannot be empty.".to_string());
            }
            out_dir = args[i].clone();
            has_explicit_out = true;
        } else if let Some(val) = a.strip_prefix("--out=") {
            if val.trim().is_empty() {
                return Err("Output directory path cannot be empty.".to_string());
            }
            out_dir = val.to_string();
            has_explicit_out = true;
        } else if a == "--no-dummydll" {
            gen_dummy_dll = false;
        } else if a == "--no-meta" {
            no_meta = true;
            explicit_meta = None;
        } else if a == "--overwrite" || a == "--force" {
            overwrite = true;
        } else if a.starts_with('-') && a != "-" {
            return Err(format!("Unknown option: {a}"));
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }

    let (meta_path, elf_path) = if let Some(m) = explicit_meta {
        match pos.len() {
            0 => return Err("Missing target library argument.".to_string()),
            1 => (Some(m), pos[0].clone()),
            2 if !has_explicit_out => {
                out_dir = pos[1].clone();
                (Some(m), pos[0].clone())
            }
            _ => return Err("Too many positional arguments.".to_string()),
        }
    } else if no_meta {
        if pos.first().map(|s| is_skip_or_empty(s)).unwrap_or(false) {
            pos.remove(0);
        }
        match pos.len() {
            0 => return Err("Missing target library argument.".to_string()),
            1 => (None, pos[0].clone()),
            2 if !has_explicit_out => {
                out_dir = pos[1].clone();
                (None, pos[0].clone())
            }
            _ => {
                return Err(
                    "Too many positional arguments provided with '--no-meta'.".to_string(),
                )
            }
        }
    } else if pos.len() >= 2 && is_skip_or_empty(&pos[0]) {
        match pos.len() {
            2 => (None, pos[1].clone()),
            3 if !has_explicit_out => {
                out_dir = pos[2].clone();
                (None, pos[1].clone())
            }
            _ => return Err("Too many positional arguments.".to_string()),
        }
    } else {
        match pos.len() {
            0 => return Err("Missing target library argument.".to_string()),
            1 => {
                if is_skip_or_empty(&pos[0]) {
                    return Err("Missing target library argument.".to_string());
                }
                (None, pos[0].clone())
            }
            2 => {
                let p1 = Path::new(&pos[1]);
                if p1.is_dir()
                    || (!p1.exists()
                        && !has_explicit_out
                        && !pos[1].ends_with(".so")
                        && is_elf_file(&pos[0]))
                {
                    out_dir = pos[1].clone();
                    (None, pos[0].clone())
                } else {
                    (Some(pos[0].clone()), pos[1].clone())
                }
            }
            3 => {
                if has_explicit_out {
                    return Err(
                        "Unexpected extra positional argument (output directory already set via '--out')."
                            .to_string(),
                    );
                }
                out_dir = pos[2].clone();
                (Some(pos[0].clone()), pos[1].clone())
            }
            _ => return Err("Too many positional arguments.".to_string()),
        }
    };

    if elf_path.trim().is_empty() {
        return Err("Missing target library argument.".to_string());
    }

    Ok(CliAction::Run(CliConfig {
        meta_path,
        elf_path,
        out_dir,
        base_addr,
        has_explicit_base,
        gen_dummy_dll,
        overwrite,
        arch,
    }))
}

fn run() -> Result<(), AppError> {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("CodexLibDumper.so");

    let cfg = match parse_cli(&args) {
        Ok(CliAction::Help) => {
            print_usage(prog);
            return Ok(());
        }
        Ok(CliAction::Run(c)) => c,
        Err(msg) => {
            print_usage(prog);
            return Err(AppError::Cli(msg));
        }
    };

    println!("[+] CodexLibDumper initialized");

    let mut base_addr = cfg.base_addr;
    let mut has_explicit_base = cfg.has_explicit_base;
    if !has_explicit_base {
        if !io::stdin().is_terminal() {
            let stdin = io::stdin();
            let mut line = String::new();
            if stdin.lock().read_line(&mut line).unwrap_or(0) > 0 {
                while line.ends_with('\r') || line.ends_with('\n') || line.ends_with(' ') {
                    line.pop();
                }
                if !line.is_empty() {
                    base_addr = parse_hex_u64(&line);
                    has_explicit_base = base_addr != 0;
                }
            }
        }
        if !has_explicit_base {
            base_addr = extract_base_from_filename(&cfg.elf_path);
        }
    }

    validate_supported_elf(&cfg.elf_path, "Target library", cfg.arch).map_err(AppError::Runtime)?;
    if cfg.arch != TargetArch::Auto {
        println!("[+] Selected target architecture: {}", cfg.arch.label());
    }

    let t0 = Instant::now();
    let Some(ref meta_path) = cfg.meta_path else {
        run_standalone_elf_dump(&cfg.elf_path, &cfg.out_dir, base_addr, cfg.overwrite)
            .map_err(AppError::Runtime)?;
        let secs = t0.elapsed().as_secs_f64();
        println!(
            "[+] Operation completed in {secs:.2}s -> {}",
            cfg.out_dir
        );
        return Ok(());
    };

    println!("[*] Loading target library: {}", cfg.elf_path);
    println!("[*] Checking metadata availability");
    let meta_kind = validate_metadata_file(meta_path).map_err(AppError::Runtime)?;

    match meta_kind {
        MetaKind::DwarfElf => {
            println!("[+] Metadata loaded: DWARF reference ELF ({meta_path})");
            run_dwarf_to_elf_dump(meta_path, &cfg.elf_path, &cfg.out_dir, base_addr, cfg.overwrite)
                .map_err(AppError::Runtime)?;
        }
        MetaKind::Il2CppDat => {
            let mut expected = vec!["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"];
            if cfg.gen_dummy_dll {
                expected.push("DummyDll");
            }
            let out_p = Path::new(&cfg.out_dir);
            validate_output_dir_policy(out_p, &expected, cfg.overwrite)
                .map_err(AppError::Runtime)?;

            let meta = Metadata::load(meta_path).map_err(AppError::Runtime)?;
            println!(
                "[+] Metadata loaded: global-metadata.dat ({} images, {} types, {} methods, {} fields)",
                meta.images.len(),
                meta.type_defs.len(),
                meta.methods.len(),
                meta.fields.len()
            );

            if base_addr != 0 {
                println!("[*] ImageBase override: 0x{base_addr:x}");
            } else {
                println!("[*] ImageBase: auto-detect");
            }

            let bin = Il2CppBinary::load(&cfg.elf_path, &meta, base_addr)
                .map_err(AppError::Runtime)?;
            println!(
                "[+] Detected Base: 0x{:x} ({})",
                bin.image_base,
                if bin.is_mem_dump { "MemoryDump" } else { "ELF" }
            );
            println!(
                "[+] CodeRegistration: 0x{:x} ({} methods) | MetadataRegistration: 0x{:x} ({} types)",
                bin.code_reg_rva,
                bin.code_reg.method_pointers_count,
                bin.meta_reg_rva,
                bin.meta_reg.types_count
            );

            check_output_dir_policy(out_p, &expected, cfg.overwrite)
                .map_err(AppError::Runtime)?;
            println!("[+] Output directory initialized: {}", cfg.out_dir);
            println!("[*] Processing supported native information (IL2CPP metadata + binary)...");

            let ex = Executor::new(&meta, &bin);
            let dump_cs_path = out_p.join("dump.cs");
            println!("[*] Generating dump.cs...");
            generate_dump_cs(&ex, &dump_cs_path).map_err(AppError::Runtime)?;

            let il2cpp_h_path = out_p.join("il2cpp.h");
            let script_json_path = out_p.join("script.json");
            let str_lit_json_path = out_p.join("stringliteral.json");
            println!("[*] Generating il2cpp.h, script.json, stringliteral.json...");
            generate_il2cpp_h_and_scripts(
                &ex,
                &il2cpp_h_path,
                &script_json_path,
                &str_lit_json_path,
            )
            .map_err(AppError::Runtime)?;

            if cfg.gen_dummy_dll {
                let dummy_dir = out_p.join("DummyDll");
                println!("[*] Generating DummyDll assemblies...");
                generate_dummy_dlls(&ex, &dummy_dir).map_err(AppError::Runtime)?;
            }
        }
    }

    let secs = t0.elapsed().as_secs_f64();
    println!("[+] Operation completed in {secs:.2}s -> {}", cfg.out_dir);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(AppError::Cli(msg)) => {
            if !msg.is_empty() {
                eprintln!("[ERROR] {msg}");
            }
            ExitCode::from(2)
        }
        Err(AppError::Runtime(msg)) => {
            if !msg.is_empty() {
                eprintln!("[ERROR] {msg}");
            }
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::{append_json_escaped, sanitize_c_ident};
    use crate::dwarf_dumper::demangle_itanium_symbol;

    fn sv(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_parse_hex_and_filename_base() {
        assert_eq!(parse_hex_u64("0x70001000"), 0x70001000);
        assert_eq!(parse_hex_u64("ABCDEF10"), 0xabcdef10);
        assert_eq!(parse_hex_u64(""), 0);
        assert!(parse_hex_u64_strict("0x70001000").is_ok());
        assert!(parse_hex_u64_strict("0x").is_err());
        assert!(parse_hex_u64_strict("xyz").is_err());
        assert!(parse_hex_u64_strict("").is_err());
        assert_eq!(
            extract_base_from_filename("/tmp/70001000_libsample.so"),
            0x70001000
        );
        assert_eq!(extract_base_from_filename("/tmp/libsample.so"), 0);
    }

    #[test]
    fn test_cli_parsing_modes() {
        assert_eq!(parse_cli(&sv(&["CodexLibDumper.so", "--help"])), Ok(CliAction::Help));
        assert!(parse_cli(&sv(&["CodexLibDumper.so"])).is_err());
        assert!(parse_cli(&sv(&["CodexLibDumper.so", ""])).is_err());
        assert!(parse_cli(&sv(&["CodexLibDumper.so", "--bogus", "target.so"])).is_err());
        assert!(parse_cli(&sv(&["CodexLibDumper.so", "--base", "not_hex", "target.so"])).is_err());
        assert!(parse_cli(&sv(&["CodexLibDumper.so", "target.so", "--out"])).is_err());
        assert!(parse_cli(&sv(&["CodexLibDumper.so", "target.so", "--arch", "mips"])).is_err());

        // Single library + empty --base ignored as auto
        assert_eq!(
            parse_cli(&sv(&["CodexLibDumper.so", "target.so", "--out", "/tmp/Dump0", "--base", "", "--arch", "x86_64"])),
            Ok(CliAction::Run(CliConfig {
                meta_path: None,
                elf_path: "target.so".into(),
                out_dir: "/tmp/Dump0".into(),
                base_addr: 0,
                has_explicit_base: false,
                gen_dummy_dll: true,
                overwrite: false,
                arch: TargetArch::X86_64,
            }))
        );

        // Empty metadata selection "" ignored cleanly
        assert_eq!(
            parse_cli(&sv(&["CodexLibDumper.so", "", "target.so", "--out=/tmp/Dump1", "--arch=arm32"])),
            Ok(CliAction::Run(CliConfig {
                meta_path: None,
                elf_path: "target.so".into(),
                out_dir: "/tmp/Dump1".into(),
                base_addr: 0,
                has_explicit_base: false,
                gen_dummy_dll: true,
                overwrite: false,
                arch: TargetArch::Arm32,
            }))
        );

        // Explicit --no-meta and --base
        assert_eq!(
            parse_cli(&sv(&["CodexLibDumper.so", "--no-meta", "target.so", "--base", "0x7000"])),
            Ok(CliAction::Run(CliConfig {
                meta_path: None,
                elf_path: "target.so".into(),
                out_dir: ".".into(),
                base_addr: 0x7000,
                has_explicit_base: true,
                gen_dummy_dll: true,
                overwrite: false,
                arch: TargetArch::Auto,
            }))
        );

        // Dash skip placeholder with positional out_dir
        assert_eq!(
            parse_cli(&sv(&["CodexLibDumper.so", "-", "target.so", "/tmp/Dump2", "--overwrite"])),
            Ok(CliAction::Run(CliConfig {
                meta_path: None,
                elf_path: "target.so".into(),
                out_dir: "/tmp/Dump2".into(),
                base_addr: 0,
                has_explicit_base: false,
                gen_dummy_dll: true,
                overwrite: true,
                arch: TargetArch::Auto,
            }))
        );

        // Metadata + library
        assert_eq!(
            parse_cli(&sv(&[
                "CodexLibDumper.so",
                "metadata.dat",
                "target.so",
                "--out",
                "/tmp/Dump3",
                "--no-dummydll"
            ])),
            Ok(CliAction::Run(CliConfig {
                meta_path: Some("metadata.dat".into()),
                elf_path: "target.so".into(),
                out_dir: "/tmp/Dump3".into(),
                base_addr: 0,
                has_explicit_base: false,
                gen_dummy_dll: false,
                overwrite: false,
                arch: TargetArch::Auto,
            }))
        );
    }

    #[test]
    fn test_overwrite_policy_and_demangler() {
        let base_dir = env::temp_dir().join("codexlibdumper_unit_policy_test");
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&base_dir).unwrap();
        assert!(validate_output_dir_policy(&base_dir, &["dump.cs"], false).is_ok());

        let dump_file = base_dir.join("dump.cs");
        std::fs::write(&dump_file, b"existing").unwrap();
        assert!(validate_output_dir_policy(&base_dir, &["dump.cs"], false).is_err());
        assert!(validate_output_dir_policy(&base_dir, &["dump.cs"], true).is_ok());
        let _ = std::fs::remove_dir_all(&base_dir);

        assert_eq!(
            demangle_itanium_symbol("_ZN4Game6Player4TickEv"),
            "Game::Player::Tick()"
        );
        assert_eq!(
            demangle_itanium_symbol("_ZTVN4Game6ObjectE"),
            "vtable for Game::Object"
        );
        assert_eq!(demangle_itanium_symbol("exported_fn"), "exported_fn");
    }

    #[test]
    fn test_json_escape_and_ident() {
        let mut s = String::new();
        append_json_escaped(&mut s, "a\"b\\c\n\x01");
        assert_eq!(s, "\"a\\\"b\\\\c\\n\\u0001\"");
        assert_eq!(sanitize_c_ident("123foo.bar"), "_123foo_bar");
        assert_eq!(sanitize_c_ident("class"), "class_");
    }

    #[test]
    fn test_mapped_file_and_win_compat() {
        use crate::codex_metadata::MappedFile;

        let path = env::temp_dir().join("codexlibdumper_unit_mmap_test.bin");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"\x7fELFcodex123").unwrap();
        let mf = MappedFile::open(&path).expect("MappedFile::open should succeed");
        assert_eq!(mf.size(), 12);
        assert_eq!(&mf.as_slice()[0..4], b"\x7fELF");
        assert_eq!(mf.read_u32(0), 0x464c457f);
        drop(mf);
        let _ = std::fs::remove_file(&path);

        #[cfg(windows)]
        assert_eq!(
            extract_base_from_filename(r"C:\dumps\70001000_libsample.so"),
            0x70001000
        );
    }
}
