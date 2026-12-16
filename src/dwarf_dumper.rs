use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::codex_metadata::{
    read_i16_le, read_i32_le, read_i64_le, read_u16_le, read_u32_le, read_u64_le, Elf64Ehdr,
    Elf64Phdr, FromLeBytes, MappedFile,
};
use crate::decompiler::{append_json_escaped, append_json_escaped_bytes, FastWriter};

// -----------------------------------------------------------------------------
// ELF64 Constants & Structs
// -----------------------------------------------------------------------------
const EI_CLASS: usize = 4;
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_STRSZ: i64 = 10;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_RELENT: i64 = 19;
const DT_JMPREL: i64 = 23;
const DT_INIT_ARRAY: i64 = 25;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERNEED: i64 = 0x6fff_fffe;

const SHN_UNDEF: u16 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;

#[derive(Clone, Copy, Default)]
struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

impl FromLeBytes for Elf64Shdr {
    const SIZE: usize = 64;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            sh_name: read_u32_le(b, 0),
            sh_type: read_u32_le(b, 4),
            sh_flags: read_u64_le(b, 8),
            sh_addr: read_u64_le(b, 16),
            sh_offset: read_u64_le(b, 24),
            sh_size: read_u64_le(b, 32),
            sh_link: read_u32_le(b, 40),
            sh_info: read_u32_le(b, 44),
            sh_addralign: read_u64_le(b, 48),
            sh_entsize: read_u64_le(b, 56),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

impl FromLeBytes for Elf64Dyn {
    const SIZE: usize = 16;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            d_tag: read_i64_le(b, 0),
            d_val: read_u64_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

impl FromLeBytes for Elf64Sym {
    const SIZE: usize = 24;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            st_name: read_u32_le(b, 0),
            st_info: b[4],
            st_other: b[5],
            st_shndx: read_u16_le(b, 6),
            st_value: read_u64_le(b, 8),
            st_size: read_u64_le(b, 16),
        }
    }
}

const ELF32_EHDR_SIZE: usize = 52;
const ELF32_PHDR_SIZE: usize = 32;
const ELF32_SHDR_SIZE: usize = 40;
const ELF32_DYN_SIZE: usize = 8;
const ELF32_SYM_SIZE: usize = 16;

fn parse_elf32_ehdr(b: &[u8]) -> Elf64Ehdr {
    let mut e_ident = [0u8; 16];
    e_ident.copy_from_slice(&b[0..16]);
    Elf64Ehdr {
        e_ident,
        e_type: read_u16_le(b, 16),
        e_machine: read_u16_le(b, 18),
        e_version: read_u32_le(b, 20),
        e_entry: read_u32_le(b, 24) as u64,
        e_phoff: read_u32_le(b, 28) as u64,
        e_shoff: read_u32_le(b, 32) as u64,
        e_flags: read_u32_le(b, 36),
        e_ehsize: read_u16_le(b, 40),
        e_phentsize: read_u16_le(b, 42),
        e_phnum: read_u16_le(b, 44),
        e_shentsize: read_u16_le(b, 46),
        e_shnum: read_u16_le(b, 48),
        e_shstrndx: read_u16_le(b, 50),
    }
}

fn parse_elf32_phdr(b: &[u8]) -> Elf64Phdr {
    Elf64Phdr {
        p_type: read_u32_le(b, 0),
        p_offset: read_u32_le(b, 4) as u64,
        p_vaddr: read_u32_le(b, 8) as u64,
        p_paddr: read_u32_le(b, 12) as u64,
        p_filesz: read_u32_le(b, 16) as u64,
        p_memsz: read_u32_le(b, 20) as u64,
        p_flags: read_u32_le(b, 24),
        p_align: read_u32_le(b, 28) as u64,
    }
}

fn parse_elf32_shdr(b: &[u8]) -> Elf64Shdr {
    Elf64Shdr {
        sh_name: read_u32_le(b, 0),
        sh_type: read_u32_le(b, 4),
        sh_flags: read_u32_le(b, 8) as u64,
        sh_addr: read_u32_le(b, 12) as u64,
        sh_offset: read_u32_le(b, 16) as u64,
        sh_size: read_u32_le(b, 20) as u64,
        sh_link: read_u32_le(b, 24),
        sh_info: read_u32_le(b, 28),
        sh_addralign: read_u32_le(b, 32) as u64,
        sh_entsize: read_u32_le(b, 36) as u64,
    }
}

fn parse_elf_sym(b: &[u8], is64: bool) -> Elf64Sym {
    if is64 {
        Elf64Sym::from_le_bytes(b)
    } else {
        Elf64Sym {
            st_name: read_u32_le(b, 0),
            st_value: read_u32_le(b, 4) as u64,
            st_size: read_u32_le(b, 8) as u64,
            st_info: b[12],
            st_other: b[13],
            st_shndx: read_u16_le(b, 14),
        }
    }
}

/// Human-readable ELF machine architecture label.
pub fn elf_arch_name(machine: u16, is64: bool) -> &'static str {
    match (machine, is64) {
        (183, true) => "AArch64 (ARM64)",
        (40, false) => "ARM32 (armeabi-v7a)",
        (62, true) => "x86_64",
        (3, false) => "x86",
        (243, true) => "RISC-V 64",
        (243, false) => "RISC-V 32",
        _ if is64 => "ELF64",
        _ => "ELF32",
    }
}

// -----------------------------------------------------------------------------
// Low-level Unaligned & LEB128 Readers
// -----------------------------------------------------------------------------
#[inline]
fn read_uleb128(data: &[u8], pos: &mut usize, end: usize) -> u64 {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < end {
        let b = data[*pos];
        *pos += 1;
        if shift < 64 {
            val |= ((b & 0x7f) as u64) << shift;
        }
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    val
}

#[inline]
fn read_sleb128(data: &[u8], pos: &mut usize, end: usize) -> i64 {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut b = 0u8;
    while *pos < end {
        b = data[*pos];
        *pos += 1;
        if shift < 64 {
            val |= ((b & 0x7f) as u64) << shift;
        }
        shift += 7;
        if (b & 0x80) == 0 {
            break;
        }
    }
    if shift < 64 && (b & 0x40) != 0 {
        val |= !0u64 << shift;
    }
    val as i64
}

#[inline]
fn fnv1a_64(slice: &[u8]) -> u64 {
    let mut h = 14695981039346656037u64;
    for &b in slice {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211u64);
    }
    h
}

#[inline]
fn cstr_bytes_at(data: &[u8], off: usize, max_end: usize) -> &[u8] {
    if off >= data.len() || off >= max_end {
        return &[];
    }
    let lim = max_end.min(data.len());
    let sub = &data[off..lim];
    match sub.iter().position(|&b| b == 0) {
        Some(len) => &sub[..len],
        None => sub,
    }
}

#[inline]
fn cstr_str_at(data: &[u8], off: usize, max_end: usize) -> String {
    String::from_utf8_lossy(cstr_bytes_at(data, off, max_end)).into_owned()
}

// -----------------------------------------------------------------------------
// Compact FDE Signature & ELF Image View
// -----------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FdeSig {
    pub pc_range: u32,
    pub cfi_hash: u64,
    pub cfi_len: u32,
    pub cfi_prefix: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FdeEntry {
    pub func_va: u64,
    pub sig: FdeSig,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DynFuncInfo {
    pub va: u64,
    pub size: u64,
    pub ty: u8,
}

#[derive(Clone, Debug, Default)]
pub struct ElfSectionSpan {
    pub name: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub entsize: u64,
    pub link: u32,
    pub ty: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ElfLoadSeg {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

#[derive(Clone, Debug, Default)]
pub struct SymTabEntry {
    pub va: u64,
    pub size: u64,
    pub ty: u8,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct CieMeta {
    valid: bool,
    has_z: bool,
    has_r: bool,
    r_enc: u8,
}

const EH_PE_OMIT: u8 = 0xff;
const EH_PE_ULEB128: u8 = 0x01;
const EH_PE_UDATA2: u8 = 0x02;
const EH_PE_UDATA4: u8 = 0x03;
const EH_PE_UDATA8: u8 = 0x04;
const EH_PE_SLEB128: u8 = 0x09;
const EH_PE_SDATA2: u8 = 0x0a;
const EH_PE_SDATA4: u8 = 0x0b;
const EH_PE_SDATA8: u8 = 0x0c;
const EH_PE_PCREL: u8 = 0x10;
const EH_PE_DATAREL: u8 = 0x30;

fn read_eh_ptr(
    enc: u8,
    data: &[u8],
    pos: &mut usize,
    end: usize,
    cur_va: u64,
    eh_hdr_va: u64,
    ptr_sz: u8,
) -> Option<u64> {
    if enc == EH_PE_OMIT {
        return None;
    }
    let fmt = enc & 0x0f;
    let app = enc & 0x70;

    let mut s = 0i64;
    let mut u = 0u64;
    let mut is_signed = false;

    match fmt {
        0x00 => {
            let sz = ptr_sz as usize;
            if *pos + sz > end {
                return None;
            }
            u = if sz == 4 {
                read_u32_le(data, *pos) as u64
            } else {
                read_u64_le(data, *pos)
            };
            *pos += sz;
        }
        EH_PE_ULEB128 => u = read_uleb128(data, pos, end),
        EH_PE_UDATA2 => {
            if *pos + 2 > end {
                return None;
            }
            u = read_u16_le(data, *pos) as u64;
            *pos += 2;
        }
        EH_PE_UDATA4 => {
            if *pos + 4 > end {
                return None;
            }
            u = read_u32_le(data, *pos) as u64;
            *pos += 4;
        }
        EH_PE_UDATA8 => {
            if *pos + 8 > end {
                return None;
            }
            u = read_u64_le(data, *pos);
            *pos += 8;
        }
        EH_PE_SLEB128 => {
            is_signed = true;
            s = read_sleb128(data, pos, end);
        }
        EH_PE_SDATA2 => {
            if *pos + 2 > end {
                return None;
            }
            is_signed = true;
            s = read_i16_le(data, *pos) as i64;
            *pos += 2;
        }
        EH_PE_SDATA4 => {
            if *pos + 4 > end {
                return None;
            }
            is_signed = true;
            s = read_i32_le(data, *pos) as i64;
            *pos += 4;
        }
        EH_PE_SDATA8 => {
            if *pos + 8 > end {
                return None;
            }
            is_signed = true;
            s = read_i64_le(data, *pos);
            *pos += 8;
        }
        _ => return None,
    }

    let delta = if is_signed { s } else { u as i64 };
    match app {
        0x00 => Some(if is_signed { s as u64 } else { u }),
        EH_PE_PCREL => Some((cur_va as i64).wrapping_add(delta) as u64),
        EH_PE_DATAREL => Some((eh_hdr_va as i64).wrapping_add(delta) as u64),
        _ => Some(delta as u64),
    }
}

pub struct MemRttiVt {
    pub vt_va: u64,
    pub rtti_va: u64,
    pub zts: String,
    pub base_zts: String,
    pub slots: Vec<u64>,
}

pub struct ElfImage {
    pub mf: MappedFile,
    pub path: String,
    pub is64: bool,
    pub is_mem_dump: bool,
    pub machine: u16,
    pub image_base: u64,
    pub max_memsz: u64,
    pub min_vaddr: u64,
    pub text_lo: u64,
    pub text_hi: u64,
    pub rw_lo: u64,
    pub rw_hi: u64,
    pub ro_lo: u64,
    pub ro_hi: u64,

    pub loads: Vec<ElfLoadSeg>,
    pub sections: Vec<ElfSectionSpan>,
    pub sec_by_name: HashMap<String, usize>,

    pub dyn_sym_va: u64,
    pub dyn_str_va: u64,
    pub dyn_str_sz: u64,
    pub gnu_hash_va: u64,
    pub sysv_hash_va: u64,
    pub versym_va: u64,
    pub verneed_va: u64,
    pub rela_va: u64,
    pub rela_sz: u64,
    pub rela_ent: u64,
    pub rel_va: u64,
    pub rel_sz: u64,
    pub rel_ent: u64,
    pub jmp_rel_va: u64,
    pub plt_rel_sz: u64,
    pub init_array_va: u64,
    pub init_array_sz: u64,
    pub eh_hdr_va: u64,

    pub dyn_funcs: HashMap<String, DynFuncInfo>,
    pub dyn_objects: HashMap<String, DynFuncInfo>,
    pub rel_relative: Vec<(u64, u64)>,
    pub rel_map: HashMap<u64, u64>,
    pub rel_ext_slots: HashSet<u64>,
    pub fdes: Vec<FdeEntry>,
    pub fde_idx_by_va: HashMap<u64, usize>,
    pub init_array_fns: Vec<u64>,

    pub mem_rtti_vts: Vec<MemRttiVt>,
    pub mem_rtti_by_zts: HashMap<String, usize>,
    pub fde_str_hashes: Vec<Vec<u64>>,

    pub sym_funcs_by_name: HashMap<String, SymTabEntry>,
    pub sym_ztvs: Vec<SymTabEntry>,
    pub sym_ztis: Vec<SymTabEntry>,
    pub sym_objects: Vec<SymTabEntry>,
}

impl ElfImage {
    #[inline]
    pub fn ptr_size(&self) -> u64 {
        if self.is64 { 8 } else { 4 }
    }

    #[inline]
    fn read_ptr_raw(&self, off: usize) -> Option<u64> {
        let sz = self.ptr_size() as usize;
        let data = self.mf.as_slice();
        if off.checked_add(sz)? > data.len() {
            return None;
        }
        Some(if sz == 4 {
            read_u32_le(data, off) as u64
        } else {
            read_u64_le(data, off)
        })
    }

    #[inline]
    fn read_iptr_raw(&self, off: usize) -> Option<i64> {
        let sz = self.ptr_size() as usize;
        let data = self.mf.as_slice();
        if off.checked_add(sz)? > data.len() {
            return None;
        }
        Some(if sz == 4 {
            read_i32_le(data, off) as i64
        } else {
            read_i64_le(data, off)
        })
    }

    pub fn load<P: AsRef<Path>>(elf_path: P, explicit_base: u64) -> Result<Self, String> {
        let p_str = elf_path.as_ref().display().to_string();
        let mf = MappedFile::open(&elf_path)?;
        if mf.size() < ELF32_EHDR_SIZE {
            return Err(format!("ELF too small: {p_str}"));
        }
        let data = mf.as_slice();
        if &data[0..4] != b"\x7fELF" {
            return Err(format!("Not an ELF binary: {p_str}"));
        }
        if data[5] != 1 {
            return Err(format!(
                "Only little-endian ELF binaries are supported: {p_str}"
            ));
        }
        let is64 = match data[EI_CLASS] {
            ELFCLASS64 => true,
            ELFCLASS32 => false,
            other => {
                return Err(format!(
                    "Unsupported ELF class ({other}) in: {p_str}"
                ));
            }
        };
        let min_eh = if is64 { Elf64Ehdr::SIZE } else { ELF32_EHDR_SIZE };
        let min_ph = if is64 { Elf64Phdr::SIZE } else { ELF32_PHDR_SIZE };
        let min_sh = if is64 { Elf64Shdr::SIZE } else { ELF32_SHDR_SIZE };
        let dyn_sz_ent = if is64 { Elf64Dyn::SIZE } else { ELF32_DYN_SIZE };

        if mf.size() < min_eh {
            return Err(format!("Truncated ELF header: {p_str}"));
        }
        let eh = if is64 {
            Elf64Ehdr::from_le_bytes(&data[..Elf64Ehdr::SIZE])
        } else {
            parse_elf32_ehdr(&data[..ELF32_EHDR_SIZE])
        };
        if (eh.e_phentsize as usize) < min_ph && eh.e_phnum > 0 {
            return Err(format!("Invalid ELF program header entry size in: {p_str}"));
        }

        let mut loads = Vec::new();
        let mut min_vaddr = u64::MAX;
        let mut max_memsz = 0u64;
        let mut text_lo = 0u64;
        let mut text_hi = 0u64;
        let mut rw_lo = 0u64;
        let mut rw_hi = 0u64;
        let mut dynamic_va = 0u64;
        let mut dynamic_off = 0u64;
        let mut dynamic_sz = 0u64;
        let mut eh_hdr_va = 0u64;

        for i in 0..eh.e_phnum {
            let poff = (eh.e_phoff as usize).saturating_add((i as usize) * (eh.e_phentsize as usize));
            let Some(ph_bytes) = mf.slice(poff, min_ph) else {
                break;
            };
            let ph = if is64 {
                Elf64Phdr::from_le_bytes(ph_bytes)
            } else {
                parse_elf32_phdr(ph_bytes)
            };
            if ph.p_type == PT_LOAD {
                loads.push(ElfLoadSeg {
                    vaddr: ph.p_vaddr,
                    offset: ph.p_offset,
                    filesz: ph.p_filesz,
                    memsz: ph.p_memsz,
                    flags: ph.p_flags,
                });
                if ph.p_vaddr < min_vaddr {
                    min_vaddr = ph.p_vaddr;
                }
                if ph.p_vaddr.saturating_add(ph.p_memsz) > max_memsz {
                    max_memsz = ph.p_vaddr.saturating_add(ph.p_memsz);
                }
                if (ph.p_flags & PF_X) != 0 && text_hi == 0 {
                    text_lo = ph.p_vaddr;
                    text_hi = ph.p_vaddr.saturating_add(ph.p_memsz);
                }
                if (ph.p_flags & (PF_R | PF_W)) == (PF_R | PF_W) {
                    if rw_lo == 0 {
                        rw_lo = ph.p_vaddr;
                    }
                    if ph.p_vaddr.saturating_add(ph.p_memsz) > rw_hi {
                        rw_hi = ph.p_vaddr.saturating_add(ph.p_memsz);
                    }
                }
            } else if ph.p_type == PT_DYNAMIC {
                dynamic_va = ph.p_vaddr;
                dynamic_off = ph.p_offset;
                dynamic_sz = ph.p_filesz;
            } else if ph.p_type == PT_GNU_EH_FRAME {
                eh_hdr_va = ph.p_vaddr;
            }
        }
        if min_vaddr == u64::MAX {
            min_vaddr = 0;
        }

        let score_dyn_table = |off: u64| -> i32 {
            if off == 0 || off + (dyn_sz_ent as u64) > mf.size() as u64 {
                return -1;
            }
            let mut hits = 0i32;
            let span = if dynamic_sz != 0 { dynamic_sz } else { 1024 };
            let end = (mf.size() as u64).min(off.saturating_add(span));
            let mut cur = off;
            while cur + (dyn_sz_ent as u64) <= end {
                let d_tag = if is64 {
                    read_i64_le(data, cur as usize)
                } else {
                    read_i32_le(data, cur as usize) as i64
                };
                if d_tag == DT_NULL {
                    return hits + 4;
                }
                if matches!(
                    d_tag,
                    DT_NEEDED | DT_SYMTAB | DT_STRTAB | DT_RELA | DT_REL | DT_INIT_ARRAY | DT_GNU_HASH
                ) {
                    hits += 1;
                }
                cur += dyn_sz_ent as u64;
            }
            hits
        };

        let mut is_mem_dump = false;
        if dynamic_va != dynamic_off && dynamic_va != 0 {
            let va_off = if dynamic_va >= min_vaddr {
                dynamic_va - min_vaddr
            } else {
                dynamic_va
            };
            let s_va = score_dyn_table(va_off);
            let s_off = score_dyn_table(dynamic_off);
            if s_va > s_off && s_va >= 5 {
                is_mem_dump = true;
            }
        }
        if !is_mem_dump && explicit_base != 0 && max_memsz > 0 && (mf.size() as u64) + 0x10000 >= max_memsz {
            let va_off = if dynamic_va >= min_vaddr {
                dynamic_va - min_vaddr
            } else {
                dynamic_va
            };
            if dynamic_va != dynamic_off && score_dyn_table(va_off) >= 5 {
                is_mem_dump = true;
            }
        }

        let mut sections = Vec::new();
        let mut sec_by_name = HashMap::new();
        let mut ro_lo = 0u64;
        let mut ro_hi = 0u64;

        if !is_mem_dump
            && eh.e_shoff != 0
            && eh.e_shnum > 0
            && (eh.e_shentsize as usize) >= min_sh
            && eh.e_shoff.saturating_add((eh.e_shnum as u64) * (eh.e_shentsize as u64)) <= mf.size() as u64
        {
            let mut shstr_off = 0u64;
            let mut shstr_sz = 0u64;
            if eh.e_shstrndx < eh.e_shnum {
                let sso = (eh.e_shoff as usize) + (eh.e_shstrndx as usize) * (eh.e_shentsize as usize);
                if sso + min_sh <= data.len() {
                    let shs = if is64 {
                        Elf64Shdr::from_le_bytes(&data[sso..sso + Elf64Shdr::SIZE])
                    } else {
                        parse_elf32_shdr(&data[sso..sso + ELF32_SHDR_SIZE])
                    };
                    shstr_off = shs.sh_offset;
                    shstr_sz = shs.sh_size;
                }
            }
            for i in 0..eh.e_shnum {
                let off = (eh.e_shoff as usize) + (i as usize) * (eh.e_shentsize as usize);
                if off + min_sh > data.len() {
                    break;
                }
                let sh = if is64 {
                    Elf64Shdr::from_le_bytes(&data[off..off + Elf64Shdr::SIZE])
                } else {
                    parse_elf32_shdr(&data[off..off + ELF32_SHDR_SIZE])
                };
                let name = if shstr_off != 0
                    && (sh.sh_name as u64) < shstr_sz
                    && shstr_off + (sh.sh_name as u64) < mf.size() as u64
                {
                    cstr_str_at(
                        data,
                        (shstr_off + sh.sh_name as u64) as usize,
                        (shstr_off + shstr_sz) as usize,
                    )
                } else {
                    String::new()
                };
                if !name.is_empty() {
                    sec_by_name.insert(name.clone(), sections.len());
                }
                if name == ".eh_frame_hdr" && eh_hdr_va == 0 {
                    eh_hdr_va = sh.sh_addr;
                }
                if name == ".text" {
                    text_lo = sh.sh_addr;
                    text_hi = sh.sh_addr + sh.sh_size;
                }
                if name == ".data.rel.ro" {
                    rw_lo = sh.sh_addr;
                    rw_hi = sh.sh_addr + sh.sh_size;
                }
                if name == ".rodata" {
                    ro_lo = sh.sh_addr;
                    ro_hi = sh.sh_addr + sh.sh_size;
                }
                sections.push(ElfSectionSpan {
                    name,
                    addr: sh.sh_addr,
                    offset: sh.sh_offset,
                    size: sh.sh_size,
                    entsize: sh.sh_entsize,
                    link: sh.sh_link,
                    ty: sh.sh_type,
                });
            }
        }

        let mut img = Self {
            mf,
            path: p_str,
            is64,
            is_mem_dump,
            machine: eh.e_machine,
            image_base: 0,
            max_memsz,
            min_vaddr,
            text_lo,
            text_hi,
            rw_lo,
            rw_hi,
            ro_lo,
            ro_hi,
            loads,
            sections,
            sec_by_name,
            dyn_sym_va: 0,
            dyn_str_va: 0,
            dyn_str_sz: 0,
            gnu_hash_va: 0,
            sysv_hash_va: 0,
            versym_va: 0,
            verneed_va: 0,
            rela_va: 0,
            rela_sz: 0,
            rela_ent: if is64 { 24 } else { 12 },
            rel_va: 0,
            rel_sz: 0,
            rel_ent: if is64 { 16 } else { 8 },
            jmp_rel_va: 0,
            plt_rel_sz: 0,
            init_array_va: 0,
            init_array_sz: 0,
            eh_hdr_va,
            dyn_funcs: HashMap::new(),
            dyn_objects: HashMap::new(),
            rel_relative: Vec::new(),
            rel_map: HashMap::new(),
            rel_ext_slots: HashSet::new(),
            fdes: Vec::new(),
            fde_idx_by_va: HashMap::new(),
            init_array_fns: Vec::new(),
            mem_rtti_vts: Vec::new(),
            mem_rtti_by_zts: HashMap::new(),
            fde_str_hashes: Vec::new(),
            sym_funcs_by_name: HashMap::new(),
            sym_ztvs: Vec::new(),
            sym_ztis: Vec::new(),
            sym_objects: Vec::new(),
        };

        let mut dyn_read_off = if img.is_mem_dump {
            if dynamic_va >= img.min_vaddr {
                dynamic_va - img.min_vaddr
            } else {
                dynamic_va
            }
        } else {
            dynamic_off
        };
        if dyn_read_off == 0 && dynamic_va != 0 {
            if let Some(o) = img.va_to_off(dynamic_va) {
                dyn_read_off = o;
            }
        }
        if dyn_read_off != 0 && dyn_read_off.saturating_add(dynamic_sz) <= img.mf.size() as u64 {
            let mut off = dyn_read_off as usize;
            let end = (dyn_read_off + dynamic_sz) as usize;
            let dslice = img.mf.as_slice();
            while off + dyn_sz_ent <= end {
                let (d_tag, d_val) = if is64 {
                    let d = Elf64Dyn::from_le_bytes(&dslice[off..off + Elf64Dyn::SIZE]);
                    (d.d_tag, d.d_val)
                } else {
                    (read_i32_le(dslice, off) as i64, read_u32_le(dslice, off + 4) as u64)
                };
                if d_tag == DT_NULL {
                    break;
                }
                match d_tag {
                    DT_SYMTAB => img.dyn_sym_va = d_val,
                    DT_STRTAB => img.dyn_str_va = d_val,
                    DT_STRSZ => img.dyn_str_sz = d_val,
                    DT_GNU_HASH => img.gnu_hash_va = d_val,
                    DT_HASH => img.sysv_hash_va = d_val,
                    DT_VERSYM => img.versym_va = d_val,
                    DT_VERNEED => img.verneed_va = d_val,
                    DT_RELA => img.rela_va = d_val,
                    DT_RELASZ => img.rela_sz = d_val,
                    DT_RELAENT => {
                        if d_val != 0 {
                            img.rela_ent = d_val;
                        }
                    }
                    DT_REL => img.rel_va = d_val,
                    DT_RELSZ => img.rel_sz = d_val,
                    DT_RELENT => {
                        if d_val != 0 {
                            img.rel_ent = d_val;
                        }
                    }
                    DT_JMPREL => img.jmp_rel_va = d_val,
                    DT_PLTRELSZ => img.plt_rel_sz = d_val,
                    DT_INIT_ARRAY => img.init_array_va = d_val,
                    DT_INIT_ARRAYSZ => img.init_array_sz = d_val,
                    _ => {}
                }
                off += dyn_sz_ent;
            }
        }

        img.parse_dynsym();
        img.parse_rela();
        if img.is_mem_dump {
            img.detect_mem_base();
            if img.image_base == 0 && explicit_base != 0 {
                img.image_base = explicit_base;
            }
        }
        img.parse_fdes();
        if img.ro_hi == 0 {
            let after_rel = img
                .rela_va
                .saturating_add(img.rela_sz)
                .max(img.rel_va.saturating_add(img.rel_sz))
                .max(img.jmp_rel_va.saturating_add(img.plt_rel_sz));
            img.ro_lo = if after_rel != 0 {
                after_rel + 0x1000
            } else {
                img.min_vaddr + 0x40000
            };
            let top = if img.eh_hdr_va != 0 {
                img.eh_hdr_va
            } else if let Some(first) = img.fdes.first() {
                first.func_va
            } else {
                img.text_hi
            };
            img.ro_hi = if top > img.ro_lo { top } else { img.ro_lo };
        }
        img.parse_init_array();
        img.parse_symtab();
        if img.is_mem_dump || img.has_plaintext_rodata() {
            img.extract_mem_rtti_vtables();
        }
        Ok(img)
    }

    pub fn find_section(&self, name: &str) -> Option<&ElfSectionSpan> {
        self.sec_by_name.get(name).map(|&idx| &self.sections[idx])
    }

    #[inline]
    pub fn va_to_off(&self, va: u64) -> Option<u64> {
        let mut q = va;
        if self.is_mem_dump
            && self.image_base != 0
            && q >= self.image_base
            && q < self.image_base.saturating_add(self.max_memsz)
        {
            q -= self.image_base;
        }
        if self.is_mem_dump {
            let rel = if q >= self.min_vaddr { q - self.min_vaddr } else { q };
            if rel < self.mf.size() as u64 {
                return Some(rel);
            }
            return None;
        }
        for s in &self.loads {
            if q >= s.vaddr && q < s.vaddr.saturating_add(s.filesz) {
                let off = (q - s.vaddr) + s.offset;
                if off < self.mf.size() as u64 {
                    return Some(off);
                }
                return None;
            }
        }
        None
    }

    #[inline]
    pub fn va_to_off_or_zero(&self, va: u64) -> u64 {
        self.va_to_off(va).unwrap_or(0)
    }

    #[inline]
    pub fn va_to_rva(&self, mut va: u64) -> u64 {
        if va == 0 {
            return 0;
        }
        if self.is_mem_dump
            && self.image_base != 0
            && va >= self.image_base
            && va < self.image_base.saturating_add(self.max_memsz)
        {
            va -= self.image_base;
        }
        if va >= self.min_vaddr {
            va - self.min_vaddr
        } else {
            va
        }
    }

    pub fn read_ptr_at(&self, va: u64) -> (Option<u64>, bool) {
        if self.is_mem_dump {
            if let Some(off) = self.va_to_off(va) {
                if let Some(raw) = self.read_ptr_raw(off as usize) {
                    if raw != 0 {
                        if self.image_base != 0
                            && raw >= self.image_base
                            && raw < self.image_base.saturating_add(self.max_memsz)
                        {
                            return (Some(raw - self.image_base), false);
                        }
                        if (self.is64 && raw >= 0x1_0000_0000)
                            || (!self.is64 && self.image_base != 0 && raw >= 0x1000_0000)
                        {
                            return (None, true);
                        }
                        return (Some(raw), false);
                    }
                }
            }
        }
        if let Some(&v) = self.rel_map.get(&va) {
            return (Some(v), false);
        }
        if self.rel_ext_slots.contains(&va) {
            return (None, true);
        }
        if let Some(off) = self.va_to_off(va) {
            if let Some(val) = self.read_ptr_raw(off as usize) {
                if val != 0 {
                    return (Some(val), false);
                }
            }
        }
        (None, false)
    }

    pub fn has_plaintext_rodata(&self) -> bool {
        if self.ro_hi <= self.ro_lo + 16 {
            return false;
        }
        let lo = self.va_to_off_or_zero(self.ro_lo) as usize;
        let span = (self.ro_hi - self.ro_lo) as usize;
        let hi = lo.saturating_add(span).min(self.mf.size());
        if lo == 0 || hi <= lo {
            return false;
        }
        let data = self.mf.as_slice();
        let mut good = 0usize;
        let mut short_good = 0usize;
        let mut run = 0usize;
        let mut printable = 0usize;
        let mut sampled = 0usize;
        let step = ((hi - lo) / 200_000).max(1);
        let mut p = lo;
        while p < hi {
            let b = data[p];
            sampled += 1;
            if (32..127).contains(&b) {
                run += 1;
                printable += 1;
            } else if b == 0 {
                if run >= 12 {
                    good += 1;
                }
                if run >= 4 {
                    short_good += 1;
                }
                run = 0;
            } else {
                run = 0;
            }
            p += step;
        }
        if span >= 4096 {
            good >= 20
        } else {
            short_good >= 1 && sampled > 0 && printable * 2 >= sampled
        }
    }

    pub fn extract_fde_string_refs(&mut self) {
        if self.machine != 183
            || !self.fde_str_hashes.is_empty()
            || self.fdes.is_empty()
            || self.ro_hi <= self.ro_lo
        {
            return;
        }
        let mut hashes = vec![Vec::new(); self.fdes.len()];
        let data = self.mf.as_slice();
        let mut max_pc_seen = [0u32; 32];
        let mut pages = [0u64; 32];

        for (fi, fde) in self.fdes.iter().enumerate() {
            let fsz = fde.sig.pc_range;
            if fsz < 12 {
                continue;
            }
            let Some(foff_u64) = self.va_to_off(fde.func_va) else {
                continue;
            };
            let foff = foff_u64 as usize;
            if foff + (fsz as usize) > data.len() {
                continue;
            }
            max_pc_seen.fill(0);
            let mut pc = fde.func_va;
            let insn_count = fsz / 4;
            for idx in 0..insn_count {
                let insn = read_u32_le(data, foff + (idx as usize) * 4);
                if (insn & 0x9f00_0000) == 0x9000_0000 {
                    let rd = (insn & 0x1f) as usize;
                    let immlo = ((insn >> 29) & 3) as i64;
                    let immhi = ((insn >> 5) & 0x7_ffff) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if (imm & (1i64 << 20)) != 0 {
                        imm -= 1i64 << 21;
                    }
                    pages[rd] = ((pc & !0xfffu64) as i64).wrapping_add(imm << 12) as u64;
                    max_pc_seen[rd] = idx + 1;
                } else if (insn & 0xff80_0000) == 0x9100_0000 {
                    let rn = ((insn >> 5) & 0x1f) as usize;
                    let tag = max_pc_seen[rn];
                    if tag != 0 && (idx + 1 - tag) <= 8 {
                        let mut imm12 = ((insn >> 10) & 0xfff) as u64;
                        if ((insn >> 22) & 1) != 0 {
                            imm12 <<= 12;
                        }
                        let target_va = pages[rn].wrapping_add(imm12);
                        if target_va >= self.ro_lo && target_va < self.ro_hi {
                            if let Some(soff_u64) = self.va_to_off(target_va) {
                                let soff = soff_u64 as usize;
                                if soff < data.len() {
                                    let max_read = 160usize.min(data.len() - soff);
                                    let mut slen = 0usize;
                                    let mut ascii_ok = true;
                                    while slen < max_read && data[soff + slen] != 0 {
                                        let c = data[soff + slen];
                                        if c < 0x20 || c >= 0x7f {
                                            if c != b'\n' && c != b'\r' && c != b'\t' {
                                                ascii_ok = false;
                                                break;
                                            }
                                        }
                                        slen += 1;
                                    }
                                    if ascii_ok && slen >= 6 && slen < max_read && data[soff + slen] == 0 {
                                        let mut h = fnv1a_64(&data[soff..soff + slen]);
                                        h ^= (slen as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                                        hashes[fi].push(h);
                                    }
                                }
                            }
                        }
                    }
                }
                pc += 4;
            }
            if hashes[fi].len() > 1 {
                hashes[fi].sort_unstable();
                hashes[fi].dedup();
            }
        }
        self.fde_str_hashes = hashes;
    }

    fn detect_mem_base(&mut self) {
        if self.init_array_va != 0 {
            if let Some(off) = self.va_to_off(self.init_array_va) {
                if let Some(live) = self.read_ptr_raw(off as usize) {
                    if let Some(&add) = self.rel_map.get(&self.init_array_va) {
                        if live > add {
                            let cand = live - add;
                            if (cand & 0xfff) == 0 && cand >= 0x1000_0000 {
                                self.image_base = cand;
                                return;
                            }
                        }
                    }
                }
            }
        }
        let mut votes: HashMap<u64, i32> = HashMap::new();
        let mut checked = 0usize;
        for &(r_off, r_add) in &self.rel_relative {
            let Some(foff) = self.va_to_off(r_off) else {
                continue;
            };
            let Some(live) = self.read_ptr_raw(foff as usize) else {
                continue;
            };
            if live > r_add {
                let cand = live - r_add;
                if (cand & 0xfff) == 0 && cand >= 0x1000_0000 {
                    let v = votes.entry(cand).or_insert(0);
                    *v += 1;
                    if *v >= 16 {
                        self.image_base = cand;
                        return;
                    }
                }
            }
            checked += 1;
            if checked >= 256 {
                break;
            }
        }
    }

    fn extract_mem_rtti_vtables(&mut self) {
        if !self.mem_rtti_vts.is_empty() || self.rw_hi <= self.rw_lo {
            return;
        }
        let psz = self.ptr_size();
        let scan_hi = if self.init_array_va > self.rw_lo && self.init_array_va <= self.rw_hi {
            self.init_array_va
        } else {
            self.rw_hi
        };
        let ro_start = self.min_vaddr + 0x100;
        let ro_limit = if self.ro_hi > self.rw_lo {
            self.ro_hi
        } else {
            self.rw_lo
        };
        let is_ro_zts_va = |va: u64| -> bool {
            if self.ro_hi > self.ro_lo && va >= self.ro_lo && va < self.ro_hi {
                return true;
            }
            if va >= ro_start && va < ro_limit {
                return !(self.text_hi > self.text_lo && va >= self.text_lo && va < self.text_hi);
            }
            false
        };
        let norm_fn_va = |va: u64| -> u64 {
            if self.machine == 40 { va & !1u64 } else { va }
        };
        let is_valid_fn_va = |va: u64| -> bool {
            let nva = norm_fn_va(va);
            if !self.fde_idx_by_va.is_empty() {
                self.fde_idx_by_va.contains_key(&nva) || self.fde_idx_by_va.contains_key(&va)
            } else {
                self.text_hi > self.text_lo
                    && nva >= self.text_lo
                    && nva < self.text_hi
                    && (self.machine != 183 || (nva & 3) == 0)
            }
        };
        let data = self.mf.as_slice();

        let read_zts_at = |zts_va: u64| -> Option<String> {
            if !is_ro_zts_va(zts_va) {
                return None;
            }
            let zoff = self.va_to_off(zts_va)? as usize;
            if zoff >= data.len() {
                return None;
            }
            let sv = cstr_bytes_at(data, zoff, data.len().min(zoff + 512));
            if sv.len() < 2 || sv.len() >= 510 {
                return None;
            }
            let c0 = sv[0];
            if !c0.is_ascii_digit() && c0 != b'N' && c0 != b'S' && c0 != b'Z' {
                return None;
            }
            if sv.iter().any(|&c| c < 0x20 || c >= 0x7f) {
                return None;
            }
            Some(String::from_utf8_lossy(sv).into_owned())
        };

        let mut found_vts: Vec<MemRttiVt> = Vec::new();
        let mut rtti_spans: Vec<(u64, u64)> = Vec::new();
        let mut cur = self.rw_lo;
        while cur + 3 * psz <= scan_hi {
            let (rtti_opt, _) = self.read_ptr_at(cur + psz);
            if let Some(rtti_va) = rtti_opt {
                if rtti_va >= self.rw_lo && rtti_va < self.rw_hi {
                    let (zts_opt, _) = self.read_ptr_at(rtti_va + psz);
                    if let Some(zts_va) = zts_opt {
                        if let Some(zts) = read_zts_at(zts_va) {
                            let (f0_opt, ext0) = self.read_ptr_at(cur + 2 * psz);
                            let ok0 = f0_opt.map_or(false, is_valid_fn_va) || ext0;
                            if ok0 {
                                let off_top = self
                                    .va_to_off(cur)
                                    .and_then(|o| self.read_iptr_raw(o as usize))
                                    .unwrap_or(0);
                                let mut slots = Vec::new();
                                let mut sp = cur + 2 * psz;
                                while sp < scan_hi {
                                    let (fn_opt, ext) = self.read_ptr_at(sp);
                                    if let Some(fn_va) = fn_opt {
                                        if is_valid_fn_va(fn_va) {
                                            slots.push(norm_fn_va(fn_va));
                                            sp += psz;
                                            continue;
                                        }
                                    }
                                    if ext {
                                        slots.push(0);
                                        sp += psz;
                                    } else {
                                        break;
                                    }
                                }
                                if slots.iter().any(|&v| v != 0) && off_top == 0 {
                                    let mut base_zts = String::new();
                                    let (base_rtti_opt, _) = self.read_ptr_at(rtti_va + 2 * psz);
                                    if let Some(base_rtti) = base_rtti_opt {
                                        if base_rtti >= self.rw_lo && base_rtti < self.rw_hi {
                                            if let (Some(bzts_va), _) = self.read_ptr_at(base_rtti + psz) {
                                                if let Some(bz) = read_zts_at(bzts_va) {
                                                    base_zts = bz;
                                                }
                                            }
                                        }
                                    }
                                    let span_sz = if base_zts.is_empty() { 2 * psz } else { 3 * psz };
                                    rtti_spans.push((rtti_va, rtti_va + span_sz));
                                    found_vts.push(MemRttiVt {
                                        vt_va: cur,
                                        rtti_va,
                                        zts,
                                        base_zts,
                                        slots,
                                    });
                                }
                                cur = sp;
                                continue;
                            }
                        }
                    }
                }
            }
            cur += psz;
        }
        for mv in found_vts {
            if rtti_spans.iter().any(|&(lo, hi)| mv.vt_va >= lo && mv.vt_va < hi) {
                continue;
            }
            let idx = self.mem_rtti_vts.len();
            self.mem_rtti_by_zts.insert(mv.zts.clone(), idx);
            self.mem_rtti_vts.push(mv);
        }
    }

    pub fn target_text_looks_plaintext(&self) -> bool {
        if self.machine != 183 {
            return self.has_plaintext_rodata();
        }
        if self.fdes.is_empty() {
            return false;
        }
        let mut checks = 0usize;
        let mut ok_prologue = 0usize;
        let step = (self.fdes.len() / 200).max(1);
        let data = self.mf.as_slice();
        let mut i = 0usize;
        while i < self.fdes.len() && checks < 200 {
            if self.fdes[i].sig.pc_range >= 8 {
                if let Some(off) = self.va_to_off(self.fdes[i].func_va) {
                    let off_u = off as usize;
                    if off_u + 4 <= data.len() {
                        let insn = read_u32_le(data, off_u);
                        checks += 1;
                        if (insn & 0x7f80_0000) == 0x2900_0000
                            || (insn & 0xffc0_03e0) == 0xd100_03e0
                            || (insn & 0xffc0_0000) == 0xa980_0000
                            || (insn & 0xffc0_0000) == 0xa900_0000
                            || insn == 0xd65f_03c0
                            || insn == 0xd503_233f
                            || (insn & 0xffff_ff3f) == 0xd503_241f
                            || (insn & 0x9f00_0000) == 0x9000_0000
                            || (insn & 0xfc00_0000) == 0x1400_0000
                            || (insn & 0xffe0_ffe0) == 0xaa00_03e0
                        {
                            ok_prologue += 1;
                        }
                    }
                }
            }
            i += step;
        }
        checks >= 10 && ok_prologue * 3 >= checks
    }

    fn compute_dynsym_count(&self) -> usize {
        let sym_sz = if self.is64 { Elf64Sym::SIZE } else { ELF32_SYM_SIZE };
        if let Some(sec) = self.find_section(".dynsym") {
            if sec.size > 0 {
                return (sec.size as usize) / sym_sz;
            }
        }
        let data = self.mf.as_slice();
        if self.gnu_hash_va != 0 {
            if let Some(gh_off_u64) = self.va_to_off(self.gnu_hash_va) {
                let gh_off = gh_off_u64 as usize;
                if gh_off + 16 <= data.len() {
                    let nbuckets = read_u32_le(data, gh_off);
                    let symoffset = read_u32_le(data, gh_off + 4);
                    let bloom_size = read_u32_le(data, gh_off + 8);
                    let bloom_word = if self.is64 { 8 } else { 4 };
                    let buckets_off = gh_off + 16 + (bloom_size as usize) * bloom_word;
                    let chains_off = buckets_off + (nbuckets as usize) * 4;
                    if chains_off <= data.len() && nbuckets > 0 {
                        let mut max_sym = 0u32;
                        for b in 0..nbuckets {
                            let v = read_u32_le(data, buckets_off + (b as usize) * 4);
                            if v > max_sym {
                                max_sym = v;
                            }
                        }
                        if max_sym >= symoffset {
                            let mut idx = max_sym;
                            while chains_off + ((idx - symoffset) as usize) * 4 + 4 <= data.len() {
                                let h = read_u32_le(data, chains_off + ((idx - symoffset) as usize) * 4);
                                if (h & 1) != 0 {
                                    return (idx as usize) + 1;
                                }
                                idx += 1;
                            }
                        }
                        if symoffset > 0 {
                            return symoffset as usize;
                        }
                    }
                }
            }
        }
        if self.sysv_hash_va != 0 {
            if let Some(sh_off_u64) = self.va_to_off(self.sysv_hash_va) {
                let sh_off = sh_off_u64 as usize;
                if sh_off + 8 <= data.len() {
                    let nchain = read_u32_le(data, sh_off + 4);
                    if nchain > 0 {
                        return nchain as usize;
                    }
                }
            }
        }
        let mut best_va = u64::MAX;
        for &v in &[
            self.gnu_hash_va,
            self.sysv_hash_va,
            self.versym_va,
            self.verneed_va,
            self.rela_va,
            self.rel_va,
            self.dyn_str_va,
        ] {
            if v > self.dyn_sym_va && v < best_va {
                best_va = v;
            }
        }
        if best_va != u64::MAX {
            ((best_va - self.dyn_sym_va) as usize) / sym_sz
        } else {
            0
        }
    }

    fn parse_dynsym(&mut self) {
        let (Some(sym_off_u64), Some(str_off_u64)) = (self.va_to_off(self.dyn_sym_va), self.va_to_off(self.dyn_str_va)) else {
            return;
        };
        let sym_sz = if self.is64 { Elf64Sym::SIZE } else { ELF32_SYM_SIZE };
        let sym_off = sym_off_u64 as usize;
        let str_off = str_off_u64 as usize;
        let count = self.compute_dynsym_count();
        let data = self.mf.as_slice();
        let str_end = str_off.saturating_add(self.dyn_str_sz as usize).min(data.len());
        for i in 0..count {
            let off = sym_off + i * sym_sz;
            if off + sym_sz > data.len() {
                break;
            }
            let s = parse_elf_sym(&data[off..off + sym_sz], self.is64);
            if s.st_shndx == SHN_UNDEF || s.st_value == 0 || (s.st_name as u64) >= self.dyn_str_sz {
                continue;
            }
            let nm = cstr_str_at(data, str_off + (s.st_name as usize), str_end);
            if nm.is_empty() {
                continue;
            }
            let stt = s.st_info & 0xf;
            let fn_va = if self.machine == 40 && (stt == STT_FUNC || stt == STT_GNU_IFUNC) {
                s.st_value & !1u64
            } else {
                s.st_value
            };
            if stt == STT_FUNC || stt == STT_GNU_IFUNC {
                self.dyn_funcs.entry(nm).or_insert(DynFuncInfo {
                    va: fn_va,
                    size: s.st_size,
                    ty: stt,
                });
            } else if stt == STT_OBJECT {
                self.dyn_objects.entry(nm).or_insert(DynFuncInfo {
                    va: s.st_value,
                    size: s.st_size,
                    ty: stt,
                });
            }
        }
    }

    fn parse_rela(&mut self) {
        let (tbl_va, tbl_sz, ent_sz, has_addend) = if self.rela_va != 0 && self.rela_sz != 0 {
            (
                self.rela_va,
                self.rela_sz,
                if self.rela_ent != 0 {
                    self.rela_ent as usize
                } else if self.is64 {
                    24
                } else {
                    12
                },
                true,
            )
        } else if self.rel_va != 0 && self.rel_sz != 0 {
            (
                self.rel_va,
                self.rel_sz,
                if self.rel_ent != 0 {
                    self.rel_ent as usize
                } else if self.is64 {
                    16
                } else {
                    8
                },
                false,
            )
        } else {
            return;
        };

        let Some(rela_off_u64) = self.va_to_off(tbl_va) else {
            return;
        };
        let dynsym_off = self.va_to_off(self.dyn_sym_va).map(|v| v as usize);
        let dynsym_cnt = if dynsym_off.is_some() {
            self.compute_dynsym_count()
        } else {
            0
        };
        let sym_sz = if self.is64 { Elf64Sym::SIZE } else { ELF32_SYM_SIZE };
        let rela_off = rela_off_u64 as usize;
        let n = (tbl_sz as usize) / ent_sz.max(1);
        let data = self.mf.as_slice();
        self.rel_relative.reserve(n);
        let mut sym_resolved: Vec<(u64, u64)> = Vec::new();
        for i in 0..n {
            let off = rela_off + i * ent_sz;
            if off + ent_sz > data.len() {
                break;
            }
            let (r_off, r_type, sym_idx, r_add) = if self.is64 {
                let ro = read_u64_le(data, off);
                let ri = read_u64_le(data, off + 8);
                let ra = if has_addend && off + 24 <= data.len() {
                    read_i64_le(data, off + 16)
                } else {
                    self.va_to_off(ro)
                        .and_then(|fo| self.read_iptr_raw(fo as usize))
                        .unwrap_or(0)
                };
                (ro, (ri & 0xffff_ffff) as u32, (ri >> 32) as usize, ra)
            } else {
                let ro = read_u32_le(data, off) as u64;
                let ri = read_u32_le(data, off + 4);
                let ra = if has_addend && off + 12 <= data.len() {
                    read_i32_le(data, off + 8) as i64
                } else {
                    self.va_to_off(ro)
                        .and_then(|fo| self.read_iptr_raw(fo as usize))
                        .unwrap_or(0)
                };
                (ro, ri & 0xff, (ri >> 8) as usize, ra)
            };

            let is_relative = matches!(
                (self.machine, r_type),
                (183, 0x403) | (62, 8) | (40, 23) | (3, 8) | (243, 3)
            );
            let is_abs_or_glob = matches!(
                (self.machine, r_type),
                (183, 0x101 | 0x401)
                    | (62, 1 | 6)
                    | (40, 2 | 21)
                    | (3, 1 | 6)
                    | (243, 1 | 2)
            );
            let is_jump = matches!(
                (self.machine, r_type),
                (183, 0x402) | (62, 7) | (40, 22) | (3, 7) | (243, 5)
            );

            if is_relative {
                self.rel_relative.push((r_off, r_add as u64));
            } else if is_abs_or_glob {
                let mut resolved_internal = false;
                if let Some(d_off) = dynsym_off {
                    if sym_idx > 0 && sym_idx < dynsym_cnt {
                        let soff = d_off + sym_idx * sym_sz;
                        if soff + sym_sz <= data.len() {
                            let s = parse_elf_sym(&data[soff..soff + sym_sz], self.is64);
                            if s.st_shndx != SHN_UNDEF && s.st_value != 0 {
                                let target = if r_add >= 0 {
                                    s.st_value.wrapping_add(r_add as u64)
                                } else {
                                    s.st_value.wrapping_sub(r_add.unsigned_abs())
                                };
                                sym_resolved.push((r_off, target));
                                resolved_internal = true;
                            }
                        }
                    }
                }
                if !resolved_internal {
                    self.rel_ext_slots.insert(r_off);
                }
            } else if is_jump {
                self.rel_ext_slots.insert(r_off);
            }
        }
        self.rel_relative.sort_unstable();
        self.rel_map.reserve(self.rel_relative.len() + sym_resolved.len());
        for &(k, v) in &self.rel_relative {
            self.rel_map.insert(k, v);
        }
        for (k, v) in sym_resolved {
            self.rel_map.insert(k, v);
        }
    }

    fn parse_cie(&self, cie_va: u64, cache: &mut HashMap<u64, CieMeta>) -> CieMeta {
        if let Some(&m) = cache.get(&cie_va) {
            return m;
        }
        let mut m = CieMeta::default();
        let Some(off_u64) = self.va_to_off(cie_va) else {
            cache.insert(cie_va, m);
            return m;
        };
        let off = off_u64 as usize;
        let data = self.mf.as_slice();
        if off + 12 > data.len() {
            cache.insert(cie_va, m);
            return m;
        }
        let len = read_u32_le(data, off);
        if len == 0 || len == 0xffff_ffff {
            cache.insert(cie_va, m);
            return m;
        }
        let body = off + 4;
        let end = data.len().min(off + 4 + len as usize);
        if body + 5 > end {
            cache.insert(cie_va, m);
            return m;
        }
        let cie_id = read_u32_le(data, body);
        if cie_id != 0 {
            cache.insert(cie_va, m);
            return m;
        }
        let mut cur = body + 4;
        let ver = data[cur];
        cur += 1;
        let aug_bytes = cstr_bytes_at(data, cur, end);
        let aug_len = aug_bytes.len();
        cur = end.min(cur + aug_len + 1);
        if ver >= 4 {
            cur = end.min(cur + 2);
        }
        let _ = read_uleb128(data, &mut cur, end);
        let _ = read_sleb128(data, &mut cur, end);
        if ver == 1 {
            if cur < end {
                cur += 1;
            }
        } else {
            let _ = read_uleb128(data, &mut cur, end);
        }
        let ptr_sz = self.ptr_size() as u8;
        if aug_len > 0 && aug_bytes[0] == b'z' {
            m.has_z = true;
            let zlen = read_uleb128(data, &mut cur, end) as usize;
            let zend = end.min(cur.saturating_add(zlen));
            for i in 1..aug_len {
                if cur >= zend {
                    break;
                }
                let c = data[body + 5 + i];
                if c == b'L' {
                    cur += 1;
                } else if c == b'P' {
                    let penc = data[cur];
                    cur += 1;
                    let cva = cie_va + ((cur - off) as u64);
                    let _ = read_eh_ptr(penc, data, &mut cur, zend, cva, self.eh_hdr_va, ptr_sz);
                } else if c == b'R' {
                    m.has_r = true;
                    m.r_enc = data[cur];
                    cur += 1;
                }
            }
        }
        m.valid = true;
        cache.insert(cie_va, m);
        m
    }

    fn parse_fdes(&mut self) {
        if self.eh_hdr_va == 0 {
            return;
        }
        let Some(hdr_off_u64) = self.va_to_off(self.eh_hdr_va) else {
            return;
        };
        let hdr_off = hdr_off_u64 as usize;
        let data = self.mf.as_slice();
        if hdr_off + 12 > data.len() {
            return;
        }
        let ver = data[hdr_off];
        let ptr_enc = data[hdr_off + 1];
        let cnt_enc = data[hdr_off + 2];
        let tbl_enc = data[hdr_off + 3];
        if ver != 1 || cnt_enc == EH_PE_OMIT || tbl_enc == EH_PE_OMIT {
            return;
        }

        let ptr_sz = self.ptr_size() as u8;
        let mut p = hdr_off + 4;
        let mend = data.len();
        let _ = read_eh_ptr(ptr_enc, data, &mut p, mend, self.eh_hdr_va + 4, self.eh_hdr_va, ptr_sz);
        let cnt_va = self.eh_hdr_va + ((p - hdr_off) as u64);
        let fde_cnt = read_eh_ptr(cnt_enc, data, &mut p, mend, cnt_va, self.eh_hdr_va, ptr_sz).unwrap_or(0);
        if fde_cnt == 0 || fde_cnt > 1_000_000 {
            return;
        }

        self.fdes.reserve(fde_cnt as usize);
        let mut cie_cache: HashMap<u64, CieMeta> = HashMap::new();
        for _ in 0..fde_cnt {
            if p >= mend {
                break;
            }
            let pva1 = self.eh_hdr_va + ((p - hdr_off) as u64);
            let Some(init_loc) = read_eh_ptr(tbl_enc, data, &mut p, mend, pva1, self.eh_hdr_va, ptr_sz) else {
                break;
            };
            let pva2 = self.eh_hdr_va + ((p - hdr_off) as u64);
            let Some(fde_va) = read_eh_ptr(tbl_enc, data, &mut p, mend, pva2, self.eh_hdr_va, ptr_sz) else {
                break;
            };

            let Some(fde_off_u64) = self.va_to_off(fde_va) else {
                continue;
            };
            let fde_off = fde_off_u64 as usize;
            if fde_off + 16 > mend {
                continue;
            }
            let flen = read_u32_le(data, fde_off);
            if flen < 8 || flen == 0xffff_ffff {
                continue;
            }
            let cie_back = read_u32_le(data, fde_off + 4) as u64;
            if cie_back == 0 || cie_back > fde_va + 4 {
                continue;
            }
            let cie_va = (fde_va + 4) - cie_back;
            let cie = self.parse_cie(cie_va, &mut cie_cache);

            let mut fcur = fde_off + 8;
            let fend = mend.min(fde_off + 4 + flen as usize);
            let r_enc = if cie.has_r {
                cie.r_enc
            } else {
                EH_PE_PCREL | EH_PE_SDATA4
            };
            let pc_begin = if self.machine == 40 { init_loc & !1u64 } else { init_loc };
            if read_eh_ptr(r_enc, data, &mut fcur, fend, fde_va + 8, self.eh_hdr_va, ptr_sz).is_none() {
                continue;
            }
            let range_enc = r_enc & 0x0f;
            let Some(pc_range) = read_eh_ptr(range_enc, data, &mut fcur, fend, fde_va, self.eh_hdr_va, ptr_sz) else {
                continue;
            };

            if cie.has_z && fcur < fend {
                let aug_len = read_uleb128(data, &mut fcur, fend) as usize;
                fcur = fend.min(fcur.saturating_add(aug_len));
            }
            let mut cfi_len = fend.saturating_sub(fcur);
            while cfi_len > 0 && data[fcur + cfi_len - 1] == 0x00 {
                cfi_len -= 1;
            }

            let mut prefix_buf = [0u8; 8];
            let copy_len = cfi_len.min(8);
            if copy_len > 0 {
                prefix_buf[..copy_len].copy_from_slice(&data[fcur..fcur + copy_len]);
            }
            let sig = FdeSig {
                pc_range: pc_range.min(u32::MAX as u64) as u32,
                cfi_len: cfi_len as u32,
                cfi_hash: if cfi_len > 0 {
                    fnv1a_64(&data[fcur..fcur + cfi_len])
                } else {
                    0
                },
                cfi_prefix: u64::from_le_bytes(prefix_buf),
            };
            self.fdes.push(FdeEntry { func_va: pc_begin, sig });
        }
        self.fdes.sort_by_key(|e| e.func_va);
        self.fdes.dedup_by_key(|e| e.func_va);
        self.fde_idx_by_va.reserve(self.fdes.len());
        for (i, f) in self.fdes.iter().enumerate() {
            self.fde_idx_by_va.insert(f.func_va, i);
        }
    }

    fn parse_init_array(&mut self) {
        if self.init_array_va == 0 || self.init_array_sz == 0 {
            return;
        }
        let psz = self.ptr_size();
        let n = (self.init_array_sz / psz) as usize;
        self.init_array_fns.reserve(n);
        for i in 0..n {
            let (v, _) = self.read_ptr_at(self.init_array_va + (i as u64) * psz);
            self.init_array_fns.push(v.unwrap_or(0));
        }
    }

    fn parse_symtab(&mut self) {
        let (Some(sym_sec), Some(str_sec)) = (self.find_section(".symtab").cloned(), self.find_section(".strtab").cloned()) else {
            return;
        };
        let sym_sz = if self.is64 { Elf64Sym::SIZE } else { ELF32_SYM_SIZE };
        let data = self.mf.as_slice();
        if sym_sec.offset + sym_sec.size > data.len() as u64 || str_sec.offset + str_sec.size > data.len() as u64 {
            return;
        }
        let str_end = (str_sec.offset + str_sec.size) as usize;
        let n = (sym_sec.size as usize) / sym_sz;
        self.sym_funcs_by_name.reserve(n / 2);
        for i in 0..n {
            let off = (sym_sec.offset as usize) + i * sym_sz;
            let s = parse_elf_sym(&data[off..off + sym_sz], self.is64);
            if s.st_shndx == SHN_UNDEF || s.st_value == 0 || s.st_name == 0 || (s.st_name as u64) >= str_sec.size {
                continue;
            }
            let nm = cstr_str_at(data, (str_sec.offset as usize) + (s.st_name as usize), str_end);
            if nm.is_empty() {
                continue;
            }
            let stt = s.st_info & 0xf;
            if stt == STT_FUNC {
                let va = if self.machine == 40 { s.st_value & !1u64 } else { s.st_value };
                let entry = SymTabEntry {
                    va,
                    size: s.st_size,
                    ty: stt,
                    name: nm.clone(),
                };
                self.sym_funcs_by_name.entry(nm).or_insert(entry);
            } else if stt == STT_OBJECT {
                let entry = SymTabEntry {
                    va: s.st_value,
                    size: s.st_size,
                    ty: stt,
                    name: nm.clone(),
                };
                if nm.starts_with("_ZTV") {
                    self.sym_ztvs.push(entry);
                } else if nm.starts_with("_ZTI") {
                    self.sym_ztis.push(entry);
                } else {
                    self.sym_objects.push(entry);
                }
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Cross-Matcher: Maps Reference ELF VAs -> Target Stripped ELF VAs
// -----------------------------------------------------------------------------
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VTableSig {
    sigs: Vec<FdeSig>,
}

struct RefVt<'a> {
    va: u64,
    name: &'a str,
    funcs: Vec<u64>,
}

struct TargetVt {
    va: u64,
    funcs: Vec<u64>,
}

#[derive(Clone, Copy, Default)]
pub struct VTableInfo {
    pub tgt_va: u64,
    pub ref_slots: usize,
    pub tgt_slots: usize,
    pub slot_delta: i32,
}

pub struct TargetOnlyVt {
    pub vt_va: u64,
    pub zts: String,
    pub base_zts: String,
    pub slots: Vec<u64>,
}

#[derive(Default)]
pub struct ElfCrossMatcher {
    pub fn_map: HashMap<u64, u64>,
    pub ztv_map: HashMap<u64, u64>,
    pub ztv_info_map: HashMap<u64, VTableInfo>,
    pub ztv_by_sym: HashMap<String, u64>,
    pub obj_map: HashMap<u64, u64>,
    pub vt_recovered_fns: HashSet<u64>,
    pub drift_bracket_fns: HashSet<u64>,
    pub string_anchored_fns: HashSet<u64>,
    pub rtti_matched_ztvs: HashSet<u64>,
    pub tgt_sig_freq: HashMap<FdeSig, u32>,

    pub tgt_slot_map: HashMap<(u64, i32), i32>,
    pub tgt_vt_slots_by_va: HashMap<u64, Vec<u64>>,
    pub target_only_vts: Vec<TargetOnlyVt>,

    pub anchor_count: usize,
    pub vtable_matched_count: usize,
    pub rtti_vt_matched_count: usize,
    pub string_anchor_count: usize,
    pub vt_slot_recovered_count: usize,
    pub drift_bracket_count: usize,
    pub fde_matched_count: usize,
    pub target_vtable_block_count: usize,
    pub target_plaintext: bool,
}

#[derive(Clone, Copy)]
struct Anchor {
    ri: usize,
    si: usize,
    weight: i32,
}

fn compute_lis(pts: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if pts.is_empty() {
        return Vec::new();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut tail_idx: Vec<usize> = Vec::new();
    let mut prev = vec![-1isize; pts.len()];
    for (k, &(_, si)) in pts.iter().enumerate() {
        let p = tails.partition_point(|&v| v < si);
        if p == tails.len() {
            tails.push(si);
            tail_idx.push(k);
        } else {
            tails[p] = si;
            tail_idx[p] = k;
        }
        if p > 0 {
            prev[k] = tail_idx[p - 1] as isize;
        }
    }
    let mut lis = Vec::new();
    let mut cur = *tail_idx.last().unwrap() as isize;
    while cur >= 0 {
        lis.push(pts[cur as usize]);
        cur = prev[cur as usize];
    }
    lis.reverse();
    lis
}

impl ElfCrossMatcher {
    #[inline]
    pub fn lookup_fn(&self, ref_va: u64) -> u64 {
        self.fn_map.get(&ref_va).copied().unwrap_or(0)
    }

    pub fn resolve_target_slot(&self, ref_ztv_va: u64, ref_slot: i32, tgt_fn_va: u64) -> i32 {
        if ref_slot < 0 {
            return -1;
        }
        if ref_ztv_va != 0 {
            if let Some(&s) = self.tgt_slot_map.get(&(ref_ztv_va, ref_slot)) {
                return s;
            }
            if tgt_fn_va != 0 {
                if let Some(&ztv_va) = self.ztv_map.get(&ref_ztv_va) {
                    if let Some(slots) = self.tgt_vt_slots_by_va.get(&ztv_va) {
                        let mut best_slot = -1i32;
                        let mut best_dist = i32::MAX;
                        for (k, &fn_va) in slots.iter().enumerate() {
                            if fn_va == tgt_fn_va {
                                let dist = ((k as i32) - ref_slot).abs();
                                if dist < best_dist {
                                    best_dist = dist;
                                    best_slot = k as i32;
                                }
                            }
                        }
                        if best_slot >= 0 {
                            return best_slot;
                        }
                    }
                }
            }
            if let Some(info) = self.ztv_info_map.get(&ref_ztv_va) {
                if info.slot_delta == 0 {
                    return ref_slot;
                }
            }
        }
        -1
    }

    pub fn match_binaries(&mut self, ref_elf: &mut ElfImage, tgt_elf: &mut ElfImage) {
        self.target_plaintext = tgt_elf.target_text_looks_plaintext();
        self.tgt_sig_freq.reserve(tgt_elf.fdes.len());
        for f in &tgt_elf.fdes {
            *self.tgt_sig_freq.entry(f.sig).or_insert(0) += 1;
        }

        let mut raw_anchors: Vec<Anchor> = Vec::new();

        // 1a. Exported .dynsym functions with matching names & sizes
        for (name, st_sym) in &tgt_elf.dyn_funcs {
            let Some(rf_sym) = ref_elf.dyn_funcs.get(name) else {
                continue;
            };
            self.fn_map.insert(rf_sym.va, st_sym.va);
            if let (Some(&rf_idx), Some(&st_idx)) = (
                ref_elf.fde_idx_by_va.get(&rf_sym.va),
                tgt_elf.fde_idx_by_va.get(&st_sym.va),
            ) {
                if rf_sym.size == st_sym.size
                    || ref_elf.fdes[rf_idx].sig.pc_range == tgt_elf.fdes[st_idx].sig.pc_range
                {
                    raw_anchors.push(Anchor {
                        ri: rf_idx,
                        si: st_idx,
                        weight: 5,
                    });
                }
            }
        }
        for (name, st_obj) in &tgt_elf.dyn_objects {
            if let Some(rf_obj) = ref_elf.dyn_objects.get(name) {
                self.obj_map.insert(rf_obj.va, st_obj.va);
                if name.starts_with("_ZTV") {
                    self.ztv_map.insert(rf_obj.va, st_obj.va);
                }
            }
        }

        // 1b. Direct plaintext _ZTS RTTI primary vtable matching
        if !tgt_elf.mem_rtti_by_zts.is_empty() && !ref_elf.sym_ztvs.is_empty() {
            for ztv in &ref_elf.sym_ztvs {
                if ztv.name.len() <= 4 || !ztv.name.starts_with("_ZTV") {
                    continue;
                }
                let key = &ztv.name[4..];
                let Some(&mit) = tgt_elf.mem_rtti_by_zts.get(key) else {
                    continue;
                };
                let mv = &tgt_elf.mem_rtti_vts[mit];
                if !self.ztv_map.contains_key(&ztv.va) {
                    self.ztv_map.insert(ztv.va, mv.vt_va);
                    self.vtable_matched_count += 1;
                }
                self.ztv_by_sym.insert(ztv.name.clone(), mv.vt_va);
                self.rtti_matched_ztvs.insert(ztv.va);
                self.rtti_vt_matched_count += 1;

                let mut r_slots = Vec::new();
                let mut cur = ztv.va + 16;
                let end = ztv.va + ztv.size;
                while cur < end {
                    let (v_opt, _) = ref_elf.read_ptr_at(cur);
                    if let Some(v) = v_opt {
                        if ref_elf.fde_idx_by_va.contains_key(&v) {
                            r_slots.push(v);
                            cur += 8;
                            continue;
                        }
                    }
                    if ref_elf.rel_ext_slots.contains(&cur) {
                        r_slots.push(0);
                        cur += 8;
                    } else {
                        break;
                    }
                }
                if r_slots.len() == mv.slots.len() {
                    for s in 0..r_slots.len() {
                        if r_slots[s] == 0 || mv.slots[s] == 0 {
                            continue;
                        }
                        if let (Some(&ri), Some(&si)) = (
                            ref_elf.fde_idx_by_va.get(&r_slots[s]),
                            tgt_elf.fde_idx_by_va.get(&mv.slots[s]),
                        ) {
                            let rs = &ref_elf.fdes[ri].sig;
                            let ts = &tgt_elf.fdes[si].sig;
                            if rs.pc_range >= 20 && rs == ts {
                                raw_anchors.push(Anchor { ri, si, weight: 4 });
                            }
                        }
                    }
                }
            }
        }

        // 1c. Plaintext .text ADRP+ADD .rodata String-Xref unique anchors
        if self.target_plaintext && ref_elf.has_plaintext_rodata() && tgt_elf.has_plaintext_rodata() {
            ref_elf.extract_fde_string_refs();
            tgt_elf.extract_fde_string_refs();
            let mut rf_str: HashMap<u64, (u32, usize)> = HashMap::new();
            let mut st_str: HashMap<u64, (u32, usize)> = HashMap::new();
            for (ri, vec) in ref_elf.fde_str_hashes.iter().enumerate() {
                for &h in vec {
                    let e = rf_str.entry(h).or_insert((0, 0));
                    e.0 += 1;
                    e.1 = ri;
                }
            }
            for (si, vec) in tgt_elf.fde_str_hashes.iter().enumerate() {
                for &h in vec {
                    let e = st_str.entry(h).or_insert((0, 0));
                    e.0 += 1;
                    e.1 = si;
                }
            }
            let mut pair_votes: HashMap<u64, u32> = HashMap::new();
            for (h, &(rcnt, ri)) in &rf_str {
                if rcnt != 1 {
                    continue;
                }
                if let Some(&(scnt, si)) = st_str.get(h) {
                    if scnt == 1 {
                        let key = ((ri as u64) << 32) | (si as u32 as u64);
                        *pair_votes.entry(key).or_insert(0) += 1;
                    }
                }
            }
            for (pk, vc) in pair_votes {
                let ri = (pk >> 32) as usize;
                let si = (pk & 0xffff_ffff) as usize;
                let rs = &ref_elf.fdes[ri].sig;
                let ts = &tgt_elf.fdes[si].sig;
                let mn = rs.pc_range.min(ts.pc_range);
                let mx = rs.pc_range.max(ts.pc_range);
                if vc >= 2 || (mn > 0 && mx <= mn.saturating_mul(3)) {
                    raw_anchors.push(Anchor { ri, si, weight: 4 });
                    self.string_anchored_fns.insert(ref_elf.fdes[ri].func_va);
                    self.string_anchor_count += 1;
                }
            }
        }

        // 1d. Globally unique 1-to-1 non-trivial FDE signatures across whole binaries
        {
            let mut rf_cnt: HashMap<FdeSig, (u32, usize)> = HashMap::with_capacity(ref_elf.fdes.len());
            let mut st_cnt: HashMap<FdeSig, (u32, usize)> = HashMap::with_capacity(tgt_elf.fdes.len());
            for (i, f) in ref_elf.fdes.iter().enumerate() {
                let e = rf_cnt.entry(f.sig).or_insert((0, 0));
                e.0 += 1;
                e.1 = i;
            }
            for (j, f) in tgt_elf.fdes.iter().enumerate() {
                let e = st_cnt.entry(f.sig).or_insert((0, 0));
                e.0 += 1;
                e.1 = j;
            }
            for (sig, &(rc, ri)) in &rf_cnt {
                if rc != 1 || sig.pc_range < 24 || sig.cfi_len < 4 {
                    continue;
                }
                if let Some(&(sc, si)) = st_cnt.get(sig) {
                    if sc == 1 {
                        raw_anchors.push(Anchor { ri, si, weight: 3 });
                    }
                }
            }
        }

        self.align_init_array(ref_elf, tgt_elf, &mut raw_anchors);
        self.match_vtables(ref_elf, tgt_elf, &mut raw_anchors);

        // 2. Strict monotonic filtering (O(N log N) LIS)
        raw_anchors.sort_by(|a, b| a.ri.cmp(&b.ri).then_with(|| b.weight.cmp(&a.weight)).then_with(|| a.si.cmp(&b.si)));
        let mut pts: Vec<(usize, usize)> = Vec::with_capacity(raw_anchors.len());
        for a in raw_anchors {
            if let Some(&(last_ri, _)) = pts.last() {
                if last_ri == a.ri {
                    continue;
                }
            }
            pts.push((a.ri, a.si));
        }

        let lis = compute_lis(&pts);
        self.anchor_count = lis.len();

        self.fn_map.reserve(ref_elf.fdes.len());
        for &(ri, si) in &lis {
            self.fn_map.insert(ref_elf.fdes[ri].func_va, tgt_elf.fdes[si].func_va);
        }

        // 3. Inter-anchor FDE gap alignment
        if !ref_elf.fdes.is_empty() && !tgt_elf.fdes.is_empty() {
            if lis.is_empty() {
                self.align_gap(ref_elf, tgt_elf, 0, ref_elf.fdes.len(), 0, tgt_elf.fdes.len());
            } else {
                if lis[0].0 > 0 && lis[0].1 > 0 {
                    self.align_gap(ref_elf, tgt_elf, 0, lis[0].0, 0, lis[0].1);
                }
                for k in 0..lis.len() - 1 {
                    let r1 = lis[k].0 + 1;
                    let r2 = lis[k + 1].0;
                    let s1 = lis[k].1 + 1;
                    let s2 = lis[k + 1].1;
                    if r1 < r2 && s1 < s2 {
                        self.align_gap(ref_elf, tgt_elf, r1, r2, s1, s2);
                    }
                }
                let rl = lis.last().unwrap().0 + 1;
                let sl = lis.last().unwrap().1 + 1;
                if rl < ref_elf.fdes.len() && sl < tgt_elf.fdes.len() {
                    self.align_gap(ref_elf, tgt_elf, rl, ref_elf.fdes.len(), sl, tgt_elf.fdes.len());
                }
            }
        }

        self.propagate_vtables(ref_elf, tgt_elf);
        self.refine_drifted_gaps(ref_elf, tgt_elf);
        self.fde_matched_count = ref_elf
            .fdes
            .iter()
            .filter(|f| self.fn_map.contains_key(&f.func_va))
            .count();
        self.vtable_matched_count = self.ztv_map.len();
    }

    fn align_init_array(&self, ref_elf: &ElfImage, tgt_elf: &ElfImage, out: &mut Vec<Anchor>) {
        let n = ref_elf.init_array_fns.len();
        let m = tgt_elf.init_array_fns.len();
        if n == 0 || m == 0 || n * m > 2_000_000 {
            return;
        }
        let stride = m + 1;
        let mut dp = vec![0i32; (n + 1) * stride];
        let sig_of = |elf: &ElfImage, va: u64| -> Option<FdeSig> {
            if va == 0 {
                return None;
            }
            elf.fde_idx_by_va.get(&va).map(|&idx| elf.fdes[idx].sig)
        };
        for i in (0..n).rev() {
            let rs = sig_of(ref_elf, ref_elf.init_array_fns[i]);
            for j in (0..m).rev() {
                let ss = sig_of(tgt_elf, tgt_elf.init_array_fns[j]);
                dp[i * stride + j] = if let (Some(r), Some(s)) = (rs, ss) {
                    if r == s {
                        1 + dp[(i + 1) * stride + (j + 1)]
                    } else {
                        dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
                    }
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < n && j < m {
            if let (Some(r), Some(s)) = (
                sig_of(ref_elf, ref_elf.init_array_fns[i]),
                sig_of(tgt_elf, tgt_elf.init_array_fns[j]),
            ) {
                if r == s {
                    let ri = ref_elf.fde_idx_by_va[&ref_elf.init_array_fns[i]];
                    let si = tgt_elf.fde_idx_by_va[&tgt_elf.init_array_fns[j]];
                    out.push(Anchor { ri, si, weight: 2 });
                    i += 1;
                    j += 1;
                    continue;
                }
            }
            if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                i += 1;
            } else {
                j += 1;
            }
        }
    }

    fn match_vtables(&mut self, ref_elf: &ElfImage, tgt_elf: &ElfImage, out: &mut Vec<Anchor>) {
        if ref_elf.sym_ztvs.is_empty() || tgt_elf.rel_relative.is_empty() {
            return;
        }
        let mut rf_groups: HashMap<VTableSig, Vec<RefVt>> = HashMap::new();
        for ztv in &ref_elf.sym_ztvs {
            let mut sigs = Vec::new();
            let mut funcs = Vec::new();
            let end_va = ztv.va + ztv.size;
            let mut slot = ztv.va;
            while slot < end_va {
                if let (Some(fva), _) = ref_elf.read_ptr_at(slot) {
                    if let Some(&idx) = ref_elf.fde_idx_by_va.get(&fva) {
                        funcs.push(fva);
                        sigs.push(ref_elf.fdes[idx].sig);
                    }
                }
                slot += 8;
            }
            if sigs.len() >= 2 {
                rf_groups
                    .entry(VTableSig { sigs })
                    .or_default()
                    .push(RefVt {
                        va: ztv.va,
                        name: &ztv.name,
                        funcs,
                    });
            }
        }

        let rels = &tgt_elf.rel_relative;
        let mut st_groups: HashMap<VTableSig, Vec<TargetVt>> = HashMap::new();
        let rw_lo = tgt_elf.rw_lo;
        let rw_hi = if tgt_elf.init_array_va > rw_lo && tgt_elf.init_array_va <= tgt_elf.rw_hi {
            tgt_elf.init_array_va
        } else {
            tgt_elf.rw_hi
        };

        for (idx, &(off, rtti_cand)) in rels.iter().enumerate() {
            if rw_lo != 0 && (off < rw_lo || off >= rw_hi) {
                continue;
            }
            if rw_lo != 0 && (rtti_cand < rw_lo || rtti_cand >= tgt_elf.rw_hi) {
                continue;
            }
            let mut sigs = Vec::new();
            let mut funcs = Vec::new();
            let mut cur = off + 8;
            let mut j = idx + 1;
            while j < rels.len() && rels[j].0 == cur {
                let Some(&fidx) = tgt_elf.fde_idx_by_va.get(&rels[j].1) else {
                    break;
                };
                funcs.push(rels[j].1);
                sigs.push(tgt_elf.fdes[fidx].sig);
                cur += 8;
                j += 1;
            }
            if sigs.len() >= 2 {
                st_groups
                    .entry(VTableSig { sigs })
                    .or_default()
                    .push(TargetVt { va: off - 8, funcs });
            }
        }

        for (vs, mut rlist) in rf_groups {
            let Some(slist) = st_groups.get_mut(&vs) else {
                continue;
            };
            if rlist.len() == slist.len() && (rlist.len() == 1 || rlist.len() <= 8) {
                rlist.sort_by_key(|a| a.va);
                slist.sort_by_key(|a| a.va);
                for i in 0..rlist.len() {
                    self.ztv_map.insert(rlist[i].va, slist[i].va);
                    if !rlist[i].name.is_empty() {
                        self.ztv_by_sym.insert(rlist[i].name.to_string(), slist[i].va);
                    }
                    self.vtable_matched_count += 1;
                    for f in 0..rlist[i].funcs.len() {
                        let rfn = rlist[i].funcs[f];
                        let sfn = slist[i].funcs[f];
                        if let (Some(&ri), Some(&si)) = (
                            ref_elf.fde_idx_by_va.get(&rfn),
                            tgt_elf.fde_idx_by_va.get(&sfn),
                        ) {
                            if ref_elf.fdes[ri].sig.pc_range >= 16 {
                                out.push(Anchor { ri, si, weight: 1 });
                            }
                        }
                    }
                }
            }
        }
    }

    #[inline]
    fn sig_weight(&self, s: &FdeSig) -> u32 {
        let f = self.tgt_sig_freq.get(s).copied().unwrap_or(1000);
        if f <= 2 {
            1000
        } else if f <= 10 {
            300
        } else if f <= 50 {
            80
        } else if f <= 300 {
            20
        } else {
            4
        }
    }

    #[inline]
    fn is_boilerplate_stub(&self, s: &FdeSig) -> bool {
        if s.pc_range > 24 {
            return false;
        }
        self.tgt_sig_freq.get(s).copied().unwrap_or(0) > 200
    }

    fn align_gap(
        &mut self,
        ref_elf: &ElfImage,
        tgt_elf: &ElfImage,
        r1: usize,
        r2: usize,
        s1: usize,
        s2: usize,
    ) {
        let dr = r2 - r1;
        let ds = s2 - s1;
        if dr == 0 || ds == 0 {
            return;
        }
        if dr == ds {
            let mut all_eq = true;
            for d in 0..dr {
                if ref_elf.fdes[r1 + d].sig != tgt_elf.fdes[s1 + d].sig {
                    all_eq = false;
                    break;
                }
            }
            if all_eq {
                for d in 0..dr {
                    self.fn_map
                        .insert(ref_elf.fdes[r1 + d].func_va, tgt_elf.fdes[s1 + d].func_va);
                }
                return;
            }
        }

        if (dr as u64) * (ds as u64) <= 2_000_000 {
            let stride = ds + 1;
            let mut dp = vec![0u32; (dr + 1) * stride];
            for i in (0..dr).rev() {
                let rsig = &ref_elf.fdes[r1 + i].sig;
                let w = self.sig_weight(rsig);
                for j in (0..ds).rev() {
                    if rsig == &tgt_elf.fdes[s1 + j].sig {
                        dp[i * stride + j] = w + dp[(i + 1) * stride + (j + 1)];
                    } else {
                        let a = dp[(i + 1) * stride + j];
                        let b = dp[i * stride + (j + 1)];
                        dp[i * stride + j] = a.max(b);
                    }
                }
            }
            let high_drift = (dr != ds)
                && ((ds > dr + 4 && ds * 10 > dr * 11) || (dr > ds + 4 && dr * 10 > ds * 11));
            let mut matched_pairs: Vec<(usize, usize)> = Vec::new();
            let mut i = 0;
            let mut j = 0;
            while i < dr && j < ds {
                if ref_elf.fdes[r1 + i].sig == tgt_elf.fdes[s1 + j].sig {
                    matched_pairs.push((i, j));
                    i += 1;
                    j += 1;
                } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                    i += 1;
                } else {
                    j += 1;
                }
            }
            for k in 0..matched_pairs.len() {
                let (mi, mj) = matched_pairs[k];
                if high_drift && self.is_boilerplate_stub(&ref_elf.fdes[r1 + mi].sig) {
                    let contiguous_left = k > 0
                        && matched_pairs[k - 1].0 + 1 == mi
                        && matched_pairs[k - 1].1 + 1 == mj;
                    let contiguous_right = k + 1 < matched_pairs.len()
                        && matched_pairs[k + 1].0 == mi + 1
                        && matched_pairs[k + 1].1 == mj + 1;
                    if !contiguous_left && !contiguous_right {
                        continue;
                    }
                }
                self.fn_map
                    .insert(ref_elf.fdes[r1 + mi].func_va, tgt_elf.fdes[s1 + mj].func_va);
            }
            return;
        }

        let mut rf_cnt: HashMap<FdeSig, (u32, usize)> = HashMap::with_capacity(dr);
        let mut st_cnt: HashMap<FdeSig, (u32, usize)> = HashMap::with_capacity(ds);
        for i in r1..r2 {
            let e = rf_cnt.entry(ref_elf.fdes[i].sig).or_insert((0, 0));
            e.0 += 1;
            e.1 = i;
        }
        for j in s1..s2 {
            let e = st_cnt.entry(tgt_elf.fdes[j].sig).or_insert((0, 0));
            e.0 += 1;
            e.1 = j;
        }
        let mut pivots: Vec<(usize, usize)> = Vec::new();
        for (sig, &(rc, ri)) in &rf_cnt {
            if rc != 1 {
                continue;
            }
            if let Some(&(sc, si)) = st_cnt.get(sig) {
                if sc == 1 {
                    pivots.push((ri, si));
                }
            }
        }
        pivots.sort_unstable();
        let lis = compute_lis(&pivots);
        if lis.is_empty() {
            return;
        }
        let mut pr = r1;
        let mut ps = s1;
        for (ri, si) in lis {
            self.fn_map.insert(ref_elf.fdes[ri].func_va, tgt_elf.fdes[si].func_va);
            if ri > pr && si > ps {
                self.align_gap(ref_elf, tgt_elf, pr, ri, ps, si);
            }
            pr = ri + 1;
            ps = si + 1;
        }
        if r2 > pr && s2 > ps {
            self.align_gap(ref_elf, tgt_elf, pr, r2, ps, s2);
        }
    }

    fn propagate_vtables(&mut self, ref_elf: &ElfImage, tgt_elf: &ElfImage) {
        if ref_elf.sym_ztvs.is_empty() || tgt_elf.rel_relative.is_empty() {
            return;
        }
        let rw_lo = tgt_elf.rw_lo;
        let rw_hi = if tgt_elf.init_array_va > rw_lo && tgt_elf.init_array_va <= tgt_elf.rw_hi {
            tgt_elf.init_array_va
        } else {
            tgt_elf.rw_hi
        };

        struct FullVt {
            va: u64,
            slots: Vec<u64>,
        }
        let mut tgt_vts: Vec<FullVt> = Vec::new();
        if !tgt_elf.mem_rtti_vts.is_empty() {
            tgt_vts.reserve(tgt_elf.mem_rtti_vts.len());
            for mv in &tgt_elf.mem_rtti_vts {
                tgt_vts.push(FullVt {
                    va: mv.vt_va,
                    slots: mv.slots.clone(),
                });
            }
        } else {
            let mut all_keys: Vec<u64> =
                Vec::with_capacity(tgt_elf.rel_relative.len() + tgt_elf.rel_ext_slots.len());
            for &(off, _) in &tgt_elf.rel_relative {
                if rw_lo == 0 || (off >= rw_lo && off < rw_hi) {
                    all_keys.push(off);
                }
            }
            for &off in &tgt_elf.rel_ext_slots {
                if rw_lo == 0 || (off >= rw_lo && off < rw_hi) {
                    all_keys.push(off);
                }
            }
            all_keys.sort_unstable();
            all_keys.dedup();

            let mut used_until = 0u64;
            for k in all_keys {
                if k < used_until {
                    continue;
                }
                let Some(&rtti) = tgt_elf.rel_map.get(&k) else {
                    continue;
                };
                if rw_lo != 0 && (rtti < rw_lo || rtti >= tgt_elf.rw_hi) {
                    continue;
                }
                let first_fn_ok = tgt_elf
                    .rel_map
                    .get(&(k + 8))
                    .map_or(false, |fn_va| tgt_elf.fde_idx_by_va.contains_key(fn_va))
                    || tgt_elf.rel_ext_slots.contains(&(k + 8));
                if !first_fn_ok {
                    continue;
                }

                let mut slots = Vec::new();
                let mut cur = k + 8;
                loop {
                    if let Some(&fn_va) = tgt_elf.rel_map.get(&cur) {
                        if tgt_elf.fde_idx_by_va.contains_key(&fn_va) {
                            slots.push(fn_va);
                            cur += 8;
                            continue;
                        }
                    }
                    if tgt_elf.rel_ext_slots.contains(&cur) {
                        slots.push(0);
                        cur += 8;
                    } else {
                        break;
                    }
                }
                if !slots.is_empty() {
                    tgt_vts.push(FullVt { va: k - 8, slots });
                    used_until = cur;
                }
            }
        }
        self.target_vtable_block_count = tgt_vts.len();

        let mut vt_indices_by_tgt_fn: HashMap<u64, Vec<usize>> = HashMap::new();
        for (vi, vt) in tgt_vts.iter().enumerate() {
            for &f in &vt.slots {
                if f != 0 {
                    vt_indices_by_tgt_fn.entry(f).or_default().push(vi);
                }
            }
        }
        for vec in vt_indices_by_tgt_fn.values_mut() {
            vec.sort_unstable();
            vec.dedup();
        }

        let mut tgt_vt_by_va: HashMap<u64, usize> = HashMap::with_capacity(tgt_vts.len());
        for (vi, vt) in tgt_vts.iter().enumerate() {
            tgt_vt_by_va.insert(vt.va, vi);
        }

        for ztv in &ref_elf.sym_ztvs {
            let mut r_slots = Vec::new();
            let mut cur = ztv.va + 16;
            let end = ztv.va + ztv.size;
            while cur < end {
                let (v_opt, _) = ref_elf.read_ptr_at(cur);
                if let Some(v) = v_opt {
                    if ref_elf.fde_idx_by_va.contains_key(&v) {
                        r_slots.push(v);
                        cur += 8;
                        continue;
                    }
                }
                if ref_elf.rel_ext_slots.contains(&cur) {
                    r_slots.push(0);
                    cur += 8;
                } else {
                    break;
                }
            }
            if r_slots.is_empty() {
                continue;
            }

            let mut best_vi = usize::MAX;
            if let Some(&known_va) = self.ztv_map.get(&ztv.va) {
                if let Some(&vi) = tgt_vt_by_va.get(&known_va) {
                    best_vi = vi;
                }
            }

            if best_vi == usize::MAX {
                let mut scores: HashMap<usize, i64> = HashMap::new();
                let mut hits: HashMap<usize, u32> = HashMap::new();
                let mut mapped_cnt = 0u32;
                for (i, &rs) in r_slots.iter().enumerate() {
                    if rs == 0 {
                        continue;
                    }
                    let tfn = self.lookup_fn(rs);
                    if tfn == 0 {
                        continue;
                    }
                    mapped_cnt += 1;
                    let Some(vlist) = vt_indices_by_tgt_fn.get(&tfn) else {
                        continue;
                    };
                    let freq = vlist.len();
                    let mut w: i64 = if freq == 1 {
                        2000
                    } else if freq <= 3 {
                        400
                    } else if freq <= 10 {
                        100
                    } else if freq <= 30 {
                        25
                    } else {
                        4
                    };
                    if i == 0 || i == 1 {
                        w += 150;
                    }
                    for &vi in vlist {
                        *scores.entry(vi).or_insert(0) += w;
                        *hits.entry(vi).or_insert(0) += 1;
                    }
                }
                if mapped_cnt >= 2 && !scores.is_empty() {
                    let mut top_score = -1i64;
                    let mut second_score = -1i64;
                    let mut cand = usize::MAX;
                    let mut score_vec: Vec<(usize, i64)> = scores.into_iter().collect();
                    score_vec.sort_unstable_by_key(|&(vi, _)| vi);
                    for (vi, sc) in score_vec {
                        let h = hits[&vi];
                        if h < 2 || h * 3 < mapped_cnt {
                            continue;
                        }
                        let diff = (tgt_vts[vi].slots.len() as i32 - r_slots.len() as i32).abs();
                        let adj = sc - (diff as i64) * 15;
                        if adj > top_score {
                            second_score = top_score;
                            top_score = adj;
                            cand = vi;
                        } else if adj > second_score {
                            second_score = adj;
                        }
                    }
                    if cand != usize::MAX
                        && (top_score >= 400 || (top_score >= 50 && top_score > second_score + 30))
                    {
                        best_vi = cand;
                    }
                }
            }

            if best_vi != usize::MAX {
                let tv = &tgt_vts[best_vi];
                if !self.ztv_map.contains_key(&ztv.va) {
                    self.ztv_map.insert(ztv.va, tv.va);
                    self.vtable_matched_count += 1;
                }
                if !ztv.name.is_empty() {
                    self.ztv_by_sym.insert(ztv.name.clone(), tv.va);
                }
                self.tgt_vt_slots_by_va.entry(tv.va).or_insert_with(|| tv.slots.clone());
                self.ztv_info_map.insert(
                    ztv.va,
                    VTableInfo {
                        tgt_va: tv.va,
                        ref_slots: r_slots.len(),
                        tgt_slots: tv.slots.len(),
                        slot_delta: (tv.slots.len() as i32) - (r_slots.len() as i32),
                    },
                );

                let nr = r_slots.len();
                let nt = tv.slots.len();
                if nr <= 512 && nt <= 512 {
                    let known_tgt: Vec<u64> = r_slots
                        .iter()
                        .map(|&r| if r != 0 { self.lookup_fn(r) } else { 0 })
                        .collect();
                    let stride = nt + 1;
                    let mut sdp = vec![0u32; (nr + 1) * stride];
                    let slot_score = |i: usize, j: usize| -> u32 {
                        let rfn = r_slots[i];
                        let tfn = tv.slots[j];
                        if rfn == 0 && tfn == 0 {
                            return 50;
                        }
                        if rfn == 0 || tfn == 0 {
                            return 0;
                        }
                        if known_tgt[i] == tfn {
                            return 500;
                        }
                        if let (Some(&ri), Some(&ti)) = (
                            ref_elf.fde_idx_by_va.get(&rfn),
                            tgt_elf.fde_idx_by_va.get(&tfn),
                        ) {
                            if ref_elf.fdes[ri].sig == tgt_elf.fdes[ti].sig
                                && ref_elf.fdes[ri].sig.pc_range >= 16
                            {
                                return 200;
                            }
                        }
                        0
                    };
                    for i in (0..nr).rev() {
                        for j in (0..nt).rev() {
                            let sc = slot_score(i, j);
                            let mut best = sdp[(i + 1) * stride + j].max(sdp[i * stride + (j + 1)]);
                            if sc > 0 {
                                best = best.max(sc + sdp[(i + 1) * stride + (j + 1)]);
                            }
                            sdp[i * stride + j] = best;
                        }
                    }
                    let mut slot_anchors: Vec<(usize, usize)> = Vec::new();
                    let mut i = 0;
                    let mut j = 0;
                    while i < nr && j < nt {
                        let sc = slot_score(i, j);
                        if sc > 0 && sdp[i * stride + j] == sc + sdp[(i + 1) * stride + (j + 1)] {
                            slot_anchors.push((i, j));
                            self.tgt_slot_map.insert((ztv.va, i as i32), j as i32);
                            if r_slots[i] != 0
                                && tv.slots[j] != 0
                                && sc >= 200
                                && !self.fn_map.contains_key(&r_slots[i])
                            {
                                self.fn_map.insert(r_slots[i], tv.slots[j]);
                                self.vt_recovered_fns.insert(r_slots[i]);
                                self.vt_slot_recovered_count += 1;
                            }
                            i += 1;
                            j += 1;
                        } else if sdp[(i + 1) * stride + j] >= sdp[i * stride + (j + 1)] {
                            i += 1;
                        } else {
                            j += 1;
                        }
                    }
                    for k in 0..slot_anchors.len().saturating_sub(1) {
                        let (ra, sa) = slot_anchors[k];
                        let (rb, sb) = slot_anchors[k + 1];
                        if rb - ra == sb - sa && rb - ra >= 2 && rb - ra <= 16 {
                            for d in 1..(rb - ra) {
                                self.tgt_slot_map
                                    .insert((ztv.va, (ra + d) as i32), (sa + d) as i32);
                                if rb - ra <= 4 {
                                    let rf = r_slots[ra + d];
                                    let sf = tv.slots[sa + d];
                                    if rf != 0 && sf != 0 && !self.fn_map.contains_key(&rf) {
                                        self.fn_map.insert(rf, sf);
                                        self.vt_recovered_fns.insert(rf);
                                        self.vt_slot_recovered_count += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !tgt_elf.mem_rtti_vts.is_empty() {
            let matched_tgt_vts: HashSet<u64> = self.ztv_map.values().copied().collect();
            for mv in &tgt_elf.mem_rtti_vts {
                if matched_tgt_vts.contains(&mv.vt_va) {
                    continue;
                }
                if mv.zts.contains("NSt6__ndk1")
                    || mv.zts.contains("$_")
                    || mv.zts.starts_with("St")
                {
                    continue;
                }
                self.target_only_vts.push(TargetOnlyVt {
                    vt_va: mv.vt_va,
                    zts: mv.zts.clone(),
                    base_zts: mv.base_zts.clone(),
                    slots: mv.slots.clone(),
                });
            }
        }
    }

    fn refine_drifted_gaps(&mut self, ref_elf: &ElfImage, tgt_elf: &ElfImage) {
        if ref_elf.fdes.is_empty() || tgt_elf.fdes.is_empty() {
            return;
        }
        let mut pts: Vec<(usize, usize)> = Vec::with_capacity(self.fn_map.len());
        for (ri, rf) in ref_elf.fdes.iter().enumerate() {
            if let Some(&tva) = self.fn_map.get(&rf.func_va) {
                if let Some(&si) = tgt_elf.fde_idx_by_va.get(&tva) {
                    pts.push((ri, si));
                }
            }
        }
        let lis = compute_lis(&pts);
        if lis.is_empty() {
            return;
        }

        let cfi_exact = |a: &FdeSig, b: &FdeSig| -> bool {
            a.cfi_len >= 4 && b.cfi_len >= 4 && a.cfi_hash == b.cfi_hash
        };
        let cfi_prefix = |a: &FdeSig, b: &FdeSig| -> bool {
            a.cfi_len >= 4
                && b.cfi_len >= 4
                && (a.cfi_prefix & 0xffff_ffff) == (b.cfi_prefix & 0xffff_ffff)
        };

        let mut record_drift = |rva: u64, sva: u64| {
            if !self.fn_map.contains_key(&rva) {
                self.fn_map.insert(rva, sva);
                self.drift_bracket_fns.insert(rva);
                self.drift_bracket_count += 1;
            }
        };

        for k in 0..lis.len() - 1 {
            let r1 = lis[k].0;
            let r2 = lis[k + 1].0;
            let s1 = lis[k].1;
            let s2 = lis[k + 1].1;
            let dr = r2 - r1 - 1;
            let ds = s2 - s1 - 1;
            if dr == 0 || ds == 0 || dr > 24 || ds > 36 {
                continue;
            }
            if dr == 1 && ds == 1 {
                let rs = &ref_elf.fdes[r1 + 1].sig;
                let ss = &tgt_elf.fdes[s1 + 1].sig;
                let mn = rs.pc_range.min(ss.pc_range);
                let mx = rs.pc_range.max(ss.pc_range);
                if mn > 0
                    && ((cfi_prefix(rs, ss) && mx <= mn.saturating_mul(4))
                        || (mn >= 32 && mx <= mn.saturating_mul(3)))
                {
                    record_drift(ref_elf.fdes[r1 + 1].func_va, tgt_elf.fdes[s1 + 1].func_va);
                }
                continue;
            }
            if dr == ds && dr <= 16 {
                let mut ok = vec![false; dr];
                let mut ok_cnt = 0usize;
                for d in 0..dr {
                    let rs = &ref_elf.fdes[r1 + 1 + d].sig;
                    let ss = &tgt_elf.fdes[s1 + 1 + d].sig;
                    let mn = rs.pc_range.min(ss.pc_range);
                    let mx = rs.pc_range.max(ss.pc_range);
                    if mn > 0
                        && ((cfi_exact(rs, ss) && mx <= mn.saturating_mul(3))
                            || (cfi_prefix(rs, ss) && mx * 2 <= mn.saturating_mul(3))
                            || (mn >= 48 && mx * 2 <= mn.saturating_mul(3)))
                    {
                        ok[d] = true;
                        ok_cnt += 1;
                    }
                }
                if ok_cnt * 2 >= dr {
                    for d in 0..dr {
                        if ok[d] {
                            record_drift(
                                ref_elf.fdes[r1 + 1 + d].func_va,
                                tgt_elf.fdes[s1 + 1 + d].func_va,
                            );
                        }
                    }
                }
                continue;
            }

            let has_str_overlap = |ri: usize, si: usize| -> bool {
                if ri >= ref_elf.fde_str_hashes.len() || si >= tgt_elf.fde_str_hashes.len() {
                    return false;
                }
                let rv = &ref_elf.fde_str_hashes[ri];
                let sv = &tgt_elf.fde_str_hashes[si];
                if rv.is_empty() || sv.is_empty() {
                    return false;
                }
                let mut a = 0;
                let mut b = 0;
                while a < rv.len() && b < sv.len() {
                    if rv[a] == sv[b] {
                        return true;
                    }
                    if rv[a] < sv[b] {
                        a += 1;
                    } else {
                        b += 1;
                    }
                }
                false
            };

            let pair_sc = |i: usize, j: usize| -> u32 {
                let ri = r1 + 1 + i;
                let si = s1 + 1 + j;
                let rs = &ref_elf.fdes[ri].sig;
                let ss = &tgt_elf.fdes[si].sig;
                let mn = rs.pc_range.min(ss.pc_range);
                let mx = rs.pc_range.max(ss.pc_range);
                if mn == 0 {
                    return 0;
                }
                if has_str_overlap(ri, si) && mx <= mn.saturating_mul(4) + 64 {
                    return 2000;
                }
                if rs.cfi_len >= 6 && ss.cfi_len >= 6 && rs.cfi_hash == ss.cfi_hash {
                    if mx * 2 <= mn.saturating_mul(3) {
                        return 1000;
                    }
                    if mx <= mn.saturating_mul(2) + 64 {
                        return 400;
                    }
                }
                if dr == 1 && ds <= 4 && rs.pc_range >= 128 && cfi_prefix(rs, ss) && mx * 2 <= mn.saturating_mul(3) {
                    return 200;
                }
                0
            };

            let stride = ds + 1;
            let mut dp = vec![0u32; (dr + 1) * stride];
            for i in (0..dr).rev() {
                for j in (0..ds).rev() {
                    let sc = pair_sc(i, j);
                    let mut best = dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)]);
                    if sc > 0 {
                        best = best.max(sc + dp[(i + 1) * stride + (j + 1)]);
                    }
                    dp[i * stride + j] = best;
                }
            }
            let mut i = 0;
            let mut j = 0;
            while i < dr && j < ds {
                let sc = pair_sc(i, j);
                if sc > 0 && dp[i * stride + j] == sc + dp[(i + 1) * stride + (j + 1)] {
                    record_drift(
                        ref_elf.fdes[r1 + 1 + i].func_va,
                        tgt_elf.fdes[s1 + 1 + j].func_va,
                    );
                    i += 1;
                    j += 1;
                } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                    i += 1;
                } else {
                    j += 1;
                }
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Fast Streaming DWARF2/3/4/5 Database Builder
// -----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FieldOffsetStatus {
    RefOnly = 0,
    Verified = 1,
    Updated = 2,
    Inferred = 3,
}

pub struct DwarfField {
    pub name: String,
    pub type_name: String,
    pub offset: u32,
    pub target_offset: u32,
    pub type_byte_size: u32,
    pub accessibility: u8,
    pub offset_status: FieldOffsetStatus,
    pub offset_delta: i32,
    pub is_bit_field: bool,
    pub bit_offset: u32,
    pub bit_size: u32,
}

pub struct DwarfParam {
    pub type_name: String,
    pub name: String,
}

pub struct DwarfMethod {
    pub name: String,
    pub linkage_name: String,
    pub return_type: String,
    pub params: Vec<DwarfParam>,
    pub ref_va: u64,
    pub vtable_slot: i32,
    pub accessibility: u8,
    pub is_virtual: bool,
    pub is_static: bool,
}

pub struct DwarfEnumVal {
    pub name: String,
    pub value: i64,
}

pub struct DwarfClass {
    pub qname: String,
    pub ns: String,
    pub short_name: String,
    pub bases: Vec<String>,
    pub fields: Vec<DwarfField>,
    pub methods: Vec<DwarfMethod>,
    pub enum_vals: Vec<DwarfEnumVal>,
    pub ztv_name: String,
    pub ref_vtable_va: u64,
    pub byte_size: u32,
    pub target_byte_size: u32,
    pub has_shifted_fields: bool,
    pub is_enum: bool,
    pub is_struct: bool,
    pub is_union: bool,
    pub is_complete: bool,
}

pub struct DwarfGlobalVar {
    pub name: String,
    pub linkage_name: String,
    pub type_name: String,
    pub ref_va: u64,
}

#[derive(Clone, Copy, Default)]
struct StrSpan {
    off: usize,
    len: usize,
}

impl StrSpan {
    #[inline]
    fn is_empty(self) -> bool {
        self.len == 0
    }
    #[inline]
    fn as_str(self, data: &[u8]) -> &str {
        if self.len == 0 {
            ""
        } else {
            std::str::from_utf8(&data[self.off..self.off + self.len]).unwrap_or("")
        }
    }
    #[inline]
    fn to_string_lossy(self, data: &[u8]) -> String {
        if self.len == 0 {
            String::new()
        } else {
            String::from_utf8_lossy(&data[self.off..self.off + self.len]).into_owned()
        }
    }
}

#[derive(Clone, Copy)]
struct AttrSpec {
    name: u16,
    form: u16,
    implicit_const: i64,
}

struct AbbrevEntry {
    code: u32,
    tag: u16,
    has_children: bool,
    attrs: Vec<AttrSpec>,
}

struct AbbrevTable {
    sorted: Vec<AbbrevEntry>,
    fast_map: Vec<i32>,
}

impl AbbrevTable {
    fn find(&self, code: u32) -> Option<&AbbrevEntry> {
        if (code as usize) < self.fast_map.len() {
            let idx = self.fast_map[code as usize];
            return if idx >= 0 {
                Some(&self.sorted[idx as usize])
            } else {
                None
            };
        }
        let pos = self.sorted.binary_search_by_key(&code, |e| e.code).ok()?;
        Some(&self.sorted[pos])
    }
}

#[derive(Clone, Copy, Default)]
struct RawDie {
    cu_rel_off: u32,
    tag: u16,
    addr_sz: u8,
    has_children: bool,
    parent_idx: i32,
    first_child: i32,
    next_sibling: i32,

    name: StrSpan,
    linkage_name: StrSpan,
    type_ref: u64,
    type_ref_global: bool,
    spec_ref: u64,
    orig_ref: u64,
    obj_ptr_ref: u64,
    low_pc: u64,
    byte_size: i64,
    member_loc: i64,
    const_val: i64,
    bit_size: i64,
    bit_off: i64,
    vtable_slot: i32,
    count_val: i64,
    op_addr: u64,
    encoding: u8,
    accessibility: u8,
    is_decl: bool,
    is_artificial: bool,
    has_const: bool,
    has_type: bool,
    has_member_loc: bool,
    has_spec: bool,
    has_orig: bool,
    has_obj_ptr: bool,
    has_low_pc: bool,
    is_virtual: bool,
    is_external: bool,
}

impl RawDie {
    fn new(cu_rel_off: u32, tag: u16, addr_sz: u8, has_children: bool, parent_idx: i32) -> Self {
        Self {
            cu_rel_off,
            tag,
            addr_sz,
            has_children,
            parent_idx,
            first_child: -1,
            next_sibling: -1,
            byte_size: -1,
            member_loc: -1,
            vtable_slot: -1,
            count_val: -1,
            accessibility: 1,
            ..Default::default()
        }
    }
}

fn find_die(cu_dies: &[RawDie], rel_off: u64) -> i32 {
    let idx = cu_dies.partition_point(|e| (e.cu_rel_off as u64) < rel_off);
    if idx < cu_dies.len() && (cu_dies[idx].cu_rel_off as u64) == rel_off {
        idx as i32
    } else {
        -1
    }
}

fn build_qname(
    cu_dies: &[RawDie],
    data: &[u8],
    idx: i32,
) -> (String, String, String) {
    let mut parts: Vec<StrSpan> = Vec::new();
    let mut cur_idx = idx;
    while cur_idx >= 0 {
        let d = &cu_dies[cur_idx as usize];
        if matches!(d.tag, 0x11 | 0x39 | 0x02 | 0x13 | 0x17 | 0x04 | 0x16 | 0x2e)
            && !d.name.is_empty()
            && d.tag != 0x11
        {
            parts.push(d.name);
        }
        cur_idx = d.parent_idx;
    }
    if parts.is_empty() {
        return (String::new(), String::new(), String::new());
    }
    parts.reverse();
    let short_nm = parts.last().unwrap().to_string_lossy(data);
    let mut out_ns = String::new();
    let mut full = String::new();
    for i in 0..parts.len() - 1 {
        let s = parts[i].to_string_lossy(data);
        if !out_ns.is_empty() {
            out_ns.push('.');
        }
        out_ns.push_str(&s);
        if !full.is_empty() {
            full.push_str("::");
        }
        full.push_str(&s);
    }
    if !full.is_empty() {
        full.push_str("::");
    }
    full.push_str(&short_nm);
    (full, out_ns, short_nm)
}

fn fmt_type(cu_dies: &[RawDie], data: &[u8], idx: i32, dep: i32) -> String {
    if idx < 0 || dep > 10 {
        return "void".to_string();
    }
    let d = &cu_dies[idx as usize];
    let sub_idx = if d.has_type && !d.type_ref_global {
        find_die(cu_dies, d.type_ref)
    } else {
        -1
    };
    let nm = d.name.as_str(data);
    match d.tag {
        0x24 => match nm {
            "_Bool" | "bool" => "bool".to_string(),
            "float" => "float".to_string(),
            "double" => "double".to_string(),
            "char" => "char".to_string(),
            "signed char" => "int8_t".to_string(),
            "unsigned char" => "uint8_t".to_string(),
            "short" | "short int" => "int16_t".to_string(),
            "unsigned short" | "short unsigned int" => "uint16_t".to_string(),
            "int" => "int32_t".to_string(),
            "unsigned int" => "uint32_t".to_string(),
            "long" | "long int" | "long long" | "long long int" => "int64_t".to_string(),
            "unsigned long" | "long unsigned int" | "long long unsigned int" => "uint64_t".to_string(),
            "" => "void".to_string(),
            _ => d.name.to_string_lossy(data),
        },
        0x0f => {
            if d.has_type {
                format!("{}*", fmt_type(cu_dies, data, sub_idx, dep + 1))
            } else {
                "void*".to_string()
            }
        }
        0x10 | 0x42 => {
            if d.has_type {
                format!("{}&", fmt_type(cu_dies, data, sub_idx, dep + 1))
            } else {
                "void*".to_string()
            }
        }
        0x26 => {
            if d.has_type {
                fmt_type(cu_dies, data, sub_idx, dep + 1)
            } else {
                "const void".to_string()
            }
        }
        0x35 | 0x37 | 0x16 => {
            if !d.name.is_empty()
                && d.name.len < 48
                && matches!(nm, "string" | "Vec2" | "Vec3" | "Color3B" | "Color4B" | "Size" | "Rect")
            {
                return nm.to_string();
            }
            if !d.name.is_empty() && !d.has_type {
                return d.name.to_string_lossy(data);
            }
            if d.has_type {
                fmt_type(cu_dies, data, sub_idx, dep + 1)
            } else if d.name.is_empty() {
                "void".to_string()
            } else {
                d.name.to_string_lossy(data)
            }
        }
        0x02 | 0x13 | 0x17 | 0x04 => {
            if !d.name.is_empty() {
                let (q, _, _) = build_qname(cu_dies, data, idx);
                if q.contains("basic_string<char") {
                    return "std::string".to_string();
                }
                q
            } else if d.tag == 0x17 {
                "anon_union".to_string()
            } else if d.tag == 0x04 {
                "anon_enum".to_string()
            } else {
                "anon_struct".to_string()
            }
        }
        0x01 => {
            let elem = if d.has_type {
                fmt_type(cu_dies, data, sub_idx, dep + 1)
            } else {
                "uint8_t".to_string()
            };
            let mut cnt = -1i64;
            let mut c = d.first_child;
            while c >= 0 {
                if cu_dies[c as usize].tag == 0x21 {
                    cnt = cu_dies[c as usize].count_val;
                    break;
                }
                c = cu_dies[c as usize].next_sibling;
            }
            if cnt > 0 {
                format!("{elem}[{cnt}]")
            } else {
                format!("{elem}[]")
            }
        }
        0x15 => {
            if d.has_type {
                format!("{}(*)(...)", fmt_type(cu_dies, data, sub_idx, dep + 1))
            } else {
                "void(*)(...)".to_string()
            }
        }
        0x1f => "void*".to_string(),
        _ => {
            if d.name.is_empty() {
                "void".to_string()
            } else {
                d.name.to_string_lossy(data)
            }
        }
    }
}

fn type_byte_size(cu_dies: &[RawDie], mut idx: i32) -> u32 {
    let mut guard = 0;
    while idx >= 0 && guard < 8 {
        guard += 1;
        let d = &cu_dies[idx as usize];
        if d.byte_size > 0 {
            return d.byte_size as u32;
        }
        if matches!(d.tag, 0x0f | 0x10 | 0x42 | 0x1f) {
            return d.addr_sz as u32;
        }
        if !d.has_type || d.type_ref_global {
            break;
        }
        idx = find_die(cu_dies, d.type_ref);
    }
    0
}

#[derive(Default)]
pub struct DwarfDatabase {
    pub classes: Vec<DwarfClass>,
    pub class_idx_by_qname: HashMap<String, usize>,
    pub free_functions: Vec<DwarfMethod>,
    pub globals: Vec<DwarfGlobalVar>,

    pub def_low_pc_by_linkage: HashMap<String, u64>,
    pub seen_method_vas: HashSet<u64>,
    pub seen_global_vas: HashSet<u64>,
    pub cu_count: usize,
}

impl DwarfDatabase {
    pub fn parse(&mut self, ref_elf: &ElfImage) -> Result<(), String> {
        let dbg_info = ref_elf
            .find_section(".debug_info")
            .ok_or_else(|| "Reference ELF has no .debug_info / .debug_abbrev sections".to_string())?
            .clone();
        let dbg_abbr = ref_elf
            .find_section(".debug_abbrev")
            .ok_or_else(|| "Reference ELF has no .debug_info / .debug_abbrev sections".to_string())?
            .clone();
        let dbg_str = ref_elf.find_section(".debug_str").cloned();

        let data = ref_elf.mf.as_slice();
        let fsz = data.len() as u64;
        if dbg_info.offset + dbg_info.size > fsz || dbg_abbr.offset + dbg_abbr.size > fsz {
            return Err("Truncated DWARF sections in reference ELF".to_string());
        }

        let mut abbrev_cache: HashMap<u64, AbbrevTable> = HashMap::new();
        let abbr_base = dbg_abbr.offset as usize;
        let abbr_end = (dbg_abbr.offset + dbg_abbr.size) as usize;

        let get_dbg_str = |off: u64| -> StrSpan {
            let Some(ref ds) = dbg_str else {
                return StrSpan::default();
            };
            if off >= ds.size {
                return StrSpan::default();
            }
            let abs = (ds.offset + off) as usize;
            let end = (ds.offset + ds.size) as usize;
            let s = cstr_bytes_at(data, abs, end);
            StrSpan {
                off: abs,
                len: s.len(),
            }
        };

        let mut cu_dies: Vec<RawDie> = Vec::with_capacity(32768);
        let mut parent_stack: Vec<i32> = Vec::with_capacity(64);
        let mut last_child_stack: Vec<i32> = Vec::with_capacity(64);

        let info_start = dbg_info.offset as usize;
        let info_end = info_start + dbg_info.size as usize;
        let mut p = info_start;

        while p + 11 <= info_end {
            let cu_base_off = (p - info_start) as u64;
            let ulen = read_u32_le(data, p);
            if ulen == 0 || ulen == 0xffff_ffff {
                break;
            }
            let cu_end = p + 4 + ulen as usize;
            if cu_end > info_end {
                break;
            }
            self.cu_count += 1;

            let ver = read_u16_le(data, p + 4);
            let mut cur = p + 6;
            let abbr_off: u64;
            let addr_sz: u8;
            if ver >= 5 {
                if cur + 6 > cu_end {
                    p = cu_end;
                    continue;
                }
                let _unit_type = data[cur];
                cur += 1;
                addr_sz = data[cur];
                cur += 1;
                abbr_off = read_u32_le(data, cur) as u64;
                cur += 4;
            } else {
                if cur + 5 > cu_end {
                    p = cu_end;
                    continue;
                }
                abbr_off = read_u32_le(data, cur) as u64;
                cur += 4;
                addr_sz = data[cur];
                cur += 1;
            }

            if !abbrev_cache.contains_key(&abbr_off) {
                let mut pos = abbr_base.saturating_add(abbr_off as usize);
                let mut sorted = Vec::new();
                let mut max_code = 0u32;
                while pos < abbr_end {
                    let code = read_uleb128(data, &mut pos, abbr_end) as u32;
                    if code == 0 {
                        break;
                    }
                    let tag = read_uleb128(data, &mut pos, abbr_end) as u16;
                    let has_children = if pos < abbr_end {
                        let b = data[pos] != 0;
                        pos += 1;
                        b
                    } else {
                        false
                    };
                    let mut attrs = Vec::new();
                    while pos < abbr_end {
                        let an = read_uleb128(data, &mut pos, abbr_end) as u16;
                        let fm = read_uleb128(data, &mut pos, abbr_end) as u16;
                        if an == 0 && fm == 0 {
                            break;
                        }
                        let ic = if fm == 0x21 {
                            read_sleb128(data, &mut pos, abbr_end)
                        } else {
                            0
                        };
                        attrs.push(AttrSpec {
                            name: an,
                            form: fm,
                            implicit_const: ic,
                        });
                    }
                    if code > max_code && code < 8192 {
                        max_code = code;
                    }
                    sorted.push(AbbrevEntry {
                        code,
                        tag,
                        has_children,
                        attrs,
                    });
                }
                sorted.sort_by_key(|e| e.code);
                let mut fast_map = vec![-1i32; (max_code as usize + 1).min(8192)];
                for (i, e) in sorted.iter().enumerate() {
                    if (e.code as usize) < fast_map.len() {
                        fast_map[e.code as usize] = i as i32;
                    }
                }
                abbrev_cache.insert(abbr_off, AbbrevTable { sorted, fast_map });
            }
            let tbl = &abbrev_cache[&abbr_off];

            cu_dies.clear();
            parent_stack.clear();
            last_child_stack.clear();

            while cur < cu_end {
                let die_rel_off = (cur - p) as u32;
                let acode = read_uleb128(data, &mut cur, cu_end) as u32;
                if acode == 0 {
                    if !parent_stack.is_empty() {
                        parent_stack.pop();
                        last_child_stack.pop();
                    }
                    continue;
                }
                let Some(ae) = tbl.find(acode) else {
                    break;
                };
                let parent_idx = parent_stack.last().copied().unwrap_or(-1);
                let mut d = RawDie::new(die_rel_off, ae.tag, addr_sz, ae.has_children, parent_idx);

                for as_ in &ae.attrs {
                    let an = as_.name;
                    let mut fm = as_.form;
                    while fm == 0x16 && cur < cu_end {
                        fm = read_uleb128(data, &mut cur, cu_end) as u16;
                    }

                    let mut uval = 0u64;
                    let mut sval = 0i64;
                    let mut sv = StrSpan::default();
                    let mut blk_off = 0usize;
                    let mut blk_len = 0usize;
                    let mut got_u = false;
                    let mut got_s = false;
                    let mut got_ref_global = false;

                    match fm {
                        0x01 => {
                            if addr_sz == 4 && cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                cur += 4;
                                got_u = true;
                            } else if cur + 8 <= cu_end {
                                uval = read_u64_le(data, cur);
                                cur += 8;
                                got_u = true;
                            }
                        }
                        0x03 => {
                            if cur + 2 <= cu_end {
                                blk_len = read_u16_le(data, cur) as usize;
                                cur += 2;
                                blk_off = cur;
                                cur = cu_end.min(cur.saturating_add(blk_len));
                            }
                        }
                        0x04 => {
                            if cur + 4 <= cu_end {
                                blk_len = read_u32_le(data, cur) as usize;
                                cur += 4;
                                blk_off = cur;
                                cur = cu_end.min(cur.saturating_add(blk_len));
                            }
                        }
                        0x05 => {
                            if cur + 2 <= cu_end {
                                uval = read_u16_le(data, cur) as u64;
                                sval = read_i16_le(data, cur) as i64;
                                cur += 2;
                                got_u = true;
                                got_s = true;
                            }
                        }
                        0x06 => {
                            if cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                sval = read_i32_le(data, cur) as i64;
                                cur += 4;
                                got_u = true;
                                got_s = true;
                            }
                        }
                        0x07 => {
                            if cur + 8 <= cu_end {
                                uval = read_u64_le(data, cur);
                                sval = read_i64_le(data, cur);
                                cur += 8;
                                got_u = true;
                                got_s = true;
                            }
                        }
                        0x08 => {
                            let s = cstr_bytes_at(data, cur, cu_end);
                            sv = StrSpan {
                                off: cur,
                                len: s.len(),
                            };
                            cur = cu_end.min(cur + s.len() + 1);
                        }
                        0x09 => {
                            blk_len = read_uleb128(data, &mut cur, cu_end) as usize;
                            blk_off = cur;
                            cur = cu_end.min(cur.saturating_add(blk_len));
                        }
                        0x0a => {
                            if cur < cu_end {
                                blk_len = data[cur] as usize;
                                cur += 1;
                                blk_off = cur;
                                cur = cu_end.min(cur.saturating_add(blk_len));
                            }
                        }
                        0x0b | 0x0c => {
                            if cur < cu_end {
                                let b = data[cur];
                                uval = b as u64;
                                sval = (b as i8) as i64;
                                cur += 1;
                                got_u = true;
                                got_s = true;
                            }
                        }
                        0x0d => {
                            sval = read_sleb128(data, &mut cur, cu_end);
                            uval = sval as u64;
                            got_u = true;
                            got_s = true;
                        }
                        0x0e => {
                            if cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                cur += 4;
                                sv = get_dbg_str(uval);
                            }
                        }
                        0x0f => {
                            uval = read_uleb128(data, &mut cur, cu_end);
                            sval = uval as i64;
                            got_u = true;
                            got_s = true;
                        }
                        0x11 => {
                            if cur < cu_end {
                                uval = data[cur] as u64;
                                cur += 1;
                                got_u = true;
                            }
                        }
                        0x12 => {
                            if cur + 2 <= cu_end {
                                uval = read_u16_le(data, cur) as u64;
                                cur += 2;
                                got_u = true;
                            }
                        }
                        0x13 => {
                            if cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                cur += 4;
                                got_u = true;
                            }
                        }
                        0x14 => {
                            if cur + 8 <= cu_end {
                                uval = read_u64_le(data, cur);
                                cur += 8;
                                got_u = true;
                            }
                        }
                        0x15 => {
                            uval = read_uleb128(data, &mut cur, cu_end);
                            got_u = true;
                        }
                        0x17 => {
                            if cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                cur += 4;
                                got_u = true;
                            }
                        }
                        0x18 => {
                            blk_len = read_uleb128(data, &mut cur, cu_end) as usize;
                            blk_off = cur;
                            cur = cu_end.min(cur.saturating_add(blk_len));
                        }
                        0x19 => {
                            uval = 1;
                            sval = 1;
                            got_u = true;
                            got_s = true;
                        }
                        0x20 => {
                            if cur + 8 <= cu_end {
                                uval = read_u64_le(data, cur);
                                cur += 8;
                                got_u = true;
                                got_ref_global = true;
                            }
                        }
                        0x21 => {
                            sval = as_.implicit_const;
                            uval = sval as u64;
                            got_u = true;
                            got_s = true;
                        }
                        0x10 => {
                            if cur + 4 <= cu_end {
                                uval = read_u32_le(data, cur) as u64;
                                cur += 4;
                                got_u = true;
                                got_ref_global = true;
                            }
                        }
                        0x1a | 0x1b | 0x23 | 0x24 => {
                            let _ = read_uleb128(data, &mut cur, cu_end);
                        }
                        0x1f => {
                            if cur + 4 <= cu_end {
                                cur += 4;
                            }
                        }
                        0x22 | 0x25 | 0x26 | 0x27 | 0x28 | 0x29 | 0x2a | 0x2b => {
                            let step = match fm {
                                0x22 | 0x28 => 1,
                                0x25 | 0x29 => 2,
                                0x26 | 0x2a => 3,
                                _ => 4,
                            };
                            cur = cu_end.min(cur + step);
                        }
                        _ => {}
                    }

                    match an {
                        0x03 => d.name = sv,
                        0x6e | 0x2007 => d.linkage_name = sv,
                        0x49 => {
                            if got_u && !got_ref_global {
                                d.type_ref = uval;
                                d.has_type = true;
                            } else if got_ref_global {
                                d.type_ref = uval;
                                d.type_ref_global = true;
                                d.has_type = true;
                            }
                        }
                        0x47 => {
                            if got_u {
                                d.spec_ref = if got_ref_global { uval.wrapping_sub(cu_base_off) } else { uval };
                                d.has_spec = true;
                            }
                        }
                        0x31 => {
                            if got_u {
                                d.orig_ref = if got_ref_global { uval.wrapping_sub(cu_base_off) } else { uval };
                                d.has_orig = true;
                            }
                        }
                        0x64 => {
                            if got_u {
                                d.obj_ptr_ref = if got_ref_global { uval.wrapping_sub(cu_base_off) } else { uval };
                                d.has_obj_ptr = true;
                            }
                        }
                        0x11 => {
                            if got_u && uval != 0 {
                                d.low_pc = uval;
                                d.has_low_pc = true;
                            }
                        }
                        0x0b => {
                            if got_s {
                                d.byte_size = sval;
                            }
                        }
                        0x0c => {
                            if got_s {
                                d.bit_off = sval;
                            }
                        }
                        0x0d => {
                            if got_s {
                                d.bit_size = sval;
                            }
                        }
                        0x38 => {
                            if got_u {
                                d.member_loc = uval as i64;
                                d.has_member_loc = true;
                            } else if blk_off != 0 && blk_len >= 2 && blk_off + blk_len <= cu_end && data[blk_off] == 0x23 {
                                let mut bp = blk_off + 1;
                                d.member_loc = read_uleb128(data, &mut bp, blk_off + blk_len) as i64;
                                d.has_member_loc = true;
                            }
                        }
                        0x1c => {
                            if got_s {
                                d.const_val = sval;
                                d.has_const = true;
                            }
                        }
                        0x4d => {
                            d.is_virtual = true;
                            if got_u {
                                d.vtable_slot = uval as i32;
                            } else if blk_off != 0 && blk_len >= 1 && blk_off + blk_len <= cu_end {
                                let op = data[blk_off];
                                if op == 0x10 && blk_len >= 2 {
                                    let mut bp = blk_off + 1;
                                    d.vtable_slot = read_uleb128(data, &mut bp, blk_off + blk_len) as i32;
                                } else if (0x30..=0x4f).contains(&op) {
                                    d.vtable_slot = (op - 0x30) as i32;
                                } else if op == 0x08 && blk_len >= 2 {
                                    d.vtable_slot = data[blk_off + 1] as i32;
                                }
                            }
                        }
                        0x32 => {
                            if got_u {
                                d.accessibility = uval as u8;
                            }
                        }
                        0x3c => {
                            if got_u && uval != 0 {
                                d.is_decl = true;
                            }
                        }
                        0x34 => {
                            if got_u && uval != 0 {
                                d.is_artificial = true;
                            }
                        }
                        0x3f => {
                            if got_u && uval != 0 {
                                d.is_external = true;
                            }
                        }
                        0x3e => {
                            if got_u {
                                d.encoding = uval as u8;
                            }
                        }
                        0x37 => {
                            if got_s {
                                d.count_val = sval;
                            }
                        }
                        0x2f => {
                            if got_s && d.count_val < 0 {
                                d.count_val = sval + 1;
                            }
                        }
                        0x4c => {
                            if got_u && uval > 0 {
                                d.is_virtual = true;
                            }
                        }
                        0x02 => {
                            if blk_off != 0 && blk_off + blk_len <= cu_end {
                                if blk_len == 9 && data[blk_off] == 0x03 {
                                    d.op_addr = read_u64_le(data, blk_off + 1);
                                } else if blk_len == 5 && data[blk_off] == 0x03 && addr_sz == 4 {
                                    d.op_addr = read_u32_le(data, blk_off + 1) as u64;
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let my_idx = cu_dies.len() as i32;
                if let Some(prev_sib) = last_child_stack.last_mut() {
                    if *prev_sib >= 0 {
                        cu_dies[*prev_sib as usize].next_sibling = my_idx;
                    } else if d.parent_idx >= 0 {
                        cu_dies[d.parent_idx as usize].first_child = my_idx;
                    }
                    *prev_sib = my_idx;
                }
                cu_dies.push(d);
                if ae.has_children {
                    parent_stack.push(my_idx);
                    last_child_stack.push(-1);
                }
            }

            let mut local_low_pc_by_spec_idx: HashMap<i32, u64> = HashMap::new();
            for d in &cu_dies {
                if d.tag == 0x2e && d.has_low_pc {
                    if !d.linkage_name.is_empty() {
                        let ln = d.linkage_name.to_string_lossy(data);
                        self.def_low_pc_by_linkage.entry(ln).or_insert(d.low_pc);
                    }
                    if d.has_spec {
                        let spec_idx = find_die(&cu_dies, d.spec_ref);
                        if spec_idx >= 0 {
                            local_low_pc_by_spec_idx.insert(spec_idx, d.low_pc);
                        }
                    }
                    if d.has_orig {
                        let orig_idx = find_die(&cu_dies, d.orig_ref);
                        if orig_idx >= 0 {
                            local_low_pc_by_spec_idx.entry(orig_idx).or_insert(d.low_pc);
                        }
                    }
                }
            }

            for (i, d) in cu_dies.iter().enumerate() {
                let idx = i as i32;
                if matches!(d.tag, 0x02 | 0x13 | 0x17 | 0x04) {
                    if d.is_decl || d.name.is_empty() {
                        continue;
                    }
                    if d.name.as_str(data).contains("(anonymous") {
                        continue;
                    }
                    let (qname, ns, short_nm) = build_qname(&cu_dies, data, idx);
                    if qname.is_empty() {
                        continue;
                    }

                    let existing_idx = self.class_idx_by_qname.get(&qname).copied();
                    let already_complete =
                        existing_idx.map_or(false, |ci| self.classes[ci].is_complete);
                    if already_complete {
                        let cls = &mut self.classes[existing_idx.unwrap()];
                        let mut c = d.first_child;
                        while c >= 0 {
                            let m = &cu_dies[c as usize];
                            if m.tag == 0x2e {
                                let mut rva = m.low_pc;
                                if rva == 0 {
                                    if let Some(&v) = local_low_pc_by_spec_idx.get(&c) {
                                        rva = v;
                                    }
                                }
                                if rva == 0 && !m.linkage_name.is_empty() {
                                    let ln = m.linkage_name.to_string_lossy(data);
                                    if let Some(st) = ref_elf.sym_funcs_by_name.get(&ln) {
                                        rva = st.va;
                                    }
                                }
                                if rva != 0 && !m.linkage_name.is_empty() {
                                    let ln = m.linkage_name.as_str(data);
                                    for em in &mut cls.methods {
                                        if em.ref_va == 0 && em.linkage_name == ln {
                                            em.ref_va = rva;
                                            break;
                                        }
                                    }
                                }
                            }
                            c = cu_dies[c as usize].next_sibling;
                        }
                        continue;
                    }

                    let mut cls = DwarfClass {
                        qname: qname.clone(),
                        ns,
                        short_name: short_nm,
                        bases: Vec::new(),
                        fields: Vec::new(),
                        methods: Vec::new(),
                        enum_vals: Vec::new(),
                        ztv_name: String::new(),
                        ref_vtable_va: 0,
                        byte_size: if d.byte_size > 0 { d.byte_size as u32 } else { 0 },
                        target_byte_size: 0,
                        has_shifted_fields: false,
                        is_enum: d.tag == 0x04,
                        is_struct: d.tag == 0x13,
                        is_union: d.tag == 0x17,
                        is_complete: d.byte_size > 0 || d.first_child >= 0,
                    };

                    let mut c = d.first_child;
                    while c >= 0 {
                        let ch = &cu_dies[c as usize];
                        if ch.tag == 0x28 {
                            if !ch.name.is_empty() {
                                cls.enum_vals.push(DwarfEnumVal {
                                    name: ch.name.to_string_lossy(data),
                                    value: ch.const_val,
                                });
                            }
                        } else if ch.tag == 0x1c {
                            if ch.has_type && !ch.type_ref_global {
                                let b_idx = find_die(&cu_dies, ch.type_ref);
                                if b_idx >= 0 {
                                    cls.bases.push(fmt_type(&cu_dies, data, b_idx, 0));
                                }
                            }
                        } else if ch.tag == 0x0d {
                            if !ch.is_decl {
                                let fname = if ch.name.is_empty() {
                                    format!(
                                        "field_0x{}",
                                        if ch.member_loc >= 0 { ch.member_loc } else { 0 }
                                    )
                                } else {
                                    ch.name.to_string_lossy(data)
                                };
                                let (type_name, type_byte_size) =
                                    if ch.has_type && !ch.type_ref_global {
                                        let tidx = find_die(&cu_dies, ch.type_ref);
                                        if tidx >= 0 {
                                            (
                                                fmt_type(&cu_dies, data, tidx, 0),
                                                type_byte_size(&cu_dies, tidx),
                                            )
                                        } else {
                                            ("uintptr_t".to_string(), 0)
                                        }
                                    } else {
                                        ("uintptr_t".to_string(), 0)
                                    };
                                cls.fields.push(DwarfField {
                                    name: fname,
                                    type_name,
                                    offset: if ch.member_loc >= 0 { ch.member_loc as u32 } else { 0 },
                                    target_offset: 0,
                                    type_byte_size,
                                    accessibility: ch.accessibility,
                                    offset_status: FieldOffsetStatus::RefOnly,
                                    offset_delta: 0,
                                    is_bit_field: ch.bit_size > 0,
                                    bit_offset: if ch.bit_size > 0 { ch.bit_off as u32 } else { 0 },
                                    bit_size: if ch.bit_size > 0 { ch.bit_size as u32 } else { 0 },
                                });
                            }
                        } else if ch.tag == 0x2e && (!ch.name.is_empty() || !ch.linkage_name.is_empty()) {
                            let mname = if ch.name.is_empty() {
                                ch.linkage_name.to_string_lossy(data)
                            } else {
                                ch.name.to_string_lossy(data)
                            };
                            let linkage_name = ch.linkage_name.to_string_lossy(data);
                            let return_type = if ch.has_type && !ch.type_ref_global {
                                let ridx = find_die(&cu_dies, ch.type_ref);
                                if ridx >= 0 {
                                    fmt_type(&cu_dies, data, ridx, 0)
                                } else {
                                    "void".to_string()
                                }
                            } else {
                                "void".to_string()
                            };
                            let mut has_this = ch.has_obj_ptr;
                            let mut params = Vec::new();
                            let mut p_idx = ch.first_child;
                            while p_idx >= 0 {
                                let prm = &cu_dies[p_idx as usize];
                                if prm.tag == 0x05 {
                                    if prm.is_artificial
                                        || prm.name.as_str(data) == "this"
                                        || (ch.has_obj_ptr && (prm.cu_rel_off as u64) == ch.obj_ptr_ref)
                                    {
                                        has_this = true;
                                    } else {
                                        let pt = if prm.has_type && !prm.type_ref_global {
                                            let tidx = find_die(&cu_dies, prm.type_ref);
                                            if tidx >= 0 {
                                                fmt_type(&cu_dies, data, tidx, 0)
                                            } else {
                                                "uintptr_t".to_string()
                                            }
                                        } else {
                                            "uintptr_t".to_string()
                                        };
                                        let pn = if prm.name.is_empty() {
                                            format!("a{}", params.len())
                                        } else {
                                            prm.name.to_string_lossy(data)
                                        };
                                        params.push(DwarfParam {
                                            type_name: pt,
                                            name: pn,
                                        });
                                    }
                                }
                                p_idx = prm.next_sibling;
                            }
                            let is_static = !has_this
                                && !ch.is_virtual
                                && mname != cls.short_name
                                && !mname.starts_with('~');
                            let mut rva = ch.low_pc;
                            if rva == 0 {
                                if let Some(&v) = local_low_pc_by_spec_idx.get(&c) {
                                    rva = v;
                                }
                            }
                            if rva == 0 && !linkage_name.is_empty() {
                                if let Some(st) = ref_elf.sym_funcs_by_name.get(&linkage_name) {
                                    rva = st.va;
                                }
                            }
                            if rva != 0 {
                                self.seen_method_vas.insert(rva);
                            }
                            cls.methods.push(DwarfMethod {
                                name: mname,
                                linkage_name,
                                return_type,
                                params,
                                ref_va: rva,
                                vtable_slot: ch.vtable_slot,
                                accessibility: ch.accessibility,
                                is_virtual: ch.is_virtual,
                                is_static,
                            });
                        }
                        c = ch.next_sibling;
                    }

                    cls.fields.sort_by(|a, b| {
                        a.offset.cmp(&b.offset).then_with(|| a.bit_offset.cmp(&b.bit_offset))
                    });

                    if let Some(eidx) = existing_idx {
                        self.classes[eidx] = cls;
                    } else {
                        let nidx = self.classes.len();
                        self.class_idx_by_qname.insert(qname, nidx);
                        self.classes.push(cls);
                    }
                } else if d.tag == 0x2e
                    && d.has_low_pc
                    && !d.has_spec
                    && !d.has_orig
                    && d.parent_idx >= 0
                    && matches!(cu_dies[d.parent_idx as usize].tag, 0x11 | 0x39)
                {
                    if !self.seen_method_vas.contains(&d.low_pc) {
                        self.seen_method_vas.insert(d.low_pc);
                        let (q, _, _) = build_qname(&cu_dies, data, idx);
                        let name = if q.is_empty() {
                            if d.name.is_empty() {
                                d.linkage_name.to_string_lossy(data)
                            } else {
                                d.name.to_string_lossy(data)
                            }
                        } else {
                            q
                        };
                        let return_type = if d.has_type && !d.type_ref_global {
                            let ridx = find_die(&cu_dies, d.type_ref);
                            if ridx >= 0 {
                                fmt_type(&cu_dies, data, ridx, 0)
                            } else {
                                "void".to_string()
                            }
                        } else {
                            "void".to_string()
                        };
                        let mut params = Vec::new();
                        let mut p_idx = d.first_child;
                        while p_idx >= 0 {
                            let prm = &cu_dies[p_idx as usize];
                            if prm.tag == 0x05 {
                                let pt = if prm.has_type && !prm.type_ref_global {
                                    let tidx = find_die(&cu_dies, prm.type_ref);
                                    if tidx >= 0 {
                                        fmt_type(&cu_dies, data, tidx, 0)
                                    } else {
                                        "uintptr_t".to_string()
                                    }
                                } else {
                                    "uintptr_t".to_string()
                                };
                                let pn = if prm.name.is_empty() {
                                    format!("a{}", params.len())
                                } else {
                                    prm.name.to_string_lossy(data)
                                };
                                params.push(DwarfParam {
                                    type_name: pt,
                                    name: pn,
                                });
                            }
                            p_idx = prm.next_sibling;
                        }
                        self.free_functions.push(DwarfMethod {
                            name,
                            linkage_name: d.linkage_name.to_string_lossy(data),
                            return_type,
                            params,
                            ref_va: d.low_pc,
                            vtable_slot: -1,
                            accessibility: 1,
                            is_virtual: false,
                            is_static: false,
                        });
                    }
                } else if d.tag == 0x34 && d.op_addr != 0 && !self.seen_global_vas.contains(&d.op_addr) {
                    self.seen_global_vas.insert(d.op_addr);
                    let name = if d.name.is_empty() {
                        d.linkage_name.to_string_lossy(data)
                    } else {
                        d.name.to_string_lossy(data)
                    };
                    let type_name = if d.has_type && !d.type_ref_global {
                        let tidx = find_die(&cu_dies, d.type_ref);
                        if tidx >= 0 {
                            fmt_type(&cu_dies, data, tidx, 0)
                        } else {
                            "uintptr_t".to_string()
                        }
                    } else {
                        "uintptr_t".to_string()
                    };
                    self.globals.push(DwarfGlobalVar {
                        name,
                        linkage_name: d.linkage_name.to_string_lossy(data),
                        type_name,
                        ref_va: d.op_addr,
                    });
                }
            }

            p = cu_end;
        }

        for cls in &mut self.classes {
            for m in &mut cls.methods {
                if m.ref_va == 0 && !m.linkage_name.is_empty() {
                    if let Some(&va) = self.def_low_pc_by_linkage.get(&m.linkage_name) {
                        m.ref_va = va;
                    } else if let Some(st) = ref_elf.sym_funcs_by_name.get(&m.linkage_name) {
                        m.ref_va = st.va;
                    }
                }
            }
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Helpers for Sanitized Identifiers & Valid C Output
// -----------------------------------------------------------------------------
fn c_ident(sv: &str) -> String {
    if sv.is_empty() {
        return "_".to_string();
    }
    let bytes = sv.as_bytes();
    let mut out = String::with_capacity(bytes.len() + 2);
    if bytes[0].is_ascii_digit() {
        out.push('_');
    }
    for &c in bytes {
        if c.is_ascii_alphanumeric() || c == b'_' {
            out.push(c as char);
        } else {
            out.push('_');
        }
    }
    out
}

fn c_type_from_dwarf(t: &str) -> &str {
    if t.is_empty() || t == "void" {
        return "void";
    }
    if t == "bool" {
        return "uint8_t";
    }
    if matches!(
        t,
        "float"
            | "double"
            | "char"
            | "int8_t"
            | "uint8_t"
            | "int16_t"
            | "uint16_t"
            | "int32_t"
            | "uint32_t"
            | "int64_t"
            | "uint64_t"
    ) {
        return t;
    }
    if t.ends_with('*') || t.ends_with('&') || t.contains('*') {
        return "void*";
    }
    "uint8_t"
}

#[inline]
fn access_str(acc: u8) -> &'static str {
    match acc {
        2 => "protected",
        3 => "private",
        _ => "public",
    }
}

fn demangle_zts(zts: &str) -> String {
    if zts.is_empty() {
        return String::new();
    }
    let bytes = zts.as_bytes();
    let mut pos = 0usize;
    let mut nested = false;
    if bytes[0] == b'N' {
        nested = true;
        pos = 1;
    }
    let mut out = String::new();
    while pos < bytes.len() {
        if nested && bytes[pos] == b'E' {
            break;
        }
        if !bytes[pos].is_ascii_digit() {
            return if out.is_empty() {
                zts.to_string()
            } else {
                format!("{out}::{}", &zts[pos..])
            };
        }
        let mut len = 0usize;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            len = len * 10 + (bytes[pos] - b'0') as usize;
            pos += 1;
        }
        if len == 0 || pos + len > bytes.len() {
            return if out.is_empty() { zts.to_string() } else { out };
        }
        if !out.is_empty() {
            out.push_str("::");
        }
        out.push_str(&zts[pos..pos + len]);
        pos += len;
        if !nested {
            break;
        }
    }
    if out.is_empty() { zts.to_string() } else { out }
}

// -----------------------------------------------------------------------------
// AArch64 Target Class Size & Member Field Offset Recovery (Consensus + Weighted LIS)
// -----------------------------------------------------------------------------
#[derive(Default)]
struct LayoutRecoveryStats {
    classes_analyzed: usize,
    sizes_verified: usize,
    sizes_changed: usize,
    fields_verified: usize,
    fields_updated: usize,
    fields_inferred: usize,
    classes_with_field_drift: usize,
}

#[derive(Clone, Copy)]
struct A64ThisAccess {
    off: u32,
    size: u8,
}

fn decode_arm64_bitmask_imm(insn: u32) -> Option<u64> {
    let sf = (insn >> 31) & 1;
    let n = (insn >> 22) & 1;
    if sf == 0 && n != 0 {
        return None;
    }
    let immr = (insn >> 16) & 63;
    let imms = (insn >> 10) & 63;
    let comb = (n << 6) | (!imms & 63);
    let mut len = -1i32;
    for b in (0..=6).rev() {
        if ((comb >> b) & 1) != 0 {
            len = b;
            break;
        }
    }
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let mut welem = if s + 1 >= 64 { !0u64 } else { (1u64 << (s + 1)) - 1 };
    let mask = if esize == 64 { !0u64 } else { (1u64 << esize) - 1 };
    welem &= mask;
    if r != 0 {
        welem = ((welem >> r) | (welem << (esize - r))) & mask;
    }
    let mut res = 0u64;
    let total_bits = if sf != 0 { 64 } else { 32 };
    let mut shift = 0;
    while shift < total_bits {
        res |= welem << shift;
        shift += esize;
    }
    Some(res)
}

fn extract_alloc_sizes_in_create(elf: &ElfImage, fn_va: u64, fde_size: u32) -> Vec<u32> {
    let mut allocs = Vec::new();
    if fn_va == 0 || fde_size < 12 {
        return allocs;
    }
    let Some(foff_u64) = elf.va_to_off(fn_va) else {
        return allocs;
    };
    let foff = foff_u64 as usize;
    let limit = fde_size.min(220) as usize;
    let data = elf.mf.as_slice();
    if foff + limit > data.len() {
        return allocs;
    }
    let code = &data[foff..foff + limit];

    let mut has_w0 = false;
    let mut w0_val = 0u64;
    let mut pc = 0usize;
    while pc + 4 <= limit {
        let insn = read_u32_le(code, pc);
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            if has_w0 && (8..=0x20_0000).contains(&w0_val) {
                allocs.push(w0_val as u32);
            } else {
                allocs.push(0);
            }
            has_w0 = false;
            if allocs.len() >= 4 {
                break;
            }
            pc += 4;
            continue;
        }
        if (insn & 0x7f80_001f) == 0x5280_0000 {
            let hw = (insn >> 21) & 3;
            let imm16 = (insn >> 5) & 0xffff;
            has_w0 = true;
            w0_val = (imm16 as u64) << (hw * 16);
        } else if (insn & 0x7f80_001f) == 0x7280_0000 {
            if has_w0 {
                let hw = (insn >> 21) & 3;
                let imm16 = (insn >> 5) & 0xffff;
                let clr = !(0xffffu64 << (hw * 16));
                w0_val = (w0_val & clr) | ((imm16 as u64) << (hw * 16));
            }
        } else if (insn & 0x7f80_03ff) == 0x3200_03e0 {
            if let Some(imm) = decode_arm64_bitmask_imm(insn) {
                has_w0 = true;
                w0_val = imm;
            } else {
                has_w0 = false;
            }
        } else if (insn & 0x1c00_0000) == 0x1000_0000
            || (insn & 0x0e00_0000) == 0x0a00_0000
            || (insn & 0x3b00_0000) == 0x3900_0000
            || (insn & 0x3a00_0000) == 0x2800_0000
        {
            if (insn & 31) == 0 {
                has_w0 = false;
            }
        }
        pc += 4;
    }
    allocs
}

fn extract_this_accesses(elf: &ElfImage, fn_va: u64, fde_size: u32, out: &mut Vec<A64ThisAccess>) {
    out.clear();
    if fn_va == 0 || fde_size < 8 {
        return;
    }
    let Some(foff_u64) = elf.va_to_off(fn_va) else {
        return;
    };
    let foff = foff_u64 as usize;
    let scan_bytes = (fde_size.min(2000) & !3u32) as usize;
    let data = elf.mf.as_slice();
    if foff + scan_bytes > data.len() {
        return;
    }
    let code = &data[foff..foff + scan_bytes];

    let mut reg_off = [-1i32; 31];
    reg_off[0] = 0;

    struct Snap {
        target_pc: u32,
        regs: [i32; 31],
    }
    let mut snaps: Vec<Snap> = Vec::new();
    let push_snap = |snaps: &mut Vec<Snap>, reg_off: &[i32; 31], rel_bytes: i64| {
        if rel_bytes <= 0 || snaps.len() >= 32 {
            return;
        }
        let tpc = rel_bytes as u32;
        if (tpc as usize) >= scan_bytes {
            return;
        }
        for s in snaps.iter_mut() {
            if s.target_pc == tpc {
                for r in 0..=30 {
                    if s.regs[r] < 0 && reg_off[r] >= 0 {
                        s.regs[r] = reg_off[r];
                    }
                }
                return;
            }
        }
        snaps.push(Snap {
            target_pc: tpc,
            regs: *reg_off,
        });
    };

    let mut prev_ended_block = false;
    let mut pc = 0u32;
    while (pc as usize) + 4 <= scan_bytes {
        if prev_ended_block {
            for r in 0..=18 {
                reg_off[r] = -1;
            }
            prev_ended_block = false;
        }
        for s in &snaps {
            if s.target_pc == pc {
                for r in 0..=30 {
                    if reg_off[r] < 0 && s.regs[r] >= 0 {
                        reg_off[r] = s.regs[r];
                    }
                }
                break;
            }
        }

        let insn = read_u32_le(code, pc as usize);

        if insn == 0xd65f_03c0 || (insn & 0xffff_fc1f) == 0xd61f_0000 {
            prev_ended_block = true;
            pc += 4;
            continue;
        }
        if (insn & 0xfc00_0000) == 0x1400_0000 {
            let imm26 = ((insn as i32) << 6) >> 6;
            push_snap(&mut snaps, &reg_off, (pc as i64) + (imm26 as i64) * 4);
            prev_ended_block = true;
            pc += 4;
            continue;
        }
        if (insn & 0xff00_0010) == 0x5400_0000 {
            let mut imm19 = ((insn >> 5) & 0x7_ffff) as i32;
            if (imm19 & 0x40000) != 0 {
                imm19 |= !0x7_ffff;
            }
            push_snap(&mut snaps, &reg_off, (pc as i64) + (imm19 as i64) * 4);
            pc += 4;
            continue;
        }
        if (insn & 0x7e00_0000) == 0x3400_0000 {
            let mut imm19 = ((insn >> 5) & 0x7_ffff) as i32;
            if (imm19 & 0x40000) != 0 {
                imm19 |= !0x7_ffff;
            }
            push_snap(&mut snaps, &reg_off, (pc as i64) + (imm19 as i64) * 4);
            pc += 4;
            continue;
        }
        if (insn & 0x7e00_0000) == 0x3600_0000 {
            let mut imm14 = ((insn >> 5) & 0x3fff) as i32;
            if (imm14 & 0x2000) != 0 {
                imm14 |= !0x3fff;
            }
            push_snap(&mut snaps, &reg_off, (pc as i64) + (imm14 as i64) * 4);
            pc += 4;
            continue;
        }
        if (insn & 0xfc00_0000) == 0x9400_0000 || (insn & 0xffff_fc1f) == 0xd63f_0000 {
            for r in 0..=18 {
                reg_off[r] = -1;
            }
            pc += 4;
            continue;
        }

        if (insn & 0xffe0_ffe0) == 0xaa00_03e0 {
            let rd = (insn & 31) as usize;
            let rm = ((insn >> 16) & 31) as usize;
            if rd < 31 {
                reg_off[rd] = if rm < 31 { reg_off[rm] } else { -1 };
            }
            pc += 4;
            continue;
        }

        if (insn & 0xff00_0000) == 0x9100_0000 {
            let sh = (insn >> 22) & 1;
            let imm12 = (insn >> 10) & 0xfff;
            let rn = ((insn >> 5) & 31) as usize;
            let rd = (insn & 31) as usize;
            let add_imm = imm12 << if sh != 0 { 12 } else { 0 };
            if rd < 31 {
                if rn < 31 && reg_off[rn] >= 0 {
                    let eff = (reg_off[rn] as u32) + add_imm;
                    if eff < 0x40000 {
                        reg_off[rd] = eff as i32;
                        if sh == 0 && add_imm >= 8 && eff >= 8 && rd != rn {
                            let push = out
                                .last()
                                .map_or(true, |l| l.off != eff || l.size != 8);
                            if push {
                                out.push(A64ThisAccess { off: eff, size: 8 });
                            }
                        }
                    } else {
                        reg_off[rd] = -1;
                    }
                } else {
                    reg_off[rd] = -1;
                }
            }
            pc += 4;
            continue;
        }

        if (insn & 0x3b00_0000) == 0x3900_0000 {
            let size = (insn >> 30) & 3;
            let vbit = (insn >> 26) & 1;
            let opc = (insn >> 22) & 3;
            if vbit == 0 && opc == 2 && size == 3 {
                pc += 4;
                continue;
            }
            let mut shift = size;
            if vbit == 1 && (opc & 2) != 0 {
                if size == 0 {
                    shift = 4;
                } else {
                    pc += 4;
                    continue;
                }
            }
            let imm12 = (insn >> 10) & 0xfff;
            let rn = ((insn >> 5) & 31) as usize;
            let rt = (insn & 31) as usize;
            let disp = imm12 << shift;
            if rn < 31 && reg_off[rn] >= 0 {
                let eff = (reg_off[rn] as u32) + disp;
                let acc_sz = (1u32 << shift) as u8;
                if (8..0x40000).contains(&eff) {
                    let push = out
                        .last()
                        .map_or(true, |l| l.off != eff || l.size != acc_sz);
                    if push {
                        out.push(A64ThisAccess { off: eff, size: acc_sz });
                    }
                }
            }
            let is_load = if vbit == 0 { opc != 0 } else { (opc & 1) != 0 };
            if is_load && vbit == 0 && rt < 31 {
                reg_off[rt] = -1;
            }
            pc += 4;
            continue;
        }

        if (insn & 0x3a00_0000) == 0x2800_0000 {
            let mode = (insn >> 23) & 3;
            let opc = (insn >> 30) & 3;
            let is_simd = ((insn >> 26) & 1) != 0;
            if mode >= 1 && opc < 3 {
                let scale = if is_simd {
                    2 + opc
                } else if (opc & 2) != 0 {
                    3
                } else {
                    2
                };
                let imm7 = ((insn as i32) << 10) >> 25;
                let disp = imm7 * (1 << scale);
                let rn = ((insn >> 5) & 31) as usize;
                let rt1 = (insn & 31) as usize;
                let rt2 = ((insn >> 10) & 31) as usize;
                let is_load = ((insn >> 22) & 1) != 0;
                if (mode == 2 || mode == 3) && rn < 31 && reg_off[rn] >= 0 && disp >= 0 {
                    let sz = 1u32 << scale;
                    let e1 = (reg_off[rn] as u32) + (disp as u32);
                    let e2 = e1 + sz;
                    if (8..0x40000).contains(&e1) {
                        let push = out
                            .last()
                            .map_or(true, |l| l.off != e1 || l.size != sz as u8);
                        if push {
                            out.push(A64ThisAccess {
                                off: e1,
                                size: sz as u8,
                            });
                        }
                    }
                    if (8..0x40000).contains(&e2) {
                        let push = out
                            .last()
                            .map_or(true, |l| l.off != e2 || l.size != sz as u8);
                        if push {
                            out.push(A64ThisAccess {
                                off: e2,
                                size: sz as u8,
                            });
                        }
                    }
                }
                if is_load && !is_simd {
                    if rt1 < 31 {
                        reg_off[rt1] = -1;
                    }
                    if rt2 < 31 {
                        reg_off[rt2] = -1;
                    }
                }
                if (mode == 1 || mode == 3) && rn < 31 {
                    reg_off[rn] = -1;
                }
            }
            pc += 4;
            continue;
        }

        let top = insn & 0x1c00_0000;
        if top == 0x1000_0000 || (insn & 0x0e00_0000) == 0x0a00_0000 || (insn & 0x3f00_0000) == 0x1800_0000 {
            let rd = (insn & 31) as usize;
            if rd < 31 {
                reg_off[rd] = -1;
            }
        } else if (insn & 0x3b00_0000) == 0x3800_0000
            && ((insn >> 22) & 3) != 0
            && ((insn >> 26) & 1) == 0
        {
            let rd = (insn & 31) as usize;
            if rd < 31 {
                reg_off[rd] = -1;
            }
        }
        pc += 4;
    }
}

fn recover_target_layouts(
    ref_elf: &ElfImage,
    tgt_elf: &ElfImage,
    matcher: &ElfCrossMatcher,
    db: &mut DwarfDatabase,
    stats: &mut LayoutRecoveryStats,
) {
    if ref_elf.machine != 183
        || tgt_elf.machine != 183
        || !matcher.target_plaintext
        || !ref_elf.has_plaintext_rodata()
    {
        return;
    }
    let mut ar: Vec<A64ThisAccess> = Vec::new();
    let mut at: Vec<A64ThisAccess> = Vec::new();
    let mut dp: Vec<u32> = Vec::new();
    let mut lcs_pairs: Vec<(u32, u32)> = Vec::new();

    for c in &mut db.classes {
        if c.is_enum || c.is_union || c.byte_size == 0 {
            continue;
        }
        if c.qname.starts_with("std::")
            || c.qname.starts_with("__")
            || c.ns.starts_with("std")
            || c.short_name.starts_with("__")
        {
            continue;
        }
        let has_matched_method = c
            .methods
            .iter()
            .any(|m| m.ref_va != 0 && matcher.lookup_fn(m.ref_va) != 0);
        if !has_matched_method {
            continue;
        }
        stats.classes_analyzed += 1;

        let mut recovered_size = 0u32;
        for pass in 0..2 {
            if recovered_size != 0 {
                break;
            }
            for m in &c.methods {
                if !m.is_static || m.ref_va == 0 {
                    continue;
                }
                let name_ok = if pass == 0 {
                    m.name == "create"
                } else {
                    m.name.starts_with("create")
                };
                if !name_ok || !m.return_type.contains('*') {
                    continue;
                }
                let tgt_create_va = matcher.lookup_fn(m.ref_va);
                if tgt_create_va == 0 {
                    continue;
                }
                let (Some(&rfi), Some(&tfi)) = (
                    ref_elf.fde_idx_by_va.get(&m.ref_va),
                    tgt_elf.fde_idx_by_va.get(&tgt_create_va),
                ) else {
                    continue;
                };
                let r_allocs = extract_alloc_sizes_in_create(
                    ref_elf,
                    m.ref_va,
                    ref_elf.fdes[rfi].sig.pc_range,
                );
                let t_allocs = extract_alloc_sizes_in_create(
                    tgt_elf,
                    tgt_create_va,
                    tgt_elf.fdes[tfi].sig.pc_range,
                );
                for (&ra, &ta) in r_allocs.iter().zip(t_allocs.iter()) {
                    if ra == c.byte_size
                        && ta >= 8
                        && ta <= (c.byte_size.saturating_mul(4).saturating_add(0x1000)).max(0x20000)
                    {
                        recovered_size = ta;
                        break;
                    }
                }
                if recovered_size != 0 {
                    break;
                }
            }
        }
        if recovered_size != 0 {
            c.target_byte_size = recovered_size;
            stats.sizes_verified += 1;
            if c.target_byte_size != c.byte_size {
                stats.sizes_changed += 1;
            }
        }

        if c.fields.is_empty() {
            continue;
        }

        let mut uniq_offs: Vec<u32> = c
            .fields
            .iter()
            .filter(|f| f.offset < c.byte_size)
            .map(|f| f.offset)
            .collect();
        if uniq_offs.is_empty() {
            continue;
        }
        uniq_offs.sort_unstable();
        uniq_offs.dedup();
        let min_own_off = uniq_offs[0];

        let mut field_votes: HashMap<u32, HashMap<u32, u32>> = HashMap::new();
        let mut base_delta_votes: HashMap<u32, u32> = HashMap::new();
        let same_known_size = c.target_byte_size != 0 && c.target_byte_size == c.byte_size;

        for m in &c.methods {
            if m.is_static || m.ref_va == 0 {
                continue;
            }
            let tgt_va = matcher.lookup_fn(m.ref_va);
            if tgt_va == 0 {
                continue;
            }
            let (Some(&rfi), Some(&tfi)) = (
                ref_elf.fde_idx_by_va.get(&m.ref_va),
                tgt_elf.fde_idx_by_va.get(&tgt_va),
            ) else {
                continue;
            };
            extract_this_accesses(ref_elf, m.ref_va, ref_elf.fdes[rfi].sig.pc_range, &mut ar);
            extract_this_accesses(tgt_elf, tgt_va, tgt_elf.fdes[tfi].sig.pc_range, &mut at);
            if ar.is_empty() || at.is_empty() || ar.len() > 160 || at.len() > 160 {
                continue;
            }

            let n = ar.len();
            let msz = at.len();
            let stride = msz + 1;
            dp.fill(0);
            dp.resize((n + 1) * stride, 0);
            let acc_score = |i: usize, j: usize| -> u32 {
                if c.target_byte_size != 0 && at[j].off >= c.target_byte_size {
                    return 0;
                }
                let d = (at[j].off as i64) - (ar[i].off as i64);
                if d < -0x400 || d > 0x2000 {
                    return 0;
                }
                let mut sc = 100u32;
                if ar[i].size == at[j].size {
                    sc += 60;
                }
                if d == 0 {
                    sc += if same_known_size { 50 } else { 25 };
                }
                sc
            };
            for i in (0..n).rev() {
                for j in (0..msz).rev() {
                    let mut best = dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)]);
                    let sc = acc_score(i, j);
                    if sc > 0 {
                        best = best.max(sc + dp[(i + 1) * stride + (j + 1)]);
                    }
                    dp[i * stride + j] = best;
                }
            }
            lcs_pairs.clear();
            let mut i = 0;
            let mut j = 0;
            while i < n && j < msz {
                let sc = acc_score(i, j);
                if sc > 0 && dp[i * stride + j] == sc + dp[(i + 1) * stride + (j + 1)] {
                    lcs_pairs.push((ar[i].off, at[j].off));
                    i += 1;
                    j += 1;
                } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                    i += 1;
                } else {
                    j += 1;
                }
            }
            if lcs_pairs.is_empty() {
                continue;
            }

            let mw = if ar.len() <= 6 {
                6u32
            } else if ar.len() <= 18 {
                3u32
            } else {
                1u32
            };
            lcs_pairs.sort_unstable();
            lcs_pairs.dedup();
            for &(ro, to) in &lcs_pairs {
                if ro >= min_own_off {
                    *field_votes.entry(ro).or_default().entry(to).or_insert(0) += mw;
                } else if ro >= 0x80 {
                    let bd = (to as i32) - (ro as i32);
                    *base_delta_votes.entry(bd as u32).or_insert(0) += mw;
                }
            }
        }

        if field_votes.is_empty() {
            if c.target_byte_size != 0 && c.target_byte_size != c.byte_size {
                c.has_shifted_fields = true;
            }
            continue;
        }

        struct Cand {
            ref_off: u32,
            tgt_off: u32,
            weight: u32,
        }
        let mut cands: Vec<Cand> = Vec::new();
        for &r in &uniq_offs {
            let Some(vm) = field_votes.get(&r) else {
                continue;
            };
            if vm.is_empty() {
                continue;
            }
            let mut best_t = 0u32;
            let mut best_w = 0u32;
            let mut sum_w = 0u32;
            let mut entries: Vec<(u32, u32)> = vm.iter().map(|(&t, &w)| (t, w)).collect();
            entries.sort_unstable_by_key(|&(t, _)| t);
            for (t, w) in entries {
                sum_w += w;
                let best_dist = ((best_t as i64) - (r as i64)).abs();
                let cur_dist = ((t as i64) - (r as i64)).abs();
                if w > best_w || (w == best_w && cur_dist < best_dist) {
                    best_w = w;
                    best_t = t;
                }
            }
            if best_w >= 2 || (best_w == 1 && sum_w == 1 && uniq_offs.len() <= 16) {
                cands.push(Cand {
                    ref_off: r,
                    tgt_off: best_t,
                    weight: best_w,
                });
            }
        }

        let mut anchor_map: HashMap<u32, u32> = HashMap::new();
        if !cands.is_empty() {
            let k = cands.len();
            let mut lis_weight = vec![0u64; k];
            let mut prev_idx = vec![-1i32; k];
            let mut best_end = 0usize;
            let mut best_total = 0u64;
            for idx in 0..k {
                let mut bw = cands[idx].weight as u64;
                let mut bp = -1i32;
                for p in 0..idx {
                    if cands[p].tgt_off < cands[idx].tgt_off {
                        let cand_w = lis_weight[p] + cands[idx].weight as u64;
                        if cand_w > bw {
                            bw = cand_w;
                            bp = p as i32;
                        }
                    }
                }
                lis_weight[idx] = bw;
                prev_idx[idx] = bp;
                if bw > best_total {
                    best_total = bw;
                    best_end = idx;
                }
            }
            let mut kept: Vec<(u32, u32)> = Vec::new();
            let mut cur = best_end as i32;
            while cur >= 0 {
                let cu = cur as usize;
                kept.push((cands[cu].ref_off, cands[cu].tgt_off));
                anchor_map.insert(cands[cu].ref_off, cands[cu].tgt_off);
                cur = prev_idx[cu];
            }
            kept.reverse();

            for &r in &uniq_offs {
                if anchor_map.contains_key(&r) {
                    continue;
                }
                let Some(vm) = field_votes.get(&r) else {
                    continue;
                };
                let mut t_lo = 0u32;
                let mut t_hi = u32::MAX;
                for &(ar_off, at_off) in &kept {
                    if ar_off < r {
                        t_lo = at_off;
                    } else if ar_off > r {
                        t_hi = at_off;
                        break;
                    }
                }
                let mut best_t = 0u32;
                let mut best_w = 0u32;
                let mut entries: Vec<(u32, u32)> = vm.iter().map(|(&t, &w)| (t, w)).collect();
                entries.sort_unstable_by_key(|&(t, _)| t);
                for (t, w) in entries {
                    if t <= t_lo || t >= t_hi || w < 2 {
                        continue;
                    }
                    if w > best_w {
                        best_w = w;
                        best_t = t;
                    }
                }
                if best_w >= 2 {
                    anchor_map.insert(r, best_t);
                }
            }
        }

        if anchor_map.is_empty() {
            if c.target_byte_size != 0 && c.target_byte_size != c.byte_size {
                c.has_shifted_fields = true;
            }
            continue;
        }

        let mut sorted_anchors: Vec<(u32, u32)> = anchor_map.iter().map(|(&k, &v)| (k, v)).collect();
        sorted_anchors.sort_unstable();

        let mut has_dom_base_delta = false;
        let mut dom_base_delta = 0i32;
        if !base_delta_votes.is_empty() {
            let mut bw = 0u32;
            let mut sum_bw = 0u32;
            let mut bd_raw = 0u32;
            let mut entries: Vec<(u32, u32)> = base_delta_votes.into_iter().collect();
            entries.sort_unstable_by_key(|&(d, _)| d);
            for (d_raw, w) in entries {
                sum_bw += w;
                if w > bw {
                    bw = w;
                    bd_raw = d_raw;
                }
            }
            if bw >= 6 && bw * 2 > sum_bw {
                has_dom_base_delta = true;
                dom_base_delta = bd_raw as i32;
            }
        }

        let slot_delta = if c.ref_vtable_va != 0 {
            matcher.ztv_info_map.get(&c.ref_vtable_va).map_or(0, |v| v.slot_delta)
        } else {
            0
        };
        let mut any_shift = (c.target_byte_size != 0 && c.target_byte_size != c.byte_size) || slot_delta != 0;
        if !any_shift {
            for &(ra, ta) in &sorted_anchors {
                if ra != ta {
                    any_shift = true;
                    break;
                }
            }
        }
        c.has_shifted_fields = any_shift;
        if any_shift {
            stats.classes_with_field_drift += 1;
        }

        for f in &mut c.fields {
            if let Some(&to) = anchor_map.get(&f.offset) {
                f.target_offset = to;
                f.offset_delta = (to as i32) - (f.offset as i32);
                if to == f.offset {
                    f.offset_status = FieldOffsetStatus::Verified;
                    stats.fields_verified += 1;
                } else {
                    f.offset_status = FieldOffsetStatus::Updated;
                    stats.fields_updated += 1;
                }
                continue;
            }

            let up = sorted_anchors.partition_point(|&(ra, _)| ra <= f.offset);
            if up > 0 && up < sorted_anchors.len() {
                let lo = sorted_anchors[up - 1];
                let hi = sorted_anchors[up];
                let d_lo = (lo.1 as i64) - (lo.0 as i64);
                let d_hi = (hi.1 as i64) - (hi.0 as i64);
                if d_lo == d_hi {
                    let cand = (f.offset as i64) + d_lo;
                    let max_sz = if c.target_byte_size != 0 {
                        c.target_byte_size
                    } else {
                        0x40000
                    };
                    if cand >= 0 && (cand as u32) < max_sz {
                        f.target_offset = cand as u32;
                        f.offset_delta = d_lo as i32;
                        f.offset_status = if d_lo == 0 && !any_shift {
                            FieldOffsetStatus::Verified
                        } else {
                            FieldOffsetStatus::Inferred
                        };
                        stats.fields_inferred += 1;
                        continue;
                    }
                }
            } else if up == 0 && has_dom_base_delta && !sorted_anchors.is_empty() {
                let first = sorted_anchors[0];
                let d_first = (first.1 as i64) - (first.0 as i64);
                if d_first == dom_base_delta as i64 {
                    let cand = (f.offset as i64) + d_first;
                    let max_sz = if c.target_byte_size != 0 {
                        c.target_byte_size
                    } else {
                        0x40000
                    };
                    if cand >= 0 && (cand as u32) < max_sz {
                        f.target_offset = cand as u32;
                        f.offset_delta = d_first as i32;
                        f.offset_status = if d_first == 0 && !any_shift {
                            FieldOffsetStatus::Verified
                        } else {
                            FieldOffsetStatus::Inferred
                        };
                        stats.fields_inferred += 1;
                        continue;
                    }
                }
            }

            f.target_offset = f.offset;
            f.offset_status = FieldOffsetStatus::RefOnly;
        }
    }
}

fn encode_zts(qn: &str) -> String {
    if qn.is_empty() || qn.contains('<') {
        return String::new();
    }
    let parts: Vec<&str> = qn.split("::").filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    let mut res = String::new();
    if parts.len() > 1 {
        res.push('N');
    }
    for p in &parts {
        res.push_str(&p.len().to_string());
        res.push_str(p);
    }
    if parts.len() > 1 {
        res.push('E');
    }
    res
}

/// Validates the output directory policy without modifying the filesystem.
pub fn validate_output_dir_policy(
    out_dir: &Path,
    expected_entries: &[&str],
    overwrite: bool,
) -> Result<(), String> {
    if out_dir.as_os_str().is_empty() {
        return Err("Output directory path cannot be empty".to_string());
    }
    if out_dir.exists() && !out_dir.is_dir() {
        return Err(format!(
            "Output path exists and is not a directory: {}",
            out_dir.display()
        ));
    }
    if !overwrite && out_dir.exists() {
        for entry in expected_entries {
            let p = out_dir.join(entry);
            if p.exists() {
                return Err(format!(
                    "Output already exists: {} (pass --overwrite to replace or choose a new --out directory)",
                    p.display()
                ));
            }
        }
    }
    Ok(())
}

/// Validates policy and safely creates the output directory.
pub fn check_output_dir_policy(
    out_dir: &Path,
    expected_entries: &[&str],
    overwrite: bool,
) -> Result<(), String> {
    validate_output_dir_policy(out_dir, expected_entries, overwrite)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed to create output directory {}: {e}", out_dir.display()))?;
    Ok(())
}

/// Splits a qualified C++ name (`ns::sub::Class`) into `(namespace, short_name)`.
fn split_cpp_qname(qname: &str) -> (&str, &str) {
    if let Some(pos) = qname.rfind("::") {
        (&qname[..pos], &qname[pos + 2..])
    } else {
        ("", qname)
    }
}

/// Lightweight, bounded Itanium C++ ABI symbol demangler for `_Z` names.
pub fn demangle_itanium_symbol(mangled: &str) -> String {
    if !mangled.starts_with("_Z") {
        return mangled.to_string();
    }
    let body = &mangled[2..];
    if let Some(rest) = body.strip_prefix("TV") {
        return format!("vtable for {}", demangle_zts(rest));
    }
    if let Some(rest) = body.strip_prefix("TI") {
        return format!("typeinfo for {}", demangle_zts(rest));
    }
    if let Some(rest) = body.strip_prefix("TS") {
        return format!("typeinfo name for {}", demangle_zts(rest));
    }

    struct Parser<'a> {
        b: &'a [u8],
        s: &'a str,
        pos: usize,
        subs: Vec<String>,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.b.get(self.pos).copied()
        }

        fn read_num(&mut self) -> Option<usize> {
            let start = self.pos;
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == start {
                return None;
            }
            self.s[start..self.pos].parse::<usize>().ok()
        }

        fn read_source_name(&mut self) -> Option<String> {
            let len = self.read_num()?;
            if len == 0 || self.pos + len > self.b.len() {
                return None;
            }
            let out = self.s[self.pos..self.pos + len].to_string();
            self.pos += len;
            Some(out)
        }

        fn parse_unqualified(&mut self, last_comp: &str, depth: usize) -> Option<String> {
            if depth > 16 || self.pos >= self.b.len() {
                return None;
            }
            if let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    return self.read_source_name();
                }
            }
            let two = self.s.get(self.pos..self.pos + 2)?;
            let mapped = match two {
                "C1" | "C2" | "C3" => {
                    self.pos += 2;
                    return Some(if last_comp.is_empty() { "ctor".to_string() } else { last_comp.to_string() });
                }
                "D0" | "D1" | "D2" => {
                    self.pos += 2;
                    return Some(if last_comp.is_empty() { "~dtor".to_string() } else { format!("~{last_comp}") });
                }
                "nw" => "operator new",
                "na" => "operator new[]",
                "dl" => "operator delete",
                "da" => "operator delete[]",
                "eq" => "operator==",
                "ne" => "operator!=",
                "lt" => "operator<",
                "gt" => "operator>",
                "le" => "operator<=",
                "ge" => "operator>=",
                "pl" => "operator+",
                "mi" => "operator-",
                "ml" => "operator*",
                "dv" => "operator/",
                "aS" => "operator=",
                "pL" => "operator+=",
                "mI" => "operator-=",
                "ix" => "operator[]",
                "cl" => "operator()",
                "pt" => "operator->",
                _ => return None,
            };
            self.pos += 2;
            Some(mapped.to_string())
        }

        fn parse_std_sub(&mut self) -> Option<String> {
            let two = self.s.get(self.pos..self.pos + 2)?;
            let out = match two {
                "St" => "std",
                "Sa" => "std::allocator",
                "Sb" => "std::basic_string",
                "Ss" => "std::string",
                "Si" => "std::istream",
                "So" => "std::ostream",
                "Sd" => "std::iostream",
                _ => return None,
            };
            self.pos += 2;
            Some(out.to_string())
        }

        fn parse_sub(&mut self) -> Option<String> {
            if let Some(std_s) = self.parse_std_sub() {
                return Some(std_s);
            }
            if self.peek()? != b'S' {
                return None;
            }
            self.pos += 1;
            if self.peek() == Some(b'_') {
                self.pos += 1;
                return self.subs.first().cloned();
            }
            let start = self.pos;
            while self.pos < self.b.len() && self.b[self.pos] != b'_' {
                self.pos += 1;
            }
            if self.peek() != Some(b'_') {
                return None;
            }
            let num_str = &self.s[start..self.pos];
            self.pos += 1;
            let idx = usize::from_str_radix(num_str, 36).ok()? + 1;
            self.subs.get(idx).cloned()
        }

        fn parse_template_args(&mut self, depth: usize) -> Option<String> {
            if depth > 16 || self.peek() != Some(b'I') {
                return None;
            }
            self.pos += 1;
            let mut args = Vec::new();
            while self.pos < self.b.len() && self.peek() != Some(b'E') {
                if let Some(t) = self.parse_type(depth + 1) {
                    args.push(t);
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'E') {
                self.pos += 1;
            }
            if args.is_empty() {
                None
            } else {
                Some(format!("<{}>", args.join(", ")))
            }
        }

        fn parse_name(&mut self, depth: usize) -> Option<String> {
            if depth > 16 || self.pos >= self.b.len() {
                return None;
            }
            match self.peek()? {
                b'N' => {
                    self.pos += 1;
                    while matches!(self.peek(), Some(b'K' | b'V' | b'r' | b'R' | b'O')) {
                        self.pos += 1;
                    }
                    let mut parts: Vec<String> = Vec::new();
                    if self.peek() == Some(b'S') {
                        if let Some(sub) = self.parse_sub() {
                            parts.push(sub);
                        }
                    }
                    while self.pos < self.b.len() && self.peek() != Some(b'E') {
                        let last = parts.last().map(String::as_str).unwrap_or("");
                        if self.peek() == Some(b'I') {
                            if let Some(ta) = self.parse_template_args(depth + 1) {
                                if let Some(prev) = parts.last_mut() {
                                    prev.push_str(&ta);
                                    self.subs.push(parts.join("::"));
                                    continue;
                                }
                            }
                            break;
                        }
                        let Some(comp) = self.parse_unqualified(last, depth + 1) else {
                            break;
                        };
                        parts.push(comp);
                        self.subs.push(parts.join("::"));
                    }
                    if self.peek() == Some(b'E') {
                        self.pos += 1;
                    }
                    if parts.is_empty() { None } else { Some(parts.join("::")) }
                }
                b'S' => self.parse_sub(),
                _ => {
                    let mut base = self.parse_unqualified("", depth + 1)?;
                    if self.peek() == Some(b'I') {
                        if let Some(ta) = self.parse_template_args(depth + 1) {
                            base.push_str(&ta);
                        }
                    }
                    Some(base)
                }
            }
        }

        fn parse_type(&mut self, depth: usize) -> Option<String> {
            if depth > 16 || self.pos >= self.b.len() {
                return None;
            }
            let c = self.peek()?;
            match c {
                b'v' => { self.pos += 1; Some("void".into()) }
                b'b' => { self.pos += 1; Some("bool".into()) }
                b'c' => { self.pos += 1; Some("char".into()) }
                b'a' => { self.pos += 1; Some("int8_t".into()) }
                b'h' => { self.pos += 1; Some("uint8_t".into()) }
                b's' => { self.pos += 1; Some("int16_t".into()) }
                b't' => { self.pos += 1; Some("uint16_t".into()) }
                b'i' => { self.pos += 1; Some("int32_t".into()) }
                b'j' => { self.pos += 1; Some("uint32_t".into()) }
                b'l' => { self.pos += 1; Some("long".into()) }
                b'm' => { self.pos += 1; Some("unsigned long".into()) }
                b'x' => { self.pos += 1; Some("int64_t".into()) }
                b'y' => { self.pos += 1; Some("uint64_t".into()) }
                b'f' => { self.pos += 1; Some("float".into()) }
                b'd' => { self.pos += 1; Some("double".into()) }
                b'e' => { self.pos += 1; Some("long double".into()) }
                b'z' => { self.pos += 1; Some("...".into()) }
                b'P' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    let s = format!("{inner}*");
                    self.subs.push(s.clone());
                    Some(s)
                }
                b'R' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    let s = format!("{inner}&");
                    self.subs.push(s.clone());
                    Some(s)
                }
                b'O' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    let s = format!("{inner}&&");
                    self.subs.push(s.clone());
                    Some(s)
                }
                b'K' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    let s = format!("const {inner}");
                    self.subs.push(s.clone());
                    Some(s)
                }
                b'S' => self.parse_sub(),
                b'N' | b'0'..=b'9' => {
                    let n = self.parse_name(depth + 1)?;
                    self.subs.push(n.clone());
                    Some(n)
                }
                b'L' => {
                    self.pos += 1;
                    let _ = self.parse_type(depth + 1);
                    let start = self.pos;
                    while self.pos < self.b.len() && self.b[self.pos] != b'E' {
                        self.pos += 1;
                    }
                    let lit = self.s[start..self.pos].to_string();
                    if self.peek() == Some(b'E') {
                        self.pos += 1;
                    }
                    Some(lit)
                }
                _ => None,
            }
        }
    }

    let mut p = Parser {
        b: body.as_bytes(),
        s: body,
        pos: 0,
        subs: Vec::new(),
    };
    let Some(name) = p.parse_name(0) else {
        return mangled.to_string();
    };
    let mut params = Vec::new();
    while p.pos < p.b.len() && params.len() < 16 {
        if let Some(t) = p.parse_type(0) {
            params.push(t);
        } else {
            break;
        }
    }
    if params.is_empty() || (params.len() == 1 && params[0] == "void") {
        format!("{name}()")
    } else {
        format!("{name}({})", params.join(", "))
    }
}

/// Scans `.rodata` for printable null-terminated ASCII strings and returns `(rva, bytes)`.
fn collect_rodata_strings(tgt_elf: &ElfImage) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    if !tgt_elf.has_plaintext_rodata() || tgt_elf.ro_hi <= tgt_elf.ro_lo {
        return out;
    }
    let lo = tgt_elf.va_to_off_or_zero(tgt_elf.ro_lo) as usize;
    let hi = lo
        .saturating_add((tgt_elf.ro_hi - tgt_elf.ro_lo) as usize)
        .min(tgt_elf.mf.size());
    let data = tgt_elf.mf.as_slice();
    if lo == 0 || hi <= lo {
        return out;
    }
    let mut p = lo;
    while p < hi {
        let c = data[p];
        if (0x20..0x7f).contains(&c) {
            let start = p;
            let mut ok = true;
            while p < hi && data[p] != 0 {
                let ch = data[p];
                if ch < 0x20 || ch >= 0x7f {
                    if ch != b'\n' && ch != b'\r' && ch != b'\t' {
                        ok = false;
                        break;
                    }
                }
                p += 1;
            }
            if ok && p < hi && data[p] == 0 && (p - start) >= 4 && (p - start) <= 256 {
                let rva = tgt_elf.va_to_rva(tgt_elf.ro_lo + (start - lo) as u64);
                out.push((rva, data[start..p].to_vec()));
            }
        }
        p += 1;
    }
    out
}

/// Writes `stringliteral.json` from extracted `.rodata` strings.
fn write_rodata_stringliteral_json(str_lit_json_path: &Path, ro_strings: &[(u64, Vec<u8>)]) -> Result<(), String> {
    let mut stw = FastWriter::new(str_lit_json_path)?;
    if ro_strings.is_empty() {
        stw.write("[]\n")?;
    } else {
        stw.write("[\n")?;
        let mut tmp = Vec::new();
        for (i, (rva, bytes)) in ro_strings.iter().enumerate() {
            if i > 0 {
                stw.write(",\n")?;
            }
            tmp.clear();
            tmp.extend_from_slice(b"  {\"value\":");
            append_json_escaped_bytes(&mut tmp, bytes);
            tmp.extend_from_slice(b",\"address\":");
            tmp.extend_from_slice(rva.to_string().as_bytes());
            tmp.push(b'}');
            stw.write_bytes(&tmp)?;
        }
        stw.write("\n]\n")?;
    }
    stw.flush()
}

/// Extracts up to 4 referenced `.rodata` printable strings per FDE using AArch64 ADRP+ADD pairing.
fn extract_fde_string_xref_texts(elf: &ElfImage) -> Vec<Vec<String>> {
    let mut out = vec![Vec::new(); elf.fdes.len()];
    if elf.machine != 183 || elf.fdes.is_empty() || elf.ro_hi <= elf.ro_lo || !elf.has_plaintext_rodata() {
        return out;
    }
    let data = elf.mf.as_slice();
    let mut max_pc_seen = [0u32; 32];
    let mut pages = [0u64; 32];

    for (fi, fde) in elf.fdes.iter().enumerate() {
        let fsz = fde.sig.pc_range;
        if fsz < 12 {
            continue;
        }
        let Some(foff_u64) = elf.va_to_off(fde.func_va) else {
            continue;
        };
        let foff = foff_u64 as usize;
        if foff.saturating_add(fsz as usize) > data.len() {
            continue;
        }
        max_pc_seen.fill(0);
        let mut pc = fde.func_va;
        let insn_count = fsz / 4;
        for idx in 0..insn_count {
            let insn = read_u32_le(data, foff + (idx as usize) * 4);
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                let rd = (insn & 0x1f) as usize;
                let immlo = ((insn >> 29) & 3) as i64;
                let immhi = ((insn >> 5) & 0x7_ffff) as i64;
                let mut imm = (immhi << 2) | immlo;
                if (imm & (1i64 << 20)) != 0 {
                    imm -= 1i64 << 21;
                }
                pages[rd] = ((pc & !0xfffu64) as i64).wrapping_add(imm << 12) as u64;
                max_pc_seen[rd] = idx + 1;
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                let rn = ((insn >> 5) & 0x1f) as usize;
                let tag = max_pc_seen[rn];
                if tag != 0 && (idx + 1 - tag) <= 8 {
                    let mut imm12 = ((insn >> 10) & 0xfff) as u64;
                    if ((insn >> 22) & 1) != 0 {
                        imm12 <<= 12;
                    }
                    let target_va = pages[rn].wrapping_add(imm12);
                    if target_va >= elf.ro_lo && target_va < elf.ro_hi {
                        if let Some(soff_u64) = elf.va_to_off(target_va) {
                            let soff = soff_u64 as usize;
                            if soff < data.len() {
                                let max_read = 96usize.min(data.len() - soff);
                                let mut slen = 0usize;
                                let mut ascii_ok = true;
                                while slen < max_read && data[soff + slen] != 0 {
                                    let c = data[soff + slen];
                                    if c < 0x20 || c >= 0x7f {
                                        ascii_ok = false;
                                        break;
                                    }
                                    slen += 1;
                                }
                                if ascii_ok && slen >= 4 && slen < max_read && data[soff + slen] == 0 {
                                    let s = String::from_utf8_lossy(&data[soff..soff + slen]).into_owned();
                                    if !out[fi].contains(&s) {
                                        out[fi].push(s);
                                        if out[fi].len() >= 4 {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            pc += 4;
        }
    }
    out
}

/// Links `_ZTV` vtable symbols from `ref_elf` onto parsed `DwarfDatabase` classes.
fn link_db_vtables(ref_elf: &ElfImage, db: &mut DwarfDatabase) {
    let mut ref_ztv_by_zts: HashMap<&str, u64> = HashMap::with_capacity(ref_elf.sym_ztvs.len());
    for ztv in &ref_elf.sym_ztvs {
        if ztv.name.len() > 4 && ztv.name.starts_with("_ZTV") {
            ref_ztv_by_zts.insert(&ztv.name[4..], ztv.va);
        }
    }
    for cls in &mut db.classes {
        let zts = encode_zts(&cls.qname);
        if zts.is_empty() {
            continue;
        }
        if let Some(&va) = ref_ztv_by_zts.get(zts.as_str()) {
            cls.ref_vtable_va = va;
            cls.ztv_name = format!("_ZTV{zts}");
        }
    }

    let mut class_idx_by_fn_va: HashMap<u64, usize> = HashMap::new();
    for (ci, cls) in db.classes.iter().enumerate() {
        for m in &cls.methods {
            if m.ref_va != 0 && m.is_virtual {
                class_idx_by_fn_va.insert(m.ref_va, ci);
            }
        }
    }
    let psz = ref_elf.ptr_size();
    for ztv in &ref_elf.sym_ztvs {
        let end_va = ztv.va + ztv.size;
        let mut slot = ztv.va;
        while slot < end_va {
            if let (Some(fva), _) = ref_elf.read_ptr_at(slot) {
                if let Some(&ci) = class_idx_by_fn_va.get(&fva) {
                    let cls = &mut db.classes[ci];
                    if cls.ref_vtable_va == 0 {
                        cls.ref_vtable_va = ztv.va;
                        cls.ztv_name = ztv.name.clone();
                        break;
                    }
                }
            }
            slot += psz;
        }
    }
}

// -----------------------------------------------------------------------------
// Main Entry: DWARF Reference ELF + Target Main ELF -> Il2CppDumper Outputs
// -----------------------------------------------------------------------------
pub fn run_dwarf_to_elf_dump<P: AsRef<Path>>(
    ref_elf_path: P,
    target_elf_path: P,
    out_dir: P,
    explicit_base: u64,
    overwrite: bool,
) -> Result<(), String> {
    let ref_path_str = ref_elf_path.as_ref().display().to_string();
    let tgt_path_str = target_elf_path.as_ref().display().to_string();
    let out_dir_p = out_dir.as_ref();
    validate_output_dir_policy(
        out_dir_p,
        &["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"],
        overwrite,
    )?;

    println!("[*] Loading DWARF reference ELF: {ref_path_str}");
    let mut ref_elf = ElfImage::load(&ref_elf_path, 0)?;
    println!(
        "[+] Ref ELF: {} FDEs, {} dynsym funcs, {} symtab funcs, {} vtables (_ZTV)",
        ref_elf.fdes.len(),
        ref_elf.dyn_funcs.len(),
        ref_elf.sym_funcs_by_name.len(),
        ref_elf.sym_ztvs.len()
    );

    println!("[*] Loading target ELF: {tgt_path_str}");
    let mut tgt_elf = ElfImage::load(&target_elf_path, explicit_base)?;
    println!(
        "[+] Target ELF: {} FDEs, {} dynsym funcs, {} R_AARCH64_RELATIVE relocs ({})",
        tgt_elf.fdes.len(),
        tgt_elf.dyn_funcs.len(),
        tgt_elf.rel_relative.len(),
        if tgt_elf.is_mem_dump { "MemoryDump" } else { "DiskELF" }
    );
    if tgt_elf.is_mem_dump || explicit_base != 0 {
        let out_base = if explicit_base != 0 {
            explicit_base
        } else {
            tgt_elf.image_base
        };
        println!(
            "[*] Dump Base: 0x{:x} | Out VA Base: 0x{:x} | Extracted Runtime _ZTS RTTI VTables: {}",
            tgt_elf.image_base,
            out_base,
            tgt_elf.mem_rtti_vts.len()
        );
    }
    let display_base = if explicit_base != 0 {
        explicit_base
    } else {
        tgt_elf.image_base
    };

    println!("[*] Cross-matching Reference -> Target RVAs...");
    let mut matcher = ElfCrossMatcher::default();
    matcher.match_binaries(&mut ref_elf, &mut tgt_elf);
    let fde_drift = (tgt_elf.fdes.len() as i64) - (ref_elf.fdes.len() as i64);
    println!(
        "[*] Target Text: {}",
        if matcher.target_plaintext {
            "Plaintext AArch64 (ADRP+ADD Strings + RTTI active)"
        } else {
            "Encrypted/Packed on disk (RELA + EH_FRAME structural match active)"
        }
    );
    if fde_drift.abs() > 500 {
        println!(
            "[!] Version Drift Detected: {:+} functions vs DWARF ref ({} -> {})",
            fde_drift,
            if fde_drift > 0 { "DWARF is OLDER" } else { "DWARF is NEWER" },
            if matcher.target_plaintext {
                "verify fields; RTTI + Strings active"
            } else {
                "verify fields on [+N slots] classes"
            }
        );
    }
    let pct = if ref_elf.fdes.is_empty() {
        0.0
    } else {
        100.0 * (matcher.fde_matched_count as f64) / (ref_elf.fdes.len() as f64)
    };
    println!(
        "[+] Matched Anchors: {} (StrXref: {}, RTTI_VT: {}) | VTables: {} (+{} new target) | FDE Funcs: {} / {} ({:.1}%) | VTSlot: {} | Drift: {}",
        matcher.anchor_count,
        matcher.string_anchor_count,
        matcher.rtti_vt_matched_count,
        matcher.vtable_matched_count,
        matcher.target_only_vts.len(),
        matcher.fde_matched_count,
        ref_elf.fdes.len(),
        pct,
        matcher.vt_slot_recovered_count,
        matcher.drift_bracket_count
    );

    println!("[*] Parsing DWARF debug info (.debug_info / .debug_abbrev / .debug_str)...");
    let mut db = DwarfDatabase::default();
    db.parse(&ref_elf)?;
    println!(
        "[+] Parsed {} CUs -> {} unique types/classes/enums, {} free funcs, {} globals",
        db.cu_count,
        db.classes.len(),
        db.free_functions.len(),
        db.globals.len()
    );

    link_db_vtables(&ref_elf, &mut db);

    let mut layout_stats = LayoutRecoveryStats::default();
    if matcher.target_plaintext && ref_elf.has_plaintext_rodata() {
        println!("[*] Verifying class sizes & field offsets via AArch64 consensus LCS...");
        recover_target_layouts(&ref_elf, &tgt_elf, &matcher, &mut db, &mut layout_stats);
        println!(
            "[+] Layout Recovery: {} classes analyzed | Sizes: {} verified ({} changed) | Fields: {} Verified, {} Updated, {} Inferred ({} drifted classes)",
            layout_stats.classes_analyzed,
            layout_stats.sizes_verified,
            layout_stats.sizes_changed,
            layout_stats.fields_verified,
            layout_stats.fields_updated,
            layout_stats.fields_inferred,
            layout_stats.classes_with_field_drift
        );
    }

    check_output_dir_policy(
        out_dir_p,
        &["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"],
        overwrite,
    )?;
    println!("[+] Output directory initialized: {}", out_dir_p.display());
    println!("[*] Processing supported native information (DWARF cross-match)...");

    emit_dwarf_outputs(
        out_dir_p,
        "// DWARF -> ELF Dump generated by CodexLibDumper\n",
        &ref_path_str,
        &tgt_path_str,
        &ref_elf,
        &tgt_elf,
        &matcher,
        &db,
        &layout_stats,
        fde_drift,
        display_base,
    )
}

/// Shared DWARF output emitter (`dump.cs`, `il2cpp.h`, `script.json`, `stringliteral.json`).
#[allow(clippy::too_many_arguments)]
fn emit_dwarf_outputs(
    out_dir_p: &Path,
    header_title: &str,
    ref_path_str: &str,
    tgt_path_str: &str,
    ref_elf: &ElfImage,
    tgt_elf: &ElfImage,
    matcher: &ElfCrossMatcher,
    db: &DwarfDatabase,
    layout_stats: &LayoutRecoveryStats,
    fde_drift: i64,
    display_base: u64,
) -> Result<(), String> {
    let is_stdlib = |c: &DwarfClass| -> bool {
        c.qname.starts_with("std::")
            || c.qname.starts_with("__")
            || c.ns.starts_with("std")
            || c.short_name.starts_with("__")
    };
    let is_internal_free_fn = |m: &DwarfMethod| -> bool {
        m.name.starts_with("std::") || m.name.starts_with("__")
    };

    let mut order: Vec<usize> = (0..db.classes.len())
        .filter(|&i| {
            let c = &db.classes[i];
            (c.is_enum || !c.fields.is_empty() || !c.methods.is_empty() || c.byte_size != 0)
                && !is_stdlib(c)
        })
        .collect();
    order.sort_by(|&a, &b| {
        db.classes[a]
            .ns
            .cmp(&db.classes[b].ns)
            .then_with(|| db.classes[a].short_name.cmp(&db.classes[b].short_name))
    });

    // 1. Emit dump.cs
    let dump_cs_path = out_dir_p.join("dump.cs");
    println!("[*] Generating dump.cs...");
    {
        let mut w = FastWriter::new(&dump_cs_path)?;
        w.write(header_title)?;
        w.write("// DWARF Reference: ")?;
        w.write(&ref_path_str)?;
        w.write("\n// Target Binary:   ")?;
        w.write(&tgt_path_str)?;
        w.write("\n// Target Mode:     ")?;
        if tgt_elf.is_mem_dump {
            w.write("Decrypted MemoryDump (DumpBase: 0x")?;
            w.write_hex_upper(tgt_elf.image_base)?;
            if display_base != 0 && display_base != tgt_elf.image_base {
                w.write(", VA Base: 0x")?;
                w.write_hex_upper(display_base)?;
            }
            w.write(if matcher.target_plaintext {
                ", Plaintext AArch64 + _ZTS RTTI + StringXref)"
            } else {
                ")"
            })?;
        } else {
            w.write(if matcher.target_plaintext {
                "Plaintext ELF"
            } else {
                "Encrypted/Packed ELF on disk (FDE+RELA+Dynsym Structural Match)"
            })?;
            if display_base != 0 {
                w.write(" (VA Base: 0x")?;
                w.write_hex_upper(display_base)?;
                w.write(")")?;
            }
        }
        w.write("\n// Version Drift:   Ref ")?;
        w.write_udec(ref_elf.fdes.len() as u64)?;
        w.write(" FDEs vs Target ")?;
        w.write_udec(tgt_elf.fdes.len() as u64)?;
        w.write(" FDEs (Delta: ")?;
        w.write_dec(fde_drift)?;
        w.write(" funcs)\n// Note:            Filtered STL internals (std::/__*). Fields tagged [Verified]/[Ref: 0x..., +0x...]/[Inferred] reflect Target offsets; TargetVPtr = *obj (_ZTV + 0x10).\n")?;
        w.write("// Matched FDEs:    ")?;
        w.write_udec(matcher.fde_matched_count as u64)?;
        w.write(" / ")?;
        w.write_udec(ref_elf.fdes.len() as u64)?;
        w.write(" | VTables: ")?;
        w.write_udec(matcher.vtable_matched_count as u64)?;
        w.write(" (RTTI: ")?;
        w.write_udec(matcher.rtti_vt_matched_count as u64)?;
        w.write(", NewTargetOnly: ")?;
        w.write_udec(matcher.target_only_vts.len() as u64)?;
        w.write(", VTSlot: ")?;
        w.write_udec(matcher.vt_slot_recovered_count as u64)?;
        w.write(", DriftBracket: ")?;
        w.write_udec(matcher.drift_bracket_count as u64)?;
        w.write(", StrXref: ")?;
        w.write_udec(matcher.string_anchor_count as u64)?;
        w.write(")\n// Layout Recovery: ")?;
        w.write_udec(layout_stats.sizes_verified as u64)?;
        w.write(" Sizes (")?;
        w.write_udec(layout_stats.sizes_changed as u64)?;
        w.write(" changed) | Fields: ")?;
        w.write_udec(layout_stats.fields_verified as u64)?;
        w.write(" Verified, ")?;
        w.write_udec(layout_stats.fields_updated as u64)?;
        w.write(" Updated, ")?;
        w.write_udec(layout_stats.fields_inferred as u64)?;
        w.write(" Inferred\n\n")?;

        for &idx in &order {
            let c = &db.classes[idx];
            w.write("// Namespace: ")?;
            w.write(&c.ns)?;
            w.write("\npublic ")?;
            if c.is_enum {
                w.write("enum ")?;
            } else if c.is_struct && c.methods.is_empty() {
                w.write("struct ")?;
            } else {
                w.write("class ")?;
            }
            w.write(&c.short_name)?;
            if !c.bases.is_empty() {
                w.write(" : ")?;
                for (bi, bname) in c.bases.iter().enumerate() {
                    if bi > 0 {
                        w.write(", ")?;
                    }
                    w.write(bname)?;
                }
            }
            let shown_size = if c.target_byte_size != 0 {
                c.target_byte_size
            } else {
                c.byte_size
            };
            w.write(" // Size: 0x")?;
            w.write_hex_upper(shown_size as u64)?;
            if c.target_byte_size != 0 && c.target_byte_size != c.byte_size {
                w.write(" (Ref: 0x")?;
                w.write_hex_upper(c.byte_size as u64)?;
                w.write(", ")?;
                let sd = (c.target_byte_size as i64) - (c.byte_size as i64);
                if sd > 0 {
                    w.write("+")?;
                }
                w.write_dec(sd)?;
                w.write(")")?;
            }
            let mut class_slot_delta = 0i32;
            if c.ref_vtable_va != 0 {
                if let Some(&ztv_va) = matcher.ztv_map.get(&c.ref_vtable_va) {
                    let ztv_rva = tgt_elf.va_to_rva(ztv_va);
                    let vptr_rva = ztv_rva + 2 * tgt_elf.ptr_size();
                    w.write(" | TargetVPtr: 0x")?;
                    w.write_hex_upper(vptr_rva)?;
                    if display_base != 0 {
                        w.write(" (VA: 0x")?;
                        w.write_hex_upper(display_base + vptr_rva)?;
                        w.write(")")?;
                    }
                    w.write(" | TargetZTV: 0x")?;
                    w.write_hex_upper(ztv_rva)?;
                }
                w.write(" | RefZTV: 0x")?;
                w.write_hex_upper(ref_elf.va_to_rva(c.ref_vtable_va))?;
                if let Some(vit) = matcher.ztv_info_map.get(&c.ref_vtable_va) {
                    class_slot_delta = vit.slot_delta;
                    w.write(" (Slots: ")?;
                    w.write_udec(vit.ref_slots as u64)?;
                    if vit.slot_delta != 0 {
                        w.write(" -> ")?;
                        w.write_udec(vit.tgt_slots as u64)?;
                        w.write(", ")?;
                        if vit.slot_delta > 0 {
                            w.write("+")?;
                        }
                        w.write_dec(vit.slot_delta as i64)?;
                        w.write(" slots DRIFT")?;
                    } else {
                        w.write(" exact")?;
                    }
                    w.write(")")?;
                }
            }
            w.write("\n{\n")?;

            if c.is_enum {
                w.write("\t// Fields\n\tpublic int value__; // 0x0\n")?;
                for ev in &c.enum_vals {
                    w.write("\tpublic const ")?;
                    w.write(&c.short_name)?;
                    w.write(" ")?;
                    w.write(&ev.name)?;
                    w.write(" = ")?;
                    w.write_dec(ev.value)?;
                    w.write("; // 0x0\n")?;
                }
            } else {
                let class_shifted = c.has_shifted_fields
                    || (c.target_byte_size != 0 && c.target_byte_size != c.byte_size)
                    || class_slot_delta != 0;
                if !c.fields.is_empty() {
                    w.write("\t// Fields\n")?;
                    for f in &c.fields {
                        let out_off = if f.offset_status == FieldOffsetStatus::RefOnly {
                            f.offset
                        } else {
                            f.target_offset
                        };
                        w.write("\t")?;
                        w.write(access_str(f.accessibility))?;
                        w.write(" ")?;
                        w.write(&f.type_name)?;
                        w.write(" ")?;
                        w.write(&f.name)?;
                        w.write("; // 0x")?;
                        w.write_hex_upper(out_off as u64)?;
                        if f.is_bit_field {
                            w.write(" (bits ")?;
                            w.write_udec(f.bit_offset as u64)?;
                            w.write("..")?;
                            w.write_udec((f.bit_offset + f.bit_size) as u64)?;
                            w.write(")")?;
                        }
                        if f.offset_status == FieldOffsetStatus::Verified {
                            w.write(" [Verified]")?;
                        } else if f.offset_status == FieldOffsetStatus::Updated
                            || f.offset_status == FieldOffsetStatus::Inferred
                        {
                            w.write(if f.offset_status == FieldOffsetStatus::Inferred {
                                " [Inferred, Ref: 0x"
                            } else {
                                " [Ref: 0x"
                            })?;
                            w.write_hex_upper(f.offset as u64)?;
                            if f.offset_delta != 0 {
                                w.write(if f.offset_delta > 0 { ", +0x" } else { ", -0x" })?;
                                w.write_hex_upper(f.offset_delta.unsigned_abs() as u64)?;
                            }
                            w.write("]")?;
                        } else if class_shifted {
                            w.write(" [RefOnly - class shifted]")?;
                        }
                        w.write("\n")?;
                    }
                }
                if !c.methods.is_empty() {
                    w.write("\n\t// Methods\n")?;
                    for m in &c.methods {
                        let tgt_va = if m.ref_va != 0 {
                            matcher.lookup_fn(m.ref_va)
                        } else {
                            0
                        };
                        let tgt_slot = if m.vtable_slot >= 0 {
                            matcher.resolve_target_slot(c.ref_vtable_va, m.vtable_slot, tgt_va)
                        } else {
                            -1
                        };
                        let write_slot_tags = |w: &mut FastWriter| -> Result<(), String> {
                            if m.vtable_slot < 0 {
                                return Ok(());
                            }
                            if tgt_slot >= 0 {
                                w.write(" [Slot: ")?;
                                w.write_dec(tgt_slot as i64)?;
                                w.write("]")?;
                                if tgt_slot != m.vtable_slot {
                                    w.write(" (RefSlot: ")?;
                                    w.write_dec(m.vtable_slot as i64)?;
                                    w.write(")")?;
                                }
                            } else {
                                w.write(" [RefSlot: ")?;
                                w.write_dec(m.vtable_slot as i64)?;
                                if class_slot_delta != 0 {
                                    w.write(" - unverified")?;
                                }
                                w.write("]")?;
                            }
                            Ok(())
                        };

                        if tgt_va != 0 {
                            let rva = tgt_elf.va_to_rva(tgt_va);
                            let foff = tgt_elf.va_to_off_or_zero(tgt_va);
                            let out_va = display_base + rva;
                            w.write("\t// RVA: 0x")?;
                            w.write_hex_upper(rva)?;
                            w.write(" Offset: 0x")?;
                            w.write_hex_upper(foff)?;
                            w.write(" VA: 0x")?;
                            w.write_hex_upper(out_va)?;
                            if m.ref_va != 0 {
                                w.write(" [Ref: 0x")?;
                                w.write_hex_upper(ref_elf.va_to_rva(m.ref_va))?;
                                w.write("]")?;
                            }
                            write_slot_tags(&mut w)?;
                            if m.ref_va != 0 && matcher.vt_recovered_fns.contains(&m.ref_va) {
                                w.write(" [VTableSlot]")?;
                            }
                            if m.ref_va != 0 && matcher.drift_bracket_fns.contains(&m.ref_va) {
                                w.write(" [Drift]")?;
                            }
                            if m.ref_va != 0 && matcher.string_anchored_fns.contains(&m.ref_va) {
                                w.write(" [StrRef]")?;
                            }
                            w.write("\n")?;
                        } else if m.ref_va != 0 {
                            w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Unmatched RefVA: 0x")?;
                            w.write_hex_upper(ref_elf.va_to_rva(m.ref_va))?;
                            write_slot_tags(&mut w)?;
                            if matcher.vt_recovered_fns.contains(&m.ref_va) {
                                w.write(" [VTableSlot]")?;
                            }
                            if matcher.drift_bracket_fns.contains(&m.ref_va) {
                                w.write(" [Drift]")?;
                            }
                            w.write("\n")?;
                        } else {
                            w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Inline/Abstract")?;
                            write_slot_tags(&mut w)?;
                            w.write("\n")?;
                        }

                        w.write("\t")?;
                        w.write(access_str(m.accessibility))?;
                        if m.is_static {
                            w.write(" static")?;
                        } else if m.is_virtual {
                            w.write(" virtual")?;
                        }
                        w.write(" ")?;
                        w.write(&m.return_type)?;
                        w.write(" ")?;
                        w.write(&m.name)?;
                        w.write("(")?;
                        for (pi, prm) in m.params.iter().enumerate() {
                            if pi > 0 {
                                w.write(", ")?;
                            }
                            w.write(&prm.type_name)?;
                            w.write(" ")?;
                            w.write(&prm.name)?;
                        }
                        w.write(") { }\n")?;
                    }
                }
            }
            w.write("}\n\n")?;
        }

        let has_public_free = db.free_functions.iter().any(|m| !is_internal_free_fn(m));
        if has_public_free {
            w.write("// Namespace: <GlobalFunctions>\npublic static class GlobalFunctions\n{\n\t// Methods\n")?;
            for m in &db.free_functions {
                if is_internal_free_fn(m) {
                    continue;
                }
                let tgt_va = if m.ref_va != 0 {
                    matcher.lookup_fn(m.ref_va)
                } else {
                    0
                };
                if tgt_va != 0 {
                    let rva = tgt_elf.va_to_rva(tgt_va);
                    w.write("\t// RVA: 0x")?;
                    w.write_hex_upper(rva)?;
                    w.write(" Offset: 0x")?;
                    w.write_hex_upper(tgt_elf.va_to_off_or_zero(tgt_va))?;
                    w.write(" VA: 0x")?;
                    w.write_hex_upper(display_base + rva)?;
                    w.write(" [Ref: 0x")?;
                    w.write_hex_upper(ref_elf.va_to_rva(m.ref_va))?;
                    w.write("]")?;
                    if matcher.drift_bracket_fns.contains(&m.ref_va) {
                        w.write(" [Drift]")?;
                    }
                    w.write("\n")?;
                } else {
                    w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Unmatched RefVA: 0x")?;
                    w.write_hex_upper(ref_elf.va_to_rva(m.ref_va))?;
                    w.write("\n")?;
                }
                w.write("\tpublic static ")?;
                w.write(&m.return_type)?;
                w.write(" ")?;
                w.write(&m.name)?;
                w.write("(")?;
                for (pi, prm) in m.params.iter().enumerate() {
                    if pi > 0 {
                        w.write(", ")?;
                    }
                    w.write(&prm.type_name)?;
                    w.write(" ")?;
                    w.write(&prm.name)?;
                }
                w.write(") { }\n")?;
            }
            w.write("}\n\n")?;
        }

        if !db.globals.is_empty() {
            w.write("// Namespace: <GlobalVariables>\npublic static class GlobalVariables\n{\n")?;
            for g in &db.globals {
                w.write("\t// ")?;
                if let Some(&tva) = matcher.obj_map.get(&g.ref_va) {
                    w.write("TargetVA: 0x")?;
                    w.write_hex_upper(tgt_elf.va_to_rva(tva))?;
                    w.write(" | ")?;
                }
                w.write("RefVA: 0x")?;
                w.write_hex_upper(ref_elf.va_to_rva(g.ref_va))?;
                w.write("\n\tpublic static ")?;
                w.write(&g.type_name)?;
                w.write(" ")?;
                w.write(&g.name)?;
                w.write(";\n")?;
            }
            w.write("}\n\n")?;
        }

        if !matcher.target_only_vts.is_empty() {
            w.write("// =============================================================================\n")?;
            w.write("// Target-Only Classes Extracted from Runtime RTTI (Added after DWARF ref)\n")?;
            w.write("// =============================================================================\n\n")?;
            for tv in &matcher.target_only_vts {
                let dname = demangle_zts(&tv.zts);
                w.write("// Namespace: <TargetOnly_RTTI>\npublic class ")?;
                w.write(&dname)?;
                if !tv.base_zts.is_empty() {
                    w.write(" : ")?;
                    w.write(&demangle_zts(&tv.base_zts))?;
                }
                let ztv_rva = tgt_elf.va_to_rva(tv.vt_va);
                let vptr_rva = ztv_rva + 0x10;
                w.write(" // TargetVPtr: 0x")?;
                w.write_hex_upper(vptr_rva)?;
                if display_base != 0 {
                    w.write(" (VA: 0x")?;
                    w.write_hex_upper(display_base + vptr_rva)?;
                    w.write(")")?;
                }
                w.write(" | TargetZTV: 0x")?;
                w.write_hex_upper(ztv_rva)?;
                w.write(" (Slots: ")?;
                w.write_udec(tv.slots.len() as u64)?;
                w.write(")\n{\n\t// Methods\n")?;
                for (s, &slot_va) in tv.slots.iter().enumerate() {
                    if slot_va == 0 {
                        w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // __cxa_pure_virtual [Slot: ")?;
                        w.write_udec(s as u64)?;
                        w.write("]\n")?;
                    } else {
                        let rva = tgt_elf.va_to_rva(slot_va);
                        let foff = tgt_elf.va_to_off_or_zero(slot_va);
                        w.write("\t// RVA: 0x")?;
                        w.write_hex_upper(rva)?;
                        w.write(" Offset: 0x")?;
                        w.write_hex_upper(foff)?;
                        w.write(" VA: 0x")?;
                        w.write_hex_upper(display_base + rva)?;
                        w.write(" [Slot: ")?;
                        w.write_udec(s as u64)?;
                        w.write("]\n")?;
                    }
                    w.write("\tpublic virtual void vfunc_")?;
                    w.write_udec(s as u64)?;
                    w.write("() { }\n")?;
                }
                w.write("}\n\n")?;
            }
        }
        w.flush()?;
    }

    // 2. Emit pure-C valid il2cpp.h, script.json, stringliteral.json
    let il2cpp_h_path = out_dir_p.join("il2cpp.h");
    let script_json_path = out_dir_p.join("script.json");
    let str_lit_json_path = out_dir_p.join("stringliteral.json");
    println!("Generating il2cpp.h, script.json, stringliteral.json...");

    {
        let mut hw = FastWriter::new(&il2cpp_h_path)?;
        hw.write("#pragma once\n#include <stdint.h>\n#include <stddef.h>\n\n#pragma pack(push, 1)\n\n")?;

        let mut seen_struct_names: HashMap<String, u32> = HashMap::new();
        let mut emitted_structs: Vec<(String, usize)> = Vec::with_capacity(order.len());

        for &idx in &order {
            let c = &db.classes[idx];
            let class_size = if c.target_byte_size != 0 {
                c.target_byte_size
            } else {
                c.byte_size
            };
            if is_stdlib(c) || c.is_enum || class_size == 0 {
                continue;
            }
            let base = c_ident(&c.qname);
            let cnt = seen_struct_names.entry(base.clone()).or_insert(0);
            *cnt += 1;
            let cname = if *cnt == 1 {
                base
            } else {
                format!("{base}_{}", *cnt)
            };
            hw.write("typedef struct ")?;
            hw.write(&cname)?;
            hw.write(" ")?;
            hw.write(&cname)?;
            hw.write(";\n")?;
            emitted_structs.push((cname, idx));
        }
        hw.write("\n")?;

        for (cname, idx) in &emitted_structs {
            let c = &db.classes[*idx];
            let class_size = if c.target_byte_size != 0 {
                c.target_byte_size
            } else {
                c.byte_size
            };
            hw.write("struct ")?;
            hw.write(cname)?;
            hw.write(" {\n")?;

            struct HFld {
                off: u32,
                priority: u8,
                field_idx: usize,
            }
            let mut hfields: Vec<HFld> = Vec::with_capacity(c.fields.len());
            for (fi, f) in c.fields.iter().enumerate() {
                if f.is_bit_field {
                    continue;
                }
                let eff_off = if f.offset_status == FieldOffsetStatus::RefOnly {
                    f.offset
                } else {
                    f.target_offset
                };
                if eff_off >= class_size {
                    continue;
                }
                hfields.push(HFld {
                    off: eff_off,
                    priority: if f.offset_status == FieldOffsetStatus::RefOnly {
                        1
                    } else {
                        0
                    },
                    field_idx: fi,
                });
            }
            hfields.sort_by(|a, b| {
                a.off
                    .cmp(&b.off)
                    .then_with(|| a.priority.cmp(&b.priority))
                    .then_with(|| a.field_idx.cmp(&b.field_idx))
            });

            let mut cur_off = 0u32;
            let mut pad_idx = 0u32;
            let mut used_fld: HashSet<String> = HashSet::new();
            for hf in hfields {
                let f = &c.fields[hf.field_idx];
                if hf.off < cur_off {
                    continue;
                }
                if hf.off > cur_off {
                    hw.write("\tuint8_t _pad")?;
                    hw.write_udec(pad_idx as u64)?;
                    pad_idx += 1;
                    hw.write("[")?;
                    hw.write_udec((hf.off - cur_off) as u64)?;
                    hw.write("];\n")?;
                    cur_off = hf.off;
                }
                let mut ct = c_type_from_dwarf(&f.type_name);
                let sz: u32 = match ct {
                    "void*" | "double" | "int64_t" | "uint64_t" => 8,
                    "float" | "int32_t" | "uint32_t" => 4,
                    "int16_t" | "uint16_t" => 2,
                    _ => {
                        ct = "uint8_t";
                        1
                    }
                };
                if cur_off + sz > class_size {
                    continue;
                }
                let mut fnm = c_ident(&f.name);
                if !used_fld.insert(fnm.clone()) {
                    fnm = format!("{fnm}_at_{}", hf.off);
                }
                hw.write("\t")?;
                hw.write(ct)?;
                hw.write(" ")?;
                hw.write(&fnm)?;
                hw.write(";\n")?;
                cur_off += sz;
            }
            if cur_off < class_size {
                hw.write("\tuint8_t _tail_pad[")?;
                hw.write_udec((class_size - cur_off) as u64)?;
                hw.write("];\n")?;
            }
            hw.write("};\n\n")?;
        }
        hw.write("#pragma pack(pop)\n")?;
        hw.flush()?;
    }

    {
        let mut sw = FastWriter::new(&script_json_path)?;
        sw.write("{\n  \"ScriptMethod\": [\n")?;
        let mut all_addrs: Vec<u64> = Vec::with_capacity(matcher.fn_map.len());
        let mut first_m = true;
        let mut tmp = String::new();

        let mut emit_method = |rva: u64, full_name: &str, sig: &str| -> Result<(), String> {
            if !first_m {
                sw.write(",\n")?;
            }
            first_m = false;
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, full_name);
            tmp.push_str(",\"Signature\":");
            append_json_escaped(&mut tmp, sig);
            tmp.push_str(",\"TypeSignature\":\"\"}");
            sw.write(&tmp)?;
            all_addrs.push(rva);
            Ok(())
        };

        for &idx in &order {
            let c = &db.classes[idx];
            if is_stdlib(c) {
                continue;
            }
            for m in &c.methods {
                let tgt_va = if m.ref_va != 0 {
                    matcher.lookup_fn(m.ref_va)
                } else {
                    0
                };
                if tgt_va == 0 {
                    continue;
                }
                let rva = tgt_elf.va_to_rva(tgt_va);
                let mut sig = format!("{} {}::{}(", m.return_type, c.qname, m.name);
                for (pi, prm) in m.params.iter().enumerate() {
                    if pi > 0 {
                        sig.push_str(", ");
                    }
                    sig.push_str(&prm.type_name);
                    sig.push(' ');
                    sig.push_str(&prm.name);
                }
                sig.push(')');
                emit_method(rva, &format!("{}$${}", c.qname, m.name), &sig)?;
            }
        }
        for m in &db.free_functions {
            if is_internal_free_fn(m) {
                continue;
            }
            let tgt_va = if m.ref_va != 0 {
                matcher.lookup_fn(m.ref_va)
            } else {
                0
            };
            if tgt_va == 0 {
                continue;
            }
            let rva = tgt_elf.va_to_rva(tgt_va);
            let mut sig = format!("{} {}(", m.return_type, m.name);
            for (pi, prm) in m.params.iter().enumerate() {
                if pi > 0 {
                    sig.push_str(", ");
                }
                sig.push_str(&prm.type_name);
                sig.push(' ');
                sig.push_str(&prm.name);
            }
            sig.push(')');
            emit_method(rva, &m.name, &sig)?;
        }

        sw.write("\n  ],\n  \"ScriptString\": [],\n  \"ScriptMetadata\": [],\n  \"ScriptMetadataMethod\": [\n")?;
        let mut first_meta = true;
        let mut dyn_objs: Vec<(&String, &DynFuncInfo)> = tgt_elf.dyn_objects.iter().collect();
        dyn_objs.sort_unstable_by_key(|&(nm, _)| nm);
        for (name, st_obj) in dyn_objs {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            let rva = tgt_elf.va_to_rva(st_obj.va);
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, name);
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }
        let mut ztv_syms: Vec<(&String, &u64)> = matcher.ztv_by_sym.iter().collect();
        ztv_syms.sort_unstable_by_key(|&(nm, _)| nm);
        for (nm, &tgt_va) in ztv_syms {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            let rva = tgt_elf.va_to_rva(tgt_va);
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, nm);
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }
        for tv in &matcher.target_only_vts {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            let rva = tgt_elf.va_to_rva(tv.vt_va);
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, &format!("_ZTV{}", tv.zts));
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }

        all_addrs.sort_unstable();
        all_addrs.dedup();
        sw.write("\n  ],\n  \"Addresses\": [\n")?;
        for (i, &addr) in all_addrs.iter().enumerate() {
            if i > 0 {
                sw.write(",\n")?;
            }
            sw.write("    ")?;
            sw.write_udec(addr)?;
        }
        sw.write("\n  ]\n}\n")?;
        sw.flush()?;
    }

    let ro_strings = collect_rodata_strings(tgt_elf);
    write_rodata_stringliteral_json(&str_lit_json_path, &ro_strings)?;
    Ok(())
}

/// Metadata-free standalone ELF analysis & dump generator (supports ELF32/ELF64 across architectures).
pub fn run_standalone_elf_dump<P: AsRef<Path>>(
    target_elf_path: P,
    out_dir: P,
    explicit_base: u64,
    overwrite: bool,
) -> Result<(), String> {
    let tgt_path_str = target_elf_path.as_ref().display().to_string();
    let out_dir_p = out_dir.as_ref();

    println!("[*] Loading target library: {tgt_path_str}");
    let tgt_elf = ElfImage::load(&target_elf_path, explicit_base)?;
    let arch_label = elf_arch_name(tgt_elf.machine, tgt_elf.is64);
    let psz = tgt_elf.ptr_size();
    let display_base = if explicit_base != 0 {
        explicit_base
    } else {
        tgt_elf.image_base
    };
    let text_plain = tgt_elf.target_text_looks_plaintext();
    let rodata_plain = tgt_elf.has_plaintext_rodata();
    println!(
        "[+] Target ELF loaded ({arch_label}, {}, Base: 0x{:x}, {} FDEs, {} dynsym funcs, {} symtab funcs, {} RTTI vtables, {} relocs)",
        if tgt_elf.is_mem_dump { "MemoryDump" } else { "DiskELF" },
        display_base,
        tgt_elf.fdes.len(),
        tgt_elf.dyn_funcs.len(),
        tgt_elf.sym_funcs_by_name.len(),
        tgt_elf.mem_rtti_vts.len(),
        tgt_elf.rel_relative.len()
    );

    println!("[*] Checking metadata availability");
    println!("[!] Metadata skipped (running metadata-free native ELF mode)");
    println!(
        "[!] Unavailable without metadata: IL2CPP global-metadata.dat managed types/fields/string literals, DummyDll generation, and external DWARF cross-version layout recovery"
    );

    let has_self_dwarf = tgt_elf.find_section(".debug_info").is_some()
        && tgt_elf.find_section(".debug_abbrev").is_some();
    if has_self_dwarf {
        println!("[*] Found embedded DWARF sections (.debug_info / .debug_abbrev) in target ELF");
        let mut db = DwarfDatabase::default();
        match db.parse(&tgt_elf) {
            Ok(()) if !db.classes.is_empty() || !db.free_functions.is_empty() => {
                println!(
                    "[+] Embedded DWARF parsed: {} CUs -> {} types/classes/enums, {} free funcs, {} globals",
                    db.cu_count,
                    db.classes.len(),
                    db.free_functions.len(),
                    db.globals.len()
                );
                link_db_vtables(&tgt_elf, &mut db);
                let mut matcher = ElfCrossMatcher::default();
                matcher.target_plaintext = text_plain;
                for cls in &mut db.classes {
                    if cls.ref_vtable_va != 0 {
                        matcher.ztv_map.insert(cls.ref_vtable_va, cls.ref_vtable_va);
                        matcher.vtable_matched_count += 1;
                    }
                    for f in &mut cls.fields {
                        f.target_offset = f.offset;
                        f.offset_status = FieldOffsetStatus::Verified;
                    }
                    for m in &cls.methods {
                        if m.ref_va != 0 {
                            matcher.fn_map.insert(m.ref_va, m.ref_va);
                        }
                    }
                }
                for m in &db.free_functions {
                    if m.ref_va != 0 {
                        matcher.fn_map.insert(m.ref_va, m.ref_va);
                    }
                }
                for g in &db.globals {
                    if g.ref_va != 0 {
                        matcher.obj_map.insert(g.ref_va, g.ref_va);
                    }
                }
                matcher.fde_matched_count = matcher.fn_map.len();

                check_output_dir_policy(
                    out_dir_p,
                    &["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"],
                    overwrite,
                )?;
                println!("[+] Output directory initialized: {}", out_dir_p.display());
                println!("[*] Processing supported native information (embedded DWARF)");
                let layout_stats = LayoutRecoveryStats::default();
                return emit_dwarf_outputs(
                    out_dir_p,
                    "// Standalone DWARF ELF Dump generated by CodexLibDumper\n",
                    &tgt_path_str,
                    &tgt_path_str,
                    &tgt_elf,
                    &tgt_elf,
                    &matcher,
                    &db,
                    &layout_stats,
                    0,
                    display_base,
                );
            }
            Ok(()) => {
                println!("[!] Embedded DWARF contained no classes/functions; continuing with native ELF tables");
            }
            Err(e) => {
                println!("[!] Embedded DWARF parse failed ({e}); continuing with native ELF tables");
            }
        }
    } else {
        println!("[!] Target ELF contains no embedded DWARF (.debug_info); using native ELF tables only");
    }

    let ro_strings = collect_rodata_strings(&tgt_elf);
    let has_native_info = !tgt_elf.mem_rtti_vts.is_empty()
        || !tgt_elf.dyn_funcs.is_empty()
        || !tgt_elf.sym_funcs_by_name.is_empty()
        || !tgt_elf.sym_ztvs.is_empty()
        || !tgt_elf.fdes.is_empty()
        || !tgt_elf.init_array_fns.is_empty()
        || !tgt_elf.dyn_objects.is_empty()
        || !tgt_elf.sym_objects.is_empty()
        || !ro_strings.is_empty();
    if !has_native_info {
        return Err(
            "No supported native analysis data (DWARF, RTTI, dynsym, symtab, eh_frame FDEs, init_array, or rodata strings) found in target ELF"
                .to_string(),
        );
    }

    check_output_dir_policy(
        out_dir_p,
        &["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"],
        overwrite,
    )?;
    println!("[+] Output directory initialized: {}", out_dir_p.display());
    println!("[*] Processing supported native information...");

    let fde_strings = if text_plain && rodata_plain {
        extract_fde_string_xref_texts(&tgt_elf)
    } else {
        vec![Vec::new(); tgt_elf.fdes.len()]
    };

    // Map function VA -> (mangled, demangled, source_tag)
    let mut fn_syms_by_va: HashMap<u64, (String, String, &'static str)> = HashMap::new();
    for (name, info) in &tgt_elf.sym_funcs_by_name {
        let rva = tgt_elf.va_to_rva(info.va);
        let dem = demangle_itanium_symbol(name);
        fn_syms_by_va.entry(rva).or_insert((name.clone(), dem, "SymTab"));
    }
    for (name, info) in &tgt_elf.dyn_funcs {
        let rva = tgt_elf.va_to_rva(info.va);
        let dem = demangle_itanium_symbol(name);
        fn_syms_by_va.entry(rva).or_insert((name.clone(), dem, "DynSym"));
    }

    struct NamedFn {
        rva: u64,
        foff: u64,
        size: u64,
        mangled: String,
        demangled: String,
        source: &'static str,
    }
    let mut named_fns: Vec<NamedFn> = Vec::new();
    let mut seen_named_rvas: HashSet<u64> = HashSet::new();
    for (name, info) in &tgt_elf.dyn_funcs {
        let rva = tgt_elf.va_to_rva(info.va);
        if seen_named_rvas.insert(rva) {
            named_fns.push(NamedFn {
                rva,
                foff: tgt_elf.va_to_off_or_zero(info.va),
                size: info.size,
                mangled: name.clone(),
                demangled: demangle_itanium_symbol(name),
                source: "DynSym",
            });
        }
    }
    for (name, info) in &tgt_elf.sym_funcs_by_name {
        let rva = tgt_elf.va_to_rva(info.va);
        if seen_named_rvas.insert(rva) {
            named_fns.push(NamedFn {
                rva,
                foff: tgt_elf.va_to_off_or_zero(info.va),
                size: info.size,
                mangled: name.clone(),
                demangled: demangle_itanium_symbol(name),
                source: "SymTab",
            });
        }
    }
    named_fns.sort_by_key(|f| f.rva);

    let mut covered_rvas: HashSet<u64> = HashSet::new();
    for f in &named_fns {
        covered_rvas.insert(f.rva);
    }

    // Deduplicate RTTI vtables (from mem_rtti_vts + sym_ztvs)
    struct RttiEntry {
        ztv_rva: u64,
        qname: String,
        base_qname: String,
        zts: String,
        slots: Vec<u64>, // target VAs (0 for pure/extern)
    }
    let mut rtti_entries: Vec<RttiEntry> = Vec::with_capacity(tgt_elf.mem_rtti_vts.len());
    let mut seen_ztv_rvas: HashSet<u64> = HashSet::new();
    for mv in &tgt_elf.mem_rtti_vts {
        let ztv_rva = tgt_elf.va_to_rva(mv.vt_va);
        if !seen_ztv_rvas.insert(ztv_rva) {
            continue;
        }
        for &sva in &mv.slots {
            if sva != 0 {
                covered_rvas.insert(tgt_elf.va_to_rva(sva));
            }
        }
        rtti_entries.push(RttiEntry {
            ztv_rva,
            qname: demangle_zts(&mv.zts),
            base_qname: if mv.base_zts.is_empty() {
                String::new()
            } else {
                demangle_zts(&mv.base_zts)
            },
            zts: mv.zts.clone(),
            slots: mv.slots.clone(),
        });
    }
    for ztv in &tgt_elf.sym_ztvs {
        let ztv_rva = tgt_elf.va_to_rva(ztv.va);
        if !seen_ztv_rvas.insert(ztv_rva) {
            continue;
        }
        let zts = ztv.name.strip_prefix("_ZTV").unwrap_or(&ztv.name).to_string();
        let mut slots = Vec::new();
        let mut sp = ztv.va + 2 * psz;
        let end_va = ztv.va.saturating_add(ztv.size);
        while sp + psz <= end_va {
            let (fn_opt, ext) = tgt_elf.read_ptr_at(sp);
            if let Some(fva) = fn_opt {
                covered_rvas.insert(tgt_elf.va_to_rva(fva));
                slots.push(fva);
            } else if ext {
                slots.push(0);
            } else {
                break;
            }
            sp += psz;
        }
        rtti_entries.push(RttiEntry {
            ztv_rva,
            qname: demangle_zts(&zts),
            base_qname: String::new(),
            zts,
            slots,
        });
    }
    rtti_entries.sort_by(|a, b| a.qname.cmp(&b.qname).then_with(|| a.ztv_rva.cmp(&b.ztv_rva)));

    for &ia_va in &tgt_elf.init_array_fns {
        if ia_va != 0 {
            covered_rvas.insert(tgt_elf.va_to_rva(ia_va));
        }
    }

    let lookup_fde_strings = |rva: u64| -> &[String] {
        let va_direct = tgt_elf.min_vaddr.saturating_add(rva);
        if let Some(&idx) = tgt_elf.fde_idx_by_va.get(&va_direct) {
            return &fde_strings[idx];
        }
        if let Some(&idx) = tgt_elf.fde_idx_by_va.get(&rva) {
            return &fde_strings[idx];
        }
        &[]
    };

    // 1. Emit dump.cs
    let dump_cs_path = out_dir_p.join("dump.cs");
    println!("[*] Generating dump.cs...");
    {
        let mut w = FastWriter::new(&dump_cs_path)?;
        w.write("// Standalone Native ELF Dump generated by CodexLibDumper\n")?;
        w.write("// Target Binary:   ")?;
        w.write(&tgt_path_str)?;
        w.write("\n// Architecture:    ")?;
        w.write(arch_label)?;
        w.write("\n// Target Mode:     ")?;
        if tgt_elf.is_mem_dump {
            w.write("Decrypted MemoryDump (DumpBase: 0x")?;
            w.write_hex_upper(tgt_elf.image_base)?;
            if display_base != 0 && display_base != tgt_elf.image_base {
                w.write(", VA Base: 0x")?;
                w.write_hex_upper(display_base)?;
            }
            w.write(if text_plain {
                ", Plaintext AArch64 + RTTI + StringXref)"
            } else {
                ")"
            })?;
        } else {
            w.write(if text_plain {
                "Plaintext DiskELF"
            } else {
                "Encrypted/Packed DiskELF (RELA + EH_FRAME + DynSym)"
            })?;
            if display_base != 0 {
                w.write(" (VA Base: 0x")?;
                w.write_hex_upper(display_base)?;
                w.write(")")?;
            }
        }
        w.write("\n// Metadata Mode:   Skipped (Metadata-free native ELF analysis)\n")?;
        w.write("// Unavailable:     IL2CPP managed classes/fields/DummyDll, external DWARF class layouts\n")?;
        w.write("// Native Stats:    RTTI VTables: ")?;
        w.write_udec(rtti_entries.len() as u64)?;
        w.write(" | Named Funcs: ")?;
        w.write_udec(named_fns.len() as u64)?;
        w.write(" | FDEs: ")?;
        w.write_udec(tgt_elf.fdes.len() as u64)?;
        w.write(" | InitArray: ")?;
        w.write_udec(tgt_elf.init_array_fns.len() as u64)?;
        w.write(" | Strings: ")?;
        w.write_udec(ro_strings.len() as u64)?;
        w.write("\n\n")?;

        for r in &rtti_entries {
            let (ns, short_name) = split_cpp_qname(&r.qname);
            w.write("// Namespace: ")?;
            w.write(if ns.is_empty() { "<Global_RTTI>" } else { ns })?;
            w.write("\npublic class ")?;
            w.write(short_name)?;
            if !r.base_qname.is_empty() {
                w.write(" : ")?;
                w.write(&r.base_qname)?;
            }
            let vptr_rva = r.ztv_rva + 2 * psz;
            w.write(" // TargetVPtr: 0x")?;
            w.write_hex_upper(vptr_rva)?;
            if display_base != 0 {
                w.write(" (VA: 0x")?;
                w.write_hex_upper(display_base + vptr_rva)?;
                w.write(")")?;
            }
            w.write(" | TargetZTV: 0x")?;
            w.write_hex_upper(r.ztv_rva)?;
            w.write(" (Slots: ")?;
            w.write_udec(r.slots.len() as u64)?;
            w.write(")\n{\n\t// Methods\n")?;
            for (si, &slot_va) in r.slots.iter().enumerate() {
                if slot_va == 0 {
                    w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // __cxa_pure_virtual / external [Slot: ")?;
                    w.write_udec(si as u64)?;
                    w.write("]\n\tpublic virtual void vfunc_")?;
                    w.write_udec(si as u64)?;
                    w.write("() { }\n")?;
                } else {
                    let rva = tgt_elf.va_to_rva(slot_va);
                    let foff = tgt_elf.va_to_off_or_zero(slot_va);
                    w.write("\t// RVA: 0x")?;
                    w.write_hex_upper(rva)?;
                    w.write(" Offset: 0x")?;
                    w.write_hex_upper(foff)?;
                    w.write(" VA: 0x")?;
                    w.write_hex_upper(display_base + rva)?;
                    w.write(" [Slot: ")?;
                    w.write_udec(si as u64)?;
                    w.write("]")?;
                    if let Some((mangled, demangled, src_tag)) = fn_syms_by_va.get(&rva) {
                        w.write(" [")?;
                        w.write(src_tag)?;
                        w.write(": ")?;
                        w.write(mangled)?;
                        w.write("]")?;
                        let strs = lookup_fde_strings(rva);
                        if !strs.is_empty() {
                            w.write(" | Strings: ")?;
                            w.write(&strs.join(" | "))?;
                        }
                        w.write("\n\tpublic virtual void ")?;
                        w.write(&c_ident(demangled))?;
                        w.write("() { } // ")?;
                        w.write(demangled)?;
                        w.write("\n")?;
                    } else {
                        let strs = lookup_fde_strings(rva);
                        if !strs.is_empty() {
                            w.write(" | Strings: ")?;
                            w.write(&strs.join(" | "))?;
                        }
                        w.write("\n\tpublic virtual void vfunc_")?;
                        w.write_udec(si as u64)?;
                        w.write("() { }\n")?;
                    }
                }
            }
            w.write("}\n\n")?;
        }

        if !named_fns.is_empty() {
            w.write("// Namespace: <ExportedAndSymbolFunctions>\npublic static class ExportedFunctions\n{\n\t// Methods\n")?;
            for f in &named_fns {
                w.write("\t// RVA: 0x")?;
                w.write_hex_upper(f.rva)?;
                w.write(" Offset: 0x")?;
                w.write_hex_upper(f.foff)?;
                w.write(" VA: 0x")?;
                w.write_hex_upper(display_base + f.rva)?;
                if f.size != 0 {
                    w.write(" Size: 0x")?;
                    w.write_hex_upper(f.size)?;
                }
                w.write(" [")?;
                w.write(f.source)?;
                w.write("]")?;
                if f.demangled != f.mangled {
                    w.write(" // ")?;
                    w.write(&f.demangled)?;
                }
                let strs = lookup_fde_strings(f.rva);
                if !strs.is_empty() {
                    w.write(" | Strings: ")?;
                    w.write(&strs.join(" | "))?;
                }
                w.write("\n\tpublic static void ")?;
                w.write(&c_ident(&f.mangled))?;
                w.write("() { }\n")?;
            }
            w.write("}\n\n")?;
        }

        if !tgt_elf.init_array_fns.is_empty() {
            w.write("// Namespace: <InitArray>\npublic static class InitArrayFunctions\n{\n\t// Methods\n")?;
            for (idx, &va) in tgt_elf.init_array_fns.iter().enumerate() {
                if va == 0 {
                    continue;
                }
                let rva = tgt_elf.va_to_rva(va);
                w.write("\t// RVA: 0x")?;
                w.write_hex_upper(rva)?;
                w.write(" Offset: 0x")?;
                w.write_hex_upper(tgt_elf.va_to_off_or_zero(va))?;
                w.write(" VA: 0x")?;
                w.write_hex_upper(display_base + rva)?;
                let strs = lookup_fde_strings(rva);
                if !strs.is_empty() {
                    w.write(" | Strings: ")?;
                    w.write(&strs.join(" | "))?;
                }
                w.write("\n\tpublic static void init_")?;
                w.write_udec(idx as u64)?;
                w.write("() { }\n")?;
            }
            w.write("}\n\n")?;
        }

        if !tgt_elf.dyn_objects.is_empty() || !tgt_elf.sym_objects.is_empty() {
            w.write("// Namespace: <GlobalObjects>\npublic static class GlobalObjects\n{\n")?;
            let mut objs: Vec<(u64, u64, &str)> = Vec::new();
            for (nm, info) in &tgt_elf.dyn_objects {
                objs.push((tgt_elf.va_to_rva(info.va), info.size, nm.as_str()));
            }
            for s in &tgt_elf.sym_objects {
                objs.push((tgt_elf.va_to_rva(s.va), s.size, s.name.as_str()));
            }
            objs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(b.2)));
            objs.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);
            for (rva, sz, nm) in objs {
                w.write("\t// RVA: 0x")?;
                w.write_hex_upper(rva)?;
                w.write(" VA: 0x")?;
                w.write_hex_upper(display_base + rva)?;
                if sz != 0 {
                    w.write(" Size: 0x")?;
                    w.write_hex_upper(sz)?;
                }
                w.write("\n\tpublic static IntPtr ")?;
                w.write(&c_ident(nm))?;
                w.write(";\n")?;
            }
            w.write("}\n\n")?;
        }

        let unmapped_fdes: Vec<usize> = tgt_elf
            .fdes
            .iter()
            .enumerate()
            .filter_map(|(i, fde)| {
                let rva = tgt_elf.va_to_rva(fde.func_va);
                if covered_rvas.contains(&rva) { None } else { Some(i) }
            })
            .collect();
        if !unmapped_fdes.is_empty() {
            w.write("// Namespace: <StrippedFunctions>\npublic static class StrippedFunctions\n{\n\t// Methods\n")?;
            for fi in unmapped_fdes {
                let fde = &tgt_elf.fdes[fi];
                let rva = tgt_elf.va_to_rva(fde.func_va);
                let foff = tgt_elf.va_to_off_or_zero(fde.func_va);
                w.write("\t// RVA: 0x")?;
                w.write_hex_upper(rva)?;
                w.write(" Offset: 0x")?;
                w.write_hex_upper(foff)?;
                w.write(" VA: 0x")?;
                w.write_hex_upper(display_base + rva)?;
                w.write(" Size: 0x")?;
                w.write_hex_upper(fde.sig.pc_range as u64)?;
                if !fde_strings[fi].is_empty() {
                    w.write(" | Strings: ")?;
                    w.write(&fde_strings[fi].join(" | "))?;
                }
                w.write("\n\tpublic static void sub_")?;
                w.write_hex_upper(rva)?;
                w.write("() { }\n")?;
            }
            w.write("}\n\n")?;
        }
        w.flush()?;
    }

    // 2. Emit il2cpp.h (native RTTI vtable types only; never fabricate fields)
    let il2cpp_h_path = out_dir_p.join("il2cpp.h");
    println!("[*] Generating il2cpp.h...");
    {
        let mut hw = FastWriter::new(&il2cpp_h_path)?;
        hw.write("#pragma once\n#include <stdint.h>\n#include <stddef.h>\n\n")?;
        hw.write("// Metadata-free native ELF header generated by CodexLibDumper\n")?;
        hw.write("// Note: Non-virtual member fields are unavailable without DWARF or global-metadata.dat\n\n")?;
        let mut seen_names: HashMap<String, u32> = HashMap::new();
        for r in &rtti_entries {
            let base = c_ident(&r.qname);
            let cnt = seen_names.entry(base.clone()).or_insert(0);
            *cnt += 1;
            let cname = if *cnt == 1 { base } else { format!("{base}_{}", *cnt) };
            hw.write("typedef struct ")?;
            hw.write(&cname)?;
            hw.write(" ")?;
            hw.write(&cname)?;
            hw.write(";\nstruct ")?;
            hw.write(&cname)?;
            hw.write("_VTable {\n")?;
            for si in 0..r.slots.len().max(1) {
                hw.write("\tvoid* slot_")?;
                hw.write_udec(si as u64)?;
                hw.write(";\n")?;
            }
            hw.write("};\nstruct ")?;
            hw.write(&cname)?;
            hw.write(" {\n\tstruct ")?;
            hw.write(&cname)?;
            hw.write("_VTable* vptr;\n};\n\n")?;
        }
        hw.flush()?;
    }

    // 3. Emit script.json
    let script_json_path = out_dir_p.join("script.json");
    println!("[*] Generating script.json...");
    {
        let mut sw = FastWriter::new(&script_json_path)?;
        sw.write("{\n  \"ScriptMethod\": [\n")?;
        let mut all_addrs: Vec<u64> = Vec::with_capacity(named_fns.len() + tgt_elf.fdes.len());
        let mut first_m = true;
        let mut tmp = String::new();

        let mut emit_m = |rva: u64, name: &str, sig: &str| -> Result<(), String> {
            if !first_m {
                sw.write(",\n")?;
            }
            first_m = false;
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, name);
            tmp.push_str(",\"Signature\":");
            append_json_escaped(&mut tmp, sig);
            tmp.push_str(",\"TypeSignature\":\"\"}");
            sw.write(&tmp)?;
            all_addrs.push(rva);
            Ok(())
        };

        for f in &named_fns {
            emit_m(f.rva, &f.mangled, &f.demangled)?;
        }
        for r in &rtti_entries {
            for (si, &sva) in r.slots.iter().enumerate() {
                if sva == 0 {
                    continue;
                }
                let rva = tgt_elf.va_to_rva(sva);
                if seen_named_rvas.contains(&rva) {
                    continue;
                }
                let mname = format!("{}$$vfunc_{si}", r.qname);
                emit_m(rva, &mname, &format!("void {}::vfunc_{si}()", r.qname))?;
            }
        }
        for (idx, &va) in tgt_elf.init_array_fns.iter().enumerate() {
            if va == 0 {
                continue;
            }
            let rva = tgt_elf.va_to_rva(va);
            if seen_named_rvas.contains(&rva) {
                continue;
            }
            emit_m(rva, &format!("init_array_{idx}"), &format!("void init_array_{idx}()"))?;
        }
        for fde in &tgt_elf.fdes {
            let rva = tgt_elf.va_to_rva(fde.func_va);
            if covered_rvas.contains(&rva) {
                continue;
            }
            let nm = format!("sub_{rva:X}");
            emit_m(rva, &nm, &format!("void {nm}()"))?;
        }

        sw.write("\n  ],\n  \"ScriptString\": [\n")?;
        let mut str_buf = Vec::new();
        for (si, (rva, bytes)) in ro_strings.iter().enumerate() {
            if si > 0 {
                sw.write(",\n")?;
            }
            str_buf.clear();
            str_buf.extend_from_slice(b"    {\"Address\":");
            str_buf.extend_from_slice(rva.to_string().as_bytes());
            str_buf.extend_from_slice(b",\"Value\":");
            append_json_escaped_bytes(&mut str_buf, bytes);
            str_buf.push(b'}');
            sw.write_bytes(&str_buf)?;
        }

        sw.write("\n  ],\n  \"ScriptMetadata\": [],\n  \"ScriptMetadataMethod\": [\n")?;
        let mut first_meta = true;
        let mut dyn_objs: Vec<(&String, &DynFuncInfo)> = tgt_elf.dyn_objects.iter().collect();
        dyn_objs.sort_unstable_by_key(|&(nm, _)| nm);
        for (name, info) in dyn_objs {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            let rva = tgt_elf.va_to_rva(info.va);
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, name);
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }
        let mut sym_objs: Vec<&SymTabEntry> = tgt_elf.sym_objects.iter().collect();
        sym_objs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        for s in sym_objs {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            let rva = tgt_elf.va_to_rva(s.va);
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, &s.name);
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }
        for r in &rtti_entries {
            if !first_meta {
                sw.write(",\n")?;
            }
            first_meta = false;
            tmp.clear();
            tmp.push_str("    {\"Address\":");
            tmp.push_str(&r.ztv_rva.to_string());
            tmp.push_str(",\"Name\":");
            append_json_escaped(&mut tmp, &format!("_ZTV{}", r.zts));
            tmp.push_str(",\"MethodAddress\":");
            tmp.push_str(&r.ztv_rva.to_string());
            tmp.push('}');
            sw.write(&tmp)?;
        }

        all_addrs.sort_unstable();
        all_addrs.dedup();
        sw.write("\n  ],\n  \"Addresses\": [\n")?;
        for (i, &addr) in all_addrs.iter().enumerate() {
            if i > 0 {
                sw.write(",\n")?;
            }
            sw.write("    ")?;
            sw.write_udec(addr)?;
        }
        sw.write("\n  ]\n}\n")?;
        sw.flush()?;
    }

    // 4. Emit stringliteral.json
    let str_lit_json_path = out_dir_p.join("stringliteral.json");
    println!("[*] Generating stringliteral.json...");
    write_rodata_stringliteral_json(&str_lit_json_path, &ro_strings)?;

    Ok(())
}
