use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::raw::{c_char, c_double, c_int};
use std::path::Path;

use crate::codex_metadata::{
    CodeXTypeDefinition, Il2CppArrayType64, Il2CppBinary, Il2CppGenericClass64,
    Il2CppGenericInst64, Il2CppType64, Il2CppTypeEnum, Metadata,
};

extern "C" {
    fn snprintf(s: *mut c_char, n: usize, format: *const c_char, ...) -> c_int;
}

// -----------------------------------------------------------------------------
// Fast Buffered File Writer
// -----------------------------------------------------------------------------
pub struct FastWriter {
    w: BufWriter<File>,
}

impl FastWriter {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let p = path.as_ref();
        let file = File::create(p).map_err(|_| format!("Cannot open output file: {}", p.display()))?;
        Ok(Self {
            w: BufWriter::with_capacity(1 << 20, file),
        })
    }

    #[inline]
    pub fn write_bytes(&mut self, b: &[u8]) -> Result<(), String> {
        self.w.write_all(b).map_err(|e| format!("Write failed: {e}"))
    }

    #[inline]
    pub fn write(&mut self, s: &str) -> Result<(), String> {
        self.write_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_char(&mut self, c: u8) -> Result<(), String> {
        self.write_bytes(&[c])
    }

    #[inline]
    pub fn write_hex(&mut self, v: u64) -> Result<(), String> {
        let mut buf = [0u8; 16];
        let s = fmt_hex_u64(v, false, &mut buf);
        self.write_bytes(s)
    }

    #[inline]
    pub fn write_hex_upper(&mut self, v: u64) -> Result<(), String> {
        let mut buf = [0u8; 16];
        let s = fmt_hex_u64(v, true, &mut buf);
        self.write_bytes(s)
    }

    #[inline]
    pub fn write_dec(&mut self, v: i64) -> Result<(), String> {
        let mut buf = [0u8; 24];
        let s = fmt_i64(v, &mut buf);
        self.write_bytes(s)
    }

    #[inline]
    pub fn write_udec(&mut self, v: u64) -> Result<(), String> {
        let mut buf = [0u8; 24];
        let s = fmt_u64(v, &mut buf);
        self.write_bytes(s)
    }

    pub fn flush(&mut self) -> Result<(), String> {
        self.w.flush().map_err(|e| format!("Flush failed: {e}"))
    }
}

#[inline]
fn fmt_hex_u64(mut v: u64, upper: bool, buf: &mut [u8; 16]) -> &[u8] {
    if v == 0 {
        buf[15] = b'0';
        return &buf[15..];
    }
    let digits = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut i = 16;
    while v > 0 {
        i -= 1;
        buf[i] = digits[(v & 0xf) as usize];
        v >>= 4;
    }
    &buf[i..]
}

#[inline]
fn fmt_u64(mut v: u64, buf: &mut [u8; 24]) -> &[u8] {
    if v == 0 {
        buf[23] = b'0';
        return &buf[23..];
    }
    let mut i = 24;
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &buf[i..]
}

#[inline]
fn fmt_i64(v: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = v < 0;
    let mut mag = v.wrapping_neg() as u64;
    if !neg {
        mag = v as u64;
    }
    if mag == 0 {
        buf[23] = b'0';
        return &buf[23..];
    }
    let mut i = 24;
    while mag > 0 {
        i -= 1;
        buf[i] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

// -----------------------------------------------------------------------------
// Name & JSON Escaping Helpers
// -----------------------------------------------------------------------------
pub fn append_json_escaped_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &c in bytes {
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(c >> 4) as usize],
                    HEX[(c & 0xf) as usize],
                ]);
            }
            _ => out.push(c),
        }
    }
    out.push(b'"');
}

#[inline]
pub fn append_json_escaped(out: &mut String, sv: &str) {
    let mut buf = Vec::with_capacity(sv.len() + 4);
    append_json_escaped_bytes(&mut buf, sv.as_bytes());
    out.push_str(&String::from_utf8_lossy(&buf));
}

fn is_c_keyword(s: &str) -> bool {
    matches!(
        s,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "bool"
            | "true"
            | "false"
            | "class"
            | "public"
            | "private"
            | "protected"
            | "virtual"
            | "namespace"
            | "using"
            | "template"
            | "typename"
            | "operator"
            | "new"
            | "delete"
            | "this"
            | "throw"
            | "try"
            | "catch"
            | "NULL"
            | "asm"
            | "typeof"
    )
}

pub fn sanitize_c_ident(sv: &str) -> String {
    if sv.is_empty() {
        return "_".to_string();
    }
    let bytes = sv.as_bytes();
    let mut out = String::with_capacity(bytes.len() + 4);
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
    if is_c_keyword(&out) {
        out.push('_');
    }
    out
}

fn format_c_float(f: f32) -> String {
    let mut buf = [0u8; 64];
    let n = unsafe {
        snprintf(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            b"%.9gf\0".as_ptr() as *const c_char,
            f as c_double,
        )
    };
    if n <= 0 {
        return "0f".to_string();
    }
    let len = (n as usize).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

fn format_c_double(d: f64) -> String {
    let mut buf = [0u8; 64];
    let n = unsafe {
        snprintf(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            b"%.17g\0".as_ptr() as *const c_char,
            d as c_double,
        )
    };
    if n <= 0 {
        return "0".to_string();
    }
    let len = (n as usize).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

// -----------------------------------------------------------------------------
// Executor: Resolves CodeX Metadata + Binary Types, Names, Generics, Offsets
// -----------------------------------------------------------------------------
pub struct Executor<'a> {
    pub meta: &'a Metadata,
    pub bin: &'a Il2CppBinary,
    pub raw_names: Vec<String>,
}

impl<'a> Executor<'a> {
    pub fn new(meta: &'a Metadata, bin: &'a Il2CppBinary) -> Self {
        let mut raw_names = Vec::with_capacity(meta.type_defs.len());
        for td in &meta.type_defs {
            raw_names.push(meta.get_string(td.name_index));
        }
        Self {
            meta,
            bin,
            raw_names,
        }
    }

    #[inline]
    pub fn get_type(&self, type_idx: i32) -> Option<&Il2CppType64> {
        if type_idx < 0 {
            return None;
        }
        self.bin.types.get(type_idx as usize)
    }

    pub fn get_type_def_from_type(&self, t: &Il2CppType64) -> Option<(i32, &CodeXTypeDefinition)> {
        let idx: i32 = match t.ty() {
            Il2CppTypeEnum::Void
            | Il2CppTypeEnum::Boolean
            | Il2CppTypeEnum::Char
            | Il2CppTypeEnum::I1
            | Il2CppTypeEnum::U1
            | Il2CppTypeEnum::I2
            | Il2CppTypeEnum::U2
            | Il2CppTypeEnum::I4
            | Il2CppTypeEnum::U4
            | Il2CppTypeEnum::I8
            | Il2CppTypeEnum::U8
            | Il2CppTypeEnum::R4
            | Il2CppTypeEnum::R8
            | Il2CppTypeEnum::String
            | Il2CppTypeEnum::TypedByRef
            | Il2CppTypeEnum::I
            | Il2CppTypeEnum::U
            | Il2CppTypeEnum::Object
            | Il2CppTypeEnum::ValueType
            | Il2CppTypeEnum::Class => t.data as i32,
            Il2CppTypeEnum::GenericInst => {
                let gc = self.bin.read_va::<Il2CppGenericClass64>(t.data)?;
                gc.type_definition_index as i32
            }
            _ => -1,
        };
        if idx < 0 {
            return None;
        }
        self.meta.type_defs.get(idx as usize).map(|td| (idx, td))
    }

    #[inline]
    pub fn strip_backtick(name: &str) -> &str {
        match name.find('`') {
            Some(pos) => &name[..pos],
            None => name,
        }
    }

    pub fn get_generic_inst_args(&self, gi: &Il2CppGenericInst64, full_name: bool) -> String {
        if gi.type_argc == 0 || gi.type_argc > 64 {
            return String::new();
        }
        let Some(argv) = self.bin.read_va_vec::<u64>(gi.type_argv, gi.type_argc as usize) else {
            return String::new();
        };
        let mut res = String::from("<");
        for (i, &ptr) in argv.iter().enumerate() {
            if i > 0 {
                res.push_str(", ");
            }
            if let Some(at) = self.bin.read_va::<Il2CppType64>(ptr) {
                res.push_str(&self.get_type_name(&at, false, full_name, 0));
            } else {
                res.push_str("object");
            }
        }
        res.push('>');
        res
    }

    pub fn get_type_def_name(
        &self,
        td_idx: i32,
        add_namespace: bool,
        generic_parameter: bool,
        omit_backtick: bool,
    ) -> String {
        if td_idx < 0 || (td_idx as usize) >= self.meta.type_defs.len() {
            return "object".to_string();
        }
        let td = &self.meta.type_defs[td_idx as usize];
        let mut prefix = String::new();
        if td.declaring_type_index >= 0 {
            if let Some(dt) = self.get_type(td.declaring_type_index) {
                if let Some((parent_td_idx, _)) = self.get_type_def_from_type(dt) {
                    prefix = self.get_type_def_name(parent_td_idx, add_namespace, false, omit_backtick);
                    prefix.push('.');
                }
            }
        } else if add_namespace {
            let ns = self.meta.get_string(td.namespace_index);
            if !ns.is_empty() {
                prefix = ns;
                prefix.push('.');
            }
        }

        let mut name = self.raw_names[td_idx as usize].clone();
        if generic_parameter && td.generic_container_index != 0xffff {
            if let Some(gc) = self
                .meta
                .generic_containers
                .get(td.generic_container_index as usize)
            {
                if omit_backtick {
                    name = Self::strip_backtick(&name).to_string();
                }
                name.push('<');
                for i in 0..gc.type_argc {
                    if i > 0 {
                        name.push_str(", ");
                    }
                    let gp_idx = (gc.generic_parameter_start as usize).saturating_add(i as usize);
                    if let Some(gp) = self.meta.generic_params.get(gp_idx) {
                        name.push_str(&self.meta.get_string(gp.name_index));
                    } else {
                        name.push('T');
                    }
                }
                name.push('>');
            }
        }
        prefix.push_str(&name);
        prefix
    }

    pub fn get_type_name(
        &self,
        t: &Il2CppType64,
        add_namespace: bool,
        is_nested: bool,
        depth: i32,
    ) -> String {
        if depth > 32 {
            return "object".to_string();
        }
        match t.ty() {
            Il2CppTypeEnum::Void => "void".to_string(),
            Il2CppTypeEnum::Boolean => "bool".to_string(),
            Il2CppTypeEnum::Char => "char".to_string(),
            Il2CppTypeEnum::I1 => "sbyte".to_string(),
            Il2CppTypeEnum::U1 => "byte".to_string(),
            Il2CppTypeEnum::I2 => "short".to_string(),
            Il2CppTypeEnum::U2 => "ushort".to_string(),
            Il2CppTypeEnum::I4 => "int".to_string(),
            Il2CppTypeEnum::U4 => "uint".to_string(),
            Il2CppTypeEnum::I8 => "long".to_string(),
            Il2CppTypeEnum::U8 => "ulong".to_string(),
            Il2CppTypeEnum::R4 => "float".to_string(),
            Il2CppTypeEnum::R8 => "double".to_string(),
            Il2CppTypeEnum::String => "string".to_string(),
            Il2CppTypeEnum::Object => "object".to_string(),
            Il2CppTypeEnum::I => if add_namespace { "System.IntPtr" } else { "IntPtr" }.to_string(),
            Il2CppTypeEnum::U => if add_namespace { "System.UIntPtr" } else { "UIntPtr" }.to_string(),
            Il2CppTypeEnum::TypedByRef => {
                if add_namespace {
                    "System.TypedReference"
                } else {
                    "TypedReference"
                }
                .to_string()
            }
            Il2CppTypeEnum::Ptr => {
                let Some(sub) = self.bin.read_va::<Il2CppType64>(t.data) else {
                    return "void*".to_string();
                };
                format!("{}*", self.get_type_name(&sub, add_namespace, is_nested, depth + 1))
            }
            Il2CppTypeEnum::SzArray => {
                let Some(sub) = self.bin.read_va::<Il2CppType64>(t.data) else {
                    return "object[]".to_string();
                };
                format!("{}[]", self.get_type_name(&sub, add_namespace, is_nested, depth + 1))
            }
            Il2CppTypeEnum::Array => {
                let Some(arr) = self.bin.read_va::<Il2CppArrayType64>(t.data) else {
                    return "object[,]".to_string();
                };
                let elem = if let Some(sub) = self.bin.read_va::<Il2CppType64>(arr.etype) {
                    self.get_type_name(&sub, add_namespace, is_nested, depth + 1)
                } else {
                    "object".to_string()
                };
                let mut brackets = String::with_capacity(arr.rank as usize + 2);
                brackets.push('[');
                for _ in 1..arr.rank {
                    brackets.push(',');
                }
                brackets.push(']');
                format!("{elem}{brackets}")
            }
            Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => {
                let gp_idx = (t.data as u32) as usize;
                if let Some(gp) = self.meta.generic_params.get(gp_idx) {
                    self.meta.get_string(gp.name_index)
                } else {
                    "T".to_string()
                }
            }
            Il2CppTypeEnum::GenericInst => {
                let Some(gc) = self.bin.read_va::<Il2CppGenericClass64>(t.data) else {
                    return "object".to_string();
                };
                let td_idx = gc.type_definition_index as i32;
                if td_idx < 0 || (td_idx as usize) >= self.meta.type_defs.len() {
                    return "object".to_string();
                }
                let base_raw = self.get_type_def_name(td_idx, add_namespace, false, false);
                let base = Self::strip_backtick(&base_raw);
                let args = if let Some(gi) = self.bin.read_va::<Il2CppGenericInst64>(gc.class_inst) {
                    self.get_generic_inst_args(&gi, add_namespace)
                } else {
                    String::new()
                };
                format!("{base}{args}")
            }
            Il2CppTypeEnum::ValueType | Il2CppTypeEnum::Class => {
                let td_idx = t.data as i32;
                if td_idx < 0 || (td_idx as usize) >= self.meta.type_defs.len() {
                    return "object".to_string();
                }
                self.get_type_def_name(td_idx, add_namespace, true, true)
            }
            Il2CppTypeEnum::FnPtr => "IntPtr".to_string(),
            _ => "object".to_string(),
        }
    }

    pub fn get_field_offset(
        &self,
        td_idx: i32,
        field_idx_in_type: i32,
        is_value_type: bool,
        is_static: bool,
    ) -> i32 {
        if td_idx < 0 {
            return -1;
        }
        let Some(&ptr) = self.bin.field_offsets_ptrs.get(td_idx as usize) else {
            return -1;
        };
        if ptr == 0 {
            return -1;
        }
        let Some(offs) = self.bin.read_va_vec::<i32>(ptr, (field_idx_in_type + 1) as usize) else {
            return -1;
        };
        let mut off = offs[field_idx_in_type as usize];
        if is_value_type && !is_static && off >= 16 {
            off -= 16;
        }
        off
    }

    pub fn get_default_value_bytes(&self, type_idx: i32, data_idx: i32) -> Vec<u8> {
        if data_idx < 0 {
            return b"null".to_vec();
        }
        let Some(t) = self.get_type(type_idx) else {
            return Vec::new();
        };
        let mut kind = t.ty();
        if kind == Il2CppTypeEnum::ValueType {
            let td_idx = t.data as i32;
            if td_idx >= 0 {
                if let Some(td) = self.meta.type_defs.get(td_idx as usize) {
                    if td.is_enum() {
                        if let Some(et) = self.get_type(td.element_type_index) {
                            kind = et.ty();
                        }
                    } else {
                        return Vec::new();
                    }
                }
            }
        }
        let off = (self.meta.hdr.field_and_parameter_default_value_data.offset as usize)
            .saturating_add(data_idx as usize);
        if off >= self.meta.file.size() {
            return Vec::new();
        }
        let mf = &self.meta.file;
        match kind {
            Il2CppTypeEnum::Boolean => {
                if mf.read_u8(off) != 0 {
                    b"true".to_vec()
                } else {
                    b"false".to_vec()
                }
            }
            Il2CppTypeEnum::Char => {
                let ch = mf.read_u16(off);
                match ch {
                    0x27 => b"'\\''".to_vec(),
                    0x5c => b"'\\\\'".to_vec(),
                    0 => b"'\\0'".to_vec(),
                    0x0a => b"'\\n'".to_vec(),
                    0x0d => b"'\\r'".to_vec(),
                    0x09 => b"'\\t'".to_vec(),
                    32..=126 => format!("'{}'", (ch as u8) as char).into_bytes(),
                    _ => format!("'\\u{ch:04x}'").into_bytes(),
                }
            }
            Il2CppTypeEnum::I1 => format!("{}", mf.read_i8(off)).into_bytes(),
            Il2CppTypeEnum::U1 => format!("{}", mf.read_u8(off)).into_bytes(),
            Il2CppTypeEnum::I2 => format!("{}", mf.read_i16(off)).into_bytes(),
            Il2CppTypeEnum::U2 => format!("{}", mf.read_u16(off)).into_bytes(),
            Il2CppTypeEnum::I4 => format!("{}", mf.read_i32(off)).into_bytes(),
            Il2CppTypeEnum::U4 => format!("{}", mf.read_u32(off)).into_bytes(),
            Il2CppTypeEnum::I8 => format!("{}", mf.read_i64(off)).into_bytes(),
            Il2CppTypeEnum::U8 => format!("{}", mf.read_u64(off)).into_bytes(),
            Il2CppTypeEnum::R4 => format_c_float(mf.read_f32(off)).into_bytes(),
            Il2CppTypeEnum::R8 => format_c_double(mf.read_f64(off)).into_bytes(),
            Il2CppTypeEnum::String => {
                let len = mf.read_u32(off) as usize;
                if len > 0x100000 || off.saturating_add(4).saturating_add(len) > mf.size() {
                    return b"\"\"".to_vec();
                }
                let sv = &mf.as_slice()[off + 4..off + 4 + len];
                let mut out = Vec::with_capacity(len + 4);
                append_json_escaped_bytes(&mut out, sv);
                out
            }
            _ => Vec::new(),
        }
    }

    pub fn get_custom_attributes(&self, ca_idx: u16) -> Vec<String> {
        let mut res = Vec::new();
        if ca_idx == 0 {
            return res;
        }
        let Some(ai) = self.meta.attributes_info.get(ca_idx as usize) else {
            return res;
        };
        for i in 0..ai.count {
            let pos = (ai.start as usize).saturating_add(i as usize);
            let Some(&type_idx) = self.meta.attribute_types.get(pos) else {
                break;
            };
            if let Some(t) = self.get_type(type_idx) {
                let mut n = self.get_type_name(t, false, false, 0);
                if n.ends_with("Attribute") {
                    n.truncate(n.len() - 9);
                }
                res.push(n);
            }
        }
        res
    }

    pub fn has_attribute(&self, ca_idx: u16, target_attr: &str) -> bool {
        if ca_idx == 0 {
            return false;
        }
        let Some(ai) = self.meta.attributes_info.get(ca_idx as usize) else {
            return false;
        };
        for i in 0..ai.count {
            let pos = (ai.start as usize).saturating_add(i as usize);
            let Some(&type_idx) = self.meta.attribute_types.get(pos) else {
                break;
            };
            if let Some(t) = self.get_type(type_idx) {
                if let Some((td_idx, _)) = self.get_type_def_from_type(t) {
                    if self.raw_names[td_idx as usize] == target_attr {
                        return true;
                    }
                }
            }
        }
        false
    }
}

// -----------------------------------------------------------------------------
// Perfare/Il2CppDumper Exact dump.cs Generator
// -----------------------------------------------------------------------------
pub fn get_type_modifiers(td: &CodeXTypeDefinition) -> String {
    let flags = td.flags;
    let mut out = String::new();
    out.push_str(match flags & 0x07 {
        0 => "internal ",
        1 => "public ",
        2 => "public ",
        3 => "private ",
        4 => "protected ",
        5 => "internal ",
        6 => "private protected ",
        7 => "protected internal ",
        _ => "",
    });
    if (flags & 0x20) != 0 {
        out.push_str("interface ");
    } else if td.is_enum() {
        out.push_str("enum ");
    } else if td.is_value_type() {
        out.push_str("struct ");
    } else if (flags & 0x180) == 0x180 {
        out.push_str("static class ");
    } else if (flags & 0x80) != 0 {
        out.push_str("abstract class ");
    } else if (flags & 0x100) != 0 {
        out.push_str("sealed class ");
    } else {
        out.push_str("class ");
    }
    out
}

pub fn get_method_modifiers(flags: u16, iflags: u16, is_interface: bool) -> String {
    let mut out = String::new();
    let acc = flags & 0x07;
    if !is_interface {
        out.push_str(match acc {
            1 => "private ",
            2 => "private protected ",
            3 => "internal ",
            4 => "protected ",
            5 => "protected internal ",
            6 => "public ",
            _ => "",
        });
        if (flags & 0x10) != 0 {
            out.push_str("static ");
        }
        if (flags & 0x400) != 0 {
            out.push_str("abstract ");
        } else if (flags & 0x20) != 0 && (flags & 0x40) != 0 {
            out.push_str("sealed override ");
        } else if (flags & 0x40) != 0 {
            if (flags & 0x100) == 0x100 {
                out.push_str("virtual ");
            } else {
                out.push_str("override ");
            }
        }
        if (flags & 0x2000) != 0 || (iflags & 0x1000) != 0 {
            out.push_str("extern ");
        }
    } else {
        out.push_str("public abstract ");
    }
    out
}

pub fn get_field_modifiers(attrs: u16) -> String {
    let mut out = String::new();
    out.push_str(match attrs & 0x07 {
        1 => "private ",
        2 => "private protected ",
        3 => "internal ",
        4 => "protected ",
        5 => "protected internal ",
        6 => "public ",
        _ => "",
    });
    if (attrs & 0x40) != 0 {
        out.push_str("const ");
    } else {
        if (attrs & 0x10) != 0 {
            out.push_str("static ");
        }
        if (attrs & 0x20) != 0 {
            out.push_str("readonly ");
        }
    }
    out
}

pub fn format_generic_constraints(ex: &Executor, gc_idx: u16, indent: &str) -> String {
    if gc_idx == 0xffff {
        return String::new();
    }
    let Some(gc) = ex.meta.generic_containers.get(gc_idx as usize) else {
        return String::new();
    };
    let mut out = String::new();
    for i in 0..gc.type_argc {
        let gp_idx = (gc.generic_parameter_start as usize).saturating_add(i as usize);
        let Some(gp) = ex.meta.generic_params.get(gp_idx) else {
            break;
        };
        let mut parts: Vec<String> = Vec::new();
        let is_val = (gp.flags & 0x08) != 0;
        if (gp.flags & 0x04) != 0 {
            parts.push("class".to_string());
        }
        if is_val {
            parts.push("struct".to_string());
        }
        for c in 0..gp.constraints_count {
            let c_idx = (gp.constraints_start as usize).saturating_add(c as usize);
            if let Some(&type_idx) = ex.meta.generic_param_constraints.get(c_idx) {
                if let Some(ct) = ex.get_type(type_idx) {
                    let cn = ex.get_type_name(ct, false, false, 0);
                    if !(is_val && cn == "ValueType") {
                        parts.push(cn);
                    }
                }
            }
        }
        if !is_val && (gp.flags & 0x10) != 0 {
            parts.push("new()".to_string());
        }
        if !parts.is_empty() {
            out.push_str(indent);
            out.push_str("where ");
            out.push_str(&ex.meta.get_string(gp.name_index));
            out.push_str(" : ");
            out.push_str(&parts.join(", "));
        }
    }
    out
}

pub fn generate_dump_cs<P: AsRef<Path>>(ex: &Executor, out_path: P) -> Result<(), String> {
    let mut w = FastWriter::new(out_path)?;
    let m = ex.meta;
    let b = ex.bin;

    for (i, img) in m.images.iter().enumerate() {
        w.write("// Image ")?;
        w.write_udec(i as u64)?;
        w.write(": ")?;
        w.write(&m.get_string(img.name_index))?;
        w.write(" - ")?;
        w.write_dec(img.type_start as i64)?;
        w.write_char(b'\n')?;
    }

    for img in &m.images {
        let end_td = img.type_start.saturating_add(img.type_count as i32);
        let mut td_idx = img.type_start;
        while td_idx < end_td && (td_idx as usize) < m.type_defs.len() {
            if td_idx < 0 {
                td_idx += 1;
                continue;
            }
            let td = &m.type_defs[td_idx as usize];
            let is_interface = (td.flags & 0x20) != 0;
            let is_enum = td.is_enum();
            let is_val = td.is_value_type();

            w.write("\n// Namespace: ")?;
            w.write(&m.get_string(td.namespace_index))?;
            w.write_char(b'\n')?;

            if (td.flags & 0x2000) != 0 {
                w.write("[Serializable]\n")?;
            }
            for attr in ex.get_custom_attributes(td.custom_attribute_index) {
                w.write_char(b'[')?;
                w.write(&attr)?;
                w.write("]\n")?;
            }

            w.write(&get_type_modifiers(td))?;
            let mut own_name = Executor::strip_backtick(&ex.raw_names[td_idx as usize]).to_string();
            if td.generic_container_index != 0xffff {
                if let Some(gc) = m.generic_containers.get(td.generic_container_index as usize) {
                    own_name.push('<');
                    for gi in 0..gc.type_argc {
                        if gi > 0 {
                            own_name.push_str(", ");
                        }
                        let gp_idx = (gc.generic_parameter_start as usize).saturating_add(gi as usize);
                        if let Some(gp) = m.generic_params.get(gp_idx) {
                            own_name.push_str(&m.get_string(gp.name_index));
                        } else {
                            own_name.push('T');
                        }
                    }
                    own_name.push('>');
                }
            }
            w.write(&own_name)?;

            let mut extends: Vec<String> = Vec::new();
            if td.parent_index >= 0 {
                if let Some(pt) = ex.get_type(td.parent_index) {
                    let pn = ex.get_type_name(pt, false, false, 0);
                    if pn != "object" && pn != "ValueType" && pn != "Enum" {
                        extends.push(pn);
                    }
                }
            }
            if is_enum && td.element_type_index >= 0 {
                if let Some(et) = ex.get_type(td.element_type_index) {
                    let en = ex.get_type_name(et, false, false, 0);
                    if en != "int" {
                        extends.push(en);
                    }
                }
            }
            if td.interfaces_count > 0 && td.interfaces_start != 0xffff {
                for ii in 0..td.interfaces_count {
                    let idx = (td.interfaces_start as usize).saturating_add(ii as usize);
                    if let Some(&iface_t_idx) = m.interfaces.get(idx) {
                        if let Some(it) = ex.get_type(iface_t_idx) {
                            extends.push(ex.get_type_name(it, false, false, 0));
                        }
                    }
                }
            }
            if !extends.is_empty() {
                w.write(" : ")?;
                for (k, ex_name) in extends.iter().enumerate() {
                    if k > 0 {
                        w.write(", ")?;
                    }
                    w.write(ex_name)?;
                }
            }

            let constraints = format_generic_constraints(ex, td.generic_container_index, " ");
            if !constraints.is_empty() {
                w.write(&constraints)?;
            }

            w.write(" // TypeDefIndex: ")?;
            w.write_dec(td_idx as i64)?;
            w.write("\n{\n")?;

            // Fields
            if td.field_count > 0 && td.field_start >= 0 {
                w.write("\t// Fields\n")?;
                for fi in 0..td.field_count {
                    let f_global = td.field_start + fi as i32;
                    let Some(fld) = m.fields.get(f_global as usize) else {
                        break;
                    };
                    let ft = ex.get_type(fld.type_index);
                    let attrs = ft.map(|t| t.attrs()).unwrap_or(0);
                    let is_static = (attrs & 0x10) != 0;
                    let is_literal = (attrs & 0x40) != 0;

                    for attr in ex.get_custom_attributes(fld.custom_attribute_index) {
                        w.write("\t[")?;
                        w.write(&attr)?;
                        w.write("]\n")?;
                    }

                    w.write_char(b'\t')?;
                    if is_enum && !is_literal {
                        w.write("public ")?;
                        w.write(&ft.map(|t| ex.get_type_name(t, false, false, 0)).unwrap_or_else(|| "int".to_string()))?;
                        w.write_char(b' ')?;
                        w.write(&m.get_string(fld.name_index))?;
                        w.write("; // 0x0\n")?;
                        continue;
                    }

                    w.write(&get_field_modifiers(attrs))?;
                    w.write(&ft.map(|t| ex.get_type_name(t, false, false, 0)).unwrap_or_else(|| "object".to_string()))?;
                    w.write_char(b' ')?;
                    w.write(&m.get_string(fld.name_index))?;

                    if is_literal {
                        if let Some(dv_entry) = m.field_defaults.get(&f_global) {
                            let dv = ex.get_default_value_bytes(dv_entry.type_index, dv_entry.data_index);
                            if !dv.is_empty() {
                                w.write(" = ")?;
                                w.write_bytes(&dv)?;
                            }
                        }
                        w.write("; // 0x0\n")?;
                    } else {
                        if let Some(dv_entry) = m.field_defaults.get(&f_global) {
                            if dv_entry.data_index < 0 {
                                w.write(" = null")?;
                            }
                        }
                        let off = ex.get_field_offset(td_idx, fi as i32, is_val, is_static);
                        w.write("; // 0x")?;
                        if off >= 0 {
                            w.write_hex_upper(off as u64)?;
                        } else {
                            w.write("0")?;
                        }
                        w.write_char(b'\n')?;
                    }
                }
            }

            // Properties
            if td.property_count > 0 && td.property_start != 0xffff {
                w.write("\n\t// Properties\n")?;
                for pi in 0..td.property_count {
                    let p_global = (td.property_start as usize).saturating_add(pi as usize);
                    let Some(prop) = m.props.get(p_global) else {
                        break;
                    };
                    for attr in ex.get_custom_attributes(prop.custom_attribute_index) {
                        w.write("\t[")?;
                        w.write(&attr)?;
                        w.write("]\n")?;
                    }
                    let gm = if prop.get >= 0 && td.method_start >= 0 {
                        m.methods.get((td.method_start + prop.get as i32) as usize)
                    } else {
                        None
                    };
                    let sm = if prop.set >= 0 && td.method_start >= 0 {
                        m.methods.get((td.method_start + prop.set as i32) as usize)
                    } else {
                        None
                    };

                    w.write_char(b'\t')?;
                    if let Some(gm) = gm {
                        w.write(&get_method_modifiers(gm.flags, gm.iflags, is_interface))?;
                        let rt_name = ex
                            .get_type(gm.return_type)
                            .map(|rt| ex.get_type_name(rt, false, false, 0))
                            .unwrap_or_else(|| "object".to_string());
                        w.write(&rt_name)?;
                    } else if let Some(sm) = sm {
                        w.write(&get_method_modifiers(sm.flags, sm.iflags, is_interface))?;
                        if sm.parameter_count > 0 && sm.parameter_start >= 0 {
                            if let Some(pd) = m.params.get(sm.parameter_start as usize) {
                                let pt_name = ex
                                    .get_type(pd.type_index)
                                    .map(|pt| ex.get_type_name(pt, false, false, 0))
                                    .unwrap_or_else(|| "object".to_string());
                                w.write(&pt_name)?;
                            } else {
                                w.write("object")?;
                            }
                        } else {
                            w.write("object")?;
                        }
                    } else {
                        w.write("public object")?;
                    }
                    w.write_char(b' ')?;
                    w.write(&m.get_string(prop.name_index))?;
                    w.write(" { ")?;
                    if gm.is_some() {
                        w.write("get; ")?;
                    }
                    if sm.is_some() {
                        w.write("set; ")?;
                    }
                    w.write("}\n")?;
                }
            }

            // Events
            if td.event_count > 0 && td.event_start != 0xffff {
                w.write("\n\t// Events\n")?;
                for ei in 0..td.event_count {
                    let e_global = (td.event_start as usize).saturating_add(ei as usize);
                    let Some(ev) = m.events.get(e_global) else {
                        break;
                    };
                    for attr in ex.get_custom_attributes(ev.custom_attribute_index) {
                        w.write("\t[")?;
                        w.write(&attr)?;
                        w.write("]\n")?;
                    }
                    let am = if ev.add >= 0 && td.method_start >= 0 {
                        m.methods.get((td.method_start + ev.add as i32) as usize)
                    } else {
                        None
                    };
                    w.write_char(b'\t')?;
                    if let Some(am) = am {
                        w.write(&get_method_modifiers(am.flags, am.iflags, is_interface))?;
                    } else {
                        w.write("public ")?;
                    }
                    w.write("event ")?;
                    let et_name = ex
                        .get_type(ev.type_index)
                        .map(|et| ex.get_type_name(et, false, false, 0))
                        .unwrap_or_else(|| "EventHandler".to_string());
                    w.write(&et_name)?;
                    w.write_char(b' ')?;
                    w.write(&m.get_string(ev.name_index))?;
                    w.write(";\n")?;
                }
            }

            // Methods
            if td.method_count > 0 && td.method_start >= 0 {
                w.write("\n\t// Methods\n")?;
                for mi in 0..td.method_count {
                    let m_global = td.method_start + mi as i32;
                    let Some(md) = m.methods.get(m_global as usize) else {
                        break;
                    };
                    if mi > 0 {
                        w.write_char(b'\n')?;
                    }

                    for attr in ex.get_custom_attributes(md.custom_attribute_index) {
                        w.write("\t[")?;
                        w.write(&attr)?;
                        w.write("]\n")?;
                    }

                    let va = if md.method_index >= 0 {
                        b.method_pointers.get(md.method_index as usize).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    if va != 0 {
                        let rva = b.va_to_rva(va);
                        let foff = if b.is_mem_dump { rva } else { b.rva_to_disk_offset(rva) };
                        w.write("\t// RVA: 0x")?;
                        w.write_hex_upper(rva)?;
                        w.write(" Offset: 0x")?;
                        w.write_hex_upper(foff)?;
                        w.write(" VA: 0x")?;
                        w.write_hex_upper(va)?;
                    } else {
                        w.write("\t// RVA: -1 Offset: -1")?;
                    }
                    if md.slot != 0xffff {
                        w.write(" Slot: ")?;
                        w.write_udec(md.slot as u64)?;
                    }
                    w.write_char(b'\n')?;

                    w.write_char(b'\t')?;
                    w.write(&get_method_modifiers(md.flags, md.iflags, is_interface))?;
                    let rt_name = ex
                        .get_type(md.return_type)
                        .map(|rt| ex.get_type_name(rt, false, false, 0))
                        .unwrap_or_else(|| "void".to_string());
                    w.write(&rt_name)?;
                    w.write_char(b' ')?;
                    w.write(&m.get_string(md.name_index))?;

                    if md.generic_container_index != 0xffff {
                        if let Some(gc) = m.generic_containers.get(md.generic_container_index as usize) {
                            w.write_char(b'<')?;
                            for gi in 0..gc.type_argc {
                                if gi > 0 {
                                    w.write(", ")?;
                                }
                                let gp_idx = (gc.generic_parameter_start as usize).saturating_add(gi as usize);
                                if let Some(gp) = m.generic_params.get(gp_idx) {
                                    w.write(&m.get_string(gp.name_index))?;
                                } else {
                                    w.write("T")?;
                                }
                            }
                            w.write_char(b'>')?;
                        }
                    }

                    w.write_char(b'(')?;
                    for pi in 0..md.parameter_count {
                        if pi > 0 {
                            w.write(", ")?;
                        }
                        let p_global = md.parameter_start + pi as i32;
                        if p_global < 0 {
                            break;
                        }
                        let Some(pd) = m.params.get(p_global as usize) else {
                            break;
                        };
                        let pt = ex.get_type(pd.type_index);
                        let pattrs = pt.map(|t| t.attrs()).unwrap_or(0);
                        if let Some(pt) = pt {
                            if pt.byref() {
                                if (pattrs & 0x02) != 0 && (pattrs & 0x01) == 0 {
                                    w.write("out ")?;
                                } else if (pattrs & 0x01) != 0 && (pattrs & 0x02) == 0 {
                                    w.write("in ")?;
                                } else {
                                    w.write("ref ")?;
                                }
                            } else if ex.has_attribute(pd.custom_attribute_index, "ParamArrayAttribute") {
                                w.write("params ")?;
                            }
                        } else if ex.has_attribute(pd.custom_attribute_index, "ParamArrayAttribute") {
                            w.write("params ")?;
                        }
                        w.write(&pt.map(|t| ex.get_type_name(t, false, false, 0)).unwrap_or_else(|| "object".to_string()))?;
                        w.write_char(b' ')?;
                        let pname = m.get_string(pd.name_index);
                        if pname.is_empty() {
                            w.write(&format!("param_{pi}"))?;
                        } else {
                            w.write(&pname)?;
                        }
                        if (pattrs & 0x10) != 0 {
                            if let Some(dv_entry) = m.param_defaults.get(&p_global) {
                                let dv = ex.get_default_value_bytes(dv_entry.type_index, dv_entry.data_index);
                                if !dv.is_empty() {
                                    w.write(" = ")?;
                                    w.write_bytes(&dv)?;
                                }
                            }
                        }
                    }
                    w.write(")")?;
                    let mcons = format_generic_constraints(ex, md.generic_container_index, " ");
                    if !mcons.is_empty() {
                        w.write(&mcons)?;
                    }
                    w.write(" { }\n")?;

                    if let Some(specs) = b.method_def_to_specs.get(&m_global) {
                        if !specs.is_empty() {
                            w.write("\t/* GenericInstMethod :\n")?;
                            for &ms_idx in specs {
                                let ms = b.method_specs[ms_idx as usize];
                                let gva = b.method_spec_method_ptrs.get(&ms_idx).copied().unwrap_or(0);
                                let grva = b.va_to_rva(gva);
                                let gfoff = if b.is_mem_dump { grva } else { b.rva_to_disk_offset(grva) };
                                w.write("\t|\n\t|-RVA: 0x")?;
                                w.write_hex_upper(grva)?;
                                w.write(" Offset: 0x")?;
                                w.write_hex_upper(gfoff)?;
                                w.write(" VA: 0x")?;
                                w.write_hex_upper(gva)?;
                                w.write("\n\t|-")?;
                                let cls_raw = ex.get_type_def_name(td_idx, false, false, false);
                                let mut cls_part = Executor::strip_backtick(&cls_raw).to_string();
                                if ms.class_index_index >= 0 {
                                    if let Some(&ptr) = b.generic_insts_ptrs.get(ms.class_index_index as usize) {
                                        if let Some(cgi) = b.read_va::<Il2CppGenericInst64>(ptr) {
                                            cls_part.push_str(&ex.get_generic_inst_args(&cgi, false));
                                        }
                                    }
                                }
                                w.write(&cls_part)?;
                                w.write_char(b'.')?;
                                w.write(&m.get_string(md.name_index))?;
                                if ms.method_index_index >= 0 {
                                    if let Some(&ptr) = b.generic_insts_ptrs.get(ms.method_index_index as usize) {
                                        if let Some(mgi) = b.read_va::<Il2CppGenericInst64>(ptr) {
                                            w.write(&ex.get_generic_inst_args(&mgi, false))?;
                                        }
                                    }
                                }
                                w.write_char(b'\n')?;
                            }
                            w.write("\t*/\n")?;
                        }
                    }
                }
            }

            w.write("}\n")?;
            td_idx += 1;
        }
    }
    w.flush()
}

// -----------------------------------------------------------------------------
// Perfare/Il2CppDumper Exact C Structs (il2cpp.h) & script.json & stringliteral.json
// -----------------------------------------------------------------------------
pub fn get_c_type_from_il2cpp_type(
    ex: &Executor,
    t: &Il2CppType64,
    td_c_safe_names: &[String],
    _for_field: bool,
) -> String {
    if t.byref() {
        let mut deref = *t;
        deref.bits &= !(1u32 << 30);
        return format!("{}*", get_c_type_from_il2cpp_type(ex, &deref, td_c_safe_names, false));
    }
    match t.ty() {
        Il2CppTypeEnum::Void => "void".to_string(),
        Il2CppTypeEnum::Boolean => "bool".to_string(),
        Il2CppTypeEnum::Char => "uint16_t".to_string(),
        Il2CppTypeEnum::I1 => "int8_t".to_string(),
        Il2CppTypeEnum::U1 => "uint8_t".to_string(),
        Il2CppTypeEnum::I2 => "int16_t".to_string(),
        Il2CppTypeEnum::U2 => "uint16_t".to_string(),
        Il2CppTypeEnum::I4 => "int32_t".to_string(),
        Il2CppTypeEnum::U4 => "uint32_t".to_string(),
        Il2CppTypeEnum::I8 => "int64_t".to_string(),
        Il2CppTypeEnum::U8 => "uint64_t".to_string(),
        Il2CppTypeEnum::R4 => "float".to_string(),
        Il2CppTypeEnum::R8 => "double".to_string(),
        Il2CppTypeEnum::String => "System_String_o*".to_string(),
        Il2CppTypeEnum::Object => "Il2CppObject*".to_string(),
        Il2CppTypeEnum::I => "intptr_t".to_string(),
        Il2CppTypeEnum::U => "uintptr_t".to_string(),
        Il2CppTypeEnum::TypedByRef => "Il2CppObject*".to_string(),
        Il2CppTypeEnum::Ptr => {
            if let Some(sub) = ex.bin.read_va::<Il2CppType64>(t.data) {
                format!("{}*", get_c_type_from_il2cpp_type(ex, &sub, td_c_safe_names, false))
            } else {
                "void*".to_string()
            }
        }
        Il2CppTypeEnum::SzArray | Il2CppTypeEnum::Array => {
            let sub = if t.ty() == Il2CppTypeEnum::SzArray {
                ex.bin.read_va::<Il2CppType64>(t.data)
            } else if let Some(arr) = ex.bin.read_va::<Il2CppArrayType64>(t.data) {
                ex.bin.read_va::<Il2CppType64>(arr.etype)
            } else {
                None
            };
            let Some(sub) = sub else {
                return "Il2CppArray*".to_string();
            };
            if let Some((td_idx, std)) = ex.get_type_def_from_type(&sub) {
                if td_idx >= 0 && (td_idx as usize) < td_c_safe_names.len() {
                    if std.generic_container_index == 0xffff && !std.is_enum() {
                        return format!("{}_array*", td_c_safe_names[td_idx as usize]);
                    }
                }
            }
            "Il2CppArray*".to_string()
        }
        Il2CppTypeEnum::ValueType => {
            let td_idx = t.data as i32;
            if td_idx >= 0 && (td_idx as usize) < td_c_safe_names.len() {
                let td = &ex.meta.type_defs[td_idx as usize];
                if td.is_enum() {
                    if let Some(et) = ex.get_type(td.element_type_index) {
                        return get_c_type_from_il2cpp_type(ex, et, td_c_safe_names, false);
                    }
                    return "int32_t".to_string();
                }
                if td.generic_container_index != 0xffff {
                    return "Il2CppObject*".to_string();
                }
                return format!("{}_o", td_c_safe_names[td_idx as usize]);
            }
            "Il2CppObject*".to_string()
        }
        Il2CppTypeEnum::Class => {
            let td_idx = t.data as i32;
            if td_idx >= 0 && (td_idx as usize) < td_c_safe_names.len() {
                let td = &ex.meta.type_defs[td_idx as usize];
                if td.generic_container_index != 0xffff || td.is_enum() {
                    return "Il2CppObject*".to_string();
                }
                return format!("{}_o*", td_c_safe_names[td_idx as usize]);
            }
            "Il2CppObject*".to_string()
        }
        Il2CppTypeEnum::GenericInst | Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => {
            "Il2CppObject*".to_string()
        }
        _ => "void*".to_string(),
    }
}

pub fn get_type_sig_char(ex: &Executor, t: &Il2CppType64) -> u8 {
    if t.byref() {
        return b'i';
    }
    match t.ty() {
        Il2CppTypeEnum::Void => b'v',
        Il2CppTypeEnum::Boolean
        | Il2CppTypeEnum::Char
        | Il2CppTypeEnum::I1
        | Il2CppTypeEnum::U1
        | Il2CppTypeEnum::I2
        | Il2CppTypeEnum::U2
        | Il2CppTypeEnum::I4
        | Il2CppTypeEnum::U4
        | Il2CppTypeEnum::I8
        | Il2CppTypeEnum::U8
        | Il2CppTypeEnum::I
        | Il2CppTypeEnum::U => b'i',
        Il2CppTypeEnum::R4 => b'f',
        Il2CppTypeEnum::R8 => b'd',
        Il2CppTypeEnum::ValueType => {
            let _ = ex;
            b'i'
        }
        _ => b'i',
    }
}

#[derive(Default)]
struct TypeStructMeta {
    static_fields: Vec<(String, String)>,
    inst_fields: Vec<(String, String)>,
    valid: bool,
}

fn emit_fields_and_obj(
    ex: &Executor,
    td_c_safe_names: &[String],
    emitted: &mut [u8],
    ts_meta: &mut [TypeStructMeta],
    hw: &mut FastWriter,
    td_idx: i32,
    depth: i32,
) -> Result<(), String> {
    if td_idx < 0 || (td_idx as usize) >= ex.meta.type_defs.len() {
        return Ok(());
    }
    let idx_u = td_idx as usize;
    if emitted[idx_u] != 0 || depth > 64 {
        return Ok(());
    }
    let td = &ex.meta.type_defs[idx_u];
    if td.generic_container_index != 0xffff || td.is_enum() {
        emitted[idx_u] = 2;
        return Ok(());
    }
    emitted[idx_u] = 1;

    let mut chain: Vec<i32> = Vec::new();
    {
        let mut cur = td_idx;
        let mut seen: HashSet<i32> = HashSet::new();
        while cur >= 0 && (cur as usize) < ex.meta.type_defs.len() && seen.insert(cur) {
            let ctd = &ex.meta.type_defs[cur as usize];
            if ctd.generic_container_index != 0xffff || ctd.is_enum() {
                break;
            }
            if cur != td_idx {
                let rn = &ex.raw_names[cur as usize];
                if rn == "Object" || rn == "ValueType" || rn == "Enum" {
                    break;
                }
            }
            chain.push(cur);
            let mut next_td = -1;
            if ctd.parent_index >= 0 {
                if let Some(pt) = ex.get_type(ctd.parent_index) {
                    if let Some((ptd_idx, _)) = ex.get_type_def_from_type(pt) {
                        next_td = ptd_idx;
                    }
                }
            }
            cur = next_td;
        }
    }
    if chain.len() > 1 {
        emit_fields_and_obj(ex, td_c_safe_names, emitted, ts_meta, hw, chain[1], depth + 1)?;
    }

    let mut meta_out = TypeStructMeta {
        static_fields: Vec::new(),
        inst_fields: Vec::new(),
        valid: true,
    };
    let mut f_used: HashMap<String, i32> = HashMap::new();
    for &c_td in chain.iter().rev() {
        let ctd = &ex.meta.type_defs[c_td as usize];
        if ctd.field_count > 0 && ctd.field_start >= 0 {
            for fi in 0..ctd.field_count {
                let f_global = ctd.field_start + fi as i32;
                let Some(fld) = ex.meta.fields.get(f_global as usize) else {
                    break;
                };
                let Some(ft) = ex.get_type(fld.type_index) else {
                    continue;
                };
                let attrs = ft.attrs();
                if (attrs & 0x40) != 0 {
                    continue;
                }
                let is_static = (attrs & 0x10) != 0;
                if !is_static && !ft.byref() && ft.ty() == Il2CppTypeEnum::ValueType {
                    let dep_td = ft.data as i32;
                    if dep_td != td_idx
                        && dep_td >= 0
                        && (dep_td as usize) < ex.meta.type_defs.len()
                        && emitted[dep_td as usize] == 0
                    {
                        emit_fields_and_obj(ex, td_c_safe_names, emitted, ts_meta, hw, dep_td, depth + 1)?;
                    }
                }
                let mut ftype = get_c_type_from_il2cpp_type(ex, ft, td_c_safe_names, true);
                if !is_static && !ft.byref() && ft.ty() == Il2CppTypeEnum::ValueType {
                    let dep_td = ft.data as i32;
                    if dep_td >= 0
                        && (dep_td as usize) < emitted.len()
                        && emitted[dep_td as usize] == 1
                        && !ex.meta.type_defs[dep_td as usize].is_enum()
                    {
                        ftype = "uint8_t".to_string();
                    }
                }
                let mut fname = sanitize_c_ident(&ex.meta.get_string(fld.name_index));
                let cnt = f_used.entry(fname.clone()).or_insert(0);
                if *cnt > 0 {
                    fname = format!("{fname}_{}", *cnt);
                }
                *cnt += 1;
                if is_static {
                    if c_td == td_idx {
                        meta_out.static_fields.push((ftype, fname));
                    }
                } else {
                    meta_out.inst_fields.push((ftype, fname));
                }
            }
        }
    }

    let cname = &td_c_safe_names[idx_u];
    let is_val = td.is_value_type();

    hw.write("struct ")?;
    hw.write(cname)?;
    hw.write("_Fields {\n")?;
    if meta_out.inst_fields.is_empty() {
        hw.write("    uint8_t _unused;\n")?;
    } else {
        for (ft, fnm) in &meta_out.inst_fields {
            hw.write("    ")?;
            hw.write(ft)?;
            hw.write(" ")?;
            hw.write(fnm)?;
            hw.write(";\n")?;
        }
    }
    hw.write("};\n")?;

    hw.write("struct ")?;
    hw.write(cname)?;
    hw.write("_o {\n")?;
    if !is_val {
        hw.write("    ")?;
        hw.write(cname)?;
        hw.write("_c *klass;\n    void *monitor;\n")?;
    }
    if !meta_out.inst_fields.is_empty() || !is_val {
        hw.write("    ")?;
        hw.write(cname)?;
        hw.write("_Fields fields;\n")?;
    } else {
        hw.write("    uint8_t _unused;\n")?;
    }
    hw.write("};\n")?;

    emitted[idx_u] = 2;
    ts_meta[idx_u] = meta_out;
    Ok(())
}

const IL2CPP_HEADER_PREAMBLE: &str = r#"#include <stdint.h>
#include <stdbool.h>

typedef void(*Il2CppMethodPointer)();

typedef struct MethodInfo MethodInfo;
typedef struct Il2CppClass Il2CppClass;
typedef struct Il2CppType Il2CppType;
typedef struct Il2CppObject Il2CppObject;
typedef struct Il2CppArray Il2CppArray;
typedef struct Il2CppArrayBounds Il2CppArrayBounds;
typedef struct Il2CppRuntimeInterfaceOffsetPair Il2CppRuntimeInterfaceOffsetPair;
typedef struct VirtualInvokeData VirtualInvokeData;
typedef struct Il2CppClass_1 Il2CppClass_1;
typedef struct Il2CppClass_2 Il2CppClass_2;
typedef struct Il2CppClass_0 Il2CppClass_0;

struct VirtualInvokeData
{
    Il2CppMethodPointer methodPtr;
    const MethodInfo* method;
};

struct Il2CppType
{
    void* data;
    unsigned int bits;
};

struct Il2CppRuntimeInterfaceOffsetPair
{
    Il2CppClass* interfaceType;
    int32_t offset;
};

struct Il2CppObject
{
    Il2CppClass* klass;
    void* monitor;
};

struct Il2CppArrayBounds
{
    uintptr_t length;
    int32_t lower_bound;
};

typedef uintptr_t il2cpp_array_size_t;
typedef int32_t il2cpp_array_lower_bound_t;

struct Il2CppArray
{
    Il2CppObject obj;
    Il2CppArrayBounds* bounds;
    il2cpp_array_size_t max_length;
};

struct Il2CppClass_1
{
    void* image;
    void* gc_desc;
    const char* name;
    const char* namespaze;
    Il2CppType byval_arg;
    Il2CppType this_arg;
    Il2CppClass* element_class;
    Il2CppClass* castclass;
    Il2CppClass* declaringType;
    Il2CppClass* parent;
    void* generic_class;
    void* typeDefinition;
    void* interopData;
    Il2CppClass* klass;
    void* fields;
    void* events;
    void* properties;
    void* methods;
    Il2CppClass** nestedTypes;
    Il2CppClass** implementedInterfaces;
    Il2CppRuntimeInterfaceOffsetPair* interfaceOffsets;
};

struct Il2CppClass_2
{
    Il2CppClass** typeHierarchy;
    uint32_t cctor_started;
    uint32_t cctor_finished;
    uint64_t cctor_thread;
    int32_t genericContainerIndex;
    uint32_t instance_size;
    uint32_t actualSize;
    uint32_t element_size;
    int32_t native_size;
    uint32_t static_fields_size;
    uint32_t thread_static_fields_size;
    int32_t thread_static_fields_offset;
    uint32_t flags;
    uint32_t token;
    uint16_t method_count;
    uint16_t property_count;
    uint16_t field_count;
    uint16_t event_count;
    uint16_t nested_type_count;
    uint16_t vtable_count;
    uint16_t interfaces_count;
    uint16_t interface_offsets_count;
    uint8_t typeHierarchyDepth;
    uint8_t genericRecursionDepth;
    uint8_t rank;
    uint8_t minimumAlignment;
    uint8_t naturalAligment;
    uint8_t packingSize;
    uint8_t bitflags1;
    uint8_t bitflags2;
};

struct Il2CppClass
{
    Il2CppClass_1 _1;
    void* static_fields;
    void* rgctx_data;
    Il2CppClass_2 _2;
    VirtualInvokeData vtable[32];
};

struct Il2CppClass_0
{
    Il2CppClass_1 _1;
    void* static_fields;
    void* rgctx_data;
    Il2CppClass_2 _2;
};

struct MethodInfo
{
    Il2CppMethodPointer methodPointer;
    void* invoker_method;
    const char* name;
    Il2CppClass* klass;
    const Il2CppType* return_type;
    const void* parameters;
    union
    {
        const void* rgctx_data;
        const void* methodDefinition;
    };
    union
    {
        const void* genericMethod;
        const void* genericContainer;
    };
    uint32_t token;
    uint16_t flags;
    uint16_t iflags;
    uint16_t slot;
    uint8_t parameters_count;
    uint8_t bitflags;
};

"#;

pub fn generate_il2cpp_h_and_scripts<P: AsRef<Path>>(
    ex: &Executor,
    header_path: P,
    script_path: P,
    string_literal_path: P,
) -> Result<(), String> {
    let m = ex.meta;
    let b = ex.bin;

    let mut td_c_safe_names = vec![String::new(); m.type_defs.len()];
    let mut used_names: HashMap<String, i32> = HashMap::with_capacity(m.type_defs.len());
    for i in 0..m.type_defs.len() {
        let full = ex.get_type_def_name(i as i32, true, false, false);
        let mut base = sanitize_c_ident(&full);
        let cnt = used_names.entry(base.clone()).or_insert(0);
        if *cnt > 0 {
            base = format!("{base}_{}", *cnt);
        }
        *cnt += 1;
        td_c_safe_names[i] = base;
    }

    // 1. Write il2cpp.h
    {
        let mut hw = FastWriter::new(header_path)?;
        hw.write(IL2CPP_HEADER_PREAMBLE)?;

        for i in 0..m.type_defs.len() {
            let td = &m.type_defs[i];
            if td.generic_container_index != 0xffff || td.is_enum() {
                continue;
            }
            let cn = &td_c_safe_names[i];
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_o ")?; hw.write(cn)?; hw.write("_o;\n")?;
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_c ")?; hw.write(cn)?; hw.write("_c;\n")?;
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_array ")?; hw.write(cn)?; hw.write("_array;\n")?;
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_Fields ")?; hw.write(cn)?; hw.write("_Fields;\n")?;
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_StaticFields ")?; hw.write(cn)?; hw.write("_StaticFields;\n")?;
            hw.write("typedef struct ")?; hw.write(cn)?; hw.write("_VTable ")?; hw.write(cn)?; hw.write("_VTable;\n")?;
        }
        hw.write_char(b'\n')?;

        let mut emitted = vec![0u8; m.type_defs.len()];
        let mut ts_meta: Vec<TypeStructMeta> = (0..m.type_defs.len()).map(|_| TypeStructMeta::default()).collect();
        for i in 0..m.type_defs.len() {
            emit_fields_and_obj(ex, &td_c_safe_names, &mut emitted, &mut ts_meta, &mut hw, i as i32, 0)?;
        }

        for i in 0..m.type_defs.len() {
            if !ts_meta[i].valid {
                continue;
            }
            let td = &m.type_defs[i];
            let cname = &td_c_safe_names[i];
            let is_val = td.is_value_type();
            let static_fields = &ts_meta[i].static_fields;

            if !static_fields.is_empty() {
                hw.write("struct ")?;
                hw.write(cname)?;
                hw.write("_StaticFields {\n")?;
                for (ft, fnm) in static_fields {
                    hw.write("    ")?;
                    hw.write(ft)?;
                    hw.write(" ")?;
                    hw.write(fnm)?;
                    hw.write(";\n")?;
                }
                hw.write("};\n")?;
            }

            hw.write("struct ")?;
            hw.write(cname)?;
            hw.write("_VTable {\n")?;
            let vcnt = td.vtable_count.max(1);
            hw.write("    VirtualInvokeData _[")?;
            hw.write_udec(vcnt as u64)?;
            hw.write("];\n};\n")?;

            hw.write("struct ")?;
            hw.write(cname)?;
            hw.write("_c {\n    Il2CppClass_1 _1;\n")?;
            if !static_fields.is_empty() {
                hw.write("    ")?;
                hw.write(cname)?;
                hw.write("_StaticFields* static_fields;\n")?;
            } else {
                hw.write("    void* static_fields;\n")?;
            }
            hw.write("    void* rgctx_data;\n    Il2CppClass_2 _2;\n    ")?;
            hw.write(cname)?;
            hw.write("_VTable vtable;\n};\n")?;

            hw.write("struct ")?;
            hw.write(cname)?;
            hw.write("_array {\n    Il2CppObject obj;\n    Il2CppArrayBounds *bounds;\n    il2cpp_array_size_t max_length;\n    ")?;
            hw.write(cname)?;
            hw.write(if is_val { "_o" } else { "_o*" })?;
            hw.write(" m_Items[65535];\n};\n\n")?;
        }
        hw.flush()?;
    }

    // 2. Write script.json & stringliteral.json
    let mut sw = FastWriter::new(script_path)?;
    let mut slw = FastWriter::new(string_literal_path)?;

    let mut all_addresses: Vec<u64> = Vec::with_capacity(m.methods.len());
    sw.write("{\n  \"ScriptMethod\": [\n")?;
    let mut first_method = true;
    for td_idx in 0..m.type_defs.len() {
        let td = &m.type_defs[td_idx];
        if td.method_count == 0 || td.method_start < 0 {
            continue;
        }
        let full_td_name = ex.get_type_def_name(td_idx as i32, true, false, false);
        let c_class = &td_c_safe_names[td_idx];

        for mi in 0..td.method_count {
            let m_global = td.method_start + mi as i32;
            let Some(md) = m.methods.get(m_global as usize) else {
                break;
            };
            if md.method_index < 0 {
                continue;
            }
            let Some(&va) = b.method_pointers.get(md.method_index as usize) else {
                continue;
            };
            if va == 0 {
                continue;
            }
            let rva = b.va_to_rva(va);
            all_addresses.push(rva);

            let m_name = m.get_string(md.name_index);
            let full_method_name = format!("{full_td_name}$${m_name}");

            let rt = ex.get_type(md.return_type);
            let ret_c = rt
                .map(|t| get_c_type_from_il2cpp_type(ex, t, &td_c_safe_names, false))
                .unwrap_or_else(|| "void".to_string());
            let mut sig = String::with_capacity(128);
            sig.push_str(&ret_c);
            sig.push(' ');
            sig.push_str(c_class);
            sig.push_str("__");
            sig.push_str(&sanitize_c_ident(&m_name));
            sig.push_str(" (");

            let mut tsig = String::new();
            tsig.push(rt.map(|t| get_type_sig_char(ex, t)).unwrap_or(b'v') as char);

            let mut need_comma = false;
            let is_static = (md.flags & 0x10) != 0;
            if !is_static {
                if td.generic_container_index != 0xffff || td.is_enum() {
                    sig.push_str("Il2CppObject* __this");
                } else {
                    sig.push_str(c_class);
                    sig.push_str("_o* __this");
                }
                tsig.push('i');
                need_comma = true;
            }
            for pi in 0..md.parameter_count {
                let p_global = md.parameter_start + pi as i32;
                if p_global < 0 {
                    break;
                }
                let Some(pd) = m.params.get(p_global as usize) else {
                    break;
                };
                let pt = ex.get_type(pd.type_index);
                if need_comma {
                    sig.push_str(", ");
                }
                sig.push_str(
                    &pt.map(|t| get_c_type_from_il2cpp_type(ex, t, &td_c_safe_names, false))
                        .unwrap_or_else(|| "Il2CppObject*".to_string()),
                );
                sig.push(' ');
                let pn = m.get_string(pd.name_index);
                if pn.is_empty() {
                    sig.push_str(&format!("param_{pi}"));
                } else {
                    sig.push_str(&sanitize_c_ident(&pn));
                }
                tsig.push(pt.map(|t| get_type_sig_char(ex, t)).unwrap_or(b'i') as char);
                need_comma = true;
            }
            if need_comma {
                sig.push_str(", ");
            }
            sig.push_str("const MethodInfo* method);");
            tsig.push('i');

            if !first_method {
                sw.write(",\n")?;
            }
            first_method = false;

            let mut esc_name = String::new();
            let mut esc_sig = String::new();
            let mut esc_tsig = String::new();
            append_json_escaped(&mut esc_name, &full_method_name);
            append_json_escaped(&mut esc_sig, &sig);
            append_json_escaped(&mut esc_tsig, &tsig);

            sw.write("    {\n      \"Address\": ")?;
            sw.write_udec(rva)?;
            sw.write(",\n      \"Name\": ")?;
            sw.write(&esc_name)?;
            sw.write(",\n      \"Signature\": ")?;
            sw.write(&esc_sig)?;
            sw.write(",\n      \"TypeSignature\": ")?;
            sw.write(&esc_tsig)?;
            sw.write("\n    }")?;
        }
    }

    struct JsonStr {
        rva: u64,
        val: Vec<u8>,
    }
    struct JsonMeta {
        rva: u64,
        name: String,
        sig: String,
    }
    struct JsonMetaMeth {
        rva: u64,
        name: String,
        meth_rva: u64,
    }

    let mut script_strings: Vec<JsonStr> = Vec::new();
    let mut script_meta: Vec<JsonMeta> = Vec::new();
    let mut script_meta_meth: Vec<JsonMetaMeth> = Vec::new();
    let mut seen_dst: HashSet<u32> = HashSet::with_capacity(m.metadata_usage_pairs.len());

    for pair in &m.metadata_usage_pairs {
        if !seen_dst.insert(pair.destination_index) {
            continue;
        }
        let Some(&slot_va) = b.metadata_usages.get(pair.destination_index as usize) else {
            continue;
        };
        if slot_va == 0 {
            continue;
        }
        let slot_rva = b.va_to_rva(slot_va);
        let usage = pair.encoded_source_index >> 29;
        let idx = pair.encoded_source_index & 0x1fff_ffff;

        match usage {
            1 | 2 => {
                if let Some(t) = ex.get_type(idx as i32) {
                    let tn = ex.get_type_name(t, true, false, 0);
                    if usage == 1 {
                        let csig = if let Some((td_idx, td)) = ex.get_type_def_from_type(t) {
                            if td_idx >= 0 && td.generic_container_index == 0xffff && !td.is_enum() {
                                format!("{}_c*", td_c_safe_names[td_idx as usize])
                            } else {
                                "Il2CppClass*".to_string()
                            }
                        } else {
                            "Il2CppClass*".to_string()
                        };
                        script_meta.push(JsonMeta {
                            rva: slot_rva,
                            name: format!("{tn}_TypeInfo"),
                            sig: csig,
                        });
                    } else {
                        script_meta.push(JsonMeta {
                            rva: slot_rva,
                            name: format!("{tn}_var"),
                            sig: "Il2CppType*".to_string(),
                        });
                    }
                }
            }
            3 => {
                if let Some(md) = m.methods.get(idx as usize) {
                    if (md.declaring_type as usize) < m.type_defs.len() {
                        let tn = ex.get_type_def_name(md.declaring_type as i32, true, false, false);
                        let mn = m.get_string(md.name_index);
                        let m_va = if md.method_index >= 0 {
                            b.method_pointers.get(md.method_index as usize).copied().unwrap_or(0)
                        } else {
                            0
                        };
                        let m_rva = if m_va != 0 { b.va_to_rva(m_va) } else { 0 };
                        script_meta_meth.push(JsonMetaMeth {
                            rva: slot_rva,
                            name: format!("Method${tn}.{mn}()"),
                            meth_rva: m_rva,
                        });
                    }
                }
            }
            4 => {
                if let Some(fr) = m.field_refs.get(idx as usize) {
                    if let Some(ft) = ex.get_type(fr.type_index) {
                        if let Some((td_idx, td)) = ex.get_type_def_from_type(ft) {
                            if td_idx >= 0 && td.field_start >= 0 && fr.field_index < td.field_count {
                                let f_global = td.field_start + fr.field_index as i32;
                                if let Some(fld) = m.fields.get(f_global as usize) {
                                    let tn = ex.get_type_name(ft, true, false, 0);
                                    let fnm = m.get_string(fld.name_index);
                                    script_meta.push(JsonMeta {
                                        rva: slot_rva,
                                        name: format!("{tn}.{fnm}_FieldInfo"),
                                        sig: "FieldInfo*".to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            5 => {
                if (idx as usize) < m.string_literals.len() {
                    script_strings.push(JsonStr {
                        rva: slot_rva,
                        val: m.get_string_literal_bytes(idx).to_vec(),
                    });
                }
            }
            6 => {
                if let Some(ms) = b.method_specs.get(idx as usize) {
                    if ms.method_definition_index >= 0 {
                        if let Some(md) = m.methods.get(ms.method_definition_index as usize) {
                            let tn = ex.get_type_def_name(md.declaring_type as i32, true, false, false);
                            let mn = m.get_string(md.name_index);
                            let m_rva = b
                                .method_spec_method_ptrs
                                .get(&(idx as i32))
                                .map(|&va| b.va_to_rva(va))
                                .unwrap_or(0);
                            script_meta_meth.push(JsonMetaMeth {
                                rva: slot_rva,
                                name: format!("Method${tn}.{mn}()"),
                                meth_rva: m_rva,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    sw.write("\n  ],\n  \"ScriptString\": [\n")?;
    slw.write("[\n")?;
    let mut esc_buf = Vec::new();
    for (i, ss) in script_strings.iter().enumerate() {
        if i > 0 {
            sw.write(",\n")?;
            slw.write(",\n")?;
        }
        esc_buf.clear();
        append_json_escaped_bytes(&mut esc_buf, &ss.val);

        sw.write("    {\n      \"Address\": ")?;
        sw.write_udec(ss.rva)?;
        sw.write(",\n      \"Value\": ")?;
        sw.write_bytes(&esc_buf)?;
        sw.write("\n    }")?;

        slw.write("  {\n    \"value\": ")?;
        slw.write_bytes(&esc_buf)?;
        slw.write(",\n    \"address\": \"0x")?;
        slw.write_hex(ss.rva)?;
        slw.write("\"\n  }")?;
    }
    slw.write("\n]\n")?;
    slw.flush()?;

    sw.write("\n  ],\n  \"ScriptMetadata\": [\n")?;
    for (i, sm) in script_meta.iter().enumerate() {
        if i > 0 {
            sw.write(",\n")?;
        }
        let mut en = String::new();
        let mut es = String::new();
        append_json_escaped(&mut en, &sm.name);
        append_json_escaped(&mut es, &sm.sig);
        sw.write("    {\n      \"Address\": ")?;
        sw.write_udec(sm.rva)?;
        sw.write(",\n      \"Name\": ")?;
        sw.write(&en)?;
        sw.write(",\n      \"Signature\": ")?;
        sw.write(&es)?;
        sw.write("\n    }")?;
    }

    sw.write("\n  ],\n  \"ScriptMetadataMethod\": [\n")?;
    for (i, smm) in script_meta_meth.iter().enumerate() {
        if i > 0 {
            sw.write(",\n")?;
        }
        let mut en = String::new();
        append_json_escaped(&mut en, &smm.name);
        sw.write("    {\n      \"Address\": ")?;
        sw.write_udec(smm.rva)?;
        sw.write(",\n      \"Name\": ")?;
        sw.write(&en)?;
        sw.write(",\n      \"MethodAddress\": ")?;
        sw.write_udec(smm.meth_rva)?;
        sw.write("\n    }")?;
    }

    all_addresses.sort_unstable();
    all_addresses.dedup();
    sw.write("\n  ],\n  \"Addresses\": [\n")?;
    for (i, &addr) in all_addresses.iter().enumerate() {
        if i > 0 {
            sw.write(",\n")?;
        }
        sw.write("    ")?;
        sw.write_udec(addr)?;
    }
    sw.write("\n  ]\n}\n")?;
    sw.flush()
}
