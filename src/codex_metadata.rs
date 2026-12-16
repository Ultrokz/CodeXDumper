use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

#[cfg(unix)]
const PROT_READ: i32 = 1;
#[cfg(unix)]
const MAP_PRIVATE: i32 = 2;

#[cfg(unix)]
extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}

#[cfg(windows)]
const PAGE_READONLY: u32 = 0x02;
#[cfg(windows)]
const FILE_MAP_READ: u32 = 0x0004;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileMappingW(
        file: *mut c_void,
        attributes: *mut c_void,
        protect: u32,
        maximum_size_high: u32,
        maximum_size_low: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(
        mapping: *mut c_void,
        desired_access: u32,
        file_offset_high: u32,
        file_offset_low: u32,
        number_of_bytes_to_map: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(base_address: *const c_void) -> i32;
    fn CloseHandle(object: *mut c_void) -> i32;
}

/// Zero-copy read-only memory-mapped file wrapper (POSIX `mmap` / Win32 `MapViewOfFile`).
pub struct MappedFile {
    ptr: *const u8,
    len: usize,
    _file: Option<File>,
    #[cfg(windows)]
    mapping: *mut c_void,
    #[cfg(not(any(unix, windows)))]
    _owned: Vec<u8>,
}

impl MappedFile {
    pub fn empty() -> Self {
        Self {
            ptr: ptr::null(),
            len: 0,
            _file: None,
            #[cfg(windows)]
            mapping: ptr::null_mut(),
            #[cfg(not(any(unix, windows)))]
            _owned: Vec::new(),
        }
    }

    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let p = path.as_ref();
        let file = File::open(p).map_err(|_| format!("Failed to open file: {}", p.display()))?;
        let meta = file.metadata().map_err(|_| format!("Invalid file size: {}", p.display()))?;
        let size_u64 = meta.len();
        if size_u64 == 0 || size_u64 > isize::MAX as u64 {
            return Err(format!("Invalid file size: {}", p.display()));
        }
        let size = size_u64 as usize;

        #[cfg(unix)]
        {
            let mapped =
                unsafe { mmap(ptr::null_mut(), size, PROT_READ, MAP_PRIVATE, file.as_raw_fd(), 0) };
            if mapped == (!0usize as *mut c_void) {
                return Err(format!("mmap failed for: {}", p.display()));
            }
            return Ok(Self {
                ptr: mapped as *const u8,
                len: size,
                _file: Some(file),
            });
        }

        #[cfg(windows)]
        {
            let mapping = unsafe {
                CreateFileMappingW(
                    file.as_raw_handle() as *mut c_void,
                    ptr::null_mut(),
                    PAGE_READONLY,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if mapping.is_null() {
                return Err(format!("CreateFileMappingW failed for: {}", p.display()));
            }
            let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, size) };
            if view.is_null() {
                unsafe {
                    CloseHandle(mapping);
                }
                return Err(format!("MapViewOfFile failed for: {}", p.display()));
            }
            return Ok(Self {
                ptr: view as *const u8,
                len: size,
                _file: Some(file),
                mapping,
            });
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            let bytes = std::fs::read(p)
                .map_err(|e| format!("Failed to read file '{}': {e}", p.display()))?;
            let ptr = bytes.as_ptr();
            let len = bytes.len();
            Ok(Self {
                ptr,
                len,
                _file: None,
                _owned: bytes,
            })
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn slice(&self, off: usize, count: usize) -> Option<&[u8]> {
        let end = off.checked_add(count)?;
        self.as_slice().get(off..end)
    }

    #[inline]
    pub fn read_u8(&self, off: usize) -> u8 {
        self.as_slice().get(off).copied().unwrap_or(0)
    }

    #[inline]
    pub fn read_i8(&self, off: usize) -> i8 {
        self.read_u8(off) as i8
    }

    #[inline]
    pub fn read_u16(&self, off: usize) -> u16 {
        read_u16_le(self.as_slice(), off)
    }

    #[inline]
    pub fn read_i16(&self, off: usize) -> i16 {
        self.read_u16(off) as i16
    }

    #[inline]
    pub fn read_u32(&self, off: usize) -> u32 {
        read_u32_le(self.as_slice(), off)
    }

    #[inline]
    pub fn read_i32(&self, off: usize) -> i32 {
        self.read_u32(off) as i32
    }

    #[inline]
    pub fn read_u64(&self, off: usize) -> u64 {
        read_u64_le(self.as_slice(), off)
    }

    #[inline]
    pub fn read_i64(&self, off: usize) -> i64 {
        self.read_u64(off) as i64
    }

    #[inline]
    pub fn read_f32(&self, off: usize) -> f32 {
        f32::from_bits(self.read_u32(off))
    }

    #[inline]
    pub fn read_f64(&self, off: usize) -> f64 {
        f64::from_bits(self.read_u64(off))
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                munmap(self.ptr as *mut c_void, self.len);
            }
        }
        #[cfg(windows)]
        {
            if !self.ptr.is_null() {
                unsafe {
                    UnmapViewOfFile(self.ptr as *const c_void);
                }
            }
            if !self.mapping.is_null() {
                unsafe {
                    CloseHandle(self.mapping);
                }
                self.mapping = ptr::null_mut();
            }
        }
        self.ptr = ptr::null();
        self.len = 0;
    }
}

#[inline]
pub fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    if let Some(s) = off.checked_add(2).and_then(|e| buf.get(off..e)) {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        0
    }
}

#[inline]
pub fn read_i16_le(buf: &[u8], off: usize) -> i16 {
    read_u16_le(buf, off) as i16
}

#[inline]
pub fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    if let Some(s) = off.checked_add(4).and_then(|e| buf.get(off..e)) {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        0
    }
}

#[inline]
pub fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    read_u32_le(buf, off) as i32
}

#[inline]
pub fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    if let Some(s) = off.checked_add(8).and_then(|e| buf.get(off..e)) {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        0
    }
}

#[inline]
pub fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    read_u64_le(buf, off) as i64
}

pub trait FromLeBytes: Sized {
    const SIZE: usize;
    fn from_le_bytes(b: &[u8]) -> Self;
}

fn load_table<T: FromLeBytes>(data: &[u8], tr: TableRef) -> Result<Vec<T>, String> {
    let cnt = (tr.size as usize) / T::SIZE;
    if cnt == 0 {
        return Ok(Vec::new());
    }
    let off = tr.offset as usize;
    let byte_len = cnt
        .checked_mul(T::SIZE)
        .ok_or_else(|| "Truncated metadata table".to_string())?;
    let end = off
        .checked_add(byte_len)
        .ok_or_else(|| "Truncated metadata table".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| "Truncated metadata table".to_string())?;
    let mut out = Vec::with_capacity(cnt);
    for chunk in slice.chunks_exact(T::SIZE) {
        out.push(T::from_le_bytes(chunk));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TableRef {
    pub offset: u32,
    pub size: u32,
}

impl TableRef {
    #[inline]
    fn from_le(b: &[u8]) -> Self {
        Self {
            offset: read_u32_le(b, 0),
            size: read_u32_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXMetadataHeader {
    pub sanity: u32,
    pub version: i32,
    pub string_literal: TableRef,
    pub string_literal_data: TableRef,
    pub string: TableRef,
    pub events: TableRef,
    pub properties: TableRef,
    pub methods: TableRef,
    pub parameter_default_values: TableRef,
    pub field_default_values: TableRef,
    pub field_and_parameter_default_value_data: TableRef,
    pub field_marshaled_sizes: TableRef,
    pub parameters: TableRef,
    pub fields: TableRef,
    pub generic_parameters: TableRef,
    pub generic_parameter_constraints: TableRef,
    pub generic_containers: TableRef,
    pub nested_types: TableRef,
    pub interfaces: TableRef,
    pub vtable_methods: TableRef,
    pub interface_offsets: TableRef,
    pub type_definitions: TableRef,
    pub rgctx_entries: TableRef,
    pub images: TableRef,
    pub assemblies: TableRef,
    pub metadata_usage_lists: TableRef,
    pub metadata_usage_pairs: TableRef,
    pub field_refs: TableRef,
    pub referenced_assemblies: TableRef,
    pub attributes_info: TableRef,
    pub attribute_types: TableRef,
    pub unresolved_virtual_call_parameter_types: TableRef,
    pub unresolved_virtual_call_parameter_ranges: TableRef,
    pub windows_runtime_type_names: TableRef,
}

impl FromLeBytes for CodeXMetadataHeader {
    const SIZE: usize = 264;
    fn from_le_bytes(b: &[u8]) -> Self {
        let t = |idx: usize| TableRef::from_le(&b[8 + idx * 8..]);
        Self {
            sanity: read_u32_le(b, 0),
            version: read_i32_le(b, 4),
            string_literal: t(0),
            string_literal_data: t(1),
            string: t(2),
            events: t(3),
            properties: t(4),
            methods: t(5),
            parameter_default_values: t(6),
            field_default_values: t(7),
            field_and_parameter_default_value_data: t(8),
            field_marshaled_sizes: t(9),
            parameters: t(10),
            fields: t(11),
            generic_parameters: t(12),
            generic_parameter_constraints: t(13),
            generic_containers: t(14),
            nested_types: t(15),
            interfaces: t(16),
            vtable_methods: t(17),
            interface_offsets: t(18),
            type_definitions: t(19),
            rgctx_entries: t(20),
            images: t(21),
            assemblies: t(22),
            metadata_usage_lists: t(23),
            metadata_usage_pairs: t(24),
            field_refs: t(25),
            referenced_assemblies: t(26),
            attributes_info: t(27),
            attribute_types: t(28),
            unresolved_virtual_call_parameter_types: t(29),
            unresolved_virtual_call_parameter_ranges: t(30),
            windows_runtime_type_names: t(31),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXStringLiteral {
    pub length: u32,
    pub data_index: i32,
}

impl FromLeBytes for CodeXStringLiteral {
    const SIZE: usize = 8;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            length: read_u32_le(b, 0),
            data_index: read_i32_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodEventDefinition {
    pub name_index: i32,
    pub type_index: i32,
    pub add: i16,
    pub remove: i16,
    pub raise: i16,
    pub custom_attribute_index: u16,
}

impl FromLeBytes for CodEventDefinition {
    const SIZE: usize = 16;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            type_index: read_i32_le(b, 4),
            add: read_i16_le(b, 8),
            remove: read_i16_le(b, 10),
            raise: read_i16_le(b, 12),
            custom_attribute_index: read_u16_le(b, 14),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXPropertyDefinition {
    pub name_index: i32,
    pub get: i16,
    pub set: i16,
    pub attrs: u16,
    pub custom_attribute_index: u16,
}

impl FromLeBytes for CodeXPropertyDefinition {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            get: read_i16_le(b, 4),
            set: read_i16_le(b, 6),
            attrs: read_u16_le(b, 8),
            custom_attribute_index: read_u16_le(b, 10),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXMethodDefinition {
    pub name_index: i32,
    pub method_index: i32,
    pub return_type: i32,
    pub parameter_start: i32,
    pub token: u32,
    pub declaring_type: u16,
    pub custom_attribute_index: u16,
    pub generic_container_index: u16,
    pub invoker_index: u16,
    pub delegate_wrapper_index: u16,
    pub rgctx_start_index: u16,
    pub rgctx_count: u16,
    pub flags: u16,
    pub iflags: u16,
    pub slot: u16,
    pub parameter_count: u16,
}

impl FromLeBytes for CodeXMethodDefinition {
    const SIZE: usize = 42;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            method_index: read_i32_le(b, 4),
            return_type: read_i32_le(b, 8),
            parameter_start: read_i32_le(b, 12),
            token: read_u32_le(b, 16),
            declaring_type: read_u16_le(b, 20),
            custom_attribute_index: read_u16_le(b, 22),
            generic_container_index: read_u16_le(b, 24),
            invoker_index: read_u16_le(b, 26),
            delegate_wrapper_index: read_u16_le(b, 28),
            rgctx_start_index: read_u16_le(b, 30),
            rgctx_count: read_u16_le(b, 32),
            flags: read_u16_le(b, 34),
            iflags: read_u16_le(b, 36),
            slot: read_u16_le(b, 38),
            parameter_count: read_u16_le(b, 40),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXParameterDefaultValue {
    pub parameter_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}

impl FromLeBytes for CodeXParameterDefaultValue {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            parameter_index: read_i32_le(b, 0),
            type_index: read_i32_le(b, 4),
            data_index: read_i32_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXFieldDefaultValue {
    pub field_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}

impl FromLeBytes for CodeXFieldDefaultValue {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            field_index: read_i32_le(b, 0),
            type_index: read_i32_le(b, 4),
            data_index: read_i32_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXParameterDefinition {
    pub name_index: i32,
    pub custom_attribute_index: u16,
    pub type_index: i32,
}

impl FromLeBytes for CodeXParameterDefinition {
    const SIZE: usize = 10;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            custom_attribute_index: read_u16_le(b, 4),
            type_index: read_i32_le(b, 6),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXFieldDefinition {
    pub name_index: i32,
    pub type_index: i32,
    pub custom_attribute_index: u16,
}

impl FromLeBytes for CodeXFieldDefinition {
    const SIZE: usize = 10;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            type_index: read_i32_le(b, 4),
            custom_attribute_index: read_u16_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXGenericParameter {
    pub name_index: i32,
    pub owner_index: u16,
    pub constraints_start: u16,
    pub constraints_count: u16,
    pub num: u16,
    pub flags: u16,
}

impl FromLeBytes for CodeXGenericParameter {
    const SIZE: usize = 14;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            owner_index: read_u16_le(b, 4),
            constraints_start: read_u16_le(b, 6),
            constraints_count: read_u16_le(b, 8),
            num: read_u16_le(b, 10),
            flags: read_u16_le(b, 12),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXGenericContainer {
    pub owner_index: i32,
    pub generic_parameter_start: i32,
    pub type_argc: u16,
    pub is_method: u16,
}

impl FromLeBytes for CodeXGenericContainer {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            owner_index: read_i32_le(b, 0),
            generic_parameter_start: read_i32_le(b, 4),
            type_argc: read_u16_le(b, 8),
            is_method: read_u16_le(b, 10),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXInterfaceOffsetPair {
    pub interface_type_index: i32,
    pub offset: u16,
}

impl FromLeBytes for CodeXInterfaceOffsetPair {
    const SIZE: usize = 6;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            interface_type_index: read_i32_le(b, 0),
            offset: read_u16_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXTypeDefinition {
    pub name_index: i32,
    pub namespace_index: i32,
    pub byval_type_index: i32,
    pub byref_type_index: i32,
    pub declaring_type_index: i32,
    pub parent_index: i32,
    pub element_type_index: i32,
    pub flags: u32,
    pub field_start: i32,
    pub method_start: i32,
    pub vtable_start: i32,
    pub custom_attribute_index: u16,
    pub rgctx_start_index: u16,
    pub rgctx_count: u16,
    pub generic_container_index: u16,
    pub event_start: u16,
    pub property_start: u16,
    pub nested_types_start: u16,
    pub interfaces_start: u16,
    pub interface_offsets_start: u16,
    pub method_count: u16,
    pub property_count: u16,
    pub field_count: u16,
    pub event_count: u16,
    pub nested_type_count: u16,
    pub vtable_count: u16,
    pub interface_offsets_count: u16,
    pub interfaces_count: u16,
    pub bitfield: u16,
}

impl CodeXTypeDefinition {
    #[inline]
    pub fn is_value_type(&self) -> bool {
        (self.bitfield & 0x1) != 0
    }
    #[inline]
    pub fn is_enum(&self) -> bool {
        (self.bitfield & 0x2) != 0
    }
}

impl FromLeBytes for CodeXTypeDefinition {
    const SIZE: usize = 80;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            namespace_index: read_i32_le(b, 4),
            byval_type_index: read_i32_le(b, 8),
            byref_type_index: read_i32_le(b, 12),
            declaring_type_index: read_i32_le(b, 16),
            parent_index: read_i32_le(b, 20),
            element_type_index: read_i32_le(b, 24),
            flags: read_u32_le(b, 28),
            field_start: read_i32_le(b, 32),
            method_start: read_i32_le(b, 36),
            vtable_start: read_i32_le(b, 40),
            custom_attribute_index: read_u16_le(b, 44),
            rgctx_start_index: read_u16_le(b, 46),
            rgctx_count: read_u16_le(b, 48),
            generic_container_index: read_u16_le(b, 50),
            event_start: read_u16_le(b, 52),
            property_start: read_u16_le(b, 54),
            nested_types_start: read_u16_le(b, 56),
            interfaces_start: read_u16_le(b, 58),
            interface_offsets_start: read_u16_le(b, 60),
            method_count: read_u16_le(b, 62),
            property_count: read_u16_le(b, 64),
            field_count: read_u16_le(b, 66),
            event_count: read_u16_le(b, 68),
            nested_type_count: read_u16_le(b, 70),
            vtable_count: read_u16_le(b, 72),
            interface_offsets_count: read_u16_le(b, 74),
            interfaces_count: read_u16_le(b, 76),
            bitfield: read_u16_le(b, 78),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXImageDefinition {
    pub name_index: i32,
    pub assembly_index: i32,
    pub type_start: i32,
    pub type_count: u32,
    pub entry_point_index: i32,
}

impl FromLeBytes for CodeXImageDefinition {
    const SIZE: usize = 20;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            name_index: read_i32_le(b, 0),
            assembly_index: read_i32_le(b, 4),
            type_start: read_i32_le(b, 8),
            type_count: read_u32_le(b, 12),
            entry_point_index: read_i32_le(b, 16),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXAssemblyNameDefinition {
    pub name_index: i32,
    pub culture_index: i32,
    pub hash_value_index: i32,
    pub public_key_index: i32,
    pub hash_alg: u32,
    pub hash_len: i32,
    pub flags: u32,
    pub major: i32,
    pub minor: i32,
    pub build: i32,
    pub revision: i32,
    pub public_key_token: [u8; 8],
}

impl FromLeBytes for CodeXAssemblyNameDefinition {
    const SIZE: usize = 52;
    fn from_le_bytes(b: &[u8]) -> Self {
        let mut pkt = [0u8; 8];
        pkt.copy_from_slice(&b[44..52]);
        Self {
            name_index: read_i32_le(b, 0),
            culture_index: read_i32_le(b, 4),
            hash_value_index: read_i32_le(b, 8),
            public_key_index: read_i32_le(b, 12),
            hash_alg: read_u32_le(b, 16),
            hash_len: read_i32_le(b, 20),
            flags: read_u32_le(b, 24),
            major: read_i32_le(b, 28),
            minor: read_i32_le(b, 32),
            build: read_i32_le(b, 36),
            revision: read_i32_le(b, 40),
            public_key_token: pkt,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXAssemblyDefinition {
    pub image_index: i32,
    pub custom_attribute_index: u16,
    pub referenced_assembly_start: i32,
    pub referenced_assembly_count: i32,
    pub aname: CodeXAssemblyNameDefinition,
}

impl FromLeBytes for CodeXAssemblyDefinition {
    const SIZE: usize = 66;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            image_index: read_i32_le(b, 0),
            custom_attribute_index: read_u16_le(b, 4),
            referenced_assembly_start: read_i32_le(b, 6),
            referenced_assembly_count: read_i32_le(b, 10),
            aname: CodeXAssemblyNameDefinition::from_le_bytes(&b[14..66]),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXMetadataUsageList {
    pub start: u32,
    pub count: u16,
}

impl FromLeBytes for CodeXMetadataUsageList {
    const SIZE: usize = 6;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            start: read_u32_le(b, 0),
            count: read_u16_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXMetadataUsagePair {
    pub destination_index: u32,
    pub encoded_source_index: u32,
}

impl FromLeBytes for CodeXMetadataUsagePair {
    const SIZE: usize = 8;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            destination_index: read_u32_le(b, 0),
            encoded_source_index: read_u32_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXFieldRef {
    pub type_index: i32,
    pub field_index: u16,
}

impl FromLeBytes for CodeXFieldRef {
    const SIZE: usize = 6;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            type_index: read_i32_le(b, 0),
            field_index: read_u16_le(b, 4),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodeXCustomAttributeTypeRange {
    pub start: u16,
    pub count: u16,
}

impl FromLeBytes for CodeXCustomAttributeTypeRange {
    const SIZE: usize = 4;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            start: read_u16_le(b, 0),
            count: read_u16_le(b, 2),
        }
    }
}

impl FromLeBytes for i32 {
    const SIZE: usize = 4;
    fn from_le_bytes(b: &[u8]) -> Self {
        read_i32_le(b, 0)
    }
}

impl FromLeBytes for u32 {
    const SIZE: usize = 4;
    fn from_le_bytes(b: &[u8]) -> Self {
        read_u32_le(b, 0)
    }
}

impl FromLeBytes for u16 {
    const SIZE: usize = 2;
    fn from_le_bytes(b: &[u8]) -> Self {
        read_u16_le(b, 0)
    }
}

impl FromLeBytes for u64 {
    const SIZE: usize = 8;
    fn from_le_bytes(b: &[u8]) -> Self {
        read_u64_le(b, 0)
    }
}

// -----------------------------------------------------------------------------
// Il2Cpp Runtime Binary Structs (64-bit ARM64)
// -----------------------------------------------------------------------------
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Il2CppTypeEnum {
    End = 0x00,
    Void = 0x01,
    Boolean = 0x02,
    Char = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0a,
    U8 = 0x0b,
    R4 = 0x0c,
    R8 = 0x0d,
    String = 0x0e,
    Ptr = 0x0f,
    ByRef = 0x10,
    ValueType = 0x11,
    Class = 0x12,
    Var = 0x13,
    Array = 0x14,
    GenericInst = 0x15,
    TypedByRef = 0x16,
    I = 0x18,
    U = 0x19,
    FnPtr = 0x1b,
    Object = 0x1c,
    SzArray = 0x1d,
    MVar = 0x1e,
    CmodReqd = 0x1f,
    CmodOpt = 0x20,
    Internal = 0x21,
    Modifier = 0x40,
    Sentinel = 0x41,
    Pinned = 0x45,
    Enum = 0x55,
    Unknown = 0xff,
}

impl Il2CppTypeEnum {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::End,
            0x01 => Self::Void,
            0x02 => Self::Boolean,
            0x03 => Self::Char,
            0x04 => Self::I1,
            0x05 => Self::U1,
            0x06 => Self::I2,
            0x07 => Self::U2,
            0x08 => Self::I4,
            0x09 => Self::U4,
            0x0a => Self::I8,
            0x0b => Self::U8,
            0x0c => Self::R4,
            0x0d => Self::R8,
            0x0e => Self::String,
            0x0f => Self::Ptr,
            0x10 => Self::ByRef,
            0x11 => Self::ValueType,
            0x12 => Self::Class,
            0x13 => Self::Var,
            0x14 => Self::Array,
            0x15 => Self::GenericInst,
            0x16 => Self::TypedByRef,
            0x18 => Self::I,
            0x19 => Self::U,
            0x1b => Self::FnPtr,
            0x1c => Self::Object,
            0x1d => Self::SzArray,
            0x1e => Self::MVar,
            0x1f => Self::CmodReqd,
            0x20 => Self::CmodOpt,
            0x21 => Self::Internal,
            0x40 => Self::Modifier,
            0x41 => Self::Sentinel,
            0x45 => Self::Pinned,
            0x55 => Self::Enum,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppType64 {
    pub data: u64,
    pub bits: u32,
    pub pad: u32,
}

impl Il2CppType64 {
    #[inline]
    pub fn attrs(&self) -> u16 {
        (self.bits & 0xffff) as u16
    }
    #[inline]
    pub fn ty(&self) -> Il2CppTypeEnum {
        Il2CppTypeEnum::from_u8(((self.bits >> 16) & 0xff) as u8)
    }
    #[inline]
    pub fn byref(&self) -> bool {
        ((self.bits >> 30) & 1) != 0
    }
    #[inline]
    pub fn pinned(&self) -> bool {
        ((self.bits >> 31) & 1) != 0
    }
}

impl FromLeBytes for Il2CppType64 {
    const SIZE: usize = 16;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            data: read_u64_le(b, 0),
            bits: read_u32_le(b, 8),
            pad: read_u32_le(b, 12),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppArrayType64 {
    pub etype: u64,
    pub rank: u8,
    pub numsizes: u8,
    pub numlobounds: u8,
    pub pad: [u8; 5],
}

impl FromLeBytes for Il2CppArrayType64 {
    const SIZE: usize = 16;
    fn from_le_bytes(b: &[u8]) -> Self {
        let mut pad = [0u8; 5];
        pad.copy_from_slice(&b[11..16]);
        Self {
            etype: read_u64_le(b, 0),
            rank: b[8],
            numsizes: b[9],
            numlobounds: b[10],
            pad,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppGenericInst64 {
    pub type_argc: u64,
    pub type_argv: u64,
}

impl FromLeBytes for Il2CppGenericInst64 {
    const SIZE: usize = 16;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            type_argc: read_u64_le(b, 0),
            type_argv: read_u64_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppGenericClass64 {
    pub type_definition_index: i64,
    pub class_inst: u64,
    pub method_inst: u64,
    pub cached_class: u64,
}

impl FromLeBytes for Il2CppGenericClass64 {
    const SIZE: usize = 32;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            type_definition_index: read_i64_le(b, 0),
            class_inst: read_u64_le(b, 8),
            method_inst: read_u64_le(b, 16),
            cached_class: read_u64_le(b, 24),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppGenericMethodFunctionsDefinitions {
    pub generic_method_index: i32,
    pub method_index: i32,
    pub invoker_index: i32,
}

impl FromLeBytes for Il2CppGenericMethodFunctionsDefinitions {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            generic_method_index: read_i32_le(b, 0),
            method_index: read_i32_le(b, 4),
            invoker_index: read_i32_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppMethodSpec {
    pub method_definition_index: i32,
    pub class_index_index: i32,
    pub method_index_index: i32,
}

impl FromLeBytes for Il2CppMethodSpec {
    const SIZE: usize = 12;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            method_definition_index: read_i32_le(b, 0),
            class_index_index: read_i32_le(b, 4),
            method_index_index: read_i32_le(b, 8),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppCodeRegistration64 {
    pub method_pointers_count: u64,
    pub method_pointers: u64,
    pub reverse_pinvoke_wrapper_count: u64,
    pub reverse_pinvoke_wrappers: u64,
    pub generic_method_pointers_count: u64,
    pub generic_method_pointers: u64,
    pub invoker_pointers_count: u64,
    pub invoker_pointers: u64,
    pub custom_attribute_count: u64,
    pub custom_attribute_generators: u64,
    pub unresolved_virtual_call_count: u64,
    pub unresolved_virtual_call_pointers: u64,
    pub interop_data_count: u64,
    pub interop_data: u64,
    pub windows_runtime_factory_count: u64,
    pub windows_runtime_factories: u64,
}

impl FromLeBytes for Il2CppCodeRegistration64 {
    const SIZE: usize = 128;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            method_pointers_count: read_u64_le(b, 0),
            method_pointers: read_u64_le(b, 8),
            reverse_pinvoke_wrapper_count: read_u64_le(b, 16),
            reverse_pinvoke_wrappers: read_u64_le(b, 24),
            generic_method_pointers_count: read_u64_le(b, 32),
            generic_method_pointers: read_u64_le(b, 40),
            invoker_pointers_count: read_u64_le(b, 48),
            invoker_pointers: read_u64_le(b, 56),
            custom_attribute_count: read_u64_le(b, 64),
            custom_attribute_generators: read_u64_le(b, 72),
            unresolved_virtual_call_count: read_u64_le(b, 80),
            unresolved_virtual_call_pointers: read_u64_le(b, 88),
            interop_data_count: read_u64_le(b, 96),
            interop_data: read_u64_le(b, 104),
            windows_runtime_factory_count: read_u64_le(b, 112),
            windows_runtime_factories: read_u64_le(b, 120),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppMetadataRegistration64 {
    pub generic_classes_count: i64,
    pub generic_classes: u64,
    pub generic_insts_count: i64,
    pub generic_insts: u64,
    pub generic_method_table_count: i64,
    pub generic_method_table: u64,
    pub types_count: i64,
    pub types: u64,
    pub method_specs_count: i64,
    pub method_specs: u64,
    pub field_offsets_count: i64,
    pub field_offsets: u64,
    pub type_definitions_sizes_count: i64,
    pub type_definitions_sizes: u64,
    pub metadata_usages_count: u64,
    pub metadata_usages: u64,
}

impl FromLeBytes for Il2CppMetadataRegistration64 {
    const SIZE: usize = 128;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            generic_classes_count: read_i64_le(b, 0),
            generic_classes: read_u64_le(b, 8),
            generic_insts_count: read_i64_le(b, 16),
            generic_insts: read_u64_le(b, 24),
            generic_method_table_count: read_i64_le(b, 32),
            generic_method_table: read_u64_le(b, 40),
            types_count: read_i64_le(b, 48),
            types: read_u64_le(b, 56),
            method_specs_count: read_i64_le(b, 64),
            method_specs: read_u64_le(b, 72),
            field_offsets_count: read_i64_le(b, 80),
            field_offsets: read_u64_le(b, 88),
            type_definitions_sizes_count: read_i64_le(b, 96),
            type_definitions_sizes: read_u64_le(b, 104),
            metadata_usages_count: read_u64_le(b, 112),
            metadata_usages: read_u64_le(b, 120),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Elf64Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

impl FromLeBytes for Elf64Ehdr {
    const SIZE: usize = 64;
    fn from_le_bytes(b: &[u8]) -> Self {
        let mut e_ident = [0u8; 16];
        e_ident.copy_from_slice(&b[0..16]);
        Self {
            e_ident,
            e_type: read_u16_le(b, 16),
            e_machine: read_u16_le(b, 18),
            e_version: read_u32_le(b, 20),
            e_entry: read_u64_le(b, 24),
            e_phoff: read_u64_le(b, 32),
            e_shoff: read_u64_le(b, 40),
            e_flags: read_u32_le(b, 48),
            e_ehsize: read_u16_le(b, 52),
            e_phentsize: read_u16_le(b, 54),
            e_phnum: read_u16_le(b, 56),
            e_shentsize: read_u16_le(b, 58),
            e_shnum: read_u16_le(b, 60),
            e_shstrndx: read_u16_le(b, 62),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl FromLeBytes for Elf64Phdr {
    const SIZE: usize = 56;
    fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            p_type: read_u32_le(b, 0),
            p_flags: read_u32_le(b, 4),
            p_offset: read_u64_le(b, 8),
            p_vaddr: read_u64_le(b, 16),
            p_paddr: read_u64_le(b, 24),
            p_filesz: read_u64_le(b, 32),
            p_memsz: read_u64_le(b, 40),
            p_align: read_u64_le(b, 48),
        }
    }
}

// -----------------------------------------------------------------------------
// Metadata Wrapper
// -----------------------------------------------------------------------------
pub struct Metadata {
    pub file: MappedFile,
    pub hdr: CodeXMetadataHeader,

    pub images: Vec<CodeXImageDefinition>,
    pub assemblies: Vec<CodeXAssemblyDefinition>,
    pub type_defs: Vec<CodeXTypeDefinition>,
    pub methods: Vec<CodeXMethodDefinition>,
    pub params: Vec<CodeXParameterDefinition>,
    pub fields: Vec<CodeXFieldDefinition>,
    pub props: Vec<CodeXPropertyDefinition>,
    pub events: Vec<CodEventDefinition>,
    pub generic_containers: Vec<CodeXGenericContainer>,
    pub generic_params: Vec<CodeXGenericParameter>,
    pub generic_param_constraints: Vec<i32>,
    pub nested_types: Vec<i32>,
    pub interfaces: Vec<i32>,
    pub vtable_methods: Vec<u32>,
    pub interface_offsets: Vec<CodeXInterfaceOffsetPair>,
    pub attributes_info: Vec<CodeXCustomAttributeTypeRange>,
    pub attribute_types: Vec<i32>,
    pub metadata_usage_lists: Vec<CodeXMetadataUsageList>,
    pub metadata_usage_pairs: Vec<CodeXMetadataUsagePair>,
    pub field_refs: Vec<CodeXFieldRef>,
    pub referenced_assemblies: Vec<u16>,
    pub string_literals: Vec<CodeXStringLiteral>,

    pub field_defaults: HashMap<i32, CodeXFieldDefaultValue>,
    pub param_defaults: HashMap<i32, CodeXParameterDefaultValue>,
}

impl Metadata {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let file = MappedFile::open(path)?;
        let data = file.as_slice();
        let hdr_bytes = data
            .get(0..CodeXMetadataHeader::SIZE)
            .ok_or_else(|| "Invalid global-metadata.dat magic (expected 0xFAB11BAF)".to_string())?;
        let hdr = CodeXMetadataHeader::from_le_bytes(hdr_bytes);
        if hdr.sanity != 0xFAB11BAF {
            return Err("Invalid global-metadata.dat magic (expected 0xFAB11BAF)".to_string());
        }

        let images = load_table(data, hdr.images)?;
        let assemblies = load_table(data, hdr.assemblies)?;
        let type_defs = load_table(data, hdr.type_definitions)?;
        let methods = load_table(data, hdr.methods)?;
        let params = load_table(data, hdr.parameters)?;
        let fields = load_table(data, hdr.fields)?;
        let props = load_table(data, hdr.properties)?;
        let events = load_table(data, hdr.events)?;
        let generic_containers = load_table(data, hdr.generic_containers)?;
        let generic_params = load_table(data, hdr.generic_parameters)?;
        let generic_param_constraints = load_table(data, hdr.generic_parameter_constraints)?;
        let nested_types = load_table(data, hdr.nested_types)?;
        let interfaces = load_table(data, hdr.interfaces)?;
        let vtable_methods = load_table(data, hdr.vtable_methods)?;
        let interface_offsets = load_table(data, hdr.interface_offsets)?;
        let attributes_info = load_table(data, hdr.attributes_info)?;
        let attribute_types = load_table(data, hdr.attribute_types)?;
        let metadata_usage_lists = load_table(data, hdr.metadata_usage_lists)?;
        let metadata_usage_pairs = load_table(data, hdr.metadata_usage_pairs)?;
        let field_refs = load_table(data, hdr.field_refs)?;
        let referenced_assemblies = load_table(data, hdr.referenced_assemblies)?;
        let string_literals = load_table(data, hdr.string_literal)?;

        let mut field_defaults = HashMap::new();
        {
            let cnt = (hdr.field_default_values.size as usize) / CodeXFieldDefaultValue::SIZE;
            let off = hdr.field_default_values.offset as usize;
            if let Some(slice) = file.slice(off, cnt * CodeXFieldDefaultValue::SIZE) {
                field_defaults.reserve(cnt);
                for ch in slice.chunks_exact(CodeXFieldDefaultValue::SIZE) {
                    let v = CodeXFieldDefaultValue::from_le_bytes(ch);
                    field_defaults.insert(v.field_index, v);
                }
            }
        }

        let mut param_defaults = HashMap::new();
        {
            let cnt = (hdr.parameter_default_values.size as usize) / CodeXParameterDefaultValue::SIZE;
            let off = hdr.parameter_default_values.offset as usize;
            if let Some(slice) = file.slice(off, cnt * CodeXParameterDefaultValue::SIZE) {
                param_defaults.reserve(cnt);
                for ch in slice.chunks_exact(CodeXParameterDefaultValue::SIZE) {
                    let v = CodeXParameterDefaultValue::from_le_bytes(ch);
                    param_defaults.insert(v.parameter_index, v);
                }
            }
        }

        Ok(Self {
            file,
            hdr,
            images,
            assemblies,
            type_defs,
            methods,
            params,
            fields,
            props,
            events,
            generic_containers,
            generic_params,
            generic_param_constraints,
            nested_types,
            interfaces,
            vtable_methods,
            interface_offsets,
            attributes_info,
            attribute_types,
            metadata_usage_lists,
            metadata_usage_pairs,
            field_refs,
            referenced_assemblies,
            string_literals,
            field_defaults,
            param_defaults,
        })
    }

    #[inline]
    pub fn get_string_bytes(&self, idx: i32) -> &[u8] {
        if idx < 0 || (idx as u32) >= self.hdr.string.size {
            return &[];
        }
        let start = (self.hdr.string.offset as usize).saturating_add(idx as usize);
        let data = self.file.as_slice();
        if start >= data.len() {
            return &[];
        }
        let tail = &data[start..];
        match tail.iter().position(|&b| b == 0) {
            Some(pos) => &tail[..pos],
            None => tail,
        }
    }

    #[inline]
    pub fn get_string(&self, idx: i32) -> String {
        String::from_utf8_lossy(self.get_string_bytes(idx)).into_owned()
    }

    #[inline]
    pub fn get_string_literal_bytes(&self, idx: u32) -> &[u8] {
        let Some(sl) = self.string_literals.get(idx as usize) else {
            return &[];
        };
        if sl.data_index < 0 {
            return &[];
        }
        let off = (self.hdr.string_literal_data.offset as usize).saturating_add(sl.data_index as usize);
        self.file.slice(off, sl.length as usize).unwrap_or(&[])
    }
}

// -----------------------------------------------------------------------------
// ELF64 + Il2Cpp Registration Wrapper (handles memory dumps AND on-disk ELF)
// -----------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadSeg {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub flags: u32,
}

pub struct Il2CppBinary {
    pub file: MappedFile,
    pub image_base: u64,
    pub is_mem_dump: bool,
    pub loads: Vec<LoadSeg>,

    pub code_reg: Il2CppCodeRegistration64,
    pub meta_reg: Il2CppMetadataRegistration64,
    pub code_reg_rva: u64,
    pub meta_reg_rva: u64,

    pub method_pointers: Vec<u64>,
    pub generic_method_pointers: Vec<u64>,
    pub custom_attribute_generators: Vec<u64>,
    pub types_ptrs: Vec<u64>,
    pub types: Vec<Il2CppType64>,
    pub generic_method_table: Vec<Il2CppGenericMethodFunctionsDefinitions>,
    pub method_specs: Vec<Il2CppMethodSpec>,
    pub generic_classes_ptrs: Vec<u64>,
    pub generic_insts_ptrs: Vec<u64>,
    pub field_offsets_ptrs: Vec<u64>,
    pub type_def_sizes_ptrs: Vec<u64>,
    pub metadata_usages: Vec<u64>,

    pub method_spec_method_ptrs: HashMap<i32, u64>,
    pub method_def_to_specs: HashMap<i32, Vec<i32>>,
}

impl Il2CppBinary {
    #[inline]
    pub fn rva_to_off(&self, rva: u64) -> u64 {
        if self.is_mem_dump {
            return if rva < self.file.size() as u64 { rva } else { u64::MAX };
        }
        for s in &self.loads {
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(s.filesz) {
                return s.offset + (rva - s.vaddr);
            }
        }
        u64::MAX
    }

    #[inline]
    pub fn va_to_rva(&self, va: u64) -> u64 {
        if va == 0 {
            return 0;
        }
        if self.image_base != 0 && va >= self.image_base {
            return va - self.image_base;
        }
        va
    }

    #[inline]
    pub fn va_to_off(&self, va: u64) -> u64 {
        if va == 0 {
            return u64::MAX;
        }
        self.rva_to_off(self.va_to_rva(va))
    }

    #[inline]
    pub fn rva_to_disk_offset(&self, rva: u64) -> u64 {
        for s in &self.loads {
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(s.memsz) {
                return s.offset + (rva - s.vaddr);
            }
        }
        rva
    }

    #[inline]
    pub fn read_va<T: FromLeBytes>(&self, va: u64) -> Option<T> {
        let off = self.va_to_off(va);
        if off == u64::MAX {
            return None;
        }
        let slice = self.file.slice(off as usize, T::SIZE)?;
        Some(T::from_le_bytes(slice))
    }

    #[inline]
    pub fn read_va_vec<T: FromLeBytes>(&self, va: u64, count: usize) -> Option<Vec<T>> {
        let off = self.va_to_off(va);
        if off == u64::MAX {
            return None;
        }
        let byte_len = count.checked_mul(T::SIZE)?;
        let slice = self.file.slice(off as usize, byte_len)?;
        let mut out = Vec::with_capacity(count);
        for chunk in slice.chunks_exact(T::SIZE) {
            out.push(T::from_le_bytes(chunk));
        }
        Some(out)
    }

    pub fn load<P: AsRef<Path>>(path: P, meta: &Metadata, user_base: u64) -> Result<Self, String> {
        let p_disp = path.as_ref().display().to_string();
        let file = MappedFile::open(path)?;
        let ehdr_bytes = file
            .slice(0, Elf64Ehdr::SIZE)
            .ok_or_else(|| format!("Not a valid ELF binary: {p_disp}"))?;
        let ehdr = Elf64Ehdr::from_le_bytes(ehdr_bytes);
        if &ehdr.e_ident[0..4] != b"\x7fELF" {
            return Err(format!("Not a valid ELF binary: {p_disp}"));
        }
        if ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1 {
            return Err("IL2CPP global-metadata.dat mode requires little-endian ELF64; omit metadata (--no-meta) to analyze ELF32 libraries".to_string());
        }
        if ehdr.e_machine != 183 {
            return Err(format!(
                "IL2CPP global-metadata.dat mode requires ARM64/AArch64 ELF64 (got e_machine={}); omit metadata (--no-meta) for native ELF analysis",
                ehdr.e_machine
            ));
        }
        if (ehdr.e_phentsize as usize) < Elf64Phdr::SIZE {
            return Err(format!("Invalid ELF program header size in: {p_disp}"));
        }

        let mut loads = Vec::new();
        let mut max_end: u64 = 0;
        for i in 0..ehdr.e_phnum {
            let off = (ehdr.e_phoff as usize).saturating_add((i as usize) * (ehdr.e_phentsize as usize));
            let Some(ph_bytes) = file.slice(off, Elf64Phdr::SIZE) else {
                break;
            };
            let ph = Elf64Phdr::from_le_bytes(ph_bytes);
            if ph.p_type == 1 {
                loads.push(LoadSeg {
                    vaddr: ph.p_vaddr,
                    memsz: ph.p_memsz,
                    offset: ph.p_offset,
                    filesz: ph.p_filesz,
                    flags: ph.p_flags,
                });
                max_end = max_end.max(ph.p_vaddr.saturating_add(ph.p_memsz));
            }
        }

        let is_mem_dump =
            user_base != 0 || (max_end > 0 && (file.size() as u64) >= (max_end & !0x3fffu64));

        let mut bin = Self {
            file,
            image_base: user_base,
            is_mem_dump,
            loads,
            code_reg: Il2CppCodeRegistration64::default(),
            meta_reg: Il2CppMetadataRegistration64::default(),
            code_reg_rva: 0,
            meta_reg_rva: 0,
            method_pointers: Vec::new(),
            generic_method_pointers: Vec::new(),
            custom_attribute_generators: Vec::new(),
            types_ptrs: Vec::new(),
            types: Vec::new(),
            generic_method_table: Vec::new(),
            method_specs: Vec::new(),
            generic_classes_ptrs: Vec::new(),
            generic_insts_ptrs: Vec::new(),
            field_offsets_ptrs: Vec::new(),
            type_def_sizes_ptrs: Vec::new(),
            metadata_usages: Vec::new(),
            method_spec_method_ptrs: HashMap::new(),
            method_def_to_specs: HashMap::new(),
        };

        bin.find_registrations(meta)?;
        bin.parse_tables()?;
        Ok(bin)
    }

    fn verify_meta_reg_candidate(&self, off: usize, meta: &Metadata) -> bool {
        let Some(mr_bytes) = self.file.slice(off, Il2CppMetadataRegistration64::SIZE) else {
            return false;
        };
        let mr = Il2CppMetadataRegistration64::from_le_bytes(mr_bytes);
        let td_count = meta.type_defs.len() as i64;
        let mu_count = meta.metadata_usage_lists.len() as u64;
        if mr.field_offsets_count != td_count || mr.type_definitions_sizes_count != td_count {
            return false;
        }
        if mr.metadata_usages_count != mu_count {
            return false;
        }
        if mr.types_count <= 0 || mr.types_count > 5_000_000 {
            return false;
        }
        if mr.generic_classes_count < 0 || mr.generic_insts_count < 0 || mr.method_specs_count < 0 {
            return false;
        }

        let cand_base = self.image_base;
        if mr.types < cand_base {
            return false;
        }
        let rva = mr.types - cand_base;
        let foff = if self.is_mem_dump {
            if rva < self.file.size() as u64 { rva } else { u64::MAX }
        } else {
            self.rva_to_off(rva)
        };
        if foff == u64::MAX {
            return false;
        }
        if meta.type_defs.len() <= 1 {
            return true;
        }
        let obj_type_idx = meta.type_defs[1].byval_type_index;
        if obj_type_idx < 0 || (obj_type_idx as i64) >= mr.types_count {
            return false;
        }
        let t_ptr_off = (foff as usize).saturating_add((obj_type_idx as usize) * 8);
        if t_ptr_off.saturating_add(8) > self.file.size() {
            return false;
        }
        let t_ptr = self.file.read_u64(t_ptr_off);
        if t_ptr < cand_base {
            return false;
        }
        let t_rva = t_ptr - cand_base;
        let t_foff = if self.is_mem_dump {
            if t_rva < self.file.size() as u64 { t_rva } else { u64::MAX }
        } else {
            self.rva_to_off(t_rva)
        };
        if t_foff == u64::MAX {
            return false;
        }
        let Some(t_bytes) = self.file.slice(t_foff as usize, Il2CppType64::SIZE) else {
            return false;
        };
        let t = Il2CppType64::from_le_bytes(t_bytes);
        t.ty() == Il2CppTypeEnum::Object && t.data == 1
    }

    fn find_registrations(&mut self, meta: &Metadata) -> Result<(), String> {
        let td_count = meta.type_defs.len() as i64;
        let mu_count = meta.metadata_usage_lists.len() as u64;
        let ca_count = meta.attributes_info.len() as u64;

        let mut start_off = if self.loads.len() > 1 {
            if self.is_mem_dump {
                self.loads[1].vaddr as usize
            } else {
                self.loads[1].offset as usize
            }
        } else {
            0
        };
        if start_off >= self.file.size() {
            start_off = 0;
        }
        start_off &= !7usize;

        let data = self.file.as_slice();
        let mut meta_candidates = Vec::new();
        let scan_range = |s: usize, e: usize, out: &mut Vec<usize>| {
            let mut off = s;
            while off + Il2CppMetadataRegistration64::SIZE <= e {
                let q0 = read_i64_le(data, off);
                if q0 == td_count {
                    let q2 = read_i64_le(data, off + 16);
                    let q4 = read_u64_le(data, off + 32);
                    if q2 == td_count && q4 == mu_count && off >= 0x50 {
                        out.push(off - 0x50);
                    }
                }
                off += 8;
            }
        };

        scan_range(start_off, data.len(), &mut meta_candidates);
        if meta_candidates.is_empty() && start_off > 0 {
            scan_range(0, start_off, &mut meta_candidates);
        }
        if meta_candidates.is_empty() {
            return Err("Failed to locate Il2CppMetadataRegistration in target binary".to_string());
        }

        if self.is_mem_dump && self.image_base == 0 {
            let mut obj_type_rvas = Vec::new();
            let load0_end = if self.loads.is_empty() {
                data.len()
            } else {
                (self.loads[0].memsz as usize).min(data.len())
            };
            const NEEDLE: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0];
            let mut p = 0usize;
            while p + 16 <= load0_end {
                if &data[p..p + 16] == NEEDLE {
                    obj_type_rvas.push(p as u64);
                }
                p += 8;
            }

            let obj_idx = if meta.type_defs.len() > 1 {
                meta.type_defs[1].byval_type_index
            } else {
                -1
            };
            let attr_idx = if meta.type_defs.len() > 3 {
                meta.type_defs[3].byval_type_index
            } else {
                -1
            };

            for &cand_off in &meta_candidates {
                let Some(mr_bytes) = self.file.slice(cand_off, Il2CppMetadataRegistration64::SIZE) else {
                    continue;
                };
                let mr = Il2CppMetadataRegistration64::from_le_bytes(mr_bytes);
                if obj_idx < 0 || attr_idx < 0 {
                    continue;
                }
                let low12 = mr.types & 0xfffu64;
                let base_start = if self.loads.len() > 1 { self.loads[1].vaddr } else { 0x1000 };
                let mut scan_start = (base_start & !0xfffu64) | low12;
                if scan_start < if self.loads.len() > 1 { self.loads[1].vaddr } else { 0 } {
                    scan_start += 0x1000;
                }
                let max_idx_bytes = ((obj_idx.max(attr_idx) as u64) + 1) * 8;
                let mut t_rva = scan_start;
                while t_rva + max_idx_bytes <= data.len() as u64 {
                    if mr.types <= t_rva {
                        break;
                    }
                    let cand_base = mr.types - t_rva;
                    if (cand_base & 0xfffu64) != 0 {
                        t_rva += 0x1000;
                        continue;
                    }
                    let p_obj = self.file.read_u64((t_rva + (obj_idx as u64) * 8) as usize);
                    if p_obj >= cand_base {
                        let obj_rva = p_obj - cand_base;
                        if obj_type_rvas.binary_search(&obj_rva).is_ok() {
                            let p_attr = self.file.read_u64((t_rva + (attr_idx as u64) * 8) as usize);
                            if p_attr >= cand_base {
                                let attr_rva = p_attr - cand_base;
                                if let Some(ta_bytes) = self.file.slice(attr_rva as usize, Il2CppType64::SIZE) {
                                    let ta = Il2CppType64::from_le_bytes(ta_bytes);
                                    if ta.ty() == Il2CppTypeEnum::Class && ta.data == 3 {
                                        self.image_base = cand_base;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    t_rva += 0x1000;
                }
                if self.image_base != 0 {
                    break;
                }
            }
        }

        let mut found_meta_off = usize::MAX;
        for &cand_off in &meta_candidates {
            if self.verify_meta_reg_candidate(cand_off, meta) {
                found_meta_off = cand_off;
                let mr_bytes = self.file.slice(cand_off, Il2CppMetadataRegistration64::SIZE).unwrap();
                self.meta_reg = Il2CppMetadataRegistration64::from_le_bytes(mr_bytes);
                self.meta_reg_rva = cand_off as u64;
                break;
            }
        }
        if found_meta_off == usize::MAX {
            return Err("Found MetadataRegistration candidate(s) but failed base address verification. Pass --base 0x<hex>.".to_string());
        }

        let verify_code_reg = |off: usize| -> bool {
            let Some(cr_bytes) = self.file.slice(off, Il2CppCodeRegistration64::SIZE) else {
                return false;
            };
            let cr = Il2CppCodeRegistration64::from_le_bytes(cr_bytes);
            if cr.custom_attribute_count != ca_count {
                return false;
            }
            if cr.method_pointers_count == 0 || cr.method_pointers_count > 5_000_000 {
                return false;
            }
            if cr.invoker_pointers_count == 0 || cr.invoker_pointers_count > 1_000_000 {
                return false;
            }
            let check_cnt = (cr.method_pointers_count as usize).min(16);
            let Some(mps) = self.read_va_vec::<u64>(cr.method_pointers, check_cnt) else {
                return false;
            };
            for &mp in &mps {
                if mp != 0 && self.va_to_off(mp) == u64::MAX {
                    return false;
                }
            }
            true
        };

        let mut found_code_off = usize::MAX;
        let win_start = found_meta_off.saturating_sub(0x400);
        let win_end = data.len().min(found_meta_off.saturating_add(0x400));
        let mut off = win_start;
        while off + Il2CppCodeRegistration64::SIZE <= win_end {
            if verify_code_reg(off) {
                found_code_off = off;
                break;
            }
            off += 8;
        }
        if found_code_off == usize::MAX {
            let mut off = start_off;
            while off + Il2CppCodeRegistration64::SIZE <= data.len() {
                if verify_code_reg(off) {
                    found_code_off = off;
                    break;
                }
                off += 8;
            }
        }
        if found_code_off == usize::MAX {
            return Err("Failed to locate Il2CppCodeRegistration".to_string());
        }
        let cr_bytes = self.file.slice(found_code_off, Il2CppCodeRegistration64::SIZE).unwrap();
        self.code_reg = Il2CppCodeRegistration64::from_le_bytes(cr_bytes);
        self.code_reg_rva = found_code_off as u64;
        Ok(())
    }

    fn read_ptr_arr(&self, va: u64, count: u64) -> Result<Vec<u64>, String> {
        if va == 0 || count == 0 {
            return Ok(Vec::new());
        }
        self.read_va_vec::<u64>(va, count as usize)
            .ok_or_else(|| "Pointer array out of bounds".to_string())
    }

    fn parse_tables(&mut self) -> Result<(), String> {
        self.method_pointers = self.read_ptr_arr(self.code_reg.method_pointers, self.code_reg.method_pointers_count)?;
        self.generic_method_pointers = self.read_ptr_arr(
            self.code_reg.generic_method_pointers,
            self.code_reg.generic_method_pointers_count,
        )?;
        self.custom_attribute_generators = self.read_ptr_arr(
            self.code_reg.custom_attribute_generators,
            self.code_reg.custom_attribute_count,
        )?;

        self.types_ptrs = self.read_ptr_arr(self.meta_reg.types, self.meta_reg.types_count as u64)?;
        self.types.clear();
        self.types.reserve(self.types_ptrs.len());
        for &ptr in &self.types_ptrs {
            self.types.push(self.read_va::<Il2CppType64>(ptr).unwrap_or_default());
        }

        self.generic_classes_ptrs =
            self.read_ptr_arr(self.meta_reg.generic_classes, self.meta_reg.generic_classes_count as u64)?;
        self.generic_insts_ptrs =
            self.read_ptr_arr(self.meta_reg.generic_insts, self.meta_reg.generic_insts_count as u64)?;
        self.field_offsets_ptrs =
            self.read_ptr_arr(self.meta_reg.field_offsets, self.meta_reg.field_offsets_count as u64)?;
        self.type_def_sizes_ptrs = self.read_ptr_arr(
            self.meta_reg.type_definitions_sizes,
            self.meta_reg.type_definitions_sizes_count as u64,
        )?;
        self.metadata_usages =
            self.read_ptr_arr(self.meta_reg.metadata_usages, self.meta_reg.metadata_usages_count)?;

        if self.meta_reg.generic_method_table != 0 && self.meta_reg.generic_method_table_count > 0 {
            if let Some(v) = self.read_va_vec::<Il2CppGenericMethodFunctionsDefinitions>(
                self.meta_reg.generic_method_table,
                self.meta_reg.generic_method_table_count as usize,
            ) {
                self.generic_method_table = v;
            }
        }
        if self.meta_reg.method_specs != 0 && self.meta_reg.method_specs_count > 0 {
            if let Some(v) = self.read_va_vec::<Il2CppMethodSpec>(
                self.meta_reg.method_specs,
                self.meta_reg.method_specs_count as usize,
            ) {
                self.method_specs = v;
            }
        }

        for entry in &self.generic_method_table {
            if entry.generic_method_index >= 0
                && (entry.generic_method_index as usize) < self.method_specs.len()
                && entry.method_index >= 0
                && (entry.method_index as usize) < self.generic_method_pointers.len()
            {
                let va = self.generic_method_pointers[entry.method_index as usize];
                if va != 0 {
                    self.method_spec_method_ptrs.insert(entry.generic_method_index, va);
                    let ms = self.method_specs[entry.generic_method_index as usize];
                    self.method_def_to_specs
                        .entry(ms.method_definition_index)
                        .or_default()
                        .push(entry.generic_method_index);
                }
            }
        }
        Ok(())
    }
}
