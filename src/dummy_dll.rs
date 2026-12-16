use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::codex_metadata::{
    CodeXMetadataHeader, Il2CppArrayType64, Il2CppGenericClass64, Il2CppGenericInst64, Il2CppType64,
    Il2CppTypeEnum, Metadata,
};
use crate::decompiler::{Executor, FastWriter};

// -----------------------------------------------------------------------------
// Binary Buffer + ECMA-335 Heaps
// -----------------------------------------------------------------------------
struct ByteBuf {
    d: Vec<u8>,
}

impl ByteBuf {
    fn new() -> Self {
        Self { d: Vec::new() }
    }

    #[inline]
    fn u8(&mut self, v: u8) {
        self.d.push(v);
    }

    #[inline]
    fn u16(&mut self, v: u16) {
        self.d.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn u32(&mut self, v: u32) {
        self.d.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn bytes(&mut self, b: &[u8]) {
        self.d.extend_from_slice(b);
    }

    #[inline]
    fn zeros(&mut self, n: usize) {
        self.d.resize(self.d.len() + n, 0);
    }

    #[inline]
    fn align(&mut self, a: usize) {
        while self.d.len() % a != 0 {
            self.d.push(0);
        }
    }

    fn compressed_uint(&mut self, v: u32) {
        if v <= 0x7f {
            self.u8(v as u8);
        } else if v <= 0x3fff {
            self.u8((0x80 | (v >> 8)) as u8);
            self.u8((v & 0xff) as u8);
        } else {
            self.u8((0xc0 | (v >> 24)) as u8);
            self.u8(((v >> 16) & 0xff) as u8);
            self.u8(((v >> 8) & 0xff) as u8);
            self.u8((v & 0xff) as u8);
        }
    }

    #[inline]
    fn idx(&mut self, v: u32, wide: bool) {
        if wide {
            self.u32(v);
        } else {
            self.u16(v as u16);
        }
    }
}

struct StringHeap {
    d: Vec<u8>,
    map: HashMap<String, u32>,
}

impl StringHeap {
    fn new() -> Self {
        Self {
            d: vec![0],
            map: HashMap::new(),
        }
    }

    fn add(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(&off) = self.map.get(s) {
            return off;
        }
        let off = self.d.len() as u32;
        self.d.extend_from_slice(s.as_bytes());
        self.d.push(0);
        self.map.insert(s.to_string(), off);
        off
    }

    fn wide(&self) -> bool {
        self.d.len() >= 65536
    }
}

struct BlobHeap {
    d: Vec<u8>,
    map: HashMap<Vec<u8>, u32>,
}

impl BlobHeap {
    fn new() -> Self {
        Self {
            d: vec![0],
            map: HashMap::new(),
        }
    }

    fn add(&mut self, blob: &[u8]) -> u32 {
        if blob.is_empty() {
            return 0;
        }
        if let Some(&off) = self.map.get(blob) {
            return off;
        }
        let off = self.d.len() as u32;
        let mut tmp = ByteBuf::new();
        tmp.compressed_uint(blob.len() as u32);
        self.d.extend_from_slice(&tmp.d);
        self.d.extend_from_slice(blob);
        self.map.insert(blob.to_vec(), off);
        off
    }

    fn wide(&self) -> bool {
        self.d.len() >= 65536
    }
}

// -----------------------------------------------------------------------------
// ECMA-335 Table Row Definitions
// -----------------------------------------------------------------------------
struct RowModule {
    gen: u16,
    name: u32,
    mvid: u32,
    enc_id: u32,
    enc_base: u32,
}
struct RowTypeRef {
    scope: u32,
    name: u32,
    ns: u32,
}
struct RowTypeDef {
    flags: u32,
    name: u32,
    ns: u32,
    extends: u32,
    field_list: u32,
    method_list: u32,
}
struct RowField {
    flags: u16,
    name: u32,
    sig: u32,
}
struct RowMethod {
    rva: u32,
    impl_flags: u16,
    flags: u16,
    name: u32,
    sig: u32,
    param_list: u32,
}
struct RowParam {
    flags: u16,
    seq: u16,
    name: u32,
}
struct RowInterfaceImpl {
    cls: u32,
    iface: u32,
}
struct RowMemberRef {
    cls: u32,
    name: u32,
    sig: u32,
}
struct RowConstant {
    ty: u8,
    pad: u8,
    parent: u32,
    val: u32,
}
struct RowCustomAttr {
    parent: u32,
    ty: u32,
    val: u32,
}
struct RowFieldLayout {
    offset: u32,
    field: u32,
}
struct RowEventMap {
    parent: u32,
    event_list: u32,
}
struct RowEvent {
    flags: u16,
    name: u32,
    event_type: u32,
}
struct RowPropertyMap {
    parent: u32,
    prop_list: u32,
}
struct RowProperty {
    flags: u16,
    name: u32,
    ty: u32,
}
struct RowMethodSemantics {
    sem: u16,
    method: u32,
    assoc: u32,
}
struct RowTypeSpec {
    sig: u32,
}
struct RowAssembly {
    hash_alg: u32,
    maj: u16,
    min: u16,
    bld: u16,
    rev: u16,
    flags: u32,
    pub_key: u32,
    name: u32,
    culture: u32,
}
struct RowAssemblyRef {
    maj: u16,
    min: u16,
    bld: u16,
    rev: u16,
    flags: u32,
    pub_key_or_tok: u32,
    name: u32,
    culture: u32,
    hash_val: u32,
}
struct RowNestedClass {
    nested: u32,
    enclosing: u32,
}
#[derive(Clone, Copy)]
struct RowGenericParam {
    num: u16,
    flags: u16,
    owner: u32,
    name: u32,
}
struct RowGenericParamConstraint {
    owner: u32,
    constraint: u32,
}

#[inline]
fn code_type_def_or_ref(tag: u32, row1: u32) -> u32 {
    (row1 << 2) | tag
}
#[inline]
fn code_resolution_scope(tag: u32, row1: u32) -> u32 {
    (row1 << 2) | tag
}
#[inline]
fn code_has_constant(tag: u32, row1: u32) -> u32 {
    (row1 << 2) | tag
}
#[inline]
fn code_has_custom_attr(tag: u32, row1: u32) -> u32 {
    (row1 << 5) | tag
}
#[inline]
fn code_custom_attr_type(tag: u32, row1: u32) -> u32 {
    (row1 << 3) | tag
}
#[inline]
fn code_member_ref_parent(tag: u32, row1: u32) -> u32 {
    (row1 << 3) | tag
}
#[inline]
fn code_has_semantics(tag: u32, row1: u32) -> u32 {
    (row1 << 1) | tag
}
#[inline]
fn code_type_or_method_def(tag: u32, row1: u32) -> u32 {
    (row1 << 1) | tag
}

// -----------------------------------------------------------------------------
// ECMA-335 Assembly Emitter
// -----------------------------------------------------------------------------
struct PeAssemblyBuilder {
    strings: StringHeap,
    blobs: BlobHeap,
    mvid: [u8; 16],

    modules: Vec<RowModule>,
    type_refs: Vec<RowTypeRef>,
    type_defs: Vec<RowTypeDef>,
    fields: Vec<RowField>,
    methods: Vec<RowMethod>,
    params: Vec<RowParam>,
    interface_impls: Vec<RowInterfaceImpl>,
    member_refs: Vec<RowMemberRef>,
    constants: Vec<RowConstant>,
    custom_attrs: Vec<RowCustomAttr>,
    field_layouts: Vec<RowFieldLayout>,
    event_maps: Vec<RowEventMap>,
    events: Vec<RowEvent>,
    property_maps: Vec<RowPropertyMap>,
    properties: Vec<RowProperty>,
    method_semantics: Vec<RowMethodSemantics>,
    type_specs: Vec<RowTypeSpec>,
    assemblies: Vec<RowAssembly>,
    assembly_refs: Vec<RowAssemblyRef>,
    nested_classes: Vec<RowNestedClass>,
    generic_params: Vec<RowGenericParam>,
    generic_param_constraints: Vec<RowGenericParamConstraint>,

    asm_ref_map: HashMap<String, u32>,
    type_ref_map: HashMap<String, u32>,
    type_spec_map: HashMap<Vec<u8>, u32>,
    member_ref_map: HashMap<Vec<u8>, u32>,
}

impl PeAssemblyBuilder {
    const STUB_METHOD_RVA: u32 = 0x2050;

    fn new(mvid: [u8; 16]) -> Self {
        Self {
            strings: StringHeap::new(),
            blobs: BlobHeap::new(),
            mvid,
            modules: Vec::new(),
            type_refs: Vec::new(),
            type_defs: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            params: Vec::new(),
            interface_impls: Vec::new(),
            member_refs: Vec::new(),
            constants: Vec::new(),
            custom_attrs: Vec::new(),
            field_layouts: Vec::new(),
            event_maps: Vec::new(),
            events: Vec::new(),
            property_maps: Vec::new(),
            properties: Vec::new(),
            method_semantics: Vec::new(),
            type_specs: Vec::new(),
            assemblies: Vec::new(),
            assembly_refs: Vec::new(),
            nested_classes: Vec::new(),
            generic_params: Vec::new(),
            generic_param_constraints: Vec::new(),
            asm_ref_map: HashMap::new(),
            type_ref_map: HashMap::new(),
            type_spec_map: HashMap::new(),
            member_ref_map: HashMap::new(),
        }
    }

    fn add_asm_ref(
        &mut self,
        name: &str,
        maj: u16,
        min: u16,
        bld: u16,
        rev: u16,
        flags: u32,
        pkt: Option<&[u8; 8]>,
    ) -> u32 {
        if let Some(&r) = self.asm_ref_map.get(name) {
            return r;
        }
        let pkt_blob = if let Some(p) = pkt {
            if p.iter().any(|&b| b != 0) {
                self.blobs.add(p)
            } else {
                0
            }
        } else {
            0
        };
        let n = self.strings.add(name);
        self.assembly_refs.push(RowAssemblyRef {
            maj,
            min,
            bld,
            rev,
            flags,
            pub_key_or_tok: pkt_blob,
            name: n,
            culture: 0,
            hash_val: 0,
        });
        let row1 = self.assembly_refs.len() as u32;
        self.asm_ref_map.insert(name.to_string(), row1);
        row1
    }

    fn add_type_ref(&mut self, res_scope_coded: u32, ns: &str, name: &str) -> u32 {
        let key = format!("{res_scope_coded}|{ns}|{name}");
        if let Some(&r) = self.type_ref_map.get(&key) {
            return r;
        }
        let n = self.strings.add(name);
        let nsi = self.strings.add(ns);
        self.type_refs.push(RowTypeRef {
            scope: res_scope_coded,
            name: n,
            ns: nsi,
        });
        let row1 = self.type_refs.len() as u32;
        self.type_ref_map.insert(key, row1);
        row1
    }

    fn add_type_spec(&mut self, sig_blob: &[u8]) -> u32 {
        if let Some(&r) = self.type_spec_map.get(sig_blob) {
            return r;
        }
        let sig = self.blobs.add(sig_blob);
        self.type_specs.push(RowTypeSpec { sig });
        let row1 = self.type_specs.len() as u32;
        self.type_spec_map.insert(sig_blob.to_vec(), row1);
        row1
    }

    fn add_member_ref(&mut self, parent_coded: u32, name: &str, sig_blob: &[u8]) -> u32 {
        let mut key = Vec::with_capacity(8 + name.len() + sig_blob.len());
        key.extend_from_slice(&parent_coded.to_le_bytes());
        key.push(b'|');
        key.extend_from_slice(name.as_bytes());
        key.push(b'|');
        key.extend_from_slice(sig_blob);
        if let Some(&r) = self.member_ref_map.get(&key) {
            return r;
        }
        let n = self.strings.add(name);
        let sig = self.blobs.add(sig_blob);
        self.member_refs.push(RowMemberRef {
            cls: parent_coded,
            name: n,
            sig,
        });
        let row1 = self.member_refs.len() as u32;
        self.member_ref_map.insert(key, row1);
        row1
    }

    fn write_pe<P: AsRef<Path>>(&mut self, path: P) -> Result<(), String> {
        self.interface_impls
            .sort_by(|a, b| (a.cls, a.iface).cmp(&(b.cls, b.iface)));
        self.constants.sort_by_key(|a| a.parent);
        self.custom_attrs.sort_by_key(|a| a.parent);
        self.field_layouts.sort_by_key(|a| a.field);
        self.method_semantics.sort_by_key(|a| a.assoc);
        self.nested_classes.sort_by_key(|a| a.nested);

        if !self.generic_params.is_empty() {
            let mut perm: Vec<usize> = (0..self.generic_params.len()).collect();
            perm.sort_by(|&i, &j| {
                (self.generic_params[i].owner, self.generic_params[i].num)
                    .cmp(&(self.generic_params[j].owner, self.generic_params[j].num))
            });
            let mut old_to_new = vec![0u32; self.generic_params.len() + 1];
            let mut sorted_gp = Vec::with_capacity(self.generic_params.len());
            for (new_idx, &old_idx) in perm.iter().enumerate() {
                sorted_gp.push(self.generic_params[old_idx]);
                old_to_new[old_idx + 1] = (new_idx + 1) as u32;
            }
            self.generic_params = sorted_gp;
            for gpc in &mut self.generic_param_constraints {
                if (gpc.owner as usize) < old_to_new.len() {
                    gpc.owner = old_to_new[gpc.owner as usize];
                }
            }
        }
        self.generic_param_constraints.sort_by_key(|a| a.owner);

        let w_str = self.strings.wide();
        let w_blob = self.blobs.wide();
        let w_guid = false;

        let w_field = self.fields.len() >= 65536;
        let w_method = self.methods.len() >= 65536;
        let w_param = self.params.len() >= 65536;
        let w_td = self.type_defs.len() >= 65536;
        let w_event = self.events.len() >= 65536;
        let w_prop = self.properties.len() >= 65536;
        let w_gp = self.generic_params.len() >= 65536;

        let w_type_def_or_ref = [self.type_defs.len(), self.type_refs.len(), self.type_specs.len()]
            .into_iter()
            .max()
            .unwrap()
            >= (1usize << 14);
        let w_has_constant = [self.fields.len(), self.params.len(), self.properties.len()]
            .into_iter()
            .max()
            .unwrap()
            >= (1usize << 14);
        let w_has_custom_attr = [
            self.methods.len(),
            self.fields.len(),
            self.type_refs.len(),
            self.type_defs.len(),
            self.params.len(),
            self.interface_impls.len(),
            self.member_refs.len(),
            self.properties.len(),
            self.events.len(),
            self.assemblies.len(),
        ]
        .into_iter()
        .max()
        .unwrap()
            >= (1usize << 11);
        let w_custom_attr_type = self.methods.len().max(self.member_refs.len()) >= (1usize << 13);
        let w_member_ref_parent = [
            self.type_defs.len(),
            self.type_refs.len(),
            self.methods.len(),
            self.type_specs.len(),
        ]
        .into_iter()
        .max()
        .unwrap()
            >= (1usize << 13);
        let w_has_semantics = self.events.len().max(self.properties.len()) >= (1usize << 15);
        let w_resolution_scope = [self.modules.len(), self.assembly_refs.len(), self.type_refs.len()]
            .into_iter()
            .max()
            .unwrap()
            >= (1usize << 14);
        let w_type_or_method_def = self.type_defs.len().max(self.methods.len()) >= (1usize << 15);

        let mut valid_mask: u64 = 0;
        let mut set_bit = |tid: u32, non_empty: bool| {
            if non_empty {
                valid_mask |= 1u64 << tid;
            }
        };
        set_bit(0x00, !self.modules.is_empty());
        set_bit(0x01, !self.type_refs.is_empty());
        set_bit(0x02, !self.type_defs.is_empty());
        set_bit(0x04, !self.fields.is_empty());
        set_bit(0x06, !self.methods.is_empty());
        set_bit(0x08, !self.params.is_empty());
        set_bit(0x09, !self.interface_impls.is_empty());
        set_bit(0x0A, !self.member_refs.is_empty());
        set_bit(0x0B, !self.constants.is_empty());
        set_bit(0x0C, !self.custom_attrs.is_empty());
        set_bit(0x10, !self.field_layouts.is_empty());
        set_bit(0x12, !self.event_maps.is_empty());
        set_bit(0x14, !self.events.is_empty());
        set_bit(0x15, !self.property_maps.is_empty());
        set_bit(0x17, !self.properties.is_empty());
        set_bit(0x18, !self.method_semantics.is_empty());
        set_bit(0x1B, !self.type_specs.is_empty());
        set_bit(0x20, !self.assemblies.is_empty());
        set_bit(0x23, !self.assembly_refs.is_empty());
        set_bit(0x29, !self.nested_classes.is_empty());
        set_bit(0x2A, !self.generic_params.is_empty());
        set_bit(0x2C, !self.generic_param_constraints.is_empty());

        let mut tilde = ByteBuf::new();
        tilde.u32(0);
        tilde.u8(2);
        tilde.u8(0);
        let heap_sizes = (if w_str { 1u8 } else { 0 }) | (if w_guid { 2u8 } else { 0 }) | (if w_blob { 4u8 } else { 0 });
        tilde.u8(heap_sizes);
        tilde.u8(1);
        tilde.d.extend_from_slice(&valid_mask.to_le_bytes());
        let sorted_mask: u64 = (1u64 << 0x09)
            | (1u64 << 0x0B)
            | (1u64 << 0x0C)
            | (1u64 << 0x10)
            | (1u64 << 0x12)
            | (1u64 << 0x15)
            | (1u64 << 0x18)
            | (1u64 << 0x29)
            | (1u64 << 0x2A)
            | (1u64 << 0x2C);
        tilde.d.extend_from_slice(&sorted_mask.to_le_bytes());

        let mut write_cnt = |tid: u32, n: usize| {
            if (valid_mask & (1u64 << tid)) != 0 {
                tilde.u32(n as u32);
            }
        };
        write_cnt(0x00, self.modules.len());
        write_cnt(0x01, self.type_refs.len());
        write_cnt(0x02, self.type_defs.len());
        write_cnt(0x04, self.fields.len());
        write_cnt(0x06, self.methods.len());
        write_cnt(0x08, self.params.len());
        write_cnt(0x09, self.interface_impls.len());
        write_cnt(0x0A, self.member_refs.len());
        write_cnt(0x0B, self.constants.len());
        write_cnt(0x0C, self.custom_attrs.len());
        write_cnt(0x10, self.field_layouts.len());
        write_cnt(0x12, self.event_maps.len());
        write_cnt(0x14, self.events.len());
        write_cnt(0x15, self.property_maps.len());
        write_cnt(0x17, self.properties.len());
        write_cnt(0x18, self.method_semantics.len());
        write_cnt(0x1B, self.type_specs.len());
        write_cnt(0x20, self.assemblies.len());
        write_cnt(0x23, self.assembly_refs.len());
        write_cnt(0x29, self.nested_classes.len());
        write_cnt(0x2A, self.generic_params.len());
        write_cnt(0x2C, self.generic_param_constraints.len());

        for r in &self.modules {
            tilde.u16(r.gen);
            tilde.idx(r.name, w_str);
            tilde.idx(r.mvid, w_guid);
            tilde.idx(r.enc_id, w_guid);
            tilde.idx(r.enc_base, w_guid);
        }
        for r in &self.type_refs {
            tilde.idx(r.scope, w_resolution_scope);
            tilde.idx(r.name, w_str);
            tilde.idx(r.ns, w_str);
        }
        for r in &self.type_defs {
            tilde.u32(r.flags);
            tilde.idx(r.name, w_str);
            tilde.idx(r.ns, w_str);
            tilde.idx(r.extends, w_type_def_or_ref);
            tilde.idx(r.field_list, w_field);
            tilde.idx(r.method_list, w_method);
        }
        for r in &self.fields {
            tilde.u16(r.flags);
            tilde.idx(r.name, w_str);
            tilde.idx(r.sig, w_blob);
        }
        for r in &self.methods {
            tilde.u32(r.rva);
            tilde.u16(r.impl_flags);
            tilde.u16(r.flags);
            tilde.idx(r.name, w_str);
            tilde.idx(r.sig, w_blob);
            tilde.idx(r.param_list, w_param);
        }
        for r in &self.params {
            tilde.u16(r.flags);
            tilde.u16(r.seq);
            tilde.idx(r.name, w_str);
        }
        for r in &self.interface_impls {
            tilde.idx(r.cls, w_td);
            tilde.idx(r.iface, w_type_def_or_ref);
        }
        for r in &self.member_refs {
            tilde.idx(r.cls, w_member_ref_parent);
            tilde.idx(r.name, w_str);
            tilde.idx(r.sig, w_blob);
        }
        for r in &self.constants {
            tilde.u8(r.ty);
            tilde.u8(r.pad);
            tilde.idx(r.parent, w_has_constant);
            tilde.idx(r.val, w_blob);
        }
        for r in &self.custom_attrs {
            tilde.idx(r.parent, w_has_custom_attr);
            tilde.idx(r.ty, w_custom_attr_type);
            tilde.idx(r.val, w_blob);
        }
        for r in &self.field_layouts {
            tilde.u32(r.offset);
            tilde.idx(r.field, w_field);
        }
        for r in &self.event_maps {
            tilde.idx(r.parent, w_td);
            tilde.idx(r.event_list, w_event);
        }
        for r in &self.events {
            tilde.u16(r.flags);
            tilde.idx(r.name, w_str);
            tilde.idx(r.event_type, w_type_def_or_ref);
        }
        for r in &self.property_maps {
            tilde.idx(r.parent, w_td);
            tilde.idx(r.prop_list, w_prop);
        }
        for r in &self.properties {
            tilde.u16(r.flags);
            tilde.idx(r.name, w_str);
            tilde.idx(r.ty, w_blob);
        }
        for r in &self.method_semantics {
            tilde.u16(r.sem);
            tilde.idx(r.method, w_method);
            tilde.idx(r.assoc, w_has_semantics);
        }
        for r in &self.type_specs {
            tilde.idx(r.sig, w_blob);
        }
        for r in &self.assemblies {
            tilde.u32(r.hash_alg);
            tilde.u16(r.maj);
            tilde.u16(r.min);
            tilde.u16(r.bld);
            tilde.u16(r.rev);
            tilde.u32(r.flags);
            tilde.idx(r.pub_key, w_blob);
            tilde.idx(r.name, w_str);
            tilde.idx(r.culture, w_str);
        }
        for r in &self.assembly_refs {
            tilde.u16(r.maj);
            tilde.u16(r.min);
            tilde.u16(r.bld);
            tilde.u16(r.rev);
            tilde.u32(r.flags);
            tilde.idx(r.pub_key_or_tok, w_blob);
            tilde.idx(r.name, w_str);
            tilde.idx(r.culture, w_str);
            tilde.idx(r.hash_val, w_blob);
        }
        for r in &self.nested_classes {
            tilde.idx(r.nested, w_td);
            tilde.idx(r.enclosing, w_td);
        }
        for r in &self.generic_params {
            tilde.u16(r.num);
            tilde.u16(r.flags);
            tilde.idx(r.owner, w_type_or_method_def);
            tilde.idx(r.name, w_str);
        }
        for r in &self.generic_param_constraints {
            tilde.idx(r.owner, w_gp);
            tilde.idx(r.constraint, w_type_def_or_ref);
        }
        tilde.align(4);

        let mut str_stream = self.strings.d.clone();
        while str_stream.len() % 4 != 0 {
            str_stream.push(0);
        }
        let us_stream = [0u8, 0, 0, 0];
        let guid_stream = self.mvid;
        let mut blob_stream = self.blobs.d.clone();
        while blob_stream.len() % 4 != 0 {
            blob_stream.push(0);
        }

        const VER_STR: &[u8; 12] = b"v4.0.30319\0\0";
        let root_hdr_size: u32 = 16 + 12 + 4;
        let stream_hdrs_size: u32 = (8 + 4) + (8 + 12) + (8 + 4) + (8 + 8) + (8 + 8);
        let mut cur_off = root_hdr_size + stream_hdrs_size;

        let off_tilde = cur_off;
        cur_off += tilde.d.len() as u32;
        let off_str = cur_off;
        cur_off += str_stream.len() as u32;
        let off_us = cur_off;
        cur_off += us_stream.len() as u32;
        let off_guid = cur_off;
        cur_off += guid_stream.len() as u32;
        let off_blob = cur_off;
        cur_off += blob_stream.len() as u32;
        let meta_total_size = cur_off;

        let mut sec = ByteBuf::new();
        sec.zeros(8);
        let cli_header_rva: u32 = 0x2008;
        let meta_rva: u32 = 0x2054;
        sec.u32(72);
        sec.u16(2);
        sec.u16(5);
        sec.u32(meta_rva);
        sec.u32(meta_total_size);
        sec.u32(1);
        sec.u32(0);
        sec.zeros(48);
        sec.u8(0x02);
        sec.u8(0x2A);
        sec.u8(0x00);
        sec.u8(0x00);

        sec.u32(0x424A5342);
        sec.u16(1);
        sec.u16(1);
        sec.u32(0);
        sec.u32(12);
        sec.bytes(VER_STR);
        sec.u16(0);
        sec.u16(5);

        let write_sh = |sec: &mut ByteBuf, off: u32, sz: u32, nm: &[u8], padded_len: usize| {
            sec.u32(off);
            sec.u32(sz);
            sec.bytes(nm);
            sec.u8(0);
            sec.zeros(padded_len - (nm.len() + 1));
        };
        write_sh(&mut sec, off_tilde, tilde.d.len() as u32, b"#~", 4);
        write_sh(&mut sec, off_str, str_stream.len() as u32, b"#Strings", 12);
        write_sh(&mut sec, off_us, us_stream.len() as u32, b"#US", 4);
        write_sh(&mut sec, off_guid, guid_stream.len() as u32, b"#GUID", 8);
        write_sh(&mut sec, off_blob, blob_stream.len() as u32, b"#Blob", 8);

        sec.bytes(&tilde.d);
        sec.bytes(&str_stream);
        sec.bytes(&us_stream);
        sec.bytes(&guid_stream);
        sec.bytes(&blob_stream);

        let virtual_size = sec.d.len() as u32;
        let raw_size = (virtual_size + 0x1ff) & !0x1ff;
        sec.align(0x200);
        let size_of_image = 0x2000 + ((virtual_size + 0x1fff) & !0x1fff);

        let mut pe = ByteBuf::new();
        pe.u16(0x5A4D);
        pe.zeros(58);
        pe.u32(0x80);
        pe.zeros(0x80 - 64);

        pe.u32(0x00004550);
        pe.u16(0x014C);
        pe.u16(1);
        pe.u32(0);
        pe.u32(0);
        pe.u32(0);
        pe.u16(0xE0);
        pe.u16(0x2102);

        pe.u16(0x010B);
        pe.u8(11);
        pe.u8(0);
        pe.u32(raw_size);
        pe.u32(0);
        pe.u32(0);
        pe.u32(0);
        pe.u32(0x2000);
        pe.u32(0x2000 + size_of_image);
        pe.u32(0x10000000);
        pe.u32(0x2000);
        pe.u32(0x200);
        pe.u16(4);
        pe.u16(0);
        pe.u16(0);
        pe.u16(0);
        pe.u16(4);
        pe.u16(0);
        pe.u32(0);
        pe.u32(size_of_image);
        pe.u32(0x200);
        pe.u32(0);
        pe.u16(3);
        pe.u16(0x8540);
        pe.u32(0x100000);
        pe.u32(0x1000);
        pe.u32(0x100000);
        pe.u32(0x1000);
        pe.u32(0);
        pe.u32(16);
        for i in 0..16 {
            if i == 14 {
                pe.u32(cli_header_rva);
                pe.u32(72);
            } else {
                pe.u32(0);
                pe.u32(0);
            }
        }

        pe.bytes(b".text\0\0\0");
        pe.u32(virtual_size);
        pe.u32(0x2000);
        pe.u32(raw_size);
        pe.u32(0x200);
        pe.u32(0);
        pe.u32(0);
        pe.u16(0);
        pe.u16(0);
        pe.u32(0x60000020);
        pe.align(0x200);

        let mut out = FastWriter::new(path)?;
        out.write_bytes(&pe.d)?;
        out.write_bytes(&sec.d)?;
        out.flush()
    }
}

// -----------------------------------------------------------------------------
// Generate Il2CppDummyDll.dll + All Metadata Assemblies in DummyDll/
// -----------------------------------------------------------------------------
pub fn emit_il2cpp_dummy_dll<P: AsRef<Path>>(path: P) -> Result<(), String> {
    let mut b = PeAssemblyBuilder::new([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    ]);
    let mod_name = b.strings.add("Il2CppDummyDll.dll");
    b.modules.push(RowModule {
        gen: 0,
        name: mod_name,
        mvid: 1,
        enc_id: 0,
        enc_base: 0,
    });
    let asm_name = b.strings.add("Il2CppDummyDll");
    b.assemblies.push(RowAssembly {
        hash_alg: 0x8004,
        maj: 1,
        min: 0,
        bld: 0,
        rev: 0,
        flags: 0,
        pub_key: 0,
        name: asm_name,
        culture: 0,
    });
    let mscorlib_ref = b.add_asm_ref("mscorlib", 2, 0, 0, 0, 0, None);
    let _obj_ref = b.add_type_ref(code_resolution_scope(2, mscorlib_ref), "System", "Object");
    let attr_ref = b.add_type_ref(code_resolution_scope(2, mscorlib_ref), "System", "Attribute");

    let mod_td_name = b.strings.add("<Module>");
    b.type_defs.push(RowTypeDef {
        flags: 0,
        name: mod_td_name,
        ns: 0,
        extends: 0,
        field_list: 1,
        method_list: 1,
    });

    let mut add_attr_class = |name: &str, str_fields: &[&str]| {
        let field_start = (b.fields.len() + 1) as u32;
        let meth_start = (b.methods.len() + 1) as u32;
        let str_field_sig = b.blobs.add(&[0x06, 0x0E]);
        for &fnm in str_fields {
            let fn_idx = b.strings.add(fnm);
            b.fields.push(RowField {
                flags: 0x0006,
                name: fn_idx,
                sig: str_field_sig,
            });
        }
        let ctor_sig = b.blobs.add(&[0x20, 0x00, 0x01]);
        let ctor_name = b.strings.add(".ctor");
        b.methods.push(RowMethod {
            rva: PeAssemblyBuilder::STUB_METHOD_RVA,
            impl_flags: 0,
            flags: 0x1886,
            name: ctor_name,
            sig: ctor_sig,
            param_list: (b.params.len() + 1) as u32,
        });
        let cname = b.strings.add(name);
        let cns = b.strings.add("Il2CppDummyDll");
        b.type_defs.push(RowTypeDef {
            flags: 0x100001,
            name: cname,
            ns: cns,
            extends: code_type_def_or_ref(1, attr_ref),
            field_list: field_start,
            method_list: meth_start,
        });
    };

    add_attr_class("AddressAttribute", &["RVA", "Offset", "VA", "Slot"]);
    add_attr_class("FieldOffsetAttribute", &["Offset"]);
    add_attr_class("AttributeAttribute", &["Name", "RVA", "Offset"]);
    add_attr_class("MetadataOffsetAttribute", &["Offset"]);
    add_attr_class("TokenAttribute", &["Token"]);
    b.write_pe(path)
}

fn resolve_td_ref(
    ex: &Executor,
    m: &Metadata,
    td_to_img: &[i32],
    local_td_row: &HashMap<i32, u32>,
    b: &mut PeAssemblyBuilder,
    target_td: i32,
) -> u32 {
    if target_td < 0 || (target_td as usize) >= m.type_defs.len() {
        return 0;
    }
    if let Some(&row1) = local_td_row.get(&target_td) {
        return code_type_def_or_ref(0, row1);
    }
    let ttd = &m.type_defs[target_td as usize];
    if ttd.declaring_type_index >= 0 {
        if let Some(dt) = ex.get_type(ttd.declaring_type_index) {
            if let Some((encl_td, _)) = ex.get_type_def_from_type(dt) {
                if encl_td >= 0 {
                    let encl_coded = resolve_td_ref(ex, m, td_to_img, local_td_row, b, encl_td);
                    if (encl_coded & 3) == 1 {
                        let tr = b.add_type_ref(
                            code_resolution_scope(3, encl_coded >> 2),
                            "",
                            &ex.raw_names[target_td as usize],
                        );
                        return code_type_def_or_ref(1, tr);
                    }
                }
            }
        }
    }
    let target_img = td_to_img[target_td as usize];
    let mut asm_ref = 1u32;
    if target_img >= 0 {
        if let Some(img) = m.images.get(target_img as usize) {
            if img.assembly_index >= 0 {
                if let Some(rad) = m.assemblies.get(img.assembly_index as usize) {
                    asm_ref = b.add_asm_ref(
                        &m.get_string(rad.aname.name_index),
                        rad.aname.major as u16,
                        rad.aname.minor as u16,
                        rad.aname.build as u16,
                        rad.aname.revision as u16,
                        0,
                        Some(&rad.aname.public_key_token),
                    );
                }
            }
        }
    }
    let tr = b.add_type_ref(
        code_resolution_scope(2, asm_ref),
        &m.get_string(ttd.namespace_index),
        &ex.raw_names[target_td as usize],
    );
    code_type_def_or_ref(1, tr)
}

fn encode_type_sig(
    ex: &Executor,
    m: &Metadata,
    td_to_img: &[i32],
    local_td_row: &HashMap<i32, u32>,
    b: &mut PeAssemblyBuilder,
    sig: &mut ByteBuf,
    t: &Il2CppType64,
    depth: i32,
) {
    if depth > 24 {
        sig.u8(0x1C);
        return;
    }
    if t.byref() {
        sig.u8(0x10);
        let mut sub = *t;
        sub.bits &= !(1u32 << 30);
        encode_type_sig(ex, m, td_to_img, local_td_row, b, sig, &sub, depth + 1);
        return;
    }
    match t.ty() {
        Il2CppTypeEnum::Void => sig.u8(0x01),
        Il2CppTypeEnum::Boolean => sig.u8(0x02),
        Il2CppTypeEnum::Char => sig.u8(0x03),
        Il2CppTypeEnum::I1 => sig.u8(0x04),
        Il2CppTypeEnum::U1 => sig.u8(0x05),
        Il2CppTypeEnum::I2 => sig.u8(0x06),
        Il2CppTypeEnum::U2 => sig.u8(0x07),
        Il2CppTypeEnum::I4 => sig.u8(0x08),
        Il2CppTypeEnum::U4 => sig.u8(0x09),
        Il2CppTypeEnum::I8 => sig.u8(0x0A),
        Il2CppTypeEnum::U8 => sig.u8(0x0B),
        Il2CppTypeEnum::R4 => sig.u8(0x0C),
        Il2CppTypeEnum::R8 => sig.u8(0x0D),
        Il2CppTypeEnum::String => sig.u8(0x0E),
        Il2CppTypeEnum::I => sig.u8(0x18),
        Il2CppTypeEnum::U => sig.u8(0x19),
        Il2CppTypeEnum::Object => sig.u8(0x1C),
        Il2CppTypeEnum::TypedByRef => sig.u8(0x16),
        Il2CppTypeEnum::Ptr => {
            sig.u8(0x0F);
            if let Some(sub) = ex.bin.read_va::<Il2CppType64>(t.data) {
                encode_type_sig(ex, m, td_to_img, local_td_row, b, sig, &sub, depth + 1);
            } else {
                sig.u8(0x01);
            }
        }
        Il2CppTypeEnum::SzArray => {
            sig.u8(0x1D);
            if let Some(sub) = ex.bin.read_va::<Il2CppType64>(t.data) {
                encode_type_sig(ex, m, td_to_img, local_td_row, b, sig, &sub, depth + 1);
            } else {
                sig.u8(0x1C);
            }
        }
        Il2CppTypeEnum::Array => {
            let arr = ex.bin.read_va::<Il2CppArrayType64>(t.data);
            let sub = arr.and_then(|a| ex.bin.read_va::<Il2CppType64>(a.etype));
            sig.u8(0x14);
            if let Some(s) = sub {
                encode_type_sig(ex, m, td_to_img, local_td_row, b, sig, &s, depth + 1);
            } else {
                sig.u8(0x1C);
            }
            sig.compressed_uint(arr.map(|a| a.rank.max(1) as u32).unwrap_or(2));
            sig.compressed_uint(0);
            sig.compressed_uint(0);
        }
        Il2CppTypeEnum::ValueType | Il2CppTypeEnum::Class => {
            let td_idx = t.data as i32;
            let coded = resolve_td_ref(ex, m, td_to_img, local_td_row, b, td_idx);
            if coded == 0 {
                sig.u8(0x1C);
                return;
            }
            sig.u8(if t.ty() == Il2CppTypeEnum::ValueType { 0x11 } else { 0x12 });
            sig.compressed_uint(coded);
        }
        Il2CppTypeEnum::GenericInst => {
            let gc = ex.bin.read_va::<Il2CppGenericClass64>(t.data);
            let gi = gc.and_then(|c| ex.bin.read_va::<Il2CppGenericInst64>(c.class_inst));
            let (Some(gc), Some(gi)) = (gc, gi) else {
                sig.u8(0x1C);
                return;
            };
            if gc.type_definition_index < 0
                || (gc.type_definition_index as usize) >= m.type_defs.len()
                || gi.type_argc == 0
                || gi.type_argc > 64
            {
                sig.u8(0x1C);
                return;
            }
            let Some(argv) = ex.bin.read_va_vec::<u64>(gi.type_argv, gi.type_argc as usize) else {
                sig.u8(0x1C);
                return;
            };
            let coded = resolve_td_ref(ex, m, td_to_img, local_td_row, b, gc.type_definition_index as i32);
            if coded == 0 {
                sig.u8(0x1C);
                return;
            }
            sig.u8(0x15);
            sig.u8(if m.type_defs[gc.type_definition_index as usize].is_value_type() {
                0x11
            } else {
                0x12
            });
            sig.compressed_uint(coded);
            sig.compressed_uint(gi.type_argc as u32);
            for &arg_va in &argv {
                if let Some(at) = ex.bin.read_va::<Il2CppType64>(arg_va) {
                    encode_type_sig(ex, m, td_to_img, local_td_row, b, sig, &at, depth + 1);
                } else {
                    sig.u8(0x1C);
                }
            }
        }
        Il2CppTypeEnum::Var | Il2CppTypeEnum::MVar => {
            let gp_idx = (t.data as u32) as usize;
            let num = m.generic_params.get(gp_idx).map(|gp| gp.num).unwrap_or(0);
            sig.u8(if t.ty() == Il2CppTypeEnum::Var { 0x13 } else { 0x1E });
            sig.compressed_uint(num as u32);
        }
        _ => sig.u8(0x1C),
    }
}

fn resolve_type_def_or_ref_or_spec(
    ex: &Executor,
    m: &Metadata,
    td_to_img: &[i32],
    local_td_row: &HashMap<i32, u32>,
    b: &mut PeAssemblyBuilder,
    t: &Il2CppType64,
) -> u32 {
    if matches!(
        t.ty(),
        Il2CppTypeEnum::Class | Il2CppTypeEnum::ValueType | Il2CppTypeEnum::Object
    ) {
        return resolve_td_ref(ex, m, td_to_img, local_td_row, b, t.data as i32);
    }
    let mut bb = ByteBuf::new();
    encode_type_sig(ex, m, td_to_img, local_td_row, b, &mut bb, t, 0);
    let ts = b.add_type_spec(&bb.d);
    code_type_def_or_ref(2, ts)
}

fn encode_named_attr_blob(b: &mut PeAssemblyBuilder, named_fields: &[(&str, String)]) -> u32 {
    let mut bb = ByteBuf::new();
    bb.u16(0x0001);
    bb.u16(named_fields.len() as u16);
    for (fnm, fv) in named_fields {
        bb.u8(0x53);
        bb.u8(0x0E);
        bb.compressed_uint(fnm.len() as u32);
        bb.bytes(fnm.as_bytes());
        bb.compressed_uint(fv.len() as u32);
        bb.bytes(fv.as_bytes());
    }
    b.blobs.add(&bb.d)
}

pub fn generate_dummy_dlls<P: AsRef<Path>>(ex: &Executor, dir_path: P) -> Result<(), String> {
    let dir = dir_path.as_ref();
    fs::create_dir_all(dir).map_err(|e| format!("Failed to create {}: {e}", dir.display()))?;
    emit_il2cpp_dummy_dll(dir.join("Il2CppDummyDll.dll"))?;

    let m = ex.meta;

    let mut td_to_img = vec![-1i32; m.type_defs.len()];
    for (img_idx, img) in m.images.iter().enumerate() {
        for k in 0..img.type_count {
            let td_idx = img.type_start + k as i32;
            if td_idx >= 0 && (td_idx as usize) < td_to_img.len() {
                td_to_img[td_idx as usize] = img_idx as i32;
            }
        }
    }

    for (img_idx, img) in m.images.iter().enumerate() {
        let dll_name = m.get_string(img.name_index);
        if dll_name.is_empty() {
            continue;
        }

        let mut b = PeAssemblyBuilder::new([
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            img_idx as u8,
            0x10,
            0x20,
            0x30,
            0x40,
            0x50,
            0x60,
            0x70,
            0x80,
            0x90,
            0xA0,
            0xB0,
        ]);
        let mod_name = b.strings.add(&dll_name);
        b.modules.push(RowModule {
            gen: 0,
            name: mod_name,
            mvid: 1,
            enc_id: 0,
            enc_base: 0,
        });

        if img.assembly_index >= 0 && (img.assembly_index as usize) < m.assemblies.len() {
            let ad = &m.assemblies[img.assembly_index as usize];
            let aname_idx = b.strings.add(&m.get_string(ad.aname.name_index));
            b.assemblies.push(RowAssembly {
                hash_alg: ad.aname.hash_alg,
                maj: ad.aname.major as u16,
                min: ad.aname.minor as u16,
                bld: ad.aname.build as u16,
                rev: ad.aname.revision as u16,
                flags: 0,
                pub_key: 0,
                name: aname_idx,
                culture: 0,
            });
            for r in 0..ad.referenced_assembly_count {
                let r_pos = ad.referenced_assembly_start + r;
                if r_pos >= 0 {
                    if let Some(&ref_asm_idx) = m.referenced_assemblies.get(r_pos as usize) {
                        if let Some(rad) = m.assemblies.get(ref_asm_idx as usize) {
                            b.add_asm_ref(
                                &m.get_string(rad.aname.name_index),
                                rad.aname.major as u16,
                                rad.aname.minor as u16,
                                rad.aname.build as u16,
                                rad.aname.revision as u16,
                                0,
                                Some(&rad.aname.public_key_token),
                            );
                        }
                    }
                }
            }
        } else {
            let an = b.strings.add(&dll_name);
            b.assemblies.push(RowAssembly {
                hash_alg: 0x8004,
                maj: 0,
                min: 0,
                bld: 0,
                rev: 0,
                flags: 0,
                pub_key: 0,
                name: an,
                culture: 0,
            });
        }

        let dummy_asm_ref = b.add_asm_ref("Il2CppDummyDll", 0, 0, 0, 0, 0, None);
        let dummy_mod_scope = code_resolution_scope(2, dummy_asm_ref);

        let mut get_or_add_dummy_attr_ctor = |attr_name: &str| -> u32 {
            let tr = b.add_type_ref(dummy_mod_scope, "Il2CppDummyDll", attr_name);
            b.add_member_ref(code_member_ref_parent(1, tr), ".ctor", &[0x20, 0x00, 0x01])
        };
        let token_ctor = get_or_add_dummy_attr_ctor("TokenAttribute");
        let addr_ctor = get_or_add_dummy_attr_ctor("AddressAttribute");
        let field_off_ctor = get_or_add_dummy_attr_ctor("FieldOffsetAttribute");

        let mut local_td_row: HashMap<i32, u32> = HashMap::with_capacity(img.type_count as usize);
        for k in 0..img.type_count {
            let td_idx = img.type_start + k as i32;
            local_td_row.insert(td_idx, k + 1);
        }

        let def_val_data_off = m.hdr.field_and_parameter_default_value_data.offset as usize;
        let _hdr_ref: &CodeXMetadataHeader = &m.hdr;

        for k in 0..img.type_count {
            let td_idx = img.type_start + k as i32;
            let td = &m.type_defs[td_idx as usize];
            let td_row1 = k + 1;

            let f_list = (b.fields.len() + 1) as u32;
            let m_list = (b.methods.len() + 1) as u32;

            let mut extends_coded = 0u32;
            if td.parent_index >= 0 {
                if let Some(pt) = ex.get_type(td.parent_index) {
                    extends_coded = resolve_type_def_or_ref_or_spec(
                        ex,
                        m,
                        &td_to_img,
                        &local_td_row,
                        &mut b,
                        pt,
                    );
                }
            }

            if td.declaring_type_index >= 0 {
                if let Some(dt) = ex.get_type(td.declaring_type_index) {
                    if let Some((encl_td, _)) = ex.get_type_def_from_type(dt) {
                        if let Some(&erow) = local_td_row.get(&encl_td) {
                            b.nested_classes.push(RowNestedClass {
                                nested: td_row1,
                                enclosing: erow,
                            });
                        }
                    }
                }
            }

            if td.interfaces_count > 0 && td.interfaces_start != 0xffff {
                for ii in 0..td.interfaces_count {
                    let idx = (td.interfaces_start as usize).saturating_add(ii as usize);
                    if let Some(&iface_t_idx) = m.interfaces.get(idx) {
                        if let Some(it) = ex.get_type(iface_t_idx) {
                            let ic = resolve_type_def_or_ref_or_spec(
                                ex,
                                m,
                                &td_to_img,
                                &local_td_row,
                                &mut b,
                                it,
                            );
                            if ic != 0 {
                                b.interface_impls.push(RowInterfaceImpl {
                                    cls: td_row1,
                                    iface: ic,
                                });
                            }
                        }
                    }
                }
            }

            if td.generic_container_index != 0xffff {
                if let Some(gc) = m.generic_containers.get(td.generic_container_index as usize) {
                    for gi in 0..gc.type_argc {
                        let gp_idx = (gc.generic_parameter_start as usize).saturating_add(gi as usize);
                        let Some(gp) = m.generic_params.get(gp_idx) else {
                            break;
                        };
                        let gp_name = b.strings.add(&m.get_string(gp.name_index));
                        b.generic_params.push(RowGenericParam {
                            num: gp.num,
                            flags: gp.flags,
                            owner: code_type_or_method_def(0, td_row1),
                            name: gp_name,
                        });
                        let gp_row1 = b.generic_params.len() as u32;
                        for c in 0..gp.constraints_count {
                            let c_idx = (gp.constraints_start as usize).saturating_add(c as usize);
                            if let Some(&ct_idx) = m.generic_param_constraints.get(c_idx) {
                                if let Some(ct) = ex.get_type(ct_idx) {
                                    let cc = resolve_type_def_or_ref_or_spec(
                                        ex,
                                        m,
                                        &td_to_img,
                                        &local_td_row,
                                        &mut b,
                                        ct,
                                    );
                                    if cc != 0 {
                                        b.generic_param_constraints.push(RowGenericParamConstraint {
                                            owner: gp_row1,
                                            constraint: cc,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let tok_val = encode_named_attr_blob(&mut b, &[("Token", format!("0x{:X}", 0x02000000u32 | td_row1))]);
            b.custom_attrs.push(RowCustomAttr {
                parent: code_has_custom_attr(3, td_row1),
                ty: code_custom_attr_type(3, token_ctor),
                val: tok_val,
            });

            // Fields
            if td.field_count > 0 && td.field_start >= 0 {
                let is_val = td.is_value_type();
                for fi in 0..td.field_count {
                    let f_global = td.field_start + fi as i32;
                    let Some(fld) = m.fields.get(f_global as usize) else {
                        break;
                    };
                    let ft = ex.get_type(fld.type_index);
                    let fattrs = ft.map(|t| t.attrs()).unwrap_or(0);
                    let mut fsig = ByteBuf::new();
                    fsig.u8(0x06);
                    if let Some(ft) = ft {
                        encode_type_sig(ex, m, &td_to_img, &local_td_row, &mut b, &mut fsig, ft, 0);
                    } else {
                        fsig.u8(0x1C);
                    }
                    let f_name = b.strings.add(&m.get_string(fld.name_index));
                    let f_sig_idx = b.blobs.add(&fsig.d);
                    b.fields.push(RowField {
                        flags: fattrs,
                        name: f_name,
                        sig: f_sig_idx,
                    });
                    let f_row1 = b.fields.len() as u32;

                    let is_static = (fattrs & 0x10) != 0;
                    let is_lit = (fattrs & 0x40) != 0;
                    if !is_lit {
                        let off = ex.get_field_offset(td_idx, fi as i32, is_val, is_static);
                        if off >= 0 {
                            let val_idx = encode_named_attr_blob(
                                &mut b,
                                &[("Offset", format!("0x{:X}", off as u64))],
                            );
                            b.custom_attrs.push(RowCustomAttr {
                                parent: code_has_custom_attr(1, f_row1),
                                ty: code_custom_attr_type(3, field_off_ctor),
                                val: val_idx,
                            });
                        }
                    } else if let Some(dit) = m.field_defaults.get(&f_global) {
                        if let Some(dt) = ex.get_type(dit.type_index) {
                            if dit.data_index >= 0 {
                                let doff = def_val_data_off.saturating_add(dit.data_index as usize);
                                let (ec_type, nbytes): (u8, usize) = match dt.ty() {
                                    Il2CppTypeEnum::Boolean => (0x02, 1),
                                    Il2CppTypeEnum::Char => (0x03, 2),
                                    Il2CppTypeEnum::I1 => (0x04, 1),
                                    Il2CppTypeEnum::U1 => (0x05, 1),
                                    Il2CppTypeEnum::I2 => (0x06, 2),
                                    Il2CppTypeEnum::U2 => (0x07, 2),
                                    Il2CppTypeEnum::I4 => (0x08, 4),
                                    Il2CppTypeEnum::U4 => (0x09, 4),
                                    Il2CppTypeEnum::I8 => (0x0A, 8),
                                    Il2CppTypeEnum::U8 => (0x0B, 8),
                                    Il2CppTypeEnum::R4 => (0x0C, 4),
                                    Il2CppTypeEnum::R8 => (0x0D, 8),
                                    _ => (0, 0),
                                };
                                if ec_type != 0 && nbytes > 0 {
                                    if let Some(val_bytes) = m.file.slice(doff, nbytes) {
                                        let vblob = b.blobs.add(val_bytes);
                                        b.constants.push(RowConstant {
                                            ty: ec_type,
                                            pad: 0,
                                            parent: code_has_constant(0, f_row1),
                                            val: vblob,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Methods
            let mut local_method_rows: Vec<u32> = Vec::new();
            if td.method_count > 0 && td.method_start >= 0 {
                local_method_rows.reserve(td.method_count as usize);
                for mi in 0..td.method_count {
                    let m_global = td.method_start + mi as i32;
                    let Some(md) = m.methods.get(m_global as usize) else {
                        local_method_rows.push(0);
                        continue;
                    };
                    let p_list = (b.params.len() + 1) as u32;

                    let mut msig = ByteBuf::new();
                    let mut cc = if (md.flags & 0x10) != 0 { 0x00u8 } else { 0x20u8 };
                    let mut gen_argc = 0u16;
                    if md.generic_container_index != 0xffff {
                        if let Some(gc) = m.generic_containers.get(md.generic_container_index as usize) {
                            cc |= 0x10;
                            gen_argc = gc.type_argc;
                        }
                    }
                    msig.u8(cc);
                    if (cc & 0x10) != 0 {
                        msig.compressed_uint(gen_argc as u32);
                    }
                    msig.compressed_uint(md.parameter_count as u32);
                    if let Some(rt) = ex.get_type(md.return_type) {
                        encode_type_sig(ex, m, &td_to_img, &local_td_row, &mut b, &mut msig, rt, 0);
                    } else {
                        msig.u8(0x01);
                    }

                    for pi in 0..md.parameter_count {
                        let p_global = md.parameter_start + pi as i32;
                        if p_global < 0 || (p_global as usize) >= m.params.len() {
                            msig.u8(0x1C);
                            continue;
                        }
                        let pd = &m.params[p_global as usize];
                        let pt = ex.get_type(pd.type_index);
                        let pattrs = pt.map(|t| t.attrs()).unwrap_or(0);
                        if let Some(pt) = pt {
                            encode_type_sig(ex, m, &td_to_img, &local_td_row, &mut b, &mut msig, pt, 0);
                        } else {
                            msig.u8(0x1C);
                        }
                        let p_name = b.strings.add(&m.get_string(pd.name_index));
                        b.params.push(RowParam {
                            flags: pattrs,
                            seq: pi + 1,
                            name: p_name,
                        });
                    }

                    let has_body = (md.flags & 0x400) == 0 && (md.iflags & 0x1000) == 0;
                    let rva_field = if has_body { PeAssemblyBuilder::STUB_METHOD_RVA } else { 0 };
                    let m_name = b.strings.add(&m.get_string(md.name_index));
                    let m_sig = b.blobs.add(&msig.d);
                    b.methods.push(RowMethod {
                        rva: rva_field,
                        impl_flags: 0,
                        flags: md.flags,
                        name: m_name,
                        sig: m_sig,
                        param_list: p_list,
                    });
                    let m_row1 = b.methods.len() as u32;
                    local_method_rows.push(m_row1);

                    if gen_argc > 0 {
                        let gc = &m.generic_containers[md.generic_container_index as usize];
                        for gi in 0..gc.type_argc {
                            let gp_idx = (gc.generic_parameter_start as usize).saturating_add(gi as usize);
                            let Some(gp) = m.generic_params.get(gp_idx) else {
                                break;
                            };
                            let gp_name = b.strings.add(&m.get_string(gp.name_index));
                            b.generic_params.push(RowGenericParam {
                                num: gp.num,
                                flags: gp.flags,
                                owner: code_type_or_method_def(1, m_row1),
                                name: gp_name,
                            });
                            let gp_row1 = b.generic_params.len() as u32;
                            for c in 0..gp.constraints_count {
                                let c_idx = (gp.constraints_start as usize).saturating_add(c as usize);
                                if let Some(&ct_idx) = m.generic_param_constraints.get(c_idx) {
                                    if let Some(ct) = ex.get_type(ct_idx) {
                                        let cc_type = resolve_type_def_or_ref_or_spec(
                                            ex,
                                            m,
                                            &td_to_img,
                                            &local_td_row,
                                            &mut b,
                                            ct,
                                        );
                                        if cc_type != 0 {
                                            b.generic_param_constraints.push(RowGenericParamConstraint {
                                                owner: gp_row1,
                                                constraint: cc_type,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let mva = if md.method_index >= 0 {
                        ex.bin.method_pointers.get(md.method_index as usize).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    if mva != 0 {
                        let mrva = ex.bin.va_to_rva(mva);
                        let moff = if ex.bin.is_mem_dump {
                            mrva
                        } else {
                            ex.bin.rva_to_disk_offset(mrva)
                        };
                        let mut af = vec![
                            ("RVA", format!("0x{mrva:X}")),
                            ("Offset", format!("0x{moff:X}")),
                            ("VA", format!("0x{mva:X}")),
                        ];
                        if md.slot != 0xffff {
                            af.push(("Slot", md.slot.to_string()));
                        }
                        let val_idx = encode_named_attr_blob(&mut b, &af);
                        b.custom_attrs.push(RowCustomAttr {
                            parent: code_has_custom_attr(0, m_row1),
                            ty: code_custom_attr_type(3, addr_ctor),
                            val: val_idx,
                        });
                    }
                    let tok_m = if md.token != 0 { md.token } else { 0x06000000u32 | m_row1 };
                    let tok_m_val = encode_named_attr_blob(&mut b, &[("Token", format!("0x{tok_m:X}"))]);
                    b.custom_attrs.push(RowCustomAttr {
                        parent: code_has_custom_attr(0, m_row1),
                        ty: code_custom_attr_type(3, token_ctor),
                        val: tok_m_val,
                    });
                }
            }

            // Properties
            if td.property_count > 0 && td.property_start != 0xffff {
                b.property_maps.push(RowPropertyMap {
                    parent: td_row1,
                    prop_list: (b.properties.len() + 1) as u32,
                });
                for pi in 0..td.property_count {
                    let p_global = (td.property_start as usize).saturating_add(pi as usize);
                    let Some(prop) = m.props.get(p_global) else {
                        break;
                    };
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

                    let mut psig = ByteBuf::new();
                    let mut has_this = true;
                    if let Some(g) = gm {
                        if (g.flags & 0x10) != 0 {
                            has_this = false;
                        }
                    } else if let Some(s) = sm {
                        if (s.flags & 0x10) != 0 {
                            has_this = false;
                        }
                    }
                    psig.u8(if has_this { 0x28 } else { 0x08 });
                    psig.compressed_uint(0);
                    if let Some(g) = gm {
                        if let Some(rt) = ex.get_type(g.return_type) {
                            encode_type_sig(ex, m, &td_to_img, &local_td_row, &mut b, &mut psig, rt, 0);
                        } else {
                            psig.u8(0x1C);
                        }
                    } else if let Some(s) = sm {
                        if s.parameter_count > 0 && s.parameter_start >= 0 {
                            if let Some(pd) = m.params.get(s.parameter_start as usize) {
                                if let Some(pt) = ex.get_type(pd.type_index) {
                                    encode_type_sig(ex, m, &td_to_img, &local_td_row, &mut b, &mut psig, pt, 0);
                                } else {
                                    psig.u8(0x1C);
                                }
                            } else {
                                psig.u8(0x1C);
                            }
                        } else {
                            psig.u8(0x1C);
                        }
                    } else {
                        psig.u8(0x1C);
                    }
                    let pname = b.strings.add(&m.get_string(prop.name_index));
                    let pblob = b.blobs.add(&psig.d);
                    b.properties.push(RowProperty {
                        flags: prop.attrs,
                        name: pname,
                        ty: pblob,
                    });
                    let p_row1 = b.properties.len() as u32;
                    if prop.get >= 0 {
                        if let Some(&mr) = local_method_rows.get(prop.get as usize) {
                            if mr != 0 {
                                b.method_semantics.push(RowMethodSemantics {
                                    sem: 0x0002,
                                    method: mr,
                                    assoc: code_has_semantics(1, p_row1),
                                });
                            }
                        }
                    }
                    if prop.set >= 0 {
                        if let Some(&mr) = local_method_rows.get(prop.set as usize) {
                            if mr != 0 {
                                b.method_semantics.push(RowMethodSemantics {
                                    sem: 0x0001,
                                    method: mr,
                                    assoc: code_has_semantics(1, p_row1),
                                });
                            }
                        }
                    }
                }
            }

            // Events
            if td.event_count > 0 && td.event_start != 0xffff {
                b.event_maps.push(RowEventMap {
                    parent: td_row1,
                    event_list: (b.events.len() + 1) as u32,
                });
                for ei in 0..td.event_count {
                    let e_global = (td.event_start as usize).saturating_add(ei as usize);
                    let Some(ev) = m.events.get(e_global) else {
                        break;
                    };
                    let et_coded = if let Some(et) = ex.get_type(ev.type_index) {
                        resolve_type_def_or_ref_or_spec(
                            ex,
                            m,
                            &td_to_img,
                            &local_td_row,
                            &mut b,
                            et,
                        )
                    } else {
                        0
                    };
                    let ename = b.strings.add(&m.get_string(ev.name_index));
                    b.events.push(RowEvent {
                        flags: 0,
                        name: ename,
                        event_type: et_coded,
                    });
                    let e_row1 = b.events.len() as u32;
                    if ev.add >= 0 {
                        if let Some(&mr) = local_method_rows.get(ev.add as usize) {
                            if mr != 0 {
                                b.method_semantics.push(RowMethodSemantics {
                                    sem: 0x0008,
                                    method: mr,
                                    assoc: code_has_semantics(0, e_row1),
                                });
                            }
                        }
                    }
                    if ev.remove >= 0 {
                        if let Some(&mr) = local_method_rows.get(ev.remove as usize) {
                            if mr != 0 {
                                b.method_semantics.push(RowMethodSemantics {
                                    sem: 0x0010,
                                    method: mr,
                                    assoc: code_has_semantics(0, e_row1),
                                });
                            }
                        }
                    }
                    if ev.raise >= 0 {
                        if let Some(&mr) = local_method_rows.get(ev.raise as usize) {
                            if mr != 0 {
                                b.method_semantics.push(RowMethodSemantics {
                                    sem: 0x0020,
                                    method: mr,
                                    assoc: code_has_semantics(0, e_row1),
                                });
                            }
                        }
                    }
                }
            }

            let td_ns = if td.declaring_type_index >= 0 {
                0
            } else {
                b.strings.add(&m.get_string(td.namespace_index))
            };
            let td_nm = b.strings.add(&ex.raw_names[td_idx as usize]);
            b.type_defs.push(RowTypeDef {
                flags: td.flags,
                name: td_nm,
                ns: td_ns,
                extends: extends_coded,
                field_list: f_list,
                method_list: m_list,
            });
        }

        b.write_pe(dir.join(dll_name))?;
    }
    Ok(())
}
