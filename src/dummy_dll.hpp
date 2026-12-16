#pragma once

#include "decompiler.hpp"

#include <array>
#include <filesystem>
#include <functional>
#include <map>
#include <numeric>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace codex {
namespace dummy {

// -----------------------------------------------------------------------------
// Binary Buffer + ECMA-335 Heaps
// -----------------------------------------------------------------------------
struct ByteBuf {
    std::vector<uint8_t> d;

    void u8(uint8_t v) { d.push_back(v); }
    void u16(uint16_t v) {
        d.push_back(static_cast<uint8_t>(v & 0xff));
        d.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    }
    void u32(uint32_t v) {
        d.push_back(static_cast<uint8_t>(v & 0xff));
        d.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        d.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
        d.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
    }
    void u64(uint64_t v) {
        u32(static_cast<uint32_t>(v & 0xffffffffu));
        u32(static_cast<uint32_t>(v >> 32));
    }
    void bytes(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        d.insert(d.end(), b, b + n);
    }
    void zeros(size_t n) { d.insert(d.end(), n, 0); }
    void align(size_t a) {
        while (d.size() % a != 0) d.push_back(0);
    }
    void compressed_uint(uint32_t v) {
        if (v <= 0x7fu) {
            u8(static_cast<uint8_t>(v));
        } else if (v <= 0x3fffu) {
            u8(static_cast<uint8_t>(0x80u | (v >> 8)));
            u8(static_cast<uint8_t>(v & 0xffu));
        } else {
            u8(static_cast<uint8_t>(0xC0u | (v >> 24)));
            u8(static_cast<uint8_t>((v >> 16) & 0xffu));
            u8(static_cast<uint8_t>((v >> 8) & 0xffu));
            u8(static_cast<uint8_t>(v & 0xffu));
        }
    }
    void idx(uint32_t v, bool wide) {
        if (wide) u32(v);
        else u16(static_cast<uint16_t>(v));
    }
};

struct StringHeap {
    std::vector<uint8_t> d{0};
    std::unordered_map<std::string, uint32_t> map;

    uint32_t add(const std::string& s) {
        if (s.empty()) return 0;
        auto it = map.find(s);
        if (it != map.end()) return it->second;
        uint32_t off = static_cast<uint32_t>(d.size());
        d.insert(d.end(), s.begin(), s.end());
        d.push_back(0);
        map.emplace(s, off);
        return off;
    }
    bool wide() const { return d.size() >= 65536; }
};

struct BlobHeap {
    std::vector<uint8_t> d{0};
    std::unordered_map<std::string, uint32_t> map;

    uint32_t add(const std::vector<uint8_t>& blob) {
        if (blob.empty()) return 0;
        std::string key(reinterpret_cast<const char*>(blob.data()), blob.size());
        auto it = map.find(key);
        if (it != map.end()) return it->second;
        uint32_t off = static_cast<uint32_t>(d.size());
        ByteBuf tmp;
        tmp.compressed_uint(static_cast<uint32_t>(blob.size()));
        d.insert(d.end(), tmp.d.begin(), tmp.d.end());
        d.insert(d.end(), blob.begin(), blob.end());
        map.emplace(std::move(key), off);
        return off;
    }
    bool wide() const { return d.size() >= 65536; }
};

// -----------------------------------------------------------------------------
// ECMA-335 Table Row Definitions
// -----------------------------------------------------------------------------
struct RowModule { uint16_t gen; uint32_t name; uint32_t mvid; uint32_t encId; uint32_t encBase; };
struct RowTypeRef { uint32_t scope; uint32_t name; uint32_t ns; };
struct RowTypeDef { uint32_t flags; uint32_t name; uint32_t ns; uint32_t extends; uint32_t fieldList; uint32_t methodList; };
struct RowField { uint16_t flags; uint32_t name; uint32_t sig; };
struct RowMethod { uint32_t rva; uint16_t implFlags; uint16_t flags; uint32_t name; uint32_t sig; uint32_t paramList; };
struct RowParam { uint16_t flags; uint16_t seq; uint32_t name; };
struct RowInterfaceImpl { uint32_t cls; uint32_t iface; };
struct RowMemberRef { uint32_t cls; uint32_t name; uint32_t sig; };
struct RowConstant { uint8_t type; uint8_t pad; uint32_t parent; uint32_t val; };
struct RowCustomAttr { uint32_t parent; uint32_t type; uint32_t val; };
struct RowFieldLayout { uint32_t offset; uint32_t field; };
struct RowEventMap { uint32_t parent; uint32_t eventList; };
struct RowEvent { uint16_t flags; uint32_t name; uint32_t eventType; };
struct RowPropertyMap { uint32_t parent; uint32_t propList; };
struct RowProperty { uint16_t flags; uint32_t name; uint32_t type; };
struct RowMethodSemantics { uint16_t sem; uint32_t method; uint32_t assoc; };
struct RowTypeSpec { uint32_t sig; };
struct RowAssembly { uint32_t hashAlg; uint16_t maj, min, bld, rev; uint32_t flags; uint32_t pubKey; uint32_t name; uint32_t culture; };
struct RowAssemblyRef { uint16_t maj, min, bld, rev; uint32_t flags; uint32_t pubKeyOrTok; uint32_t name; uint32_t culture; uint32_t hashVal; };
struct RowNestedClass { uint32_t nested; uint32_t enclosing; };
struct RowGenericParam { uint16_t num; uint16_t flags; uint32_t owner; uint32_t name; };
struct RowGenericParamConstraint { uint32_t owner; uint32_t constraint; };

// Coded token encoders
inline uint32_t code_type_def_or_ref(uint32_t tag, uint32_t row1) { return (row1 << 2) | tag; } // 0=TD,1=TR,2=TS
inline uint32_t code_resolution_scope(uint32_t tag, uint32_t row1) { return (row1 << 2) | tag; } // 0=Mod,1=ModRef,2=AsmRef,3=TR
inline uint32_t code_has_constant(uint32_t tag, uint32_t row1) { return (row1 << 2) | tag; } // 0=Field,1=Param,2=Prop
inline uint32_t code_has_custom_attr(uint32_t tag, uint32_t row1) { return (row1 << 5) | tag; } // 0=Method,1=Field,2=TR,3=TD,4=Param,5=Iface,6=MemberRef,7=Mod,9=Prop,10=Evt,14=Asm
inline uint32_t code_custom_attr_type(uint32_t tag, uint32_t row1) { return (row1 << 3) | tag; } // 2=MethodDef,3=MemberRef
inline uint32_t code_member_ref_parent(uint32_t tag, uint32_t row1) { return (row1 << 3) | tag; } // 0=TD,1=TR,2=ModRef,3=MethodDef,4=TS
inline uint32_t code_has_semantics(uint32_t tag, uint32_t row1) { return (row1 << 1) | tag; } // 0=Event,1=Property
inline uint32_t code_type_or_method_def(uint32_t tag, uint32_t row1) { return (row1 << 1) | tag; } // 0=TD,1=MethodDef

// -----------------------------------------------------------------------------
// ECMA-335 Assembly Emitter
// -----------------------------------------------------------------------------
struct PeAssemblyBuilder {
    StringHeap strings;
    BlobHeap blobs;
    std::array<uint8_t, 16> mvid{};

    std::vector<RowModule> modules;
    std::vector<RowTypeRef> typeRefs;
    std::vector<RowTypeDef> typeDefs;
    std::vector<RowField> fields;
    std::vector<RowMethod> methods;
    std::vector<RowParam> params;
    std::vector<RowInterfaceImpl> interfaceImpls;
    std::vector<RowMemberRef> memberRefs;
    std::vector<RowConstant> constants;
    std::vector<RowCustomAttr> customAttrs;
    std::vector<RowFieldLayout> fieldLayouts;
    std::vector<RowEventMap> eventMaps;
    std::vector<RowEvent> events;
    std::vector<RowPropertyMap> propertyMaps;
    std::vector<RowProperty> properties;
    std::vector<RowMethodSemantics> methodSemantics;
    std::vector<RowTypeSpec> typeSpecs;
    std::vector<RowAssembly> assemblies;
    std::vector<RowAssemblyRef> assemblyRefs;
    std::vector<RowNestedClass> nestedClasses;
    std::vector<RowGenericParam> genericParams;
    std::vector<RowGenericParamConstraint> genericParamConstraints;

    std::unordered_map<std::string, uint32_t> asmRefMap;
    std::unordered_map<std::string, uint32_t> typeRefMap;
    std::unordered_map<std::string, uint32_t> typeSpecMap;
    std::unordered_map<std::string, uint32_t> memberRefMap;

    uint32_t add_asm_ref(const std::string& name, uint16_t maj = 0, uint16_t min = 0,
                         uint16_t bld = 0, uint16_t rev = 0, uint32_t flags = 0,
                         const uint8_t* pkt = nullptr) {
        auto it = asmRefMap.find(name);
        if (it != asmRefMap.end()) return it->second;
        uint32_t pktBlob = 0;
        if (pkt) {
            bool any = false;
            for (int i = 0; i < 8; ++i) if (pkt[i] != 0) any = true;
            if (any) pktBlob = blobs.add(std::vector<uint8_t>(pkt, pkt + 8));
        }
        assemblyRefs.push_back({maj, min, bld, rev, flags, pktBlob, strings.add(name), 0, 0});
        uint32_t row1 = static_cast<uint32_t>(assemblyRefs.size());
        asmRefMap[name] = row1;
        return row1;
    }

    uint32_t add_type_ref(uint32_t resScopeCoded, const std::string& ns, const std::string& name) {
        std::string key = std::to_string(resScopeCoded) + "|" + ns + "|" + name;
        auto it = typeRefMap.find(key);
        if (it != typeRefMap.end()) return it->second;
        typeRefs.push_back({resScopeCoded, strings.add(name), strings.add(ns)});
        uint32_t row1 = static_cast<uint32_t>(typeRefs.size());
        typeRefMap[key] = row1;
        return row1;
    }

    uint32_t add_type_spec(const std::vector<uint8_t>& sigBlob) {
        std::string key(reinterpret_cast<const char*>(sigBlob.data()), sigBlob.size());
        auto it = typeSpecMap.find(key);
        if (it != typeSpecMap.end()) return it->second;
        typeSpecs.push_back({blobs.add(sigBlob)});
        uint32_t row1 = static_cast<uint32_t>(typeSpecs.size());
        typeSpecMap[key] = row1;
        return row1;
    }

    uint32_t add_member_ref(uint32_t parentCoded, const std::string& name, const std::vector<uint8_t>& sigBlob) {
        std::string key = std::to_string(parentCoded) + "|" + name + "|" +
                          std::string(reinterpret_cast<const char*>(sigBlob.data()), sigBlob.size());
        auto it = memberRefMap.find(key);
        if (it != memberRefMap.end()) return it->second;
        memberRefs.push_back({parentCoded, strings.add(name), blobs.add(sigBlob)});
        uint32_t row1 = static_cast<uint32_t>(memberRefs.size());
        memberRefMap[key] = row1;
        return row1;
    }

    static constexpr uint32_t kStubMethodRva = 0x2050;

    void write_pe(const std::string& path) {
        // Sort ECMA-335 required tables
        std::sort(interfaceImpls.begin(), interfaceImpls.end(), [](const auto& a, const auto& b) {
            return std::tie(a.cls, a.iface) < std::tie(b.cls, b.iface);
        });
        std::sort(constants.begin(), constants.end(), [](const auto& a, const auto& b) {
            return a.parent < b.parent;
        });
        std::sort(customAttrs.begin(), customAttrs.end(), [](const auto& a, const auto& b) {
            return a.parent < b.parent;
        });
        std::sort(fieldLayouts.begin(), fieldLayouts.end(), [](const auto& a, const auto& b) {
            return a.field < b.field;
        });
        std::sort(methodSemantics.begin(), methodSemantics.end(), [](const auto& a, const auto& b) {
            return a.assoc < b.assoc;
        });
        std::sort(nestedClasses.begin(), nestedClasses.end(), [](const auto& a, const auto& b) {
            return a.nested < b.nested;
        });
        if (!genericParams.empty()) {
            std::vector<uint32_t> perm(genericParams.size());
            std::iota(perm.begin(), perm.end(), 0);
            std::sort(perm.begin(), perm.end(), [&](uint32_t i, uint32_t j) {
                return std::tie(genericParams[i].owner, genericParams[i].num) <
                       std::tie(genericParams[j].owner, genericParams[j].num);
            });
            std::vector<uint32_t> oldToNew(genericParams.size() + 1, 0);
            std::vector<RowGenericParam> sortedGp(genericParams.size());
            for (size_t newIdx = 0; newIdx < perm.size(); ++newIdx) {
                sortedGp[newIdx] = genericParams[perm[newIdx]];
                oldToNew[perm[newIdx] + 1] = static_cast<uint32_t>(newIdx + 1);
            }
            genericParams.swap(sortedGp);
            for (auto& gpc : genericParamConstraints) {
                if (gpc.owner < oldToNew.size()) gpc.owner = oldToNew[gpc.owner];
            }
        }
        std::sort(genericParamConstraints.begin(), genericParamConstraints.end(), [](const auto& a, const auto& b) {
            return a.owner < b.owner;
        });

        bool wStr = strings.wide();
        bool wBlob = blobs.wide();
        bool wGuid = false;

        auto max2 = [](size_t a, size_t b) { return std::max(a, b); };
        auto max3 = [](size_t a, size_t b, size_t c) { return std::max({a, b, c}); };
        auto max4 = [](size_t a, size_t b, size_t c, size_t d) { return std::max({a, b, c, d}); };

        bool wField = fields.size() >= 65536;
        bool wMethod = methods.size() >= 65536;
        bool wParam = params.size() >= 65536;
        bool wTD = typeDefs.size() >= 65536;
        bool wEvent = events.size() >= 65536;
        bool wProp = properties.size() >= 65536;
        bool wGP = genericParams.size() >= 65536;

        bool wTypeDefOrRef = max3(typeDefs.size(), typeRefs.size(), typeSpecs.size()) >= (1u << 14);
        bool wHasConstant = max3(fields.size(), params.size(), properties.size()) >= (1u << 14);
        bool wHasCustomAttr = std::max({methods.size(), fields.size(), typeRefs.size(), typeDefs.size(),
                                        params.size(), interfaceImpls.size(), memberRefs.size(),
                                        properties.size(), events.size(), assemblies.size()}) >= (1u << 11);
        bool wCustomAttrType = max2(methods.size(), memberRefs.size()) >= (1u << 13);
        bool wMemberRefParent = max4(typeDefs.size(), typeRefs.size(), methods.size(), typeSpecs.size()) >= (1u << 13);
        bool wHasSemantics = max2(events.size(), properties.size()) >= (1u << 15);
        bool wResolutionScope = max4(modules.size(), assemblyRefs.size(), typeRefs.size(), 0) >= (1u << 14);
        bool wTypeOrMethodDef = max2(typeDefs.size(), methods.size()) >= (1u << 15);

        // Serialize #~ stream
        uint64_t validMask = 0;
        auto set_bit = [&](int tid, bool nonEmpty) {
            if (nonEmpty) validMask |= (1ULL << tid);
        };
        set_bit(0x00, !modules.empty());
        set_bit(0x01, !typeRefs.empty());
        set_bit(0x02, !typeDefs.empty());
        set_bit(0x04, !fields.empty());
        set_bit(0x06, !methods.empty());
        set_bit(0x08, !params.empty());
        set_bit(0x09, !interfaceImpls.empty());
        set_bit(0x0A, !memberRefs.empty());
        set_bit(0x0B, !constants.empty());
        set_bit(0x0C, !customAttrs.empty());
        set_bit(0x10, !fieldLayouts.empty());
        set_bit(0x12, !eventMaps.empty());
        set_bit(0x14, !events.empty());
        set_bit(0x15, !propertyMaps.empty());
        set_bit(0x17, !properties.empty());
        set_bit(0x18, !methodSemantics.empty());
        set_bit(0x1B, !typeSpecs.empty());
        set_bit(0x20, !assemblies.empty());
        set_bit(0x23, !assemblyRefs.empty());
        set_bit(0x29, !nestedClasses.empty());
        set_bit(0x2A, !genericParams.empty());
        set_bit(0x2C, !genericParamConstraints.empty());

        ByteBuf tilde;
        tilde.u32(0);        // Reserved1
        tilde.u8(2);         // MajorVersion
        tilde.u8(0);         // MinorVersion
        uint8_t heapSizes = (wStr ? 1u : 0u) | (wGuid ? 2u : 0u) | (wBlob ? 4u : 0u);
        tilde.u8(heapSizes);
        tilde.u8(1);         // Reserved2
        tilde.u64(validMask);
        // Sorted mask: 0x09,0x0B,0x0C,0x10,0x12,0x15,0x18,0x29,0x2A,0x2C (plus standard sorted tables)
        uint64_t sortedMask = (1ULL<<0x09)|(1ULL<<0x0B)|(1ULL<<0x0C)|(1ULL<<0x10)|(1ULL<<0x12)|
                              (1ULL<<0x15)|(1ULL<<0x18)|(1ULL<<0x29)|(1ULL<<0x2A)|(1ULL<<0x2C);
        tilde.u64(sortedMask);

        auto write_cnt = [&](int tid, size_t n) {
            if (validMask & (1ULL << tid)) tilde.u32(static_cast<uint32_t>(n));
        };
        write_cnt(0x00, modules.size());
        write_cnt(0x01, typeRefs.size());
        write_cnt(0x02, typeDefs.size());
        write_cnt(0x04, fields.size());
        write_cnt(0x06, methods.size());
        write_cnt(0x08, params.size());
        write_cnt(0x09, interfaceImpls.size());
        write_cnt(0x0A, memberRefs.size());
        write_cnt(0x0B, constants.size());
        write_cnt(0x0C, customAttrs.size());
        write_cnt(0x10, fieldLayouts.size());
        write_cnt(0x12, eventMaps.size());
        write_cnt(0x14, events.size());
        write_cnt(0x15, propertyMaps.size());
        write_cnt(0x17, properties.size());
        write_cnt(0x18, methodSemantics.size());
        write_cnt(0x1B, typeSpecs.size());
        write_cnt(0x20, assemblies.size());
        write_cnt(0x23, assemblyRefs.size());
        write_cnt(0x29, nestedClasses.size());
        write_cnt(0x2A, genericParams.size());
        write_cnt(0x2C, genericParamConstraints.size());

        for (const auto& r : modules) {
            tilde.u16(r.gen); tilde.idx(r.name, wStr); tilde.idx(r.mvid, wGuid);
            tilde.idx(r.encId, wGuid); tilde.idx(r.encBase, wGuid);
        }
        for (const auto& r : typeRefs) {
            tilde.idx(r.scope, wResolutionScope); tilde.idx(r.name, wStr); tilde.idx(r.ns, wStr);
        }
        for (const auto& r : typeDefs) {
            tilde.u32(r.flags); tilde.idx(r.name, wStr); tilde.idx(r.ns, wStr);
            tilde.idx(r.extends, wTypeDefOrRef); tilde.idx(r.fieldList, wField); tilde.idx(r.methodList, wMethod);
        }
        for (const auto& r : fields) {
            tilde.u16(r.flags); tilde.idx(r.name, wStr); tilde.idx(r.sig, wBlob);
        }
        for (const auto& r : methods) {
            tilde.u32(r.rva); tilde.u16(r.implFlags); tilde.u16(r.flags);
            tilde.idx(r.name, wStr); tilde.idx(r.sig, wBlob); tilde.idx(r.paramList, wParam);
        }
        for (const auto& r : params) {
            tilde.u16(r.flags); tilde.u16(r.seq); tilde.idx(r.name, wStr);
        }
        for (const auto& r : interfaceImpls) {
            tilde.idx(r.cls, wTD); tilde.idx(r.iface, wTypeDefOrRef);
        }
        for (const auto& r : memberRefs) {
            tilde.idx(r.cls, wMemberRefParent); tilde.idx(r.name, wStr); tilde.idx(r.sig, wBlob);
        }
        for (const auto& r : constants) {
            tilde.u8(r.type); tilde.u8(r.pad); tilde.idx(r.parent, wHasConstant); tilde.idx(r.val, wBlob);
        }
        for (const auto& r : customAttrs) {
            tilde.idx(r.parent, wHasCustomAttr); tilde.idx(r.type, wCustomAttrType); tilde.idx(r.val, wBlob);
        }
        for (const auto& r : fieldLayouts) {
            tilde.u32(r.offset); tilde.idx(r.field, wField);
        }
        for (const auto& r : eventMaps) {
            tilde.idx(r.parent, wTD); tilde.idx(r.eventList, wEvent);
        }
        for (const auto& r : events) {
            tilde.u16(r.flags); tilde.idx(r.name, wStr); tilde.idx(r.eventType, wTypeDefOrRef);
        }
        for (const auto& r : propertyMaps) {
            tilde.idx(r.parent, wTD); tilde.idx(r.propList, wProp);
        }
        for (const auto& r : properties) {
            tilde.u16(r.flags); tilde.idx(r.name, wStr); tilde.idx(r.type, wBlob);
        }
        for (const auto& r : methodSemantics) {
            tilde.u16(r.sem); tilde.idx(r.method, wMethod); tilde.idx(r.assoc, wHasSemantics);
        }
        for (const auto& r : typeSpecs) {
            tilde.idx(r.sig, wBlob);
        }
        for (const auto& r : assemblies) {
            tilde.u32(r.hashAlg); tilde.u16(r.maj); tilde.u16(r.min); tilde.u16(r.bld); tilde.u16(r.rev);
            tilde.u32(r.flags); tilde.idx(r.pubKey, wBlob); tilde.idx(r.name, wStr); tilde.idx(r.culture, wStr);
        }
        for (const auto& r : assemblyRefs) {
            tilde.u16(r.maj); tilde.u16(r.min); tilde.u16(r.bld); tilde.u16(r.rev); tilde.u32(r.flags);
            tilde.idx(r.pubKeyOrTok, wBlob); tilde.idx(r.name, wStr); tilde.idx(r.culture, wStr); tilde.idx(r.hashVal, wBlob);
        }
        for (const auto& r : nestedClasses) {
            tilde.idx(r.nested, wTD); tilde.idx(r.enclosing, wTD);
        }
        for (const auto& r : genericParams) {
            tilde.u16(r.num); tilde.u16(r.flags); tilde.idx(r.owner, wTypeOrMethodDef); tilde.idx(r.name, wStr);
        }
        for (const auto& r : genericParamConstraints) {
            tilde.idx(r.owner, wGP); tilde.idx(r.constraint, wTypeDefOrRef);
        }
        tilde.align(4);

        // Build CLI Metadata Root + Streams
        std::vector<uint8_t> strStream = strings.d;
        while (strStream.size() % 4 != 0) strStream.push_back(0);
        std::vector<uint8_t> usStream = {0, 0, 0, 0};
        std::vector<uint8_t> guidStream(mvid.begin(), mvid.end());
        std::vector<uint8_t> blobStream = blobs.d;
        while (blobStream.size() % 4 != 0) blobStream.push_back(0);

        struct StreamHdr { uint32_t off; uint32_t size; const char* name; size_t hdrLen; };
        const char* verStr = "v4.0.30319\0\0"; // 12 bytes (4-aligned)
        uint32_t rootHdrSize = 16 + 12 + 4;
        // Stream headers: "#~\0\0" (12B), "#Strings\0\0\0\0" (20B), "#US\0" (12B), "#GUID\0\0\0" (16B), "#Blob\0\0\0" (16B)
        uint32_t streamHdrsSize = (8+4) + (8+12) + (8+4) + (8+8) + (8+8);
        uint32_t curOff = rootHdrSize + streamHdrsSize;

        uint32_t offTilde = curOff; curOff += static_cast<uint32_t>(tilde.d.size());
        uint32_t offStr   = curOff; curOff += static_cast<uint32_t>(strStream.size());
        uint32_t offUS    = curOff; curOff += static_cast<uint32_t>(usStream.size());
        uint32_t offGuid  = curOff; curOff += static_cast<uint32_t>(guidStream.size());
        uint32_t offBlob  = curOff; curOff += static_cast<uint32_t>(blobStream.size());
        uint32_t metaTotalSize = curOff;

        // .text section layout at RVA 0x2000:
        // +0x00 (8B): IAT
        // +0x08 (72B): IMAGE_COR20_HEADER -> ends at +0x50
        // +0x50 (4B): tiny IL method body (0x02, 0x2A, 0x00, 0x00) -> RVA 0x2050 == kStubMethodRva!
        // +0x54: Metadata Root
        ByteBuf sec;
        sec.zeros(8); // IAT
        uint32_t cliHeaderRva = 0x2008;
        uint32_t metaRva = 0x2054;
        sec.u32(72);                // cb
        sec.u16(2); sec.u16(5);     // Runtime 2.5
        sec.u32(metaRva); sec.u32(metaTotalSize);
        sec.u32(1);                 // COMIMAGE_FLAGS_ILONLY
        sec.u32(0);                 // EntryPointToken
        sec.zeros(48);              // Resources..VTableFixups..ManagedNativeHeader
        // +0x50: IL stub (ret)
        sec.u8(0x02); sec.u8(0x2A); sec.u8(0x00); sec.u8(0x00);
        // +0x54: Metadata Root
        sec.u32(0x424A5342);        // "BSJB"
        sec.u16(1); sec.u16(1);     // Major/Minor
        sec.u32(0);                 // Reserved
        sec.u32(12);                // Version length
        sec.bytes(verStr, 12);
        sec.u16(0);                 // Flags
        sec.u16(5);                 // Number of streams

        auto write_sh = [&](uint32_t off, uint32_t sz, const char* nm, size_t paddedLen) {
            sec.u32(off); sec.u32(sz);
            size_t slen = std::strlen(nm) + 1;
            sec.bytes(nm, slen);
            sec.zeros(paddedLen - slen);
        };
        write_sh(offTilde, static_cast<uint32_t>(tilde.d.size()), "#~", 4);
        write_sh(offStr,   static_cast<uint32_t>(strStream.size()), "#Strings", 12);
        write_sh(offUS,    static_cast<uint32_t>(usStream.size()), "#US", 4);
        write_sh(offGuid,  static_cast<uint32_t>(guidStream.size()), "#GUID", 8);
        write_sh(offBlob,  static_cast<uint32_t>(blobStream.size()), "#Blob", 8);

        sec.bytes(tilde.d.data(), tilde.d.size());
        sec.bytes(strStream.data(), strStream.size());
        sec.bytes(usStream.data(), usStream.size());
        sec.bytes(guidStream.data(), guidStream.size());
        sec.bytes(blobStream.data(), blobStream.size());

        uint32_t virtualSize = static_cast<uint32_t>(sec.d.size());
        uint32_t rawSize = (virtualSize + 0x1ffu) & ~0x1ffu;
        sec.align(0x200);
        uint32_t sizeOfImage = 0x2000u + ((virtualSize + 0x1fffu) & ~0x1fffu);

        // Assemble PE32 headers (0x200 bytes)
        ByteBuf pe;
        pe.u16(0x5A4D); // MZ
        pe.zeros(58);
        pe.u32(0x80);   // e_lfanew
        pe.zeros(0x80 - 64);

        pe.u32(0x00004550); // "PE\0\0"
        pe.u16(0x014C);     // Machine: x86 / AnyCPU
        pe.u16(1);          // NumberOfSections
        pe.u32(0);          // TimeDateStamp
        pe.u32(0);          // PointerToSymbolTable
        pe.u32(0);          // NumberOfSymbols
        pe.u16(0xE0);       // SizeOfOptionalHeader
        pe.u16(0x2102);     // Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL

        // OptionalHeader PE32 (224 = 0xE0 bytes)
        pe.u16(0x010B);     // Magic PE32
        pe.u8(11); pe.u8(0);// Linker
        pe.u32(rawSize);    // SizeOfCode
        pe.u32(0);          // SizeOfInitializedData
        pe.u32(0);          // SizeOfUninitializedData
        pe.u32(0);          // AddressOfEntryPoint
        pe.u32(0x2000);     // BaseOfCode
        pe.u32(0x2000 + sizeOfImage); // BaseOfData
        pe.u32(0x10000000); // ImageBase
        pe.u32(0x2000);     // SectionAlignment
        pe.u32(0x200);      // FileAlignment
        pe.u16(4); pe.u16(0);// OSVersion
        pe.u16(0); pe.u16(0);// ImageVersion
        pe.u16(4); pe.u16(0);// SubsystemVersion
        pe.u32(0);          // Win32VersionValue
        pe.u32(sizeOfImage);// SizeOfImage
        pe.u32(0x200);      // SizeOfHeaders
        pe.u32(0);          // CheckSum
        pe.u16(3);          // Subsystem: Console
        pe.u16(0x8540);     // DllCharacteristics
        pe.u32(0x100000); pe.u32(0x1000);
        pe.u32(0x100000); pe.u32(0x1000);
        pe.u32(0);          // LoaderFlags
        pe.u32(16);         // NumberOfRvaAndSizes
        for (int i = 0; i < 16; ++i) {
            if (i == 14) { pe.u32(cliHeaderRva); pe.u32(72); }
            else { pe.u32(0); pe.u32(0); }
        }

        // Section Header: .text (40 bytes)
        pe.bytes(".text\0\0\0", 8);
        pe.u32(virtualSize);
        pe.u32(0x2000);
        pe.u32(rawSize);
        pe.u32(0x200);
        pe.u32(0); pe.u32(0);
        pe.u16(0); pe.u16(0);
        pe.u32(0x60000020);
        pe.align(0x200);

        FastWriter out(path);
        out.write(std::string_view(reinterpret_cast<const char*>(pe.d.data()), pe.d.size()));
        out.write(std::string_view(reinterpret_cast<const char*>(sec.d.data()), sec.d.size()));
    }
};

// -----------------------------------------------------------------------------
// Generate Il2CppDummyDll.dll + All Metadata Assemblies in DummyDll/
// -----------------------------------------------------------------------------
inline void emit_il2cpp_dummy_dll(const std::string& path) {
    PeAssemblyBuilder b;
    b.mvid = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01};
    b.modules.push_back({0, b.strings.add("Il2CppDummyDll.dll"), 1, 0, 0});
    b.assemblies.push_back({0x8004, 1, 0, 0, 0, 0, 0, b.strings.add("Il2CppDummyDll"), 0});
    uint32_t mscorlibRef = b.add_asm_ref("mscorlib", 2, 0, 0, 0);
    uint32_t objRef = b.add_type_ref(code_resolution_scope(2, mscorlibRef), "System", "Object");
    uint32_t attrRef = b.add_type_ref(code_resolution_scope(2, mscorlibRef), "System", "Attribute");

    // TypeDef 1: <Module>
    b.typeDefs.push_back({0, b.strings.add("<Module>"), 0, 0, 1, 1});

    auto add_attr_class = [&](const std::string& name, const std::vector<std::string>& strFields) {
        uint32_t fieldStart = static_cast<uint32_t>(b.fields.size()) + 1;
        uint32_t methStart = static_cast<uint32_t>(b.methods.size()) + 1;
        std::vector<uint8_t> strFieldSig = {0x06, 0x0E}; // FIELD, STRING
        for (const auto& fn : strFields) {
            b.fields.push_back({0x0006, b.strings.add(fn), b.blobs.add(strFieldSig)}); // Public
        }
        std::vector<uint8_t> ctorSig = {0x20, 0x00, 0x01}; // HASTHIS, 0 args, VOID
        b.methods.push_back({PeAssemblyBuilder::kStubMethodRva, 0, 0x1886, b.strings.add(".ctor"),
                             b.blobs.add(ctorSig), static_cast<uint32_t>(b.params.size()) + 1});
        b.typeDefs.push_back({0x100001, b.strings.add(name), b.strings.add("Il2CppDummyDll"),
                              code_type_def_or_ref(1, attrRef), fieldStart, methStart});
    };

    (void)objRef;
    add_attr_class("AddressAttribute", {"RVA", "Offset", "VA", "Slot"});
    add_attr_class("FieldOffsetAttribute", {"Offset"});
    add_attr_class("AttributeAttribute", {"Name", "RVA", "Offset"});
    add_attr_class("MetadataOffsetAttribute", {"Offset"});
    add_attr_class("TokenAttribute", {"Token"});
    b.write_pe(path);
}

inline void generate_dummy_dlls(const Executor& ex, const std::string& dirPath) {
    namespace fs = std::filesystem;
    fs::create_directories(dirPath);
    emit_il2cpp_dummy_dll(dirPath + "/Il2CppDummyDll.dll");

    const auto& m = ex.meta;

    // Map TypeDefIndex -> ImageIndex
    std::vector<int32_t> tdToImg(m.typeDefs.size(), -1);
    for (size_t imgIdx = 0; imgIdx < m.images.size(); ++imgIdx) {
        const auto& img = m.images[imgIdx];
        for (uint32_t k = 0; k < img.typeCount; ++k) {
            int32_t tdIdx = img.typeStart + static_cast<int32_t>(k);
            if (tdIdx >= 0 && static_cast<size_t>(tdIdx) < tdToImg.size()) {
                tdToImg[tdIdx] = static_cast<int32_t>(imgIdx);
            }
        }
    }

    for (size_t imgIdx = 0; imgIdx < m.images.size(); ++imgIdx) {
        const auto& img = m.images[imgIdx];
        std::string dllName = m.get_string(img.nameIndex);
        if (dllName.empty()) continue;

        PeAssemblyBuilder b;
        b.mvid = {0xAA,0xBB,0xCC,0xDD, static_cast<uint8_t>(imgIdx), 0x10, 0x20, 0x30,
                  0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0};
        b.modules.push_back({0, b.strings.add(dllName), 1, 0, 0});

        // Assembly row
        if (img.assemblyIndex >= 0 && static_cast<size_t>(img.assemblyIndex) < m.assemblies.size()) {
            const auto& ad = m.assemblies[img.assemblyIndex];
            uint32_t pkBlob = 0;
            // PublicKeyToken -> not raw PublicKey unless PublicKey flag; omit or store
            b.assemblies.push_back({
                ad.aname.hash_alg,
                static_cast<uint16_t>(ad.aname.major), static_cast<uint16_t>(ad.aname.minor),
                static_cast<uint16_t>(ad.aname.build), static_cast<uint16_t>(ad.aname.revision),
                0, pkBlob, b.strings.add(m.get_string(ad.aname.nameIndex)), 0
            });
            // Referenced assemblies
            for (int32_t r = 0; r < ad.referencedAssemblyCount; ++r) {
                int32_t rPos = ad.referencedAssemblyStart + r;
                if (rPos >= 0 && static_cast<size_t>(rPos) < m.referencedAssemblies.size()) {
                    uint16_t refAsmIdx = m.referencedAssemblies[rPos];
                    if (refAsmIdx < m.assemblies.size()) {
                        const auto& rad = m.assemblies[refAsmIdx];
                        b.add_asm_ref(m.get_string(rad.aname.nameIndex),
                                      static_cast<uint16_t>(rad.aname.major), static_cast<uint16_t>(rad.aname.minor),
                                      static_cast<uint16_t>(rad.aname.build), static_cast<uint16_t>(rad.aname.revision),
                                      0, rad.aname.public_key_token);
                    }
                }
            }
        } else {
            b.assemblies.push_back({0x8004, 0, 0, 0, 0, 0, 0, b.strings.add(dllName), 0});
        }

        uint32_t dummyAsmRef = b.add_asm_ref("Il2CppDummyDll", 0, 0, 0, 0);
        uint32_t dummyModScope = code_resolution_scope(2, dummyAsmRef);

        auto get_or_add_dummy_attr_ctor = [&](const std::string& attrName) -> uint32_t {
            uint32_t tr = b.add_type_ref(dummyModScope, "Il2CppDummyDll", attrName);
            std::vector<uint8_t> ctorSig = {0x20, 0x00, 0x01};
            return b.add_member_ref(code_member_ref_parent(1, tr), ".ctor", ctorSig);
        };
        uint32_t tokenCtor = get_or_add_dummy_attr_ctor("TokenAttribute");
        uint32_t addrCtor = get_or_add_dummy_attr_ctor("AddressAttribute");
        uint32_t fieldOffCtor = get_or_add_dummy_attr_ctor("FieldOffsetAttribute");

        auto encode_named_attr_blob = [&](const std::vector<std::pair<std::string, std::string>>& namedFields) {
            ByteBuf bb;
            bb.u16(0x0001); // Prolog
            bb.u16(static_cast<uint16_t>(namedFields.size()));
            for (const auto& [fn, fv] : namedFields) {
                bb.u8(0x53); // FIELD
                bb.u8(0x0E); // STRING
                bb.compressed_uint(static_cast<uint32_t>(fn.size()));
                bb.bytes(fn.data(), fn.size());
                bb.compressed_uint(static_cast<uint32_t>(fv.size()));
                bb.bytes(fv.data(), fv.size());
            }
            return b.blobs.add(bb.d);
        };

        // Pre-populate TypeDef table indices (1-based) for types in this image
        std::unordered_map<int32_t, uint32_t> localTdRow;
        localTdRow.reserve(img.typeCount);
        for (uint32_t k = 0; k < img.typeCount; ++k) {
            int32_t tdIdx = img.typeStart + static_cast<int32_t>(k);
            localTdRow[tdIdx] = k + 1;
        }

        // Helper: resolve TypeDefIndex to TypeDefOrRef coded index (TypeDef if local, else TypeRef)
        std::function<uint32_t(int32_t)> resolve_td_ref = [&](int32_t targetTd) -> uint32_t {
            if (targetTd < 0 || static_cast<size_t>(targetTd) >= m.typeDefs.size()) return 0;
            auto it = localTdRow.find(targetTd);
            if (it != localTdRow.end()) {
                return code_type_def_or_ref(0, it->second);
            }
            const auto& ttd = m.typeDefs[targetTd];
            if (ttd.declaringTypeIndex >= 0) {
                const auto* dt = ex.get_type(ttd.declaringTypeIndex);
                int32_t enclTd = -1;
                if (dt && ex.get_type_def_from_type(*dt, &enclTd) && enclTd >= 0) {
                    uint32_t enclCoded = resolve_td_ref(enclTd);
                    if ((enclCoded & 3u) == 1) { // TypeRef
                        uint32_t tr = b.add_type_ref(code_resolution_scope(3, enclCoded >> 2), "", ex.rawNames[targetTd]);
                        return code_type_def_or_ref(1, tr);
                    }
                }
            }
            int32_t targetImg = tdToImg[targetTd];
            uint32_t asmRef = 1;
            if (targetImg >= 0 && static_cast<size_t>(targetImg) < m.images.size()) {
                int32_t aIdx = m.images[targetImg].assemblyIndex;
                if (aIdx >= 0 && static_cast<size_t>(aIdx) < m.assemblies.size()) {
                    const auto& rad = m.assemblies[aIdx];
                    asmRef = b.add_asm_ref(m.get_string(rad.aname.nameIndex),
                                           static_cast<uint16_t>(rad.aname.major), static_cast<uint16_t>(rad.aname.minor),
                                           static_cast<uint16_t>(rad.aname.build), static_cast<uint16_t>(rad.aname.revision),
                                           0, rad.aname.public_key_token);
                }
            }
            uint32_t tr = b.add_type_ref(code_resolution_scope(2, asmRef), m.get_string(ttd.namespaceIndex), ex.rawNames[targetTd]);
            return code_type_def_or_ref(1, tr);
        };

        // Helper: encode Il2CppType64 into ECMA-335 TypeSig bytes
        std::function<void(ByteBuf&, const Il2CppType64&, int)> encode_type_sig = [&](ByteBuf& sig, const Il2CppType64& t, int depth) {
            if (depth > 24) { sig.u8(0x1C); return; }
            if (t.byref()) {
                sig.u8(0x10); // ELEMENT_TYPE_BYREF
                Il2CppType64 sub = t;
                sub.bits &= ~(1u << 30);
                encode_type_sig(sig, sub, depth + 1);
                return;
            }
            switch (t.type()) {
                case IL2CPP_TYPE_VOID: sig.u8(0x01); break;
                case IL2CPP_TYPE_BOOLEAN: sig.u8(0x02); break;
                case IL2CPP_TYPE_CHAR: sig.u8(0x03); break;
                case IL2CPP_TYPE_I1: sig.u8(0x04); break;
                case IL2CPP_TYPE_U1: sig.u8(0x05); break;
                case IL2CPP_TYPE_I2: sig.u8(0x06); break;
                case IL2CPP_TYPE_U2: sig.u8(0x07); break;
                case IL2CPP_TYPE_I4: sig.u8(0x08); break;
                case IL2CPP_TYPE_U4: sig.u8(0x09); break;
                case IL2CPP_TYPE_I8: sig.u8(0x0A); break;
                case IL2CPP_TYPE_U8: sig.u8(0x0B); break;
                case IL2CPP_TYPE_R4: sig.u8(0x0C); break;
                case IL2CPP_TYPE_R8: sig.u8(0x0D); break;
                case IL2CPP_TYPE_STRING: sig.u8(0x0E); break;
                case IL2CPP_TYPE_I: sig.u8(0x18); break;
                case IL2CPP_TYPE_U: sig.u8(0x19); break;
                case IL2CPP_TYPE_OBJECT: sig.u8(0x1C); break;
                case IL2CPP_TYPE_TYPEDBYREF: sig.u8(0x16); break;
                case IL2CPP_TYPE_PTR: {
                    sig.u8(0x0F);
                    const auto* sub = ex.bin.ptr_va<Il2CppType64>(t.data);
                    if (sub) encode_type_sig(sig, *sub, depth + 1);
                    else sig.u8(0x01);
                    break;
                }
                case IL2CPP_TYPE_SZARRAY: {
                    sig.u8(0x1D);
                    const auto* sub = ex.bin.ptr_va<Il2CppType64>(t.data);
                    if (sub) encode_type_sig(sig, *sub, depth + 1);
                    else sig.u8(0x1C);
                    break;
                }
                case IL2CPP_TYPE_ARRAY: {
                    const auto* arr = ex.bin.ptr_va<Il2CppArrayType64>(t.data);
                    const auto* sub = arr ? ex.bin.ptr_va<Il2CppType64>(arr->etype) : nullptr;
                    sig.u8(0x14);
                    if (sub) encode_type_sig(sig, *sub, depth + 1);
                    else sig.u8(0x1C);
                    sig.compressed_uint(arr ? std::max<uint8_t>(1, arr->rank) : 2);
                    sig.compressed_uint(0);
                    sig.compressed_uint(0);
                    break;
                }
                case IL2CPP_TYPE_VALUETYPE:
                case IL2CPP_TYPE_CLASS: {
                    int32_t tdIdx = static_cast<int32_t>(t.data);
                    uint32_t coded = resolve_td_ref(tdIdx);
                    if (!coded) { sig.u8(0x1C); break; }
                    sig.u8(t.type() == IL2CPP_TYPE_VALUETYPE ? 0x11 : 0x12);
                    sig.compressed_uint(coded);
                    break;
                }
                case IL2CPP_TYPE_GENERICINST: {
                    const auto* gc = ex.bin.ptr_va<Il2CppGenericClass64>(t.data);
                    const auto* gi = gc ? ex.bin.ptr_va<Il2CppGenericInst64>(gc->class_inst) : nullptr;
                    if (!gc || !gi || gc->typeDefinitionIndex < 0 ||
                        static_cast<size_t>(gc->typeDefinitionIndex) >= m.typeDefs.size() ||
                        gi->type_argc == 0 || gi->type_argc > 64) {
                        sig.u8(0x1C);
                        break;
                    }
                    const uint64_t* argv = ex.bin.ptr_va<uint64_t>(gi->type_argv, static_cast<size_t>(gi->type_argc));
                    uint32_t coded = resolve_td_ref(static_cast<int32_t>(gc->typeDefinitionIndex));
                    if (!argv || !coded) { sig.u8(0x1C); break; }
                    sig.u8(0x15); // GENERICINST
                    sig.u8(m.typeDefs[gc->typeDefinitionIndex].is_value_type() ? 0x11 : 0x12);
                    sig.compressed_uint(coded);
                    sig.compressed_uint(static_cast<uint32_t>(gi->type_argc));
                    for (uint64_t a = 0; a < gi->type_argc; ++a) {
                        const auto* at = ex.bin.ptr_va<Il2CppType64>(argv[a]);
                        if (at) encode_type_sig(sig, *at, depth + 1);
                        else sig.u8(0x1C);
                    }
                    break;
                }
                case IL2CPP_TYPE_VAR:
                case IL2CPP_TYPE_MVAR: {
                    uint32_t gpIdx = static_cast<uint32_t>(t.data);
                    uint16_t num = (gpIdx < m.genericParams.size()) ? m.genericParams[gpIdx].num : 0;
                    sig.u8(t.type() == IL2CPP_TYPE_VAR ? 0x13 : 0x1E);
                    sig.compressed_uint(num);
                    break;
                }
                default:
                    sig.u8(0x1C);
                    break;
            }
        };

        auto resolve_type_def_or_ref_or_spec = [&](const Il2CppType64& t) -> uint32_t {
            if (t.type() == IL2CPP_TYPE_CLASS || t.type() == IL2CPP_TYPE_VALUETYPE || t.type() == IL2CPP_TYPE_OBJECT) {
                return resolve_td_ref(static_cast<int32_t>(t.data));
            }
            ByteBuf bb;
            encode_type_sig(bb, t, 0);
            uint32_t ts = b.add_type_spec(bb.d);
            return code_type_def_or_ref(2, ts);
        };

        auto format_hex = [](uint64_t v) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
            return std::string(buf);
        };

        // Emit TypeDefs + Members
        for (uint32_t k = 0; k < img.typeCount; ++k) {
            int32_t tdIdx = img.typeStart + static_cast<int32_t>(k);
            const auto& td = m.typeDefs[tdIdx];
            uint32_t tdRow1 = k + 1;

            uint32_t fList = static_cast<uint32_t>(b.fields.size()) + 1;
            uint32_t mList = static_cast<uint32_t>(b.methods.size()) + 1;

            uint32_t extendsCoded = 0;
            if (td.parentIndex >= 0) {
                if (const auto* pt = ex.get_type(td.parentIndex)) {
                    extendsCoded = resolve_type_def_or_ref_or_spec(*pt);
                }
            }

            // NestedClass
            if (td.declaringTypeIndex >= 0) {
                const auto* dt = ex.get_type(td.declaringTypeIndex);
                int32_t enclTd = -1;
                if (dt && ex.get_type_def_from_type(*dt, &enclTd)) {
                    auto eit = localTdRow.find(enclTd);
                    if (eit != localTdRow.end()) {
                        b.nestedClasses.push_back({tdRow1, eit->second});
                    }
                }
            }

            // Interfaces
            if (td.interfaces_count > 0 && td.interfacesStart != 0xffff) {
                for (uint16_t ii = 0; ii < td.interfaces_count; ++ii) {
                    size_t idx = static_cast<size_t>(td.interfacesStart) + ii;
                    if (idx < m.interfaces.size()) {
                        if (const auto* it = ex.get_type(m.interfaces[idx])) {
                            uint32_t ic = resolve_type_def_or_ref_or_spec(*it);
                            if (ic) b.interfaceImpls.push_back({tdRow1, ic});
                        }
                    }
                }
            }

            // GenericParams on Type
            if (td.genericContainerIndex != 0xffff && static_cast<size_t>(td.genericContainerIndex) < m.genericContainers.size()) {
                const auto& gc = m.genericContainers[td.genericContainerIndex];
                for (uint16_t gi = 0; gi < gc.type_argc; ++gi) {
                    size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + gi;
                    if (gpIdx >= m.genericParams.size()) break;
                    const auto& gp = m.genericParams[gpIdx];
                    b.genericParams.push_back({gp.num, gp.flags, code_type_or_method_def(0, tdRow1), b.strings.add(m.get_string(gp.nameIndex))});
                    uint32_t gpRow1 = static_cast<uint32_t>(b.genericParams.size());
                    for (uint16_t c = 0; c < gp.constraintsCount; ++c) {
                        size_t cIdx = static_cast<size_t>(gp.constraintsStart) + c;
                        if (cIdx < m.genericParamConstraints.size()) {
                            if (const auto* ct = ex.get_type(m.genericParamConstraints[cIdx])) {
                                uint32_t cc = resolve_type_def_or_ref_or_spec(*ct);
                                if (cc) b.genericParamConstraints.push_back({gpRow1, cc});
                            }
                        }
                    }
                }
            }

            // TokenAttribute on TypeDef
            b.customAttrs.push_back({
                code_has_custom_attr(3, tdRow1),
                code_custom_attr_type(3, tokenCtor),
                encode_named_attr_blob({{"Token", format_hex(0x02000000u | tdRow1)}})
            });

            // Fields
            if (td.field_count > 0 && td.fieldStart >= 0) {
                bool isVal = td.is_value_type();
                for (uint16_t fi = 0; fi < td.field_count; ++fi) {
                    int32_t fGlobal = td.fieldStart + fi;
                    if (static_cast<size_t>(fGlobal) >= m.fields.size()) break;
                    const auto& fld = m.fields[fGlobal];
                    const auto* ft = ex.get_type(fld.typeIndex);
                    uint16_t fattrs = ft ? ft->attrs() : 0;
                    ByteBuf fsig;
                    fsig.u8(0x06); // FIELD
                    if (ft) encode_type_sig(fsig, *ft, 0);
                    else fsig.u8(0x1C);
                    b.fields.push_back({fattrs, b.strings.add(m.get_string(fld.nameIndex)), b.blobs.add(fsig.d)});
                    uint32_t fRow1 = static_cast<uint32_t>(b.fields.size());

                    bool isStatic = (fattrs & 0x10u) != 0;
                    bool isLit = (fattrs & 0x40u) != 0;
                    if (!isLit) {
                        int32_t off = ex.get_field_offset(tdIdx, fi, isVal, isStatic);
                        if (off >= 0) {
                            b.customAttrs.push_back({
                                code_has_custom_attr(1, fRow1),
                                code_custom_attr_type(3, fieldOffCtor),
                                encode_named_attr_blob({{"Offset", format_hex(static_cast<uint64_t>(off))}})
                            });
                        }
                    } else {
                        auto dit = m.fieldDefaults.find(fGlobal);
                        if (dit != m.fieldDefaults.end()) {
                            const auto* dt = ex.get_type(dit->second.typeIndex);
                            if (dt && dit->second.dataIndex >= 0) {
                                Il2CppTypeEnum kind = dt->type();
                                size_t doff = static_cast<size_t>(m.hdr->fieldAndParameterDefaultValueData.offset) + static_cast<size_t>(dit->second.dataIndex);
                                std::vector<uint8_t> valBytes;
                                uint8_t ecType = 0;
                                auto read_bytes = [&](size_t n) {
                                    if (doff + n <= m.file.size) {
                                        valBytes.assign(m.file.data + doff, m.file.data + doff + n);
                                    }
                                };
                                switch (kind) {
                                    case IL2CPP_TYPE_BOOLEAN: ecType = 0x02; read_bytes(1); break;
                                    case IL2CPP_TYPE_CHAR: ecType = 0x03; read_bytes(2); break;
                                    case IL2CPP_TYPE_I1: ecType = 0x04; read_bytes(1); break;
                                    case IL2CPP_TYPE_U1: ecType = 0x05; read_bytes(1); break;
                                    case IL2CPP_TYPE_I2: ecType = 0x06; read_bytes(2); break;
                                    case IL2CPP_TYPE_U2: ecType = 0x07; read_bytes(2); break;
                                    case IL2CPP_TYPE_I4: ecType = 0x08; read_bytes(4); break;
                                    case IL2CPP_TYPE_U4: ecType = 0x09; read_bytes(4); break;
                                    case IL2CPP_TYPE_I8: ecType = 0x0A; read_bytes(8); break;
                                    case IL2CPP_TYPE_U8: ecType = 0x0B; read_bytes(8); break;
                                    case IL2CPP_TYPE_R4: ecType = 0x0C; read_bytes(4); break;
                                    case IL2CPP_TYPE_R8: ecType = 0x0D; read_bytes(8); break;
                                    default: break;
                                }
                                if (ecType != 0 && !valBytes.empty()) {
                                    b.constants.push_back({ecType, 0, code_has_constant(0, fRow1), b.blobs.add(valBytes)});
                                }
                            }
                        }
                    }
                }
            }

            // Methods
            std::vector<uint32_t> localMethodRows;
            if (td.method_count > 0 && td.methodStart >= 0) {
                localMethodRows.reserve(td.method_count);
                for (uint16_t mi = 0; mi < td.method_count; ++mi) {
                    int32_t mGlobal = td.methodStart + mi;
                    if (static_cast<size_t>(mGlobal) >= m.methods.size()) {
                        localMethodRows.push_back(0);
                        continue;
                    }
                    const auto& md = m.methods[mGlobal];
                    uint32_t pList = static_cast<uint32_t>(b.params.size()) + 1;

                    ByteBuf msig;
                    uint8_t cc = (md.flags & 0x10u) ? 0x00 : 0x20; // HASTHIS if non-static
                    uint16_t genArgc = 0;
                    if (md.genericContainerIndex != 0xffff && static_cast<size_t>(md.genericContainerIndex) < m.genericContainers.size()) {
                        cc |= 0x10; // GENERIC
                        genArgc = m.genericContainers[md.genericContainerIndex].type_argc;
                    }
                    msig.u8(cc);
                    if (cc & 0x10) msig.compressed_uint(genArgc);
                    msig.compressed_uint(md.parameterCount);
                    if (const auto* rt = ex.get_type(md.returnType)) encode_type_sig(msig, *rt, 0);
                    else msig.u8(0x01);

                    for (uint16_t pi = 0; pi < md.parameterCount; ++pi) {
                        int32_t pGlobal = md.parameterStart + pi;
                        if (pGlobal < 0 || static_cast<size_t>(pGlobal) >= m.params.size()) {
                            msig.u8(0x1C);
                            continue;
                        }
                        const auto& pd = m.params[pGlobal];
                        const auto* pt = ex.get_type(pd.typeIndex);
                        uint16_t pattrs = pt ? pt->attrs() : 0;
                        if (pt) encode_type_sig(msig, *pt, 0);
                        else msig.u8(0x1C);
                        b.params.push_back({pattrs, static_cast<uint16_t>(pi + 1), b.strings.add(m.get_string(pd.nameIndex))});
                    }

                    bool hasBody = !(md.flags & 0x400u) && !(md.iflags & 0x1000u);
                    uint32_t rvaField = hasBody ? PeAssemblyBuilder::kStubMethodRva : 0;
                    b.methods.push_back({rvaField, 0, md.flags, b.strings.add(m.get_string(md.nameIndex)), b.blobs.add(msig.d), pList});
                    uint32_t mRow1 = static_cast<uint32_t>(b.methods.size());
                    localMethodRows.push_back(mRow1);

                    // GenericParams on Method
                    if (genArgc > 0) {
                        const auto& gc = m.genericContainers[md.genericContainerIndex];
                        for (uint16_t gi = 0; gi < gc.type_argc; ++gi) {
                            size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + gi;
                            if (gpIdx >= m.genericParams.size()) break;
                            const auto& gp = m.genericParams[gpIdx];
                            b.genericParams.push_back({gp.num, gp.flags, code_type_or_method_def(1, mRow1), b.strings.add(m.get_string(gp.nameIndex))});
                            uint32_t gpRow1 = static_cast<uint32_t>(b.genericParams.size());
                            for (uint16_t c = 0; c < gp.constraintsCount; ++c) {
                                size_t cIdx = static_cast<size_t>(gp.constraintsStart) + c;
                                if (cIdx < m.genericParamConstraints.size()) {
                                    if (const auto* ct = ex.get_type(m.genericParamConstraints[cIdx])) {
                                        uint32_t ccType = resolve_type_def_or_ref_or_spec(*ct);
                                        if (ccType) b.genericParamConstraints.push_back({gpRow1, ccType});
                                    }
                                }
                            }
                        }
                    }

                    // AddressAttribute & TokenAttribute
                    uint64_t mva = (md.methodIndex >= 0 && static_cast<size_t>(md.methodIndex) < ex.bin.methodPointers.size())
                        ? ex.bin.methodPointers[md.methodIndex] : 0;
                    if (mva != 0) {
                        uint64_t mrva = ex.bin.va_to_rva(mva);
                        uint64_t moff = ex.bin.isMemDump ? mrva : ex.bin.rva_to_disk_offset(mrva);
                        std::vector<std::pair<std::string, std::string>> af = {
                            {"RVA", format_hex(mrva)}, {"Offset", format_hex(moff)}, {"VA", format_hex(mva)}
                        };
                        if (md.slot != 0xffff) af.emplace_back("Slot", std::to_string(md.slot));
                        b.customAttrs.push_back({
                            code_has_custom_attr(0, mRow1),
                            code_custom_attr_type(3, addrCtor),
                            encode_named_attr_blob(af)
                        });
                    }
                    b.customAttrs.push_back({
                        code_has_custom_attr(0, mRow1),
                        code_custom_attr_type(3, tokenCtor),
                        encode_named_attr_blob({{"Token", format_hex(md.token ? md.token : (0x06000000u | mRow1))}})
                    });
                }
            }

            // Properties
            if (td.property_count > 0 && td.propertyStart != 0xffff) {
                b.propertyMaps.push_back({tdRow1, static_cast<uint32_t>(b.properties.size()) + 1});
                for (uint16_t pi = 0; pi < td.property_count; ++pi) {
                    size_t pGlobal = static_cast<size_t>(td.propertyStart) + pi;
                    if (pGlobal >= m.props.size()) break;
                    const auto& prop = m.props[pGlobal];
                    const CodeXMethodDefinition* gm = (prop.get >= 0 && td.methodStart >= 0 &&
                        static_cast<size_t>(td.methodStart + prop.get) < m.methods.size())
                        ? &m.methods[td.methodStart + prop.get] : nullptr;
                    const CodeXMethodDefinition* sm = (prop.set >= 0 && td.methodStart >= 0 &&
                        static_cast<size_t>(td.methodStart + prop.set) < m.methods.size())
                        ? &m.methods[td.methodStart + prop.set] : nullptr;

                    ByteBuf psig;
                    bool hasThis = true;
                    if (gm && (gm->flags & 0x10u)) hasThis = false;
                    else if (sm && (sm->flags & 0x10u)) hasThis = false;
                    psig.u8(hasThis ? 0x28 : 0x08); // PROPERTY | HASTHIS?
                    psig.compressed_uint(0);
                    if (gm) {
                        if (const auto* rt = ex.get_type(gm->returnType)) encode_type_sig(psig, *rt, 0);
                        else psig.u8(0x1C);
                    } else if (sm && sm->parameterCount > 0 && sm->parameterStart >= 0 &&
                               static_cast<size_t>(sm->parameterStart) < m.params.size()) {
                        if (const auto* pt = ex.get_type(m.params[sm->parameterStart].typeIndex)) encode_type_sig(psig, *pt, 0);
                        else psig.u8(0x1C);
                    } else {
                        psig.u8(0x1C);
                    }
                    b.properties.push_back({prop.attrs, b.strings.add(m.get_string(prop.nameIndex)), b.blobs.add(psig.d)});
                    uint32_t pRow1 = static_cast<uint32_t>(b.properties.size());
                    if (prop.get >= 0 && static_cast<size_t>(prop.get) < localMethodRows.size() && localMethodRows[prop.get]) {
                        b.methodSemantics.push_back({0x0002, localMethodRows[prop.get], code_has_semantics(1, pRow1)});
                    }
                    if (prop.set >= 0 && static_cast<size_t>(prop.set) < localMethodRows.size() && localMethodRows[prop.set]) {
                        b.methodSemantics.push_back({0x0001, localMethodRows[prop.set], code_has_semantics(1, pRow1)});
                    }
                }
            }

            // Events
            if (td.event_count > 0 && td.eventStart != 0xffff) {
                b.eventMaps.push_back({tdRow1, static_cast<uint32_t>(b.events.size()) + 1});
                for (uint16_t ei = 0; ei < td.event_count; ++ei) {
                    size_t eGlobal = static_cast<size_t>(td.eventStart) + ei;
                    if (eGlobal >= m.events.size()) break;
                    const auto& ev = m.events[eGlobal];
                    uint32_t etCoded = 0;
                    if (const auto* et = ex.get_type(ev.typeIndex)) etCoded = resolve_type_def_or_ref_or_spec(*et);
                    b.events.push_back({0, b.strings.add(m.get_string(ev.nameIndex)), etCoded});
                    uint32_t eRow1 = static_cast<uint32_t>(b.events.size());
                    if (ev.add >= 0 && static_cast<size_t>(ev.add) < localMethodRows.size() && localMethodRows[ev.add]) {
                        b.methodSemantics.push_back({0x0008, localMethodRows[ev.add], code_has_semantics(0, eRow1)});
                    }
                    if (ev.remove >= 0 && static_cast<size_t>(ev.remove) < localMethodRows.size() && localMethodRows[ev.remove]) {
                        b.methodSemantics.push_back({0x0010, localMethodRows[ev.remove], code_has_semantics(0, eRow1)});
                    }
                    if (ev.raise >= 0 && static_cast<size_t>(ev.raise) < localMethodRows.size() && localMethodRows[ev.raise]) {
                        b.methodSemantics.push_back({0x0020, localMethodRows[ev.raise], code_has_semantics(0, eRow1)});
                    }
                }
            }

            uint32_t tdNs = (td.declaringTypeIndex >= 0) ? 0 : b.strings.add(m.get_string(td.namespaceIndex));
            b.typeDefs.push_back({
                td.flags, b.strings.add(ex.rawNames[tdIdx]), tdNs, extendsCoded, fList, mList
            });
        }

        b.write_pe(dirPath + "/" + dllName);
    }
}

} // namespace dummy
} // namespace codex
