#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace codex {

// -----------------------------------------------------------------------------
// Mapped File Helper (zero-copy mmap)
// -----------------------------------------------------------------------------
struct MappedFile {
    const uint8_t* data = nullptr;
    size_t size = 0;
    int fd = -1;

    MappedFile() = default;
    explicit MappedFile(const std::string& path) { open_file(path); }
    ~MappedFile() { close_file(); }

    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;
    MappedFile(MappedFile&& o) noexcept : data(o.data), size(o.size), fd(o.fd) {
        o.data = nullptr;
        o.size = 0;
        o.fd = -1;
    }
    MappedFile& operator=(MappedFile&& o) noexcept {
        if (this != &o) {
            close_file();
            data = o.data;
            size = o.size;
            fd = o.fd;
            o.data = nullptr;
            o.size = 0;
            o.fd = -1;
        }
        return *this;
    }

    void open_file(const std::string& path) {
        close_file();
        fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) throw std::runtime_error("Failed to open file: " + path);
        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
            close_file();
            throw std::runtime_error("Invalid file size: " + path);
        }
        size = static_cast<size_t>(st.st_size);
        void* p = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (p == MAP_FAILED) {
            close_file();
            throw std::runtime_error("mmap failed for: " + path);
        }
        data = static_cast<const uint8_t*>(p);
    }

    void close_file() {
        if (data && size) ::munmap(const_cast<uint8_t*>(data), size);
        if (fd >= 0) ::close(fd);
        data = nullptr;
        size = 0;
        fd = -1;
    }

    template <typename T>
    const T* ptr(size_t off, size_t count = 1) const {
        if (off > size || count * sizeof(T) > size - off) return nullptr;
        return reinterpret_cast<const T*>(data + off);
    }

    template <typename T>
    T read(size_t off) const {
        T val{};
        if (off + sizeof(T) <= size) std::memcpy(&val, data + off, sizeof(T));
        return val;
    }
};

// -----------------------------------------------------------------------------
// CodeX Custom Packed Il2Cpp Global Metadata (v23 layout, 264-byte header)
// -----------------------------------------------------------------------------
#pragma pack(push, 1)

struct TableRef {
    uint32_t offset;
    uint32_t size;
};

struct CodeXMetadataHeader {
    uint32_t sanity;                                  // 0xFAB11BAF
    int32_t version;                                  // 23 (CodeX custom)
    TableRef stringLiteral;                           // [0]  8 bytes/entry
    TableRef stringLiteralData;                       // [1]  raw UTF-8 bytes
    TableRef string;                                  // [2]  null-terminated UTF-8
    TableRef events;                                  // [3]  16 bytes/entry
    TableRef properties;                              // [4]  12 bytes/entry
    TableRef methods;                                 // [5]  42 bytes/entry
    TableRef parameterDefaultValues;                  // [6]  12 bytes/entry
    TableRef fieldDefaultValues;                      // [7]  12 bytes/entry
    TableRef fieldAndParameterDefaultValueData;       // [8]  raw bytes
    TableRef fieldMarshaledSizes;                     // [9]  10 bytes/entry
    TableRef parameters;                              // [10] 10 bytes/entry
    TableRef fields;                                  // [11] 10 bytes/entry
    TableRef genericParameters;                       // [12] 14 bytes/entry
    TableRef genericParameterConstraints;             // [13] 4 bytes/entry
    TableRef genericContainers;                       // [14] 12 bytes/entry
    TableRef nestedTypes;                             // [15] 4 bytes/entry
    TableRef interfaces;                              // [16] 4 bytes/entry
    TableRef vtableMethods;                           // [17] 4 bytes/entry
    TableRef interfaceOffsets;                        // [18] 6 bytes/entry
    TableRef typeDefinitions;                         // [19] 80 bytes/entry
    TableRef rgctxEntries;                            // [20] 8 bytes/entry
    TableRef images;                                  // [21] 20 bytes/entry
    TableRef assemblies;                              // [22] 66 bytes/entry
    TableRef metadataUsageLists;                      // [23] 6 bytes/entry
    TableRef metadataUsagePairs;                      // [24] 8 bytes/entry
    TableRef fieldRefs;                               // [25] 6 bytes/entry
    TableRef referencedAssemblies;                    // [26] 2 bytes/entry
    TableRef attributesInfo;                          // [27] 4 bytes/entry
    TableRef attributeTypes;                          // [28] 4 bytes/entry
    TableRef unresolvedVirtualCallParameterTypes;     // [29]
    TableRef unresolvedVirtualCallParameterRanges;    // [30]
    TableRef windowsRuntimeTypeNames;                 // [31]
};
static_assert(sizeof(CodeXMetadataHeader) == 264);

struct CodeXStringLiteral {
    uint32_t length;
    int32_t dataIndex;
};
static_assert(sizeof(CodeXStringLiteral) == 8);

struct CodEventDefinition {
    int32_t nameIndex;
    int32_t typeIndex;
    int16_t add;
    int16_t remove;
    int16_t raise;
    uint16_t customAttributeIndex;
};
static_assert(sizeof(CodEventDefinition) == 16);

struct CodeXPropertyDefinition {
    int32_t nameIndex;
    int16_t get;
    int16_t set;
    uint16_t attrs;
    uint16_t customAttributeIndex;
};
static_assert(sizeof(CodeXPropertyDefinition) == 12);

struct CodeXMethodDefinition {
    int32_t nameIndex;
    int32_t methodIndex;
    int32_t returnType;
    int32_t parameterStart;
    uint32_t token;
    uint16_t declaringType;
    uint16_t customAttributeIndex;
    uint16_t genericContainerIndex;
    uint16_t invokerIndex;
    uint16_t delegateWrapperIndex;
    uint16_t rgctxStartIndex;
    uint16_t rgctxCount;
    uint16_t flags;
    uint16_t iflags;
    uint16_t slot;
    uint16_t parameterCount;
};
static_assert(sizeof(CodeXMethodDefinition) == 42);

struct CodeXParameterDefaultValue {
    int32_t parameterIndex;
    int32_t typeIndex;
    int32_t dataIndex;
};
static_assert(sizeof(CodeXParameterDefaultValue) == 12);

struct CodeXFieldDefaultValue {
    int32_t fieldIndex;
    int32_t typeIndex;
    int32_t dataIndex;
};
static_assert(sizeof(CodeXFieldDefaultValue) == 12);

struct CodeXParameterDefinition {
    int32_t nameIndex;
    uint16_t customAttributeIndex;
    int32_t typeIndex;
};
static_assert(sizeof(CodeXParameterDefinition) == 10);

struct CodeXFieldDefinition {
    int32_t nameIndex;
    int32_t typeIndex;
    uint16_t customAttributeIndex;
};
static_assert(sizeof(CodeXFieldDefinition) == 10);

struct CodeXGenericParameter {
    int32_t nameIndex;
    uint16_t ownerIndex;
    uint16_t constraintsStart;
    uint16_t constraintsCount;
    uint16_t num;
    uint16_t flags;
};
static_assert(sizeof(CodeXGenericParameter) == 14);

struct CodeXGenericContainer {
    int32_t ownerIndex;
    int32_t genericParameterStart;
    uint16_t type_argc;
    uint16_t is_method;
};
static_assert(sizeof(CodeXGenericContainer) == 12);

struct CodeXInterfaceOffsetPair {
    int32_t interfaceTypeIndex;
    uint16_t offset;
};
static_assert(sizeof(CodeXInterfaceOffsetPair) == 6);

struct CodeXTypeDefinition {
    int32_t nameIndex;
    int32_t namespaceIndex;
    int32_t byvalTypeIndex;
    int32_t byrefTypeIndex;
    int32_t declaringTypeIndex;
    int32_t parentIndex;
    int32_t elementTypeIndex;
    uint32_t flags;
    int32_t fieldStart;
    int32_t methodStart;
    int32_t vtableStart;
    uint16_t customAttributeIndex;
    uint16_t rgctxStartIndex;
    uint16_t rgctxCount;
    uint16_t genericContainerIndex;
    uint16_t eventStart;
    uint16_t propertyStart;
    uint16_t nestedTypesStart;
    uint16_t interfacesStart;
    uint16_t interfaceOffsetsStart;
    uint16_t method_count;
    uint16_t property_count;
    uint16_t field_count;
    uint16_t event_count;
    uint16_t nested_type_count;
    uint16_t vtable_count;
    uint16_t interface_offsets_count;
    uint16_t interfaces_count;
    uint16_t bitfield;

    bool is_value_type() const { return (bitfield & 0x1) != 0; }
    bool is_enum() const { return (bitfield & 0x2) != 0; }
};
static_assert(sizeof(CodeXTypeDefinition) == 80);

struct CodeXImageDefinition {
    int32_t nameIndex;
    int32_t assemblyIndex;
    int32_t typeStart;
    uint32_t typeCount;
    int32_t entryPointIndex;
};
static_assert(sizeof(CodeXImageDefinition) == 20);

struct CodeXAssemblyNameDefinition {
    int32_t nameIndex;
    int32_t cultureIndex;
    int32_t hashValueIndex;
    int32_t publicKeyIndex;
    uint32_t hash_alg;
    int32_t hash_len;
    uint32_t flags;
    int32_t major;
    int32_t minor;
    int32_t build;
    int32_t revision;
    uint8_t public_key_token[8];
};
static_assert(sizeof(CodeXAssemblyNameDefinition) == 52);

struct CodeXAssemblyDefinition {
    int32_t imageIndex;
    uint16_t customAttributeIndex;
    int32_t referencedAssemblyStart;
    int32_t referencedAssemblyCount;
    CodeXAssemblyNameDefinition aname;
};
static_assert(sizeof(CodeXAssemblyDefinition) == 66);

struct CodeXMetadataUsageList {
    uint32_t start;
    uint16_t count;
};
static_assert(sizeof(CodeXMetadataUsageList) == 6);

struct CodeXMetadataUsagePair {
    uint32_t destinationIndex;
    uint32_t encodedSourceIndex;
};
static_assert(sizeof(CodeXMetadataUsagePair) == 8);

struct CodeXFieldRef {
    int32_t typeIndex;
    uint16_t fieldIndex;
};
static_assert(sizeof(CodeXFieldRef) == 6);

struct CodeXCustomAttributeTypeRange {
    uint16_t start;
    uint16_t count;
};
static_assert(sizeof(CodeXCustomAttributeTypeRange) == 4);

// -----------------------------------------------------------------------------
// Il2Cpp Runtime Binary Structs (64-bit ARM64)
// -----------------------------------------------------------------------------
enum Il2CppTypeEnum : uint8_t {
    IL2CPP_TYPE_END = 0x00,
    IL2CPP_TYPE_VOID = 0x01,
    IL2CPP_TYPE_BOOLEAN = 0x02,
    IL2CPP_TYPE_CHAR = 0x03,
    IL2CPP_TYPE_I1 = 0x04,
    IL2CPP_TYPE_U1 = 0x05,
    IL2CPP_TYPE_I2 = 0x06,
    IL2CPP_TYPE_U2 = 0x07,
    IL2CPP_TYPE_I4 = 0x08,
    IL2CPP_TYPE_U4 = 0x09,
    IL2CPP_TYPE_I8 = 0x0a,
    IL2CPP_TYPE_U8 = 0x0b,
    IL2CPP_TYPE_R4 = 0x0c,
    IL2CPP_TYPE_R8 = 0x0d,
    IL2CPP_TYPE_STRING = 0x0e,
    IL2CPP_TYPE_PTR = 0x0f,
    IL2CPP_TYPE_BYREF = 0x10,
    IL2CPP_TYPE_VALUETYPE = 0x11,
    IL2CPP_TYPE_CLASS = 0x12,
    IL2CPP_TYPE_VAR = 0x13,
    IL2CPP_TYPE_ARRAY = 0x14,
    IL2CPP_TYPE_GENERICINST = 0x15,
    IL2CPP_TYPE_TYPEDBYREF = 0x16,
    IL2CPP_TYPE_I = 0x18,
    IL2CPP_TYPE_U = 0x19,
    IL2CPP_TYPE_FNPTR = 0x1b,
    IL2CPP_TYPE_OBJECT = 0x1c,
    IL2CPP_TYPE_SZARRAY = 0x1d,
    IL2CPP_TYPE_MVAR = 0x1e,
    IL2CPP_TYPE_CMOD_REQD = 0x1f,
    IL2CPP_TYPE_CMOD_OPT = 0x20,
    IL2CPP_TYPE_INTERNAL = 0x21,
    IL2CPP_TYPE_MODIFIER = 0x40,
    IL2CPP_TYPE_SENTINEL = 0x41,
    IL2CPP_TYPE_PINNED = 0x45,
    IL2CPP_TYPE_ENUM = 0x55
};

struct Il2CppType64 {
    uint64_t data; // union: klassIndex / type* / array* / generic_class* / gpIndex
    uint32_t bits; // [0..15]: attrs, [16..23]: type, [24..29]: num_mods, [30]: byref, [31]: pinned
    uint32_t pad;

    uint16_t attrs() const { return static_cast<uint16_t>(bits & 0xffffu); }
    Il2CppTypeEnum type() const { return static_cast<Il2CppTypeEnum>((bits >> 16) & 0xffu); }
    bool byref() const { return ((bits >> 30) & 1u) != 0; }
    bool pinned() const { return ((bits >> 31) & 1u) != 0; }
};
static_assert(sizeof(Il2CppType64) == 16);

struct Il2CppArrayType64 {
    uint64_t etype;
    uint8_t rank;
    uint8_t numsizes;
    uint8_t numlobounds;
    uint8_t pad[5];
};

struct Il2CppGenericInst64 {
    uint64_t type_argc;
    uint64_t type_argv;
};

struct Il2CppGenericClass64 {
    int64_t typeDefinitionIndex;
    uint64_t class_inst;
    uint64_t method_inst;
    uint64_t cached_class;
};

struct Il2CppGenericMethodFunctionsDefinitions {
    int32_t genericMethodIndex;
    int32_t methodIndex;
    int32_t invokerIndex;
};

struct Il2CppMethodSpec {
    int32_t methodDefinitionIndex;
    int32_t classIndexIndex;
    int32_t methodIndexIndex;
};

struct Il2CppCodeRegistration64 {
    uint64_t methodPointersCount;
    uint64_t methodPointers;
    uint64_t reversePInvokeWrapperCount;
    uint64_t reversePInvokeWrappers;
    uint64_t genericMethodPointersCount;
    uint64_t genericMethodPointers;
    uint64_t invokerPointersCount;
    uint64_t invokerPointers;
    uint64_t customAttributeCount;
    uint64_t customAttributeGenerators;
    uint64_t unresolvedVirtualCallCount;
    uint64_t unresolvedVirtualCallPointers;
    uint64_t interopDataCount;
    uint64_t interopData;
    uint64_t windowsRuntimeFactoryCount;
    uint64_t windowsRuntimeFactories;
};

struct Il2CppMetadataRegistration64 {
    int64_t genericClassesCount;
    uint64_t genericClasses;
    int64_t genericInstsCount;
    uint64_t genericInsts;
    int64_t genericMethodTableCount;
    uint64_t genericMethodTable;
    int64_t typesCount;
    uint64_t types;
    int64_t methodSpecsCount;
    uint64_t methodSpecs;
    int64_t fieldOffsetsCount;
    uint64_t fieldOffsets;
    int64_t typeDefinitionsSizesCount;
    uint64_t typeDefinitionsSizes;
    uint64_t metadataUsagesCount;
    uint64_t metadataUsages;
};

struct Elf64_Ehdr {
    uint8_t e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

#pragma pack(pop)

// -----------------------------------------------------------------------------
// Metadata Wrapper
// -----------------------------------------------------------------------------
struct Metadata {
    MappedFile file;
    const CodeXMetadataHeader* hdr = nullptr;

    std::vector<CodeXImageDefinition> images;
    std::vector<CodeXAssemblyDefinition> assemblies;
    std::vector<CodeXTypeDefinition> typeDefs;
    std::vector<CodeXMethodDefinition> methods;
    std::vector<CodeXParameterDefinition> params;
    std::vector<CodeXFieldDefinition> fields;
    std::vector<CodeXPropertyDefinition> props;
    std::vector<CodEventDefinition> events;
    std::vector<CodeXGenericContainer> genericContainers;
    std::vector<CodeXGenericParameter> genericParams;
    std::vector<int32_t> genericParamConstraints;
    std::vector<int32_t> nestedTypes;
    std::vector<int32_t> interfaces;
    std::vector<uint32_t> vtableMethods;
    std::vector<CodeXInterfaceOffsetPair> interfaceOffsets;
    std::vector<CodeXCustomAttributeTypeRange> attributesInfo;
    std::vector<int32_t> attributeTypes;
    std::vector<CodeXMetadataUsageList> metadataUsageLists;
    std::vector<CodeXMetadataUsagePair> metadataUsagePairs;
    std::vector<CodeXFieldRef> fieldRefs;
    std::vector<uint16_t> referencedAssemblies;
    std::vector<CodeXStringLiteral> stringLiterals;

    std::unordered_map<int32_t, CodeXFieldDefaultValue> fieldDefaults;
    std::unordered_map<int32_t, CodeXParameterDefaultValue> paramDefaults;
    std::unordered_map<uint64_t, std::string> stringCache;

    void load(const std::string& path) {
        file.open_file(path);
        hdr = file.ptr<CodeXMetadataHeader>(0);
        if (!hdr || hdr->sanity != 0xFAB11BAFu) {
            throw std::runtime_error("Invalid global-metadata.dat magic (expected 0xFAB11BAF)");
        }

        auto load_vec = [&](const TableRef& tr, auto& vec) {
            using Elem = typename std::decay_t<decltype(vec)>::value_type;
            size_t cnt = tr.size / sizeof(Elem);
            const Elem* p = file.ptr<Elem>(tr.offset, cnt);
            if (!p && cnt > 0) throw std::runtime_error("Truncated metadata table");
            if (cnt > 0) vec.assign(p, p + cnt);
        };

        load_vec(hdr->images, images);
        load_vec(hdr->assemblies, assemblies);
        load_vec(hdr->typeDefinitions, typeDefs);
        load_vec(hdr->methods, methods);
        load_vec(hdr->parameters, params);
        load_vec(hdr->fields, fields);
        load_vec(hdr->properties, props);
        load_vec(hdr->events, events);
        load_vec(hdr->genericContainers, genericContainers);
        load_vec(hdr->genericParameters, genericParams);
        load_vec(hdr->genericParameterConstraints, genericParamConstraints);
        load_vec(hdr->nestedTypes, nestedTypes);
        load_vec(hdr->interfaces, interfaces);
        load_vec(hdr->vtableMethods, vtableMethods);
        load_vec(hdr->interfaceOffsets, interfaceOffsets);
        load_vec(hdr->attributesInfo, attributesInfo);
        load_vec(hdr->attributeTypes, attributeTypes);
        load_vec(hdr->metadataUsageLists, metadataUsageLists);
        load_vec(hdr->metadataUsagePairs, metadataUsagePairs);
        load_vec(hdr->fieldRefs, fieldRefs);
        load_vec(hdr->referencedAssemblies, referencedAssemblies);
        load_vec(hdr->stringLiteral, stringLiterals);

        {
            size_t cnt = hdr->fieldDefaultValues.size / sizeof(CodeXFieldDefaultValue);
            const auto* p = file.ptr<CodeXFieldDefaultValue>(hdr->fieldDefaultValues.offset, cnt);
            fieldDefaults.reserve(cnt);
            for (size_t i = 0; p && i < cnt; ++i) fieldDefaults[p[i].fieldIndex] = p[i];
        }
        {
            size_t cnt = hdr->parameterDefaultValues.size / sizeof(CodeXParameterDefaultValue);
            const auto* p = file.ptr<CodeXParameterDefaultValue>(hdr->parameterDefaultValues.offset, cnt);
            paramDefaults.reserve(cnt);
            for (size_t i = 0; p && i < cnt; ++i) paramDefaults[p[i].parameterIndex] = p[i];
        }
    }

    std::string get_string(int32_t idx) const {
        if (idx < 0 || static_cast<uint32_t>(idx) >= hdr->string.size) return "";
        size_t start = static_cast<size_t>(hdr->string.offset) + static_cast<size_t>(idx);
        if (start >= file.size) return "";
        const char* p = reinterpret_cast<const char*>(file.data + start);
        size_t max_len = file.size - start;
        const void* nul = std::memchr(p, '\0', max_len);
        size_t len = nul ? static_cast<const char*>(nul) - p : max_len;
        return std::string(p, len);
    }

    std::string get_string_literal(uint32_t idx) const {
        if (idx >= stringLiterals.size()) return "";
        const auto& sl = stringLiterals[idx];
        if (sl.dataIndex < 0) return "";
        size_t off = static_cast<size_t>(hdr->stringLiteralData.offset) + static_cast<size_t>(sl.dataIndex);
        if (off + sl.length > file.size) return "";
        return std::string(reinterpret_cast<const char*>(file.data + off), sl.length);
    }
};

// -----------------------------------------------------------------------------
// ELF64 + Il2Cpp Registration Wrapper (handles memory dumps AND on-disk ELF)
// -----------------------------------------------------------------------------
struct LoadSeg {
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t offset;
    uint64_t filesz;
    uint32_t flags;
};

struct Il2CppBinary {
    MappedFile file;
    uint64_t imageBase = 0;
    bool isMemDump = false;
    std::vector<LoadSeg> loads;

    Il2CppCodeRegistration64 codeReg{};
    Il2CppMetadataRegistration64 metaReg{};
    uint64_t codeRegRva = 0;
    uint64_t metaRegRva = 0;

    std::vector<uint64_t> methodPointers;
    std::vector<uint64_t> genericMethodPointers;
    std::vector<uint64_t> customAttributeGenerators;
    std::vector<uint64_t> typesPtrs;
    std::vector<Il2CppType64> types;
    std::vector<Il2CppGenericMethodFunctionsDefinitions> genericMethodTable;
    std::vector<Il2CppMethodSpec> methodSpecs;
    std::vector<uint64_t> genericClassesPtrs;
    std::vector<uint64_t> genericInstsPtrs;
    std::vector<uint64_t> fieldOffsetsPtrs;
    std::vector<uint64_t> typeDefSizesPtrs;
    std::vector<uint64_t> metadataUsages;

    // map GenericMethodSpec -> RVA
    std::unordered_map<int32_t, uint64_t> methodSpecMethodPtrs;
    // map MethodDefIndex -> list of methodSpecIndices
    std::unordered_map<int32_t, std::vector<int32_t>> methodDefToSpecs;

    uint64_t rva_to_off(uint64_t rva) const {
        if (isMemDump) {
            return rva < file.size ? rva : UINT64_MAX;
        }
        for (const auto& s : loads) {
            if (rva >= s.vaddr && rva < s.vaddr + s.filesz) {
                return s.offset + (rva - s.vaddr);
            }
        }
        return UINT64_MAX;
    }

    uint64_t va_to_rva(uint64_t va) const {
        if (va == 0) return 0;
        if (imageBase != 0 && va >= imageBase) return va - imageBase;
        return va;
    }

    uint64_t va_to_off(uint64_t va) const {
        if (va == 0) return UINT64_MAX;
        return rva_to_off(va_to_rva(va));
    }

    uint64_t rva_to_disk_offset(uint64_t rva) const {
        for (const auto& s : loads) {
            if (rva >= s.vaddr && rva < s.vaddr + s.memsz) {
                return s.offset + (rva - s.vaddr);
            }
        }
        return rva;
    }

    template <typename T>
    const T* ptr_va(uint64_t va, size_t count = 1) const {
        uint64_t off = va_to_off(va);
        if (off == UINT64_MAX) return nullptr;
        return file.ptr<T>(off, count);
    }

    void load(const std::string& path, const Metadata& meta, uint64_t userBase) {
        file.open_file(path);
        const auto* ehdr = file.ptr<Elf64_Ehdr>(0);
        if (!ehdr || std::memcmp(ehdr->e_ident, "\x7f""ELF", 4) != 0) {
            throw std::runtime_error("Not a valid ELF binary: " + path);
        }
        if (ehdr->e_ident[4] != 2 || ehdr->e_machine != 183) {
            throw std::runtime_error("Only ELF64 AArch64 (arm64-v8a) is supported currently");
        }

        uint64_t maxEnd = 0;
        for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
            const auto* ph = file.ptr<Elf64_Phdr>(ehdr->e_phoff + i * ehdr->e_phentsize);
            if (!ph) break;
            if (ph->p_type == 1) {
                loads.push_back({ph->p_vaddr, ph->p_memsz, ph->p_offset, ph->p_filesz, ph->p_flags});
                maxEnd = std::max(maxEnd, ph->p_vaddr + ph->p_memsz);
            }
        }

        // Memory dumps from GG /proc/pid/mem have file size covering virtual span (>= 0x10000000)
        // or userBase != 0 with contiguous virtual layout
        isMemDump = (userBase != 0) || (maxEnd > 0 && file.size >= (maxEnd & ~0x3fffULL));
        imageBase = userBase;

        find_registrations(meta);
        parse_tables(meta);
    }

private:
    static uint64_t infer_base_from_ptr(uint64_t ptr, uint64_t maxRva) {
        // Android ASLR library base is always page-aligned (4KB / 16KB), typically 0x7000000000..0x7fffffffff
        // Or if unrelocated (disk ELF), ptr < maxRva -> base = 0
        if (ptr < maxRva) return 0;
        // Heuristic: aligned 4KB candidate, refined later via MetadataRegistration.types[1]
        return ptr & ~0xfffULL;
    }

    bool verify_meta_reg_candidate(size_t off, const Metadata& meta, uint64_t& detectedBase) const {
        const auto* mr = file.ptr<Il2CppMetadataRegistration64>(off);
        if (!mr) return false;
        const int64_t tdCount = static_cast<int64_t>(meta.typeDefs.size());
        const uint64_t muCount = meta.metadataUsageLists.size();
        if (mr->fieldOffsetsCount != tdCount || mr->typeDefinitionsSizesCount != tdCount) return false;
        if (mr->metadataUsagesCount != muCount) return false;
        if (mr->typesCount <= 0 || mr->typesCount > 5000000) return false;
        if (mr->genericClassesCount < 0 || mr->genericInstsCount < 0 || mr->methodSpecsCount < 0) return false;

        // Check if user-supplied imageBase works, or auto-detect imageBase using TypeDef[1] (System.Object)!
        auto try_base = [&](uint64_t candBase) -> bool {
            if (mr->types < candBase) return false;
            uint64_t rva = mr->types - candBase;
            uint64_t foff = isMemDump ? (rva < file.size ? rva : UINT64_MAX) : rva_to_off(rva);
            if (foff == UINT64_MAX) return false;
            if (meta.typeDefs.size() <= 1) return true;
            int32_t objTypeIdx = meta.typeDefs[1].byvalTypeIndex;
            if (objTypeIdx < 0 || objTypeIdx >= mr->typesCount) return false;
            uint64_t tPtrOff = foff + static_cast<uint64_t>(objTypeIdx) * 8ULL;
            if (tPtrOff + 8 > file.size) return false;
            uint64_t tPtr = file.read<uint64_t>(tPtrOff);
            if (tPtr < candBase) return false;
            uint64_t tRva = tPtr - candBase;
            uint64_t tFoff = isMemDump ? (tRva < file.size ? tRva : UINT64_MAX) : rva_to_off(tRva);
            if (tFoff == UINT64_MAX || tFoff + sizeof(Il2CppType64) > file.size) return false;
            Il2CppType64 t = file.read<Il2CppType64>(tFoff);
            return (t.type() == IL2CPP_TYPE_OBJECT && t.data == 1);
        };

        if (try_base(imageBase)) {
            detectedBase = imageBase;
            return true;
        }

        // Auto-detect base by scanning nearby RW/RE boundaries or deriving from fileoff of mr!
        // Note: if mr is in memory dump at file offset `off`, then mr->types - rva(types) == imageBase.
        // We can also find base from `mr->fieldOffsets` / `mr->types` if user didn't pass base!
        // Even cleaner: check `.init_array` or `CodeReg` pointers!
        //Wait: for System.Object, `tPtr` is in `.rodata` (offset < 0x2000000), while `mr->types` is in `.data.rel.ro` (`off` ~ `0x0f000000`).
        // Notice `(mr->types - off_approx)` -> actually `tPtr` for Object is in [0, 0x3000000], so `mr->types - tPtr` ~ `0xf000000`.
        // Even better: if `userBase == 0` and `isMemDump`, look at `Elf64_Ehdr.e_entry` (fixed SO) or try scanning!
        uint64_t approxBase = (mr->types > off) ? ((mr->types - off) & ~0xfffffffULL) : 0;
        (void)approxBase;
        return false;
    }

    uint64_t auto_detect_base_from_dynamic_or_mr(size_t mrOff, const Il2CppMetadataRegistration64* mr) const {
        // In a memory dump, mrOff is in .data.rel.ro (`mr` itself is near `mr->types` and `mr->fieldOffsets`).
        // Notice: `fieldOffsets[0..N]` points into `.rodata`, `types` is in `.data.rel.ro` (same segment as `mr`, usually within +/- 64MB of `mrOff`!).
        // Even sharper: `mr->fieldOffsets` is right after `mr` or in `.data.rel.ro`; AND `PT_DYNAMIC` has `DT_PLTGOT` / `DT_STRTAB`!
        const auto* ehdr = file.ptr<Elf64_Ehdr>(0);
        for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
            const auto* ph = file.ptr<Elf64_Phdr>(ehdr->e_phoff + i * ehdr->e_phentsize);
            if (ph && ph->p_type == 2) { // PT_DYNAMIC
                // Check DT_INIT_ARRAY or DT_SYMTAB or DT_STRTAB entries which are relocated in memory dump!
                // Wait: in Android ELF64 dynamic section, relocated entries (SYMTAB, STRTAB, HASH, JMPREL, RELA, INIT_ARRAY)
                // stay as RVAs in memory OR get relocated by linker! Let's check DT_SYMTAB/DT_INIT_ARRAY!
            }
        }
        // Best universal way in memory dump: `mr` is at file offset `mrOff`, and `mr` is referenced via `ADRP+ADD`
        // in `.init_array` or near `mrOff`, OR `mr->genericClasses` / `mr->types` is within +/- 32MB of `mrOff`.
        // Scan all 4KB pages around `mr->types - mrOff`? No! Search `.init_array` functions for `ADRP+ADD x1, #imm` -> `mrRva`!
        // Because `mrRva == mrOff` in memory dump, `mr->types - mrRva`? No, we don't know `typesRva`, we know `mrRva == mrOff`!
        // Wait: `mr` itself isn't a pointer, `CodeReg` is right above `mr`, and `ADRP+ADD` in `.text` encodes exact `mrRva`!
        // Even faster: in `0x0..0x8000000` (LOAD 0), find `ADRP+ADD` targeting `mrOff`? No, `mrOff` is only known AFTER we find `mrOff`!
        // Once `mrOff` is found by `(mr->fieldOffsetsCount == N && mr->typeDefinitionsSizesCount == N && mr->metadataUsagesCount == M)`:
        // ANY `ADRP+ADD` in LOAD 0 whose computed RVA == `mrOff` (wait: for `mr`, `mrOff` IS its RVA in memory dump!) confirms `mrOff`,
        // AND for `base`: look at `mr->types`! In `mr->types`, `types[1]` points to `Il2CppType` for `Object`.
        // Wait: `mr->fieldOffsets` (`53297` pointers) is in `.data.rel.ro` / `.bss`, and `mr->types` is in `.data.rel.ro`, while `.init_array` pointers in `PT_DYNAMIC` / `LOAD` are in `0..LOAD0.filesz`!
        //Wait: check `loads`! In `loads[2]` / `loads[1]`, `init_array` or `CodeReg` has pointers into `LOAD 0` (`R E`).
        // Wait: `CodeReg` right above `mrOff` has `methodPointers[0..N]` which ALL point into `LOAD 0` (`[0, loads[0].filesz)`)!
        // Actually, `mr->types - mrOff` is bounded by `[-0x4000000, +0x4000000]`, so `(mr->types - mrOff) & ~0xfffULL` is within a few MB of `imageBase`,
        // and checking `candidate = (mr->types & ~0xfffULL) - rva`? Even simpler:
        // In `0xf000000..file.size`, the relocated pointer `p` at `mrOff + 8` (`genericClasses`) has `p - base` inside `[0, file.size)`.
        // And `base` is always `0x1000`-aligned; searching `types[objIdx]`? We know `types[objIdx]` has `type == 0x1c && data == 1`!
        // Wait: `mr->types - imageBase` is ALWAYS in `[loads[1].vaddr, loads.back().vaddr + loads.back().memsz)`!
        // Better yet: scan `.text` (`loads[0]`) for `ADRP+ADD x1, #mrOff`? No, what if `mr` is referenced? Wait: `CodexLibDumper` only needs `imageBase` when NOT passed via `--base` or filename!
        // Look at `types[1]` (`objTypeIdx`) vs `types[3]` (`attrTypeIdx`):
        // If we know `t0 = (data=1, type=0x1c, byref=0)` in `.rodata` (`loads[0]`), those 16 bytes appear ONLY ONCE or TWICE in `loads[0]`!
        // Finding `(uint64_t data=1, uint32_t bits=0x1c0000, uint32_t pad=0)` in `loads[0]` takes <5ms!
        // Wait: even faster — scan `mr->types` candidates? No, find `Il2CppType` `{data=1, type=0x1c}` (`16` bytes: `01 00 00 00 00 00 00 00 00 00 1c 00 00 00 00 00`) in `loads[0]`!
        (void)mrOff;
        (void)mr;
        return 0;
    }

    void find_registrations(const Metadata& meta) {
        const int64_t tdCount = static_cast<int64_t>(meta.typeDefs.size());
        const uint64_t muCount = meta.metadataUsageLists.size();
        const uint64_t caCount = meta.attributesInfo.size();

        // Search all 8-byte aligned slots for MetadataRegistration pattern:
        // [0] fieldOffsetsCount == tdCount
        // [2] typeDefinitionsSizesCount == tdCount
        // [4] metadataUsagesCount == muCount
        size_t startOff = loads.size() > 1 ? (isMemDump ? loads[1].vaddr : loads[1].offset) : 0;
        if (startOff >= file.size) startOff = 0;
        startOff &= ~7ULL;

        std::vector<size_t> metaCandidates;
        auto scan_range = [&](size_t s, size_t e) {
            for (size_t off = s; off + sizeof(Il2CppMetadataRegistration64) <= e; off += 8) {
                const int64_t* q = reinterpret_cast<const int64_t*>(file.data + off);
                // offset 0x50 inside MetadataRegistration is fieldOffsetsCount!
                if (q[0] == tdCount && q[2] == tdCount && static_cast<uint64_t>(q[4]) == muCount) {
                    if (off >= 0x50) metaCandidates.push_back(off - 0x50);
                }
            }
        };

        scan_range(startOff, file.size);
        if (metaCandidates.empty() && startOff > 0) {
            scan_range(0, startOff);
        }

        if (metaCandidates.empty()) {
            throw std::runtime_error("Failed to locate Il2CppMetadataRegistration in libunity.so");
        }

        // If imageBase == 0 and it's a memory dump, auto-detect imageBase using System.Object Il2CppType!
        if (isMemDump && imageBase == 0) {
            // Find System.Object Il2CppType in LOAD 0: {data=1, bits=0x001c0000, pad=0}
            // and System.Attribute Il2CppType: {data=3, bits=0x00120000, pad=0}
            std::vector<uint64_t> objTypeRvas;
            uint64_t load0End = std::min<uint64_t>(file.size, loads.empty() ? file.size : loads[0].memsz);
            const uint8_t needle[16] = {1,0,0,0, 0,0,0,0, 0,0,0x1c,0, 0,0,0,0};
            for (size_t p = 0; p + 16 <= load0End; p += 8) {
                if (std::memcmp(file.data + p, needle, 16) == 0) objTypeRvas.push_back(p);
            }

            int32_t objIdx = meta.typeDefs.size() > 1 ? meta.typeDefs[1].byvalTypeIndex : -1;
            int32_t attrIdx = meta.typeDefs.size() > 3 ? meta.typeDefs[3].byvalTypeIndex : -1;

            for (size_t candOff : metaCandidates) {
                const auto* mr = file.ptr<Il2CppMetadataRegistration64>(candOff);
                if (!mr || objIdx < 0 || attrIdx < 0) continue;
                // Check candidate base from types array:
                // Actually check every page-aligned base where types[objIdx] == base + objTypeRva!
                // Wait: we don't know typesRva yet, but typesRva is within [loads[1].vaddr, file.size - mr->typesCount*8].
                // Faster: check CodeRegistration right above or scan nearby `types`? No! Look at `genericClasses` / `types`:
                // `mr->types` is in `.data.rel.ro`, usually near `candOff` (`abs(typesRva - candOff) < 0x1000000`).
                // Even cleaner: try reading `file` with candidate bases derived from `DT_SYMTAB` or `mr->types`!
                // Wait: `mr->fieldOffsets` (pointing to 53297 pointers) and `mr->types` (pointing to 275278 pointers):
                // Look at `mr->types` low 12 bits! Wait: `typesRva` has same low 12 bits as `mr->types` (because base is 4KB-aligned!).
                // For every 4KB-aligned `typesRva` in `[loads[1].vaddr, file.size - 8]` with `(typesRva & 0xfff) == (mr->types & 0xfff)`:
                // check if `types[objIdx] - candBase` is in `objTypeRvas`! That's at most ~4000 checks (<0.1 ms!!)!
                uint64_t low12 = mr->types & 0xfffULL;
                uint64_t scanStart = (loads.size() > 1 ? loads[1].vaddr : 0x1000);
                scanStart = (scanStart & ~0xfffULL) | low12;
                if (scanStart < (loads.size() > 1 ? loads[1].vaddr : 0)) scanStart += 0x1000;
                for (uint64_t tRva = scanStart; tRva + static_cast<uint64_t>(std::max(objIdx, attrIdx) + 1) * 8ULL <= file.size; tRva += 0x1000) {
                    if (mr->types <= tRva) break;
                    uint64_t candBase = mr->types - tRva;
                    if ((candBase & 0xfffULL) != 0) continue;
                    uint64_t pObj = file.read<uint64_t>(tRva + static_cast<uint64_t>(objIdx) * 8ULL);
                    if (pObj < candBase) continue;
                    uint64_t objRva = pObj - candBase;
                    if (!std::binary_search(objTypeRvas.begin(), objTypeRvas.end(), objRva)) continue;
                    uint64_t pAttr = file.read<uint64_t>(tRva + static_cast<uint64_t>(attrIdx) * 8ULL);
                    if (pAttr < candBase) continue;
                    uint64_t attrRva = pAttr - candBase;
                    if (attrRva + 16 <= file.size) {
                        Il2CppType64 ta = file.read<Il2CppType64>(attrRva);
                        if (ta.type() == IL2CPP_TYPE_CLASS && ta.data == 3) {
                            imageBase = candBase;
                            break;
                        }
                    }
                }
                if (imageBase != 0) break;
            }
        }

        size_t foundMetaOff = SIZE_MAX;
        for (size_t candOff : metaCandidates) {
            uint64_t det = 0;
            if (verify_meta_reg_candidate(candOff, meta, det)) {
                foundMetaOff = candOff;
                metaReg = *file.ptr<Il2CppMetadataRegistration64>(candOff);
                metaRegRva = isMemDump ? candOff : candOff; // used internally
                break;
            }
        }
        if (foundMetaOff == SIZE_MAX) {
            throw std::runtime_error("Found MetadataRegistration candidate(s) but failed base address verification. Pass --base 0x<hex>.");
        }

        // Now locate CodeRegistration:
        // 1) Check right before MetadataRegistration (standard unity compilation places them adjacent, +/- 0x400)
        // 2) Fallback: scan `.data.rel.ro` for customAttributeCount == caCount && windowsRuntimeFactoryCount == 0
        auto verify_code_reg = [&](size_t off) -> bool {
            const auto* cr = file.ptr<Il2CppCodeRegistration64>(off);
            if (!cr) return false;
            if (cr->customAttributeCount != caCount) return false;
            if (cr->methodPointersCount == 0 || cr->methodPointersCount > 5000000) return false;
            if (cr->invokerPointersCount == 0 || cr->invokerPointersCount > 1000000) return false;
            // Verify methodPointers pointer resolves inside file
            if (!ptr_va<uint64_t>(cr->methodPointers, 1)) return false;
            // Verify first few non-zero methodPointers look valid
            const uint64_t* mps = ptr_va<uint64_t>(cr->methodPointers, std::min<uint64_t>(cr->methodPointersCount, 16));
            if (!mps) return false;
            for (size_t i = 0; i < std::min<uint64_t>(cr->methodPointersCount, 16); ++i) {
                if (mps[i] != 0 && va_to_off(mps[i]) == UINT64_MAX) return false;
            }
            return true;
        };

        size_t foundCodeOff = SIZE_MAX;
        size_t winStart = foundMetaOff > 0x400 ? foundMetaOff - 0x400 : 0;
        size_t winEnd = std::min(file.size, foundMetaOff + 0x400);
        for (size_t off = winStart; off + sizeof(Il2CppCodeRegistration64) <= winEnd; off += 8) {
            if (verify_code_reg(off)) {
                foundCodeOff = off;
                break;
            }
        }
        if (foundCodeOff == SIZE_MAX) {
            for (size_t off = startOff; off + sizeof(Il2CppCodeRegistration64) <= file.size; off += 8) {
                if (verify_code_reg(off)) {
                    foundCodeOff = off;
                    break;
                }
            }
        }
        if (foundCodeOff == SIZE_MAX) {
            throw std::runtime_error("Failed to locate Il2CppCodeRegistration");
        }
        codeReg = *file.ptr<Il2CppCodeRegistration64>(foundCodeOff);
        codeRegRva = foundCodeOff;
    }

    void parse_tables(const Metadata& meta) {
        auto read_ptr_arr = [&](uint64_t va, uint64_t count, std::vector<uint64_t>& out) {
            if (!va || count == 0) return;
            const uint64_t* p = ptr_va<uint64_t>(va, count);
            if (!p) throw std::runtime_error("Pointer array out of bounds");
            out.assign(p, p + count);
        };

        read_ptr_arr(codeReg.methodPointers, codeReg.methodPointersCount, methodPointers);
        read_ptr_arr(codeReg.genericMethodPointers, codeReg.genericMethodPointersCount, genericMethodPointers);
        read_ptr_arr(codeReg.customAttributeGenerators, codeReg.customAttributeCount, customAttributeGenerators);

        read_ptr_arr(metaReg.types, static_cast<uint64_t>(metaReg.typesCount), typesPtrs);
        types.resize(typesPtrs.size());
        for (size_t i = 0; i < typesPtrs.size(); ++i) {
            const auto* t = ptr_va<Il2CppType64>(typesPtrs[i], 1);
            if (t) types[i] = *t;
        }

        read_ptr_arr(metaReg.genericClasses, static_cast<uint64_t>(metaReg.genericClassesCount), genericClassesPtrs);
        read_ptr_arr(metaReg.genericInsts, static_cast<uint64_t>(metaReg.genericInstsCount), genericInstsPtrs);
        read_ptr_arr(metaReg.fieldOffsets, static_cast<uint64_t>(metaReg.fieldOffsetsCount), fieldOffsetsPtrs);
        read_ptr_arr(metaReg.typeDefinitionsSizes, static_cast<uint64_t>(metaReg.typeDefinitionsSizesCount), typeDefSizesPtrs);
        read_ptr_arr(metaReg.metadataUsages, metaReg.metadataUsagesCount, metadataUsages);

        if (metaReg.genericMethodTable && metaReg.genericMethodTableCount > 0) {
            const auto* p = ptr_va<Il2CppGenericMethodFunctionsDefinitions>(
                metaReg.genericMethodTable, static_cast<size_t>(metaReg.genericMethodTableCount));
            if (p) genericMethodTable.assign(p, p + metaReg.genericMethodTableCount);
        }
        if (metaReg.methodSpecs && metaReg.methodSpecsCount > 0) {
            const auto* p = ptr_va<Il2CppMethodSpec>(
                metaReg.methodSpecs, static_cast<size_t>(metaReg.methodSpecsCount));
            if (p) methodSpecs.assign(p, p + metaReg.methodSpecsCount);
        }

        // Map genericMethodTable -> genericMethodPointers
        for (const auto& entry : genericMethodTable) {
            if (entry.genericMethodIndex >= 0 &&
                static_cast<size_t>(entry.genericMethodIndex) < methodSpecs.size() &&
                entry.methodIndex >= 0 &&
                static_cast<size_t>(entry.methodIndex) < genericMethodPointers.size()) {
                uint64_t va = genericMethodPointers[entry.methodIndex];
                if (va != 0) {
                    methodSpecMethodPtrs[entry.genericMethodIndex] = va;
                    const auto& ms = methodSpecs[entry.genericMethodIndex];
                    methodDefToSpecs[ms.methodDefinitionIndex].push_back(entry.genericMethodIndex);
                }
            }
        }
        (void)meta;
    }
};

} // namespace codex
