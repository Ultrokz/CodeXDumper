#pragma once

#include "codex_metadata.hpp"

#include <algorithm>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace codex {

// -----------------------------------------------------------------------------
// Fast Buffered File Writer
// -----------------------------------------------------------------------------
struct FastWriter {
    FILE* f = nullptr;
    std::string buf;

    explicit FastWriter(const std::string& path, size_t cap = 1 << 20) {
        f = std::fopen(path.c_str(), "wb");
        if (!f) throw std::runtime_error("Cannot open output file: " + path);
        buf.reserve(cap);
    }
    ~FastWriter() { close(); }

    void flush() {
        if (f && !buf.empty()) {
            std::fwrite(buf.data(), 1, buf.size(), f);
            buf.clear();
        }
    }
    void close() {
        flush();
        if (f) {
            std::fclose(f);
            f = nullptr;
        }
    }

    void write(std::string_view sv) {
        if (buf.size() + sv.size() >= (1 << 20)) flush();
        if (sv.size() >= (1 << 20)) {
            std::fwrite(sv.data(), 1, sv.size(), f);
        } else {
            buf.append(sv);
        }
    }
    void write_char(char c) {
        if (buf.size() + 1 >= (1 << 20)) flush();
        buf.push_back(c);
    }
    void write_hex(uint64_t v) {
        char tmp[32];
        int n = std::snprintf(tmp, sizeof(tmp), "%llx", static_cast<unsigned long long>(v));
        write(std::string_view(tmp, static_cast<size_t>(n)));
    }
    void write_HEX(uint64_t v) {
        char tmp[32];
        int n = std::snprintf(tmp, sizeof(tmp), "%llX", static_cast<unsigned long long>(v));
        write(std::string_view(tmp, static_cast<size_t>(n)));
    }
    void write_dec(int64_t v) {
        char tmp[32];
        int n = std::snprintf(tmp, sizeof(tmp), "%lld", static_cast<long long>(v));
        write(std::string_view(tmp, static_cast<size_t>(n)));
    }
    void write_udec(uint64_t v) {
        char tmp[32];
        int n = std::snprintf(tmp, sizeof(tmp), "%llu", static_cast<unsigned long long>(v));
        write(std::string_view(tmp, static_cast<size_t>(n)));
    }
};

// -----------------------------------------------------------------------------
// Name & JSON Escaping Helpers
// -----------------------------------------------------------------------------
inline void append_json_escaped(std::string& out, std::string_view sv) {
    out.push_back('"');
    for (unsigned char c : sv) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char u[8];
                    std::snprintf(u, sizeof(u), "\\u%04x", c);
                    out += u;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

inline std::string sanitize_c_ident(std::string_view sv) {
    if (sv.empty()) return "_";
    std::string out;
    out.reserve(sv.size() + 4);
    if (std::isdigit(static_cast<unsigned char>(sv[0]))) out.push_back('_');
    for (unsigned char c : sv) {
        if (std::isalnum(c) || c == '_') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    static const std::unordered_set<std::string_view> kw = {
        "auto","break","case","char","const","continue","default","do","double","else",
        "enum","extern","float","for","goto","if","inline","int","long","register",
        "restrict","return","short","signed","sizeof","static","struct","switch","typedef",
        "union","unsigned","void","volatile","while","bool","true","false","class","public",
        "private","protected","virtual","namespace","using","template","typename","operator",
        "new","delete","this","throw","try","catch","NULL","asm","typeof"
    };
    if (kw.count(out)) out.push_back('_');
    return out;
}

// -----------------------------------------------------------------------------
// Executor: Resolves CodeX Metadata + Binary Types, Names, Generics, Offsets
// -----------------------------------------------------------------------------
class Executor {
public:
    const Metadata& meta;
    const Il2CppBinary& bin;

    std::vector<std::string> tdStrings; // indexed by TypeDefIndex
    std::vector<std::string> rawNames;

    Executor(const Metadata& m, const Il2CppBinary& b) : meta(m), bin(b) {
        tdStrings.reserve(meta.typeDefs.size());
        rawNames.reserve(meta.typeDefs.size());
        for (const auto& td : meta.typeDefs) {
            rawNames.push_back(meta.get_string(td.nameIndex));
        }
    }

    const Il2CppType64* get_type(int32_t typeIdx) const {
        if (typeIdx < 0 || static_cast<size_t>(typeIdx) >= bin.types.size()) return nullptr;
        return &bin.types[typeIdx];
    }

    const CodeXTypeDefinition* get_type_def_from_type(const Il2CppType64& t, int32_t* outIdx = nullptr) const {
        int32_t idx = -1;
        switch (t.type()) {
            case IL2CPP_TYPE_VOID:
            case IL2CPP_TYPE_BOOLEAN:
            case IL2CPP_TYPE_CHAR:
            case IL2CPP_TYPE_I1:
            case IL2CPP_TYPE_U1:
            case IL2CPP_TYPE_I2:
            case IL2CPP_TYPE_U2:
            case IL2CPP_TYPE_I4:
            case IL2CPP_TYPE_U4:
            case IL2CPP_TYPE_I8:
            case IL2CPP_TYPE_U8:
            case IL2CPP_TYPE_R4:
            case IL2CPP_TYPE_R8:
            case IL2CPP_TYPE_STRING:
            case IL2CPP_TYPE_TYPEDBYREF:
            case IL2CPP_TYPE_I:
            case IL2CPP_TYPE_U:
            case IL2CPP_TYPE_OBJECT:
            case IL2CPP_TYPE_VALUETYPE:
            case IL2CPP_TYPE_CLASS:
                idx = static_cast<int32_t>(t.data);
                break;
            case IL2CPP_TYPE_GENERICINST: {
                const auto* gc = bin.ptr_va<Il2CppGenericClass64>(t.data);
                if (gc) idx = static_cast<int32_t>(gc->typeDefinitionIndex);
                break;
            }
            default:
                break;
        }
        if (idx < 0 || static_cast<size_t>(idx) >= meta.typeDefs.size()) return nullptr;
        if (outIdx) *outIdx = idx;
        return &meta.typeDefs[idx];
    }

    static std::string strip_backtick(std::string_view name) {
        auto pos = name.find('`');
        if (pos == std::string_view::npos) return std::string(name);
        return std::string(name.substr(0, pos));
    }

    std::string get_generic_inst_args(const Il2CppGenericInst64* gi, bool fullName) const {
        if (!gi || gi->type_argc == 0 || gi->type_argc > 64) return "";
        const uint64_t* argv = bin.ptr_va<uint64_t>(gi->type_argv, static_cast<size_t>(gi->type_argc));
        if (!argv) return "";
        std::string res = "<";
        for (uint64_t i = 0; i < gi->type_argc; ++i) {
            if (i > 0) res += ", ";
            const auto* at = bin.ptr_va<Il2CppType64>(argv[i]);
            if (at) res += get_type_name(*at, false, fullName);
            else res += "object";
        }
        res += ">";
        return res;
    }

    std::string get_type_def_name(int32_t tdIdx, bool addNamespace, bool genericParameter, bool omitBacktick = true) const {
        if (tdIdx < 0 || static_cast<size_t>(tdIdx) >= meta.typeDefs.size()) return "object";
        const auto& td = meta.typeDefs[tdIdx];
        std::string prefix;
        if (td.declaringTypeIndex >= 0) {
            const auto* dt = get_type(td.declaringTypeIndex);
            if (dt) {
                int32_t parentTdIdx = -1;
                if (get_type_def_from_type(*dt, &parentTdIdx)) {
                    prefix = get_type_def_name(parentTdIdx, addNamespace, false, omitBacktick) + ".";
                }
            }
        } else if (addNamespace) {
            std::string ns = meta.get_string(td.namespaceIndex);
            if (!ns.empty()) prefix = ns + ".";
        }

        std::string name = rawNames[tdIdx];
        if (genericParameter && td.genericContainerIndex != 0xffff &&
            static_cast<size_t>(td.genericContainerIndex) < meta.genericContainers.size()) {
            const auto& gc = meta.genericContainers[td.genericContainerIndex];
            if (omitBacktick) name = strip_backtick(name);
            name += "<";
            for (uint16_t i = 0; i < gc.type_argc; ++i) {
                if (i > 0) name += ", ";
                size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + i;
                if (gpIdx < meta.genericParams.size()) {
                    name += meta.get_string(meta.genericParams[gpIdx].nameIndex);
                } else {
                    name += "T";
                }
            }
            name += ">";
        } else if (omitBacktick && td.genericContainerIndex != 0xffff) {
            // keep stripped or raw depending on usage
        }
        return prefix + name;
    }

    std::string get_type_name(const Il2CppType64& t, bool addNamespace = false, bool isNested = false, int depth = 0) const {
        if (depth > 32) return "object";
        switch (t.type()) {
            case IL2CPP_TYPE_VOID: return "void";
            case IL2CPP_TYPE_BOOLEAN: return "bool";
            case IL2CPP_TYPE_CHAR: return "char";
            case IL2CPP_TYPE_I1: return "sbyte";
            case IL2CPP_TYPE_U1: return "byte";
            case IL2CPP_TYPE_I2: return "short";
            case IL2CPP_TYPE_U2: return "ushort";
            case IL2CPP_TYPE_I4: return "int";
            case IL2CPP_TYPE_U4: return "uint";
            case IL2CPP_TYPE_I8: return "long";
            case IL2CPP_TYPE_U8: return "ulong";
            case IL2CPP_TYPE_R4: return "float";
            case IL2CPP_TYPE_R8: return "double";
            case IL2CPP_TYPE_STRING: return "string";
            case IL2CPP_TYPE_OBJECT: return "object";
            case IL2CPP_TYPE_I: return addNamespace ? "System.IntPtr" : "IntPtr";
            case IL2CPP_TYPE_U: return addNamespace ? "System.UIntPtr" : "UIntPtr";
            case IL2CPP_TYPE_TYPEDBYREF: return addNamespace ? "System.TypedReference" : "TypedReference";
            case IL2CPP_TYPE_PTR: {
                const auto* sub = bin.ptr_va<Il2CppType64>(t.data);
                if (!sub) return "void*";
                return get_type_name(*sub, addNamespace, isNested, depth + 1) + "*";
            }
            case IL2CPP_TYPE_SZARRAY: {
                const auto* sub = bin.ptr_va<Il2CppType64>(t.data);
                if (!sub) return "object[]";
                return get_type_name(*sub, addNamespace, isNested, depth + 1) + "[]";
            }
            case IL2CPP_TYPE_ARRAY: {
                const auto* arr = bin.ptr_va<Il2CppArrayType64>(t.data);
                if (!arr) return "object[,]";
                const auto* sub = bin.ptr_va<Il2CppType64>(arr->etype);
                std::string elem = sub ? get_type_name(*sub, addNamespace, isNested, depth + 1) : "object";
                std::string brackets = "[";
                for (uint8_t i = 1; i < arr->rank; ++i) brackets += ",";
                brackets += "]";
                return elem + brackets;
            }
            case IL2CPP_TYPE_VAR:
            case IL2CPP_TYPE_MVAR: {
                uint32_t gpIdx = static_cast<uint32_t>(t.data);
                if (gpIdx < meta.genericParams.size()) {
                    return meta.get_string(meta.genericParams[gpIdx].nameIndex);
                }
                return "T";
            }
            case IL2CPP_TYPE_GENERICINST: {
                const auto* gc = bin.ptr_va<Il2CppGenericClass64>(t.data);
                if (!gc) return "object";
                int32_t tdIdx = static_cast<int32_t>(gc->typeDefinitionIndex);
                if (tdIdx < 0 || static_cast<size_t>(tdIdx) >= meta.typeDefs.size()) return "object";
                std::string base = get_type_def_name(tdIdx, addNamespace, false, false);
                base = strip_backtick(base);
                const auto* gi = bin.ptr_va<Il2CppGenericInst64>(gc->class_inst);
                return base + get_generic_inst_args(gi, addNamespace);
            }
            case IL2CPP_TYPE_VALUETYPE:
            case IL2CPP_TYPE_CLASS: {
                int32_t tdIdx = static_cast<int32_t>(t.data);
                if (tdIdx < 0 || static_cast<size_t>(tdIdx) >= meta.typeDefs.size()) return "object";
                return get_type_def_name(tdIdx, addNamespace, true, true);
            }
            case IL2CPP_TYPE_FNPTR:
                return "IntPtr";
            default:
                return "object";
        }
    }

    int32_t get_field_offset(int32_t tdIdx, int32_t fieldIdxInType, bool isValueType, bool isStatic) const {
        if (tdIdx < 0 || static_cast<size_t>(tdIdx) >= bin.fieldOffsetsPtrs.size()) return -1;
        uint64_t ptr = bin.fieldOffsetsPtrs[tdIdx];
        if (!ptr) return -1;
        const int32_t* offs = bin.ptr_va<int32_t>(ptr, static_cast<size_t>(fieldIdxInType + 1));
        if (!offs) return -1;
        int32_t off = offs[fieldIdxInType];
        if (isValueType && !isStatic && off >= 16) off -= 16;
        return off;
    }

    std::string get_default_value(int32_t typeIdx, int32_t dataIdx) const {
        if (dataIdx < 0) return "null";
        const auto* t = get_type(typeIdx);
        if (!t) return "";
        Il2CppTypeEnum kind = t->type();
        if (kind == IL2CPP_TYPE_VALUETYPE) {
            int32_t tdIdx = static_cast<int32_t>(t->data);
            if (tdIdx >= 0 && static_cast<size_t>(tdIdx) < meta.typeDefs.size()) {
                const auto& td = meta.typeDefs[tdIdx];
                if (td.is_enum()) {
                    const auto* et = get_type(td.elementTypeIndex);
                    if (et) kind = et->type();
                } else {
                    return "";
                }
            }
        }
        size_t off = static_cast<size_t>(meta.hdr->fieldAndParameterDefaultValueData.offset) + static_cast<size_t>(dataIdx);
        if (off >= meta.file.size) return "";

        char buf[128];
        switch (kind) {
            case IL2CPP_TYPE_BOOLEAN:
                return meta.file.read<uint8_t>(off) ? "true" : "false";
            case IL2CPP_TYPE_CHAR: {
                uint16_t ch = meta.file.read<uint16_t>(off);
                if (ch == '\'') return "'\\''";
                if (ch == '\\') return "'\\\\'";
                if (ch == '\0') return "'\\0'";
                if (ch == '\n') return "'\\n'";
                if (ch == '\r') return "'\\r'";
                if (ch == '\t') return "'\\t'";
                if (ch >= 32 && ch < 127) {
                    std::snprintf(buf, sizeof(buf), "'%c'", static_cast<char>(ch));
                } else {
                    std::snprintf(buf, sizeof(buf), "'\\u%04x'", ch);
                }
                return buf;
            }
            case IL2CPP_TYPE_I1:
                std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(meta.file.read<int8_t>(off)));
                return buf;
            case IL2CPP_TYPE_U1:
                std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(meta.file.read<uint8_t>(off)));
                return buf;
            case IL2CPP_TYPE_I2:
                std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(meta.file.read<int16_t>(off)));
                return buf;
            case IL2CPP_TYPE_U2:
                std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(meta.file.read<uint16_t>(off)));
                return buf;
            case IL2CPP_TYPE_I4:
                std::snprintf(buf, sizeof(buf), "%d", meta.file.read<int32_t>(off));
                return buf;
            case IL2CPP_TYPE_U4:
                std::snprintf(buf, sizeof(buf), "%u", meta.file.read<uint32_t>(off));
                return buf;
            case IL2CPP_TYPE_I8:
                std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(meta.file.read<int64_t>(off)));
                return buf;
            case IL2CPP_TYPE_U8:
                std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(meta.file.read<uint64_t>(off)));
                return buf;
            case IL2CPP_TYPE_R4: {
                float f = meta.file.read<float>(off);
                std::snprintf(buf, sizeof(buf), "%.9gf", f);
                return buf;
            }
            case IL2CPP_TYPE_R8: {
                double d = meta.file.read<double>(off);
                std::snprintf(buf, sizeof(buf), "%.17g", d);
                return buf;
            }
            case IL2CPP_TYPE_STRING: {
                uint32_t len = meta.file.read<uint32_t>(off);
                if (len > 0x100000 || off + 4 + len > meta.file.size) return "\"\"";
                std::string_view sv(reinterpret_cast<const char*>(meta.file.data + off + 4), len);
                std::string out;
                append_json_escaped(out, sv);
                return out;
            }
            default:
                return "";
        }
    }

    std::vector<std::string> get_custom_attributes(uint16_t caIdx) const {
        std::vector<std::string> res;
        if (caIdx == 0 || caIdx >= meta.attributesInfo.size()) return res;
        const auto& ai = meta.attributesInfo[caIdx];
        for (uint16_t i = 0; i < ai.count; ++i) {
            size_t pos = static_cast<size_t>(ai.start) + i;
            if (pos >= meta.attributeTypes.size()) break;
            const auto* t = get_type(meta.attributeTypes[pos]);
            if (t) {
                std::string n = get_type_name(*t, false, false);
                if (n.size() > 9 && n.compare(n.size() - 9, 9, "Attribute") == 0) {
                    n.resize(n.size() - 9);
                }
                res.push_back(std::move(n));
            }
        }
        return res;
    }

    bool has_attribute(uint16_t caIdx, std::string_view targetAttr) const {
        if (caIdx == 0 || caIdx >= meta.attributesInfo.size()) return false;
        const auto& ai = meta.attributesInfo[caIdx];
        for (uint16_t i = 0; i < ai.count; ++i) {
            size_t pos = static_cast<size_t>(ai.start) + i;
            if (pos >= meta.attributeTypes.size()) break;
            const auto* t = get_type(meta.attributeTypes[pos]);
            if (t) {
                int32_t tdIdx = -1;
                if (get_type_def_from_type(*t, &tdIdx) && rawNames[tdIdx] == targetAttr) return true;
            }
        }
        return false;
    }
};

// -----------------------------------------------------------------------------
// Perfare/Il2CppDumper Exact dump.cs Generator
// -----------------------------------------------------------------------------
inline std::string get_type_modifiers(const CodeXTypeDefinition& td) {
    uint32_t flags = td.flags;
    std::string out;
    switch (flags & 0x07u) { // VisibilityMask
        case 0: out += "internal "; break;
        case 1: out += "public "; break;
        case 2: out += "public "; break;
        case 3: out += "private "; break;
        case 4: out += "protected "; break;
        case 5: out += "internal "; break;
        case 6: out += "private protected "; break;
        case 7: out += "protected internal "; break;
    }
    if (flags & 0x20u) { // Interface
        out += "interface ";
    } else if (td.is_enum()) {
        out += "enum ";
    } else if (td.is_value_type()) {
        out += "struct ";
    } else {
        if ((flags & 0x180u) == 0x180u) out += "static class ";
        else if (flags & 0x80u) out += "abstract class ";
        else if (flags & 0x100u) out += "sealed class ";
        else out += "class ";
    }
    return out;
}

inline std::string get_method_modifiers(uint16_t flags, uint16_t iflags, bool isInterface) {
    std::string out;
    uint16_t acc = flags & 0x07u;
    if (!isInterface) {
        switch (acc) {
            case 1: out += "private "; break;
            case 2: out += "private protected "; break;
            case 3: out += "internal "; break;
            case 4: out += "protected "; break;
            case 5: out += "protected internal "; break;
            case 6: out += "public "; break;
            default: break;
        }
        if (flags & 0x10u) out += "static ";
        if (flags & 0x400u) out += "abstract ";
        else if ((flags & 0x20u) && (flags & 0x40u)) out += "sealed override ";
        else if (flags & 0x40u) {
            if ((flags & 0x100u) == 0x100u) out += "virtual ";
            else out += "override ";
        }
        if ((flags & 0x2000u) || (iflags & 0x1000u)) out += "extern ";
    } else {
        out += "public abstract ";
    }
    return out;
}

inline std::string get_field_modifiers(uint16_t attrs) {
    std::string out;
    switch (attrs & 0x07u) {
        case 1: out += "private "; break;
        case 2: out += "private protected "; break;
        case 3: out += "internal "; break;
        case 4: out += "protected "; break;
        case 5: out += "protected internal "; break;
        case 6: out += "public "; break;
        default: break;
    }
    if (attrs & 0x40u) {
        out += "const ";
    } else {
        if (attrs & 0x10u) out += "static ";
        if (attrs & 0x20u) out += "readonly ";
    }
    return out;
}

inline std::string format_generic_constraints(const Executor& ex, uint16_t gcIdx, const std::string& indent) {
    if (gcIdx == 0xffff || static_cast<size_t>(gcIdx) >= ex.meta.genericContainers.size()) return "";
    const auto& gc = ex.meta.genericContainers[gcIdx];
    std::string out;
    for (uint16_t i = 0; i < gc.type_argc; ++i) {
        size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + i;
        if (gpIdx >= ex.meta.genericParams.size()) break;
        const auto& gp = ex.meta.genericParams[gpIdx];
        std::vector<std::string> parts;
        // GenericParameterAttributes: 0x04 = ReferenceTypeConstraint, 0x08 = NotNullableValueTypeConstraint, 0x10 = DefaultConstructorConstraint
        bool isVal = (gp.flags & 0x08u) != 0;
        if (gp.flags & 0x04u) parts.push_back("class");
        if (isVal) parts.push_back("struct");
        for (uint16_t c = 0; c < gp.constraintsCount; ++c) {
            size_t cIdx = static_cast<size_t>(gp.constraintsStart) + c;
            if (cIdx < ex.meta.genericParamConstraints.size()) {
                const auto* ct = ex.get_type(ex.meta.genericParamConstraints[cIdx]);
                if (ct) {
                    std::string cn = ex.get_type_name(*ct);
                    if (!(isVal && cn == "ValueType")) parts.push_back(std::move(cn));
                }
            }
        }
        if (!isVal && (gp.flags & 0x10u)) parts.push_back("new()");
        if (!parts.empty()) {
            out += indent + "where " + ex.meta.get_string(gp.nameIndex) + " : ";
            for (size_t k = 0; k < parts.size(); ++k) {
                if (k > 0) out += ", ";
                out += parts[k];
            }
        }
    }
    return out;
}

inline void generate_dump_cs(const Executor& ex, const std::string& outPath) {
    FastWriter w(outPath);
    const auto& m = ex.meta;
    const auto& b = ex.bin;

    for (size_t i = 0; i < m.images.size(); ++i) {
        w.write("// Image ");
        w.write_udec(i);
        w.write(": ");
        w.write(m.get_string(m.images[i].nameIndex));
        w.write(" - ");
        w.write_dec(m.images[i].typeStart);
        w.write_char('\n');
    }

    for (size_t imgIdx = 0; imgIdx < m.images.size(); ++imgIdx) {
        const auto& img = m.images[imgIdx];
        int32_t endTd = img.typeStart + static_cast<int32_t>(img.typeCount);
        for (int32_t tdIdx = img.typeStart; tdIdx < endTd && static_cast<size_t>(tdIdx) < m.typeDefs.size(); ++tdIdx) {
            const auto& td = m.typeDefs[tdIdx];
            bool isInterface = (td.flags & 0x20u) != 0;
            bool isEnum = td.is_enum();
            bool isVal = td.is_value_type();

            w.write("\n// Namespace: ");
            w.write(m.get_string(td.namespaceIndex));
            w.write_char('\n');

            if (td.flags & 0x2000u) w.write("[Serializable]\n");
            for (const auto& attr : ex.get_custom_attributes(td.customAttributeIndex)) {
                w.write_char('[');
                w.write(attr);
                w.write("]\n");
            }

            w.write(get_type_modifiers(td));
            // Type name (only own name + own generic args, matching Perfare/Il2CppDumper)
            std::string ownName = Executor::strip_backtick(ex.rawNames[tdIdx]);
            if (td.genericContainerIndex != 0xffff &&
                static_cast<size_t>(td.genericContainerIndex) < m.genericContainers.size()) {
                const auto& gc = m.genericContainers[td.genericContainerIndex];
                ownName += "<";
                for (uint16_t gi = 0; gi < gc.type_argc; ++gi) {
                    if (gi > 0) ownName += ", ";
                    size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + gi;
                    ownName += (gpIdx < m.genericParams.size()) ? m.get_string(m.genericParams[gpIdx].nameIndex) : "T";
                }
                ownName += ">";
            }
            w.write(ownName);

            // Inheritance list
            std::vector<std::string> extends;
            if (td.parentIndex >= 0) {
                const auto* pt = ex.get_type(td.parentIndex);
                if (pt) {
                    std::string pn = ex.get_type_name(*pt);
                    if (pn != "object" && pn != "ValueType" && pn != "Enum") {
                        extends.push_back(std::move(pn));
                    }
                }
            }
            if (isEnum && td.elementTypeIndex >= 0) {
                const auto* et = ex.get_type(td.elementTypeIndex);
                if (et) {
                    std::string en = ex.get_type_name(*et);
                    if (en != "int") extends.push_back(std::move(en));
                }
            }
            if (td.interfaces_count > 0 && td.interfacesStart != 0xffff) {
                for (uint16_t ii = 0; ii < td.interfaces_count; ++ii) {
                    size_t idx = static_cast<size_t>(td.interfacesStart) + ii;
                    if (idx < m.interfaces.size()) {
                        const auto* it = ex.get_type(m.interfaces[idx]);
                        if (it) extends.push_back(ex.get_type_name(*it));
                    }
                }
            }
            if (!extends.empty()) {
                w.write(" : ");
                for (size_t k = 0; k < extends.size(); ++k) {
                    if (k > 0) w.write(", ");
                    w.write(extends[k]);
                }
            }

            std::string constraints = format_generic_constraints(ex, td.genericContainerIndex, " ");
            if (!constraints.empty()) w.write(constraints);

            w.write(" // TypeDefIndex: ");
            w.write_dec(tdIdx);
            w.write("\n{\n");

            // Fields
            if (td.field_count > 0 && td.fieldStart >= 0) {
                w.write("\t// Fields\n");
                for (uint16_t fi = 0; fi < td.field_count; ++fi) {
                    int32_t fGlobal = td.fieldStart + fi;
                    if (static_cast<size_t>(fGlobal) >= m.fields.size()) break;
                    const auto& fld = m.fields[fGlobal];
                    const auto* ft = ex.get_type(fld.typeIndex);
                    uint16_t attrs = ft ? ft->attrs() : 0;
                    bool isStatic = (attrs & 0x10u) != 0;
                    bool isLiteral = (attrs & 0x40u) != 0;

                    for (const auto& attr : ex.get_custom_attributes(fld.customAttributeIndex)) {
                        w.write("\t[");
                        w.write(attr);
                        w.write("]\n");
                    }

                    w.write_char('\t');
                    if (isEnum && !isLiteral) {
                        w.write("public ");
                        w.write(ft ? ex.get_type_name(*ft) : "int");
                        w.write_char(' ');
                        w.write(m.get_string(fld.nameIndex));
                        w.write("; // 0x0\n");
                        continue;
                    }

                    w.write(get_field_modifiers(attrs));
                    w.write(ft ? ex.get_type_name(*ft) : "object");
                    w.write_char(' ');
                    w.write(m.get_string(fld.nameIndex));

                    if (isLiteral) {
                        auto it = m.fieldDefaults.find(fGlobal);
                        if (it != m.fieldDefaults.end()) {
                            std::string dv = ex.get_default_value(it->second.typeIndex, it->second.dataIndex);
                            if (!dv.empty()) {
                                w.write(" = ");
                                w.write(dv);
                            }
                        }
                        w.write("; // 0x0\n");
                    } else {
                        auto it = m.fieldDefaults.find(fGlobal);
                        if (it != m.fieldDefaults.end() && it->second.dataIndex < 0) {
                            w.write(" = null");
                        }
                        int32_t off = ex.get_field_offset(tdIdx, fi, isVal, isStatic);
                        w.write("; // 0x");
                        if (off >= 0) w.write_HEX(static_cast<uint64_t>(off));
                        else w.write("0");
                        w.write_char('\n');
                    }
                }
            }

            // Properties
            if (td.property_count > 0 && td.propertyStart != 0xffff) {
                w.write("\n\t// Properties\n");
                for (uint16_t pi = 0; pi < td.property_count; ++pi) {
                    size_t pGlobal = static_cast<size_t>(td.propertyStart) + pi;
                    if (pGlobal >= m.props.size()) break;
                    const auto& prop = m.props[pGlobal];
                    for (const auto& attr : ex.get_custom_attributes(prop.customAttributeIndex)) {
                        w.write("\t[");
                        w.write(attr);
                        w.write("]\n");
                    }
                    const CodeXMethodDefinition* gm = (prop.get >= 0 && td.methodStart >= 0 &&
                        static_cast<size_t>(td.methodStart + prop.get) < m.methods.size())
                        ? &m.methods[td.methodStart + prop.get] : nullptr;
                    const CodeXMethodDefinition* sm = (prop.set >= 0 && td.methodStart >= 0 &&
                        static_cast<size_t>(td.methodStart + prop.set) < m.methods.size())
                        ? &m.methods[td.methodStart + prop.set] : nullptr;

                    w.write_char('\t');
                    if (gm) {
                        w.write(get_method_modifiers(gm->flags, gm->iflags, isInterface));
                        const auto* rt = ex.get_type(gm->returnType);
                        w.write(rt ? ex.get_type_name(*rt) : "object");
                    } else if (sm) {
                        w.write(get_method_modifiers(sm->flags, sm->iflags, isInterface));
                        if (sm->parameterCount > 0 && sm->parameterStart >= 0 &&
                            static_cast<size_t>(sm->parameterStart) < m.params.size()) {
                            const auto* pt = ex.get_type(m.params[sm->parameterStart].typeIndex);
                            w.write(pt ? ex.get_type_name(*pt) : "object");
                        } else {
                            w.write("object");
                        }
                    } else {
                        w.write("public object");
                    }
                    w.write_char(' ');
                    w.write(m.get_string(prop.nameIndex));
                    w.write(" { ");
                    if (gm) w.write("get; ");
                    if (sm) w.write("set; ");
                    w.write("}\n");
                }
            }

            // Events
            if (td.event_count > 0 && td.eventStart != 0xffff) {
                w.write("\n\t// Events\n");
                for (uint16_t ei = 0; ei < td.event_count; ++ei) {
                    size_t eGlobal = static_cast<size_t>(td.eventStart) + ei;
                    if (eGlobal >= m.events.size()) break;
                    const auto& ev = m.events[eGlobal];
                    for (const auto& attr : ex.get_custom_attributes(ev.customAttributeIndex)) {
                        w.write("\t[");
                        w.write(attr);
                        w.write("]\n");
                    }
                    const CodeXMethodDefinition* am = (ev.add >= 0 && td.methodStart >= 0 &&
                        static_cast<size_t>(td.methodStart + ev.add) < m.methods.size())
                        ? &m.methods[td.methodStart + ev.add] : nullptr;
                    w.write_char('\t');
                    if (am) w.write(get_method_modifiers(am->flags, am->iflags, isInterface));
                    else w.write("public ");
                    w.write("event ");
                    const auto* et = ex.get_type(ev.typeIndex);
                    w.write(et ? ex.get_type_name(*et) : "EventHandler");
                    w.write_char(' ');
                    w.write(m.get_string(ev.nameIndex));
                    w.write(";\n");
                }
            }

            // Methods
            if (td.method_count > 0 && td.methodStart >= 0) {
                w.write("\n\t// Methods\n");
                for (uint16_t mi = 0; mi < td.method_count; ++mi) {
                    int32_t mGlobal = td.methodStart + mi;
                    if (static_cast<size_t>(mGlobal) >= m.methods.size()) break;
                    const auto& md = m.methods[mGlobal];
                    if (mi > 0) w.write_char('\n');

                    for (const auto& attr : ex.get_custom_attributes(md.customAttributeIndex)) {
                        w.write("\t[");
                        w.write(attr);
                        w.write("]\n");
                    }

                    uint64_t va = (md.methodIndex >= 0 && static_cast<size_t>(md.methodIndex) < b.methodPointers.size())
                        ? b.methodPointers[md.methodIndex] : 0;
                    if (va != 0) {
                        uint64_t rva = b.va_to_rva(va);
                        uint64_t foff = b.isMemDump ? rva : b.rva_to_disk_offset(rva);
                        w.write("\t// RVA: 0x");
                        w.write_HEX(rva);
                        w.write(" Offset: 0x");
                        w.write_HEX(foff);
                        w.write(" VA: 0x");
                        w.write_HEX(va);
                    } else {
                        w.write("\t// RVA: -1 Offset: -1");
                    }
                    if (md.slot != 0xffff) {
                        w.write(" Slot: ");
                        w.write_udec(md.slot);
                    }
                    w.write_char('\n');

                    w.write_char('\t');
                    w.write(get_method_modifiers(md.flags, md.iflags, isInterface));
                    const auto* rt = ex.get_type(md.returnType);
                    w.write(rt ? ex.get_type_name(*rt) : "void");
                    w.write_char(' ');
                    w.write(m.get_string(md.nameIndex));

                    if (md.genericContainerIndex != 0xffff &&
                        static_cast<size_t>(md.genericContainerIndex) < m.genericContainers.size()) {
                        const auto& gc = m.genericContainers[md.genericContainerIndex];
                        w.write_char('<');
                        for (uint16_t gi = 0; gi < gc.type_argc; ++gi) {
                            if (gi > 0) w.write(", ");
                            size_t gpIdx = static_cast<size_t>(gc.genericParameterStart) + gi;
                            w.write((gpIdx < m.genericParams.size()) ? m.get_string(m.genericParams[gpIdx].nameIndex) : "T");
                        }
                        w.write_char('>');
                    }

                    w.write_char('(');
                    for (uint16_t pi = 0; pi < md.parameterCount; ++pi) {
                        if (pi > 0) w.write(", ");
                        int32_t pGlobal = md.parameterStart + pi;
                        if (pGlobal < 0 || static_cast<size_t>(pGlobal) >= m.params.size()) break;
                        const auto& pd = m.params[pGlobal];
                        const auto* pt = ex.get_type(pd.typeIndex);
                        uint16_t pattrs = pt ? pt->attrs() : 0;
                        if (pt && pt->byref()) {
                            if ((pattrs & 0x02u) && !(pattrs & 0x01u)) w.write("out ");
                            else if ((pattrs & 0x01u) && !(pattrs & 0x02u)) w.write("in ");
                            else w.write("ref ");
                        } else if (ex.has_attribute(pd.customAttributeIndex, "ParamArrayAttribute")) {
                            w.write("params ");
                        }
                        w.write(pt ? ex.get_type_name(*pt) : "object");
                        w.write_char(' ');
                        std::string pname = m.get_string(pd.nameIndex);
                        w.write(pname.empty() ? ("param_" + std::to_string(pi)) : pname);
                        if (pattrs & 0x10u) { // PARAM_ATTRIBUTE_HAS_DEFAULT
                            auto dit = m.paramDefaults.find(pGlobal);
                            if (dit != m.paramDefaults.end()) {
                                std::string dv = ex.get_default_value(dit->second.typeIndex, dit->second.dataIndex);
                                if (!dv.empty()) {
                                    w.write(" = ");
                                    w.write(dv);
                                }
                            }
                        }
                    }
                    w.write(")");
                    std::string mcons = format_generic_constraints(ex, md.genericContainerIndex, " ");
                    if (!mcons.empty()) w.write(mcons);
                    w.write(" { }\n");

                    // GenericInstMethod comments matching Perfare/Il2CppDumper
                    auto sit = b.methodDefToSpecs.find(mGlobal);
                    if (sit != b.methodDefToSpecs.end() && !sit->second.empty()) {
                        w.write("\t/* GenericInstMethod :\n");
                        for (int32_t msIdx : sit->second) {
                            const auto& ms = b.methodSpecs[msIdx];
                            uint64_t gva = b.methodSpecMethodPtrs.at(msIdx);
                            uint64_t grva = b.va_to_rva(gva);
                            uint64_t gfoff = b.isMemDump ? grva : b.rva_to_disk_offset(grva);
                            w.write("\t|\n\t|-RVA: 0x");
                            w.write_HEX(grva);
                            w.write(" Offset: 0x");
                            w.write_HEX(gfoff);
                            w.write(" VA: 0x");
                            w.write_HEX(gva);
                            w.write("\n\t|-");
                            // Format Type<clsArgs>.Method<methArgs>
                            std::string clsPart = ex.get_type_def_name(tdIdx, false, false, false);
                            clsPart = Executor::strip_backtick(clsPart);
                            if (ms.classIndexIndex >= 0 && static_cast<size_t>(ms.classIndexIndex) < b.genericInstsPtrs.size()) {
                                const auto* cgi = b.ptr_va<Il2CppGenericInst64>(b.genericInstsPtrs[ms.classIndexIndex]);
                                clsPart += ex.get_generic_inst_args(cgi, false);
                            }
                            w.write(clsPart);
                            w.write_char('.');
                            w.write(m.get_string(md.nameIndex));
                            if (ms.methodIndexIndex >= 0 && static_cast<size_t>(ms.methodIndexIndex) < b.genericInstsPtrs.size()) {
                                const auto* mgi = b.ptr_va<Il2CppGenericInst64>(b.genericInstsPtrs[ms.methodIndexIndex]);
                                w.write(ex.get_generic_inst_args(mgi, false));
                            }
                            w.write_char('\n');
                        }
                        w.write("\t*/\n");
                    }
                }
            }

            w.write("}\n");
        }
    }
}

// -----------------------------------------------------------------------------
// Perfare/Il2CppDumper Exact C Structs (il2cpp.h) & script.json & stringliteral.json
// -----------------------------------------------------------------------------
inline std::string get_c_type_from_il2cpp_type(
    const Executor& ex,
    const Il2CppType64& t,
    const std::vector<std::string>& tdCSafeNames,
    bool forField = false)
{
    if (t.byref()) {
        Il2CppType64 deref = t;
        deref.bits &= ~(1u << 30);
        return get_c_type_from_il2cpp_type(ex, deref, tdCSafeNames, false) + "*";
    }
    switch (t.type()) {
        case IL2CPP_TYPE_VOID: return "void";
        case IL2CPP_TYPE_BOOLEAN: return "bool";
        case IL2CPP_TYPE_CHAR: return "uint16_t";
        case IL2CPP_TYPE_I1: return "int8_t";
        case IL2CPP_TYPE_U1: return "uint8_t";
        case IL2CPP_TYPE_I2: return "int16_t";
        case IL2CPP_TYPE_U2: return "uint16_t";
        case IL2CPP_TYPE_I4: return "int32_t";
        case IL2CPP_TYPE_U4: return "uint32_t";
        case IL2CPP_TYPE_I8: return "int64_t";
        case IL2CPP_TYPE_U8: return "uint64_t";
        case IL2CPP_TYPE_R4: return "float";
        case IL2CPP_TYPE_R8: return "double";
        case IL2CPP_TYPE_STRING: return "System_String_o*";
        case IL2CPP_TYPE_OBJECT: return "Il2CppObject*";
        case IL2CPP_TYPE_I: return "intptr_t";
        case IL2CPP_TYPE_U: return "uintptr_t";
        case IL2CPP_TYPE_TYPEDBYREF: return "Il2CppObject*";
        case IL2CPP_TYPE_PTR: {
            const auto* sub = ex.bin.ptr_va<Il2CppType64>(t.data);
            return sub ? (get_c_type_from_il2cpp_type(ex, *sub, tdCSafeNames) + "*") : "void*";
        }
        case IL2CPP_TYPE_SZARRAY:
        case IL2CPP_TYPE_ARRAY: {
            const Il2CppType64* sub = nullptr;
            if (t.type() == IL2CPP_TYPE_SZARRAY) {
                sub = ex.bin.ptr_va<Il2CppType64>(t.data);
            } else {
                const auto* arr = ex.bin.ptr_va<Il2CppArrayType64>(t.data);
                if (arr) sub = ex.bin.ptr_va<Il2CppType64>(arr->etype);
            }
            if (!sub) return "Il2CppArray*";
            int32_t tdIdx = -1;
            if (ex.get_type_def_from_type(*sub, &tdIdx) && tdIdx >= 0 && static_cast<size_t>(tdIdx) < tdCSafeNames.size()) {
                const auto& std = ex.meta.typeDefs[tdIdx];
                if (std.genericContainerIndex == 0xffff && !std.is_enum()) {
                    return tdCSafeNames[tdIdx] + "_array*";
                }
            }
            return "Il2CppArray*";
        }
        case IL2CPP_TYPE_VALUETYPE: {
            int32_t tdIdx = static_cast<int32_t>(t.data);
            if (tdIdx >= 0 && static_cast<size_t>(tdIdx) < tdCSafeNames.size()) {
                const auto& td = ex.meta.typeDefs[tdIdx];
                if (td.is_enum()) {
                    const auto* et = ex.get_type(td.elementTypeIndex);
                    if (et) return get_c_type_from_il2cpp_type(ex, *et, tdCSafeNames);
                    return "int32_t";
                }
                if (td.genericContainerIndex != 0xffff) return "Il2CppObject*";
                return tdCSafeNames[tdIdx] + "_o";
            }
            return "Il2CppObject*";
        }
        case IL2CPP_TYPE_CLASS: {
            int32_t tdIdx = static_cast<int32_t>(t.data);
            if (tdIdx >= 0 && static_cast<size_t>(tdIdx) < tdCSafeNames.size()) {
                const auto& td = ex.meta.typeDefs[tdIdx];
                if (td.genericContainerIndex != 0xffff || td.is_enum()) return "Il2CppObject*";
                return tdCSafeNames[tdIdx] + "_o*";
            }
            return "Il2CppObject*";
        }
        case IL2CPP_TYPE_GENERICINST: {
            return "Il2CppObject*";
        }
        case IL2CPP_TYPE_VAR:
        case IL2CPP_TYPE_MVAR:
            return "Il2CppObject*";
        default:
            (void)forField;
            return "void*";
    }
}

inline char get_type_sig_char(const Executor& ex, const Il2CppType64& t) {
    if (t.byref()) return 'i';
    switch (t.type()) {
        case IL2CPP_TYPE_VOID: return 'v';
        case IL2CPP_TYPE_BOOLEAN:
        case IL2CPP_TYPE_CHAR:
        case IL2CPP_TYPE_I1:
        case IL2CPP_TYPE_U1:
        case IL2CPP_TYPE_I2:
        case IL2CPP_TYPE_U2:
        case IL2CPP_TYPE_I4:
        case IL2CPP_TYPE_U4:
        case IL2CPP_TYPE_I8:
        case IL2CPP_TYPE_U8:
        case IL2CPP_TYPE_I:
        case IL2CPP_TYPE_U:
            return 'i';
        case IL2CPP_TYPE_R4: return 'f';
        case IL2CPP_TYPE_R8: return 'd';
        case IL2CPP_TYPE_VALUETYPE: {
            int32_t tdIdx = static_cast<int32_t>(t.data);
            if (tdIdx >= 0 && static_cast<size_t>(tdIdx) < ex.meta.typeDefs.size() && ex.meta.typeDefs[tdIdx].is_enum()) {
                return 'i';
            }
            return 'i';
        }
        default: return 'i';
    }
}

inline void generate_il2cpp_h_and_scripts(
    const Executor& ex,
    const std::string& headerPath,
    const std::string& scriptPath,
    const std::string& stringLiteralPath)
{
    const auto& m = ex.meta;
    const auto& b = ex.bin;

    // Build unique sanitized C identifiers for every TypeDef
    std::vector<std::string> tdCSafeNames(m.typeDefs.size());
    std::unordered_map<std::string, int> usedNames;
    usedNames.reserve(m.typeDefs.size());
    for (size_t i = 0; i < m.typeDefs.size(); ++i) {
        std::string full = ex.get_type_def_name(static_cast<int32_t>(i), true, false, false);
        std::string base = sanitize_c_ident(full);
        int& cnt = usedNames[base];
        if (cnt > 0) {
            base += "_" + std::to_string(cnt);
        }
        cnt++;
        tdCSafeNames[i] = std::move(base);
    }

    // 1. Write il2cpp.h
    {
        FastWriter hw(headerPath);
        hw.write(
R"(#include <stdint.h>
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

)");

        // Forward declare all non-generic TypeDefs with typedefs so pure C compiles cleanly!
        for (size_t i = 0; i < m.typeDefs.size(); ++i) {
            const auto& td = m.typeDefs[i];
            if (td.genericContainerIndex != 0xffff || td.is_enum()) continue;
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_o "); hw.write(tdCSafeNames[i]); hw.write("_o;\n");
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_c "); hw.write(tdCSafeNames[i]); hw.write("_c;\n");
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_array "); hw.write(tdCSafeNames[i]); hw.write("_array;\n");
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_Fields "); hw.write(tdCSafeNames[i]); hw.write("_Fields;\n");
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_StaticFields "); hw.write(tdCSafeNames[i]); hw.write("_StaticFields;\n");
            hw.write("typedef struct "); hw.write(tdCSafeNames[i]); hw.write("_VTable "); hw.write(tdCSafeNames[i]); hw.write("_VTable;\n");
        }
        hw.write_char('\n');

        // Pass 1: emit T_Fields and T_o topologically (by inheritance + non-enum VALUETYPE instance fields)
        // Pass 2: emit T_StaticFields, T_VTable, T_c, T_array (all T_o are complete!)
        std::vector<uint8_t> emitted(m.typeDefs.size(), 0); // 0=unvisited, 1=visiting, 2=done
        struct TypeStructMeta {
            std::vector<std::pair<std::string, std::string>> staticFields;
            std::vector<std::pair<std::string, std::string>> instFields;
            bool valid = false;
        };
        std::vector<TypeStructMeta> tsMeta(m.typeDefs.size());

        auto emit_fields_and_obj = [&](auto& self, int32_t tdIdx, int depth) -> void {
            if (tdIdx < 0 || static_cast<size_t>(tdIdx) >= m.typeDefs.size()) return;
            if (emitted[tdIdx] != 0 || depth > 64) return;
            const auto& td = m.typeDefs[tdIdx];
            if (td.genericContainerIndex != 0xffff || td.is_enum()) {
                emitted[tdIdx] = 2;
                return;
            }
            emitted[tdIdx] = 1;

            std::vector<int32_t> chain;
            {
                int32_t cur = tdIdx;
                std::unordered_set<int32_t> seen;
                while (cur >= 0 && static_cast<size_t>(cur) < m.typeDefs.size() && seen.insert(cur).second) {
                    const auto& ctd = m.typeDefs[cur];
                    if (ctd.genericContainerIndex != 0xffff || ctd.is_enum()) break;
                    if (cur != tdIdx && (ex.rawNames[cur] == "Object" || ex.rawNames[cur] == "ValueType" || ex.rawNames[cur] == "Enum")) break;
                    chain.push_back(cur);
                    int32_t nextTd = -1;
                    if (ctd.parentIndex >= 0) {
                        const auto* pt = ex.get_type(ctd.parentIndex);
                        if (pt) ex.get_type_def_from_type(*pt, &nextTd);
                    }
                    cur = nextTd;
                }
            }
            if (chain.size() > 1) {
                self(self, chain[1], depth + 1);
            }

            TypeStructMeta metaOut;
            metaOut.valid = true;
            std::unordered_map<std::string, int> fUsed;
            for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
                const auto& ctd = m.typeDefs[*it];
                if (ctd.field_count > 0 && ctd.fieldStart >= 0) {
                    for (uint16_t fi = 0; fi < ctd.field_count; ++fi) {
                        int32_t fGlobal = ctd.fieldStart + fi;
                        if (static_cast<size_t>(fGlobal) >= m.fields.size()) break;
                        const auto& fld = m.fields[fGlobal];
                        const auto* ft = ex.get_type(fld.typeIndex);
                        if (!ft) continue;
                        uint16_t attrs = ft->attrs();
                        if (attrs & 0x40u) continue;
                        bool isStatic = (attrs & 0x10u) != 0;
                        // Ensure embedded value-type dependency is emitted before this struct
                        if (!isStatic && !ft->byref() && ft->type() == IL2CPP_TYPE_VALUETYPE) {
                            int32_t depTd = static_cast<int32_t>(ft->data);
                            if (depTd != tdIdx && depTd >= 0 && static_cast<size_t>(depTd) < m.typeDefs.size() &&
                                emitted[depTd] == 0) {
                                self(self, depTd, depth + 1);
                            }
                        }
                        std::string ftype = get_c_type_from_il2cpp_type(ex, *ft, tdCSafeNames, true);
                        // Guard against direct self-recursion or unemitted cycle fallback
                        if (!isStatic && !ft->byref() && ft->type() == IL2CPP_TYPE_VALUETYPE) {
                            int32_t depTd = static_cast<int32_t>(ft->data);
                            if (depTd >= 0 && static_cast<size_t>(depTd) < emitted.size() &&
                                emitted[depTd] == 1 && !m.typeDefs[depTd].is_enum()) {
                                ftype = "uint8_t"; // break impossible cyclic value-type dependency
                            }
                        }
                        std::string fname = sanitize_c_ident(m.get_string(fld.nameIndex));
                        int& cnt = fUsed[fname];
                        if (cnt > 0) fname += "_" + std::to_string(cnt);
                        cnt++;
                        if (isStatic) {
                            if (*it == tdIdx) metaOut.staticFields.emplace_back(std::move(ftype), std::move(fname));
                        } else {
                            metaOut.instFields.emplace_back(std::move(ftype), std::move(fname));
                        }
                    }
                }
            }

            const std::string& cname = tdCSafeNames[tdIdx];
            bool isVal = td.is_value_type();

            hw.write("struct "); hw.write(cname); hw.write("_Fields {\n");
            if (metaOut.instFields.empty()) hw.write("    uint8_t _unused;\n");
            else {
                for (const auto& [ft, fn] : metaOut.instFields) {
                    hw.write("    "); hw.write(ft); hw.write(" "); hw.write(fn); hw.write(";\n");
                }
            }
            hw.write("};\n");

            hw.write("struct "); hw.write(cname); hw.write("_o {\n");
            if (!isVal) {
                hw.write("    "); hw.write(cname); hw.write("_c *klass;\n    void *monitor;\n");
            }
            if (!metaOut.instFields.empty() || !isVal) {
                hw.write("    "); hw.write(cname); hw.write("_Fields fields;\n");
            } else {
                hw.write("    uint8_t _unused;\n");
            }
            hw.write("};\n");

            emitted[tdIdx] = 2;
            tsMeta[tdIdx] = std::move(metaOut);
        };

        for (size_t i = 0; i < m.typeDefs.size(); ++i) {
            emit_fields_and_obj(emit_fields_and_obj, static_cast<int32_t>(i), 0);
        }

        for (size_t i = 0; i < m.typeDefs.size(); ++i) {
            if (!tsMeta[i].valid) continue;
            const auto& td = m.typeDefs[i];
            const std::string& cname = tdCSafeNames[i];
            bool isVal = td.is_value_type();
            const auto& staticFields = tsMeta[i].staticFields;

            if (!staticFields.empty()) {
                hw.write("struct "); hw.write(cname); hw.write("_StaticFields {\n");
                for (const auto& [ft, fn] : staticFields) {
                    hw.write("    "); hw.write(ft); hw.write(" "); hw.write(fn); hw.write(";\n");
                }
                hw.write("};\n");
            }

            hw.write("struct "); hw.write(cname); hw.write("_VTable {\n");
            uint16_t vcnt = std::max<uint16_t>(1, td.vtable_count);
            hw.write("    VirtualInvokeData _["); hw.write_udec(vcnt); hw.write("];\n};\n");

            hw.write("struct "); hw.write(cname); hw.write("_c {\n    Il2CppClass_1 _1;\n");
            if (!staticFields.empty()) {
                hw.write("    "); hw.write(cname); hw.write("_StaticFields* static_fields;\n");
            } else {
                hw.write("    void* static_fields;\n");
            }
            hw.write("    void* rgctx_data;\n    Il2CppClass_2 _2;\n    ");
            hw.write(cname); hw.write("_VTable vtable;\n};\n");

            hw.write("struct "); hw.write(cname); hw.write("_array {\n"
                     "    Il2CppObject obj;\n"
                     "    Il2CppArrayBounds *bounds;\n"
                     "    il2cpp_array_size_t max_length;\n    ");
            hw.write(cname);
            hw.write(isVal ? "_o" : "_o*");
            hw.write(" m_Items[65535];\n};\n\n");
        }
    }

    // 2. Write script.json & stringliteral.json
    FastWriter sw(scriptPath);
    FastWriter slw(stringLiteralPath);

    std::vector<uint64_t> allAddresses;
    allAddresses.reserve(m.methods.size());

    sw.write("{\n  \"ScriptMethod\": [\n");
    bool firstMethod = true;
    for (size_t tdIdx = 0; tdIdx < m.typeDefs.size(); ++tdIdx) {
        const auto& td = m.typeDefs[tdIdx];
        if (td.method_count == 0 || td.methodStart < 0) continue;
        std::string fullTdName = ex.get_type_def_name(static_cast<int32_t>(tdIdx), true, false, false);
        const std::string& cClass = tdCSafeNames[tdIdx];

        for (uint16_t mi = 0; mi < td.method_count; ++mi) {
            int32_t mGlobal = td.methodStart + mi;
            if (static_cast<size_t>(mGlobal) >= m.methods.size()) break;
            const auto& md = m.methods[mGlobal];
            if (md.methodIndex < 0 || static_cast<size_t>(md.methodIndex) >= b.methodPointers.size()) continue;
            uint64_t va = b.methodPointers[md.methodIndex];
            if (va == 0) continue;
            uint64_t rva = b.va_to_rva(va);
            allAddresses.push_back(rva);

            std::string mName = m.get_string(md.nameIndex);
            std::string fullMethodName = fullTdName + "$$" + mName;

            const auto* rt = ex.get_type(md.returnType);
            std::string retC = rt ? get_c_type_from_il2cpp_type(ex, *rt, tdCSafeNames) : "void";
            std::string sig;
            sig.reserve(128);
            sig += retC + " " + cClass + "__" + sanitize_c_ident(mName) + " (";

            std::string tsig;
            tsig.push_back(rt ? get_type_sig_char(ex, *rt) : 'v');

            bool needComma = false;
            bool isStatic = (md.flags & 0x10u) != 0;
            if (!isStatic) {
                if (td.genericContainerIndex != 0xffff || td.is_enum()) sig += "Il2CppObject* __this";
                else if (td.is_value_type()) sig += cClass + "_o* __this";
                else sig += cClass + "_o* __this";
                tsig.push_back('i');
                needComma = true;
            }
            for (uint16_t pi = 0; pi < md.parameterCount; ++pi) {
                int32_t pGlobal = md.parameterStart + pi;
                if (pGlobal < 0 || static_cast<size_t>(pGlobal) >= m.params.size()) break;
                const auto& pd = m.params[pGlobal];
                const auto* pt = ex.get_type(pd.typeIndex);
                if (needComma) sig += ", ";
                sig += pt ? get_c_type_from_il2cpp_type(ex, *pt, tdCSafeNames) : "Il2CppObject*";
                sig += " ";
                std::string pn = m.get_string(pd.nameIndex);
                sig += pn.empty() ? ("param_" + std::to_string(pi)) : sanitize_c_ident(pn);
                tsig.push_back(pt ? get_type_sig_char(ex, *pt) : 'i');
                needComma = true;
            }
            if (needComma) sig += ", ";
            sig += "const MethodInfo* method);";
            tsig.push_back('i');

            if (!firstMethod) sw.write(",\n");
            firstMethod = false;

            std::string escName, escSig, escTSig;
            append_json_escaped(escName, fullMethodName);
            append_json_escaped(escSig, sig);
            append_json_escaped(escTSig, tsig);

            sw.write("    {\n      \"Address\": ");
            sw.write_udec(rva);
            sw.write(",\n      \"Name\": ");
            sw.write(escName);
            sw.write(",\n      \"Signature\": ");
            sw.write(escSig);
            sw.write(",\n      \"TypeSignature\": ");
            sw.write(escTSig);
            sw.write("\n    }");
        }
    }

    // Collect MetadataUsages -> ScriptString, ScriptMetadata, ScriptMetadataMethod
    struct JsonStr { uint64_t rva; std::string val; };
    struct JsonMeta { uint64_t rva; std::string name; std::string sig; };
    struct JsonMetaMeth { uint64_t rva; std::string name; uint64_t methRva; };

    std::vector<JsonStr> scriptStrings;
    std::vector<JsonMeta> scriptMeta;
    std::vector<JsonMetaMeth> scriptMetaMeth;
    std::unordered_set<uint32_t> seenDst;
    seenDst.reserve(m.metadataUsagePairs.size());

    for (const auto& pair : m.metadataUsagePairs) {
        if (!seenDst.insert(pair.destinationIndex).second) continue;
        if (pair.destinationIndex >= b.metadataUsages.size()) continue;
        uint64_t slotVa = b.metadataUsages[pair.destinationIndex];
        if (slotVa == 0) continue;
        uint64_t slotRva = b.va_to_rva(slotVa);

        uint32_t usage = pair.encodedSourceIndex >> 29;
        uint32_t idx = pair.encodedSourceIndex & 0x1FFFFFFFu;

        switch (usage) {
            case 1: // TypeInfo
            case 2: // Il2CppType
                if (const auto* t = ex.get_type(static_cast<int32_t>(idx))) {
                    std::string tn = ex.get_type_name(*t, true, false);
                    if (usage == 1) {
                        int32_t tdIdx = -1;
                        std::string csig = (ex.get_type_def_from_type(*t, &tdIdx) && tdIdx >= 0 &&
                            m.typeDefs[tdIdx].genericContainerIndex == 0xffff && !m.typeDefs[tdIdx].is_enum())
                            ? (tdCSafeNames[tdIdx] + "_c*") : "Il2CppClass*";
                        scriptMeta.push_back({slotRva, tn + "_TypeInfo", std::move(csig)});
                    } else {
                        scriptMeta.push_back({slotRva, tn + "_var", "Il2CppType*"});
                    }
                }
                break;
            case 3: // MethodDef
                if (idx < m.methods.size()) {
                    const auto& md = m.methods[idx];
                    if (md.declaringType < m.typeDefs.size()) {
                        std::string tn = ex.get_type_def_name(md.declaringType, true, false, false);
                        std::string mn = m.get_string(md.nameIndex);
                        uint64_t mVa = (md.methodIndex >= 0 && static_cast<size_t>(md.methodIndex) < b.methodPointers.size())
                            ? b.methodPointers[md.methodIndex] : 0;
                        uint64_t mRva = mVa ? b.va_to_rva(mVa) : 0;
                        scriptMetaMeth.push_back({slotRva, "Method$" + tn + "." + mn + "()", mRva});
                    }
                }
                break;
            case 4: // FieldInfo
                if (idx < m.fieldRefs.size()) {
                    const auto& fr = m.fieldRefs[idx];
                    const auto* ft = ex.get_type(fr.typeIndex);
                    int32_t tdIdx = -1;
                    if (ft && ex.get_type_def_from_type(*ft, &tdIdx) && tdIdx >= 0) {
                        const auto& td = m.typeDefs[tdIdx];
                        if (td.fieldStart >= 0 && fr.fieldIndex < td.field_count) {
                            int32_t fGlobal = td.fieldStart + fr.fieldIndex;
                            if (static_cast<size_t>(fGlobal) < m.fields.size()) {
                                std::string tn = ex.get_type_name(*ft, true, false);
                                std::string fn = m.get_string(m.fields[fGlobal].nameIndex);
                                scriptMeta.push_back({slotRva, tn + "." + fn + "_FieldInfo", "FieldInfo*"});
                            }
                        }
                    }
                }
                break;
            case 5: // StringLiteral
                if (idx < m.stringLiterals.size()) {
                    scriptStrings.push_back({slotRva, m.get_string_literal(idx)});
                }
                break;
            case 6: // MethodRef (MethodSpec)
                if (idx < b.methodSpecs.size()) {
                    const auto& ms = b.methodSpecs[idx];
                    if (ms.methodDefinitionIndex >= 0 && static_cast<size_t>(ms.methodDefinitionIndex) < m.methods.size()) {
                        const auto& md = m.methods[ms.methodDefinitionIndex];
                        std::string tn = ex.get_type_def_name(md.declaringType, true, false, false);
                        std::string mn = m.get_string(md.nameIndex);
                        auto mit = b.methodSpecMethodPtrs.find(static_cast<int32_t>(idx));
                        uint64_t mRva = (mit != b.methodSpecMethodPtrs.end()) ? b.va_to_rva(mit->second) : 0;
                        scriptMetaMeth.push_back({slotRva, "Method$" + tn + "." + mn + "()", mRva});
                    }
                }
                break;
            default:
                break;
        }
    }

    sw.write("\n  ],\n  \"ScriptString\": [\n");
    slw.write("[\n");
    for (size_t i = 0; i < scriptStrings.size(); ++i) {
        if (i > 0) { sw.write(",\n"); slw.write(",\n"); }
        std::string escVal;
        append_json_escaped(escVal, scriptStrings[i].val);

        sw.write("    {\n      \"Address\": ");
        sw.write_udec(scriptStrings[i].rva);
        sw.write(",\n      \"Value\": ");
        sw.write(escVal);
        sw.write("\n    }");

        slw.write("  {\n    \"value\": ");
        slw.write(escVal);
        slw.write(",\n    \"address\": \"0x");
        slw.write_hex(scriptStrings[i].rva);
        slw.write("\"\n  }");
    }
    slw.write("\n]\n");

    sw.write("\n  ],\n  \"ScriptMetadata\": [\n");
    for (size_t i = 0; i < scriptMeta.size(); ++i) {
        if (i > 0) sw.write(",\n");
        std::string en, es;
        append_json_escaped(en, scriptMeta[i].name);
        append_json_escaped(es, scriptMeta[i].sig);
        sw.write("    {\n      \"Address\": ");
        sw.write_udec(scriptMeta[i].rva);
        sw.write(",\n      \"Name\": ");
        sw.write(en);
        sw.write(",\n      \"Signature\": ");
        sw.write(es);
        sw.write("\n    }");
    }

    sw.write("\n  ],\n  \"ScriptMetadataMethod\": [\n");
    for (size_t i = 0; i < scriptMetaMeth.size(); ++i) {
        if (i > 0) sw.write(",\n");
        std::string en;
        append_json_escaped(en, scriptMetaMeth[i].name);
        sw.write("    {\n      \"Address\": ");
        sw.write_udec(scriptMetaMeth[i].rva);
        sw.write(",\n      \"Name\": ");
        sw.write(en);
        sw.write(",\n      \"MethodAddress\": ");
        sw.write_udec(scriptMetaMeth[i].methRva);
        sw.write("\n    }");
    }

    std::sort(allAddresses.begin(), allAddresses.end());
    allAddresses.erase(std::unique(allAddresses.begin(), allAddresses.end()), allAddresses.end());
    sw.write("\n  ],\n  \"Addresses\": [\n");
    for (size_t i = 0; i < allAddresses.size(); ++i) {
        if (i > 0) sw.write(",\n");
        sw.write("    ");
        sw.write_udec(allAddresses[i]);
    }
    sw.write("\n  ]\n}\n");
}

} // namespace codex
