#pragma once

#include "codex_metadata.hpp"
#include "decompiler.hpp"

#include <elf.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace codex::dwarf {

// -----------------------------------------------------------------------------
// Low-level Unaligned & LEB128 Readers
// -----------------------------------------------------------------------------
inline uint8_t read_u8(const uint8_t* p) { return *p; }

inline uint16_t read_u16(const uint8_t* p) {
    uint16_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int16_t read_s16(const uint8_t* p) {
    int16_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t read_u32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int32_t read_s32(const uint8_t* p) {
    int32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t read_u64(const uint8_t* p) {
    uint64_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int64_t read_s64(const uint8_t* p) {
    int64_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t read_uleb128(const uint8_t*& p, const uint8_t* end) {
    uint64_t val = 0;
    unsigned shift = 0;
    while (p < end) {
        uint8_t b = *p++;
        if (shift < 64) val |= static_cast<uint64_t>(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    return val;
}

inline int64_t read_sleb128(const uint8_t*& p, const uint8_t* end) {
    uint64_t val = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (p < end) {
        b = *p++;
        if (shift < 64) val |= static_cast<uint64_t>(b & 0x7fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) break;
    }
    if (shift < 64 && (b & 0x40u) != 0) {
        val |= (~0ULL) << shift;
    }
    return static_cast<int64_t>(val);
}

inline uint64_t fnv1a_64(const uint8_t* p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

// -----------------------------------------------------------------------------
// Compact FDE Signature & ELF Image View
// -----------------------------------------------------------------------------
struct FdeSig {
    uint32_t pcRange = 0;
    uint64_t cfiHash = 0;
    uint32_t cfiLen = 0;
    uint64_t cfiPrefix = 0;

    bool operator==(const FdeSig& o) const {
        return pcRange == o.pcRange && cfiLen == o.cfiLen &&
               cfiHash == o.cfiHash && cfiPrefix == o.cfiPrefix;
    }
    bool operator!=(const FdeSig& o) const { return !(*this == o); }
};

struct FdeSigHash {
    size_t operator()(const FdeSig& s) const {
        uint64_t h = s.cfiHash ^ (static_cast<uint64_t>(s.pcRange) * 0x9e3779b97f4a7c15ULL);
        h ^= (static_cast<uint64_t>(s.cfiLen) << 32) ^ s.cfiPrefix;
        return static_cast<size_t>(h ^ (h >> 33));
    }
};

struct FdeEntry {
    uint64_t funcVa = 0;
    FdeSig sig;
};

struct DynFuncInfo {
    uint64_t va = 0;
    uint64_t size = 0;
    uint8_t type = 0;
};

struct ElfSectionSpan {
    std::string name;
    uint64_t addr = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t entsize = 0;
    uint32_t link = 0;
    uint32_t type = 0;
};

struct ElfLoadSeg {
    uint64_t vaddr = 0;
    uint64_t offset = 0;
    uint64_t filesz = 0;
    uint64_t memsz = 0;
    uint32_t flags = 0;
};

struct SymTabEntry {
    uint64_t va = 0;
    uint64_t size = 0;
    uint8_t type = 0;
    std::string_view name;
};

struct CieMeta {
    bool valid = false;
    bool hasZ = false;
    bool hasR = false;
    uint8_t rEnc = 0x00;
};

// Dwarf EH pointer encodings
constexpr uint8_t EH_PE_omit    = 0xff;
constexpr uint8_t EH_PE_uleb128 = 0x01;
constexpr uint8_t EH_PE_udata2  = 0x02;
constexpr uint8_t EH_PE_udata4  = 0x03;
constexpr uint8_t EH_PE_udata8  = 0x04;
constexpr uint8_t EH_PE_sleb128 = 0x09;
constexpr uint8_t EH_PE_sdata2  = 0x0a;
constexpr uint8_t EH_PE_sdata4  = 0x0b;
constexpr uint8_t EH_PE_sdata8  = 0x0c;
constexpr uint8_t EH_PE_pcrel   = 0x10;
constexpr uint8_t EH_PE_textrel = 0x20;
constexpr uint8_t EH_PE_datarel = 0x30;
constexpr uint8_t EH_PE_funcrel = 0x40;
constexpr uint8_t EH_PE_aligned = 0x50;
constexpr uint8_t EH_PE_indirect= 0x80;

inline bool read_eh_ptr(uint8_t enc, const uint8_t*& p, const uint8_t* end,
                        uint64_t curVa, uint64_t ehHdrVa, uint64_t& outVa) {
    if (enc == EH_PE_omit) return false;
    uint8_t fmt = enc & 0x0fu;
    uint8_t app = enc & 0x70u;

    int64_t s = 0;
    uint64_t u = 0;
    bool isSigned = false;
    switch (fmt) {
        case 0x00: // absptr (8 bytes on ELF64)
            if (p + 8 > end) return false;
            u = read_u64(p);
            p += 8;
            break;
        case EH_PE_uleb128:
            u = read_uleb128(p, end);
            break;
        case EH_PE_udata2:
            if (p + 2 > end) return false;
            u = read_u16(p);
            p += 2;
            break;
        case EH_PE_udata4:
            if (p + 4 > end) return false;
            u = read_u32(p);
            p += 4;
            break;
        case EH_PE_udata8:
            if (p + 8 > end) return false;
            u = read_u64(p);
            p += 8;
            break;
        case EH_PE_sleb128:
            isSigned = true;
            s = read_sleb128(p, end);
            break;
        case EH_PE_sdata2:
            if (p + 2 > end) return false;
            isSigned = true;
            s = read_s16(p);
            p += 2;
            break;
        case EH_PE_sdata4:
            if (p + 4 > end) return false;
            isSigned = true;
            s = read_s32(p);
            p += 4;
            break;
        case EH_PE_sdata8:
            if (p + 8 > end) return false;
            isSigned = true;
            s = read_s64(p);
            p += 8;
            break;
        default:
            return false;
    }

    int64_t delta = isSigned ? s : static_cast<int64_t>(u);
    switch (app) {
        case 0x00:
            outVa = isSigned ? static_cast<uint64_t>(s) : u;
            return true;
        case EH_PE_pcrel:
            outVa = static_cast<uint64_t>(static_cast<int64_t>(curVa) + delta);
            return true;
        case EH_PE_datarel:
            outVa = static_cast<uint64_t>(static_cast<int64_t>(ehHdrVa) + delta);
            return true;
        default:
            outVa = static_cast<uint64_t>(delta);
            return true;
    }
}

class ElfImage {
public:
    MappedFile mf;
    std::string path;
    bool is64 = true;
    bool isMemDump = false;
    uint16_t machine = 0;
    uint64_t imageBase = 0;
    uint64_t maxMemsz = 0;
    uint64_t minVaddr = 0;
    uint64_t textLo = 0;
    uint64_t textHi = 0;
    uint64_t rwLo = 0;
    uint64_t rwHi = 0;
    uint64_t roLo = 0;
    uint64_t roHi = 0;

    std::vector<ElfLoadSeg> loads;
    std::vector<ElfSectionSpan> sections;
    std::unordered_map<std::string, size_t> secByName;

    // Dynamic tags
    uint64_t dynSymVa = 0, dynStrVa = 0, dynStrSz = 0;
    uint64_t gnuHashVa = 0, sysvHashVa = 0;
    uint64_t versymVa = 0, verneedVa = 0;
    uint64_t relaVa = 0, relaSz = 0, relaEnt = 24;
    uint64_t jmpRelVa = 0, pltRelSz = 0;
    uint64_t initArrayVa = 0, initArraySz = 0;
    uint64_t ehHdrVa = 0;

    // Parsed tables
    std::unordered_map<std::string, DynFuncInfo> dynFuncs;
    std::unordered_map<std::string, DynFuncInfo> dynObjects;
    std::vector<std::pair<uint64_t, uint64_t>> relRelative; // sorted by r_offset -> r_addend
    std::unordered_map<uint64_t, uint64_t> relMap;
    std::unordered_set<uint64_t> relExtSlots;               // ABS64 / GLOB_DAT / JUMP_SLOT (__cxa_pure_virtual, etc.)
    std::vector<FdeEntry> fdes; // sorted by funcVa
    std::unordered_map<uint64_t, size_t> fdeIdxByVa;
    std::vector<uint64_t> initArrayFns;

    struct MemRttiVt {
        uint64_t vtVa = 0;
        uint64_t rttiVa = 0;
        std::string zts;
        std::string baseZts;
        std::vector<uint64_t> slots; // 0 = external/pure_virtual
    };
    std::vector<MemRttiVt> memRttiVts;
    std::unordered_map<std::string, size_t> memRttiByZts;
    std::vector<std::vector<uint64_t>> fdeStrHashes; // parallel to fdes when text+rodata plaintext

    // Reference symtab (present on unstripped/DWARF ref ELFs)
    std::unordered_map<std::string_view, SymTabEntry> symFuncsByName;
    std::vector<SymTabEntry> symZtvs;
    std::vector<SymTabEntry> symZtis;
    std::vector<SymTabEntry> symObjects;

    void load(const std::string& elfPath, uint64_t explicitBase = 0) {
        path = elfPath;
        mf.open_file(elfPath);
        if (mf.size < sizeof(Elf64_Ehdr)) {
            throw std::runtime_error("ELF too small: " + elfPath);
        }
        const uint8_t* p = mf.data;
        if (p[0] != 0x7f || p[1] != 'E' || p[2] != 'L' || p[3] != 'F') {
            throw std::runtime_error("Not an ELF binary: " + elfPath);
        }
        if (p[EI_CLASS] != ELFCLASS64) {
            throw std::runtime_error("Only ELF64 is currently supported for DWARF mode: " + elfPath);
        }
        is64 = true;
        Elf64_Ehdr eh{};
        std::memcpy(&eh, p, sizeof(eh));
        machine = eh.e_machine;

        // Parse Program Headers
        minVaddr = std::numeric_limits<uint64_t>::max();
        uint64_t dynamicVa = 0, dynamicOff = 0, dynamicSz = 0;
        for (uint16_t i = 0; i < eh.e_phnum; ++i) {
            size_t poff = static_cast<size_t>(eh.e_phoff) + static_cast<size_t>(i) * eh.e_phentsize;
            if (poff + sizeof(Elf64_Phdr) > mf.size) break;
            Elf64_Phdr ph{};
            std::memcpy(&ph, mf.data + poff, sizeof(ph));
            if (ph.p_type == PT_LOAD) {
                loads.push_back({ph.p_vaddr, ph.p_offset, ph.p_filesz, ph.p_memsz, ph.p_flags});
                if (ph.p_vaddr < minVaddr) minVaddr = ph.p_vaddr;
                if (ph.p_vaddr + ph.p_memsz > maxMemsz) maxMemsz = ph.p_vaddr + ph.p_memsz;
                if ((ph.p_flags & PF_X) && textHi == 0) {
                    textLo = ph.p_vaddr;
                    textHi = ph.p_vaddr + ph.p_memsz;
                }
                if ((ph.p_flags & (PF_R | PF_W)) == (PF_R | PF_W)) {
                    if (rwLo == 0) rwLo = ph.p_vaddr;
                    if (ph.p_vaddr + ph.p_memsz > rwHi) rwHi = ph.p_vaddr + ph.p_memsz;
                }
            } else if (ph.p_type == PT_DYNAMIC) {
                dynamicVa = ph.p_vaddr;
                dynamicOff = ph.p_offset;
                dynamicSz = ph.p_filesz;
            } else if (ph.p_type == PT_GNU_EH_FRAME) {
                ehHdrVa = ph.p_vaddr;
            }
        }
        if (minVaddr == std::numeric_limits<uint64_t>::max()) minVaddr = 0;

        // Auto-detect runtime memory dump layout (segments sit at virtual offsets rather than disk p_offset)
        auto score_dyn_table = [&](uint64_t off) -> int {
            if (!off || off + sizeof(Elf64_Dyn) > mf.size) return -1;
            int hits = 0;
            uint64_t end = std::min<uint64_t>(mf.size, off + (dynamicSz ? dynamicSz : 1024));
            for (uint64_t cur = off; cur + sizeof(Elf64_Dyn) <= end; cur += sizeof(Elf64_Dyn)) {
                Elf64_Dyn d{};
                std::memcpy(&d, mf.data + cur, sizeof(d));
                if (d.d_tag == DT_NULL) return hits + 4;
                if (d.d_tag == DT_NEEDED || d.d_tag == DT_SYMTAB || d.d_tag == DT_STRTAB ||
                    d.d_tag == DT_RELA || d.d_tag == DT_INIT_ARRAY || d.d_tag == DT_GNU_HASH) {
                    ++hits;
                }
            }
            return hits;
        };
        if (dynamicVa != dynamicOff && dynamicVa != 0) {
            uint64_t vaOff = (dynamicVa >= minVaddr) ? (dynamicVa - minVaddr) : dynamicVa;
            int sVa = score_dyn_table(vaOff);
            int sOff = score_dyn_table(dynamicOff);
            if (sVa > sOff && sVa >= 5) isMemDump = true;
        }
        if (!isMemDump && explicitBase != 0 && maxMemsz > 0 && mf.size + 0x10000 >= maxMemsz) {
            // Confirm dynamic header isn't strictly at disk offset when sizes differ
            if (dynamicVa != dynamicOff && score_dyn_table(dynamicVa >= minVaddr ? dynamicVa - minVaddr : dynamicVa) >= 5) {
                isMemDump = true;
            }
        }

        // Parse Section Headers (optional if stripped; only trust disk shoff when NOT a memory dump)
        if (!isMemDump && eh.e_shoff != 0 && eh.e_shnum > 0 &&
            eh.e_shoff + static_cast<uint64_t>(eh.e_shnum) * eh.e_shentsize <= mf.size) {
            uint64_t shstrOff = 0, shstrSz = 0;
            if (eh.e_shstrndx < eh.e_shnum) {
                size_t sso = static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(eh.e_shstrndx) * eh.e_shentsize;
                Elf64_Shdr shs{};
                std::memcpy(&shs, mf.data + sso, sizeof(shs));
                shstrOff = shs.sh_offset;
                shstrSz = shs.sh_size;
            }
            for (uint16_t i = 0; i < eh.e_shnum; ++i) {
                size_t off = static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(i) * eh.e_shentsize;
                Elf64_Shdr sh{};
                std::memcpy(&sh, mf.data + off, sizeof(sh));
                ElfSectionSpan sp;
                if (shstrOff && sh.sh_name < shstrSz && shstrOff + sh.sh_name < mf.size) {
                    const char* s = reinterpret_cast<const char*>(mf.data + shstrOff + sh.sh_name);
                    size_t maxl = static_cast<size_t>(shstrOff + shstrSz - (shstrOff + sh.sh_name));
                    size_t l = ::strnlen(s, maxl);
                    sp.name.assign(s, l);
                }
                sp.addr = sh.sh_addr;
                sp.offset = sh.sh_offset;
                sp.size = sh.sh_size;
                sp.entsize = sh.sh_entsize;
                sp.link = sh.sh_link;
                sp.type = sh.sh_type;
                if (!sp.name.empty()) secByName[sp.name] = sections.size();
                if (sp.name == ".eh_frame_hdr" && ehHdrVa == 0) ehHdrVa = sp.addr;
                if (sp.name == ".text") {
                    textLo = sp.addr;
                    textHi = sp.addr + sp.size;
                }
                if (sp.name == ".data.rel.ro") {
                    rwLo = sp.addr;
                    rwHi = sp.addr + sp.size;
                }
                if (sp.name == ".rodata") {
                    roLo = sp.addr;
                    roHi = sp.addr + sp.size;
                }
                sections.push_back(std::move(sp));
            }
        }

        // Parse .dynamic (using virtual offset in memory dump mode)
        uint64_t dynReadOff = isMemDump ? (dynamicVa >= minVaddr ? dynamicVa - minVaddr : dynamicVa) : dynamicOff;
        if (dynReadOff == 0 && dynamicVa != 0) va_to_off(dynamicVa, dynReadOff);
        if (dynReadOff != 0 && dynReadOff + dynamicSz <= mf.size) {
            for (uint64_t off = dynReadOff; off + sizeof(Elf64_Dyn) <= dynReadOff + dynamicSz; off += sizeof(Elf64_Dyn)) {
                Elf64_Dyn d{};
                std::memcpy(&d, mf.data + off, sizeof(d));
                if (d.d_tag == DT_NULL) break;
                switch (d.d_tag) {
                    case DT_SYMTAB: dynSymVa = d.d_un.d_ptr; break;
                    case DT_STRTAB: dynStrVa = d.d_un.d_ptr; break;
                    case DT_STRSZ: dynStrSz = d.d_un.d_val; break;
                    case DT_GNU_HASH: gnuHashVa = d.d_un.d_ptr; break;
                    case DT_HASH: sysvHashVa = d.d_un.d_ptr; break;
                    case DT_VERSYM: versymVa = d.d_un.d_ptr; break;
                    case DT_VERNEED: verneedVa = d.d_un.d_ptr; break;
                    case DT_RELA: relaVa = d.d_un.d_ptr; break;
                    case DT_RELASZ: relaSz = d.d_un.d_val; break;
                    case DT_RELAENT: relaEnt = d.d_un.d_val ? d.d_un.d_val : 24; break;
                    case DT_JMPREL: jmpRelVa = d.d_un.d_ptr; break;
                    case DT_PLTRELSZ: pltRelSz = d.d_un.d_val; break;
                    case DT_INIT_ARRAY: initArrayVa = d.d_un.d_ptr; break;
                    case DT_INIT_ARRAYSZ: initArraySz = d.d_un.d_val; break;
                    default: break;
                }
            }
        }

        parse_dynsym();
        parse_rela();
        if (isMemDump) {
            detect_mem_base();
            if (imageBase == 0 && explicitBase != 0) imageBase = explicitBase;
        }
        parse_fdes();
        if (roHi == 0) {
            uint64_t afterRel = std::max(relaVa + relaSz, jmpRelVa + pltRelSz);
            roLo = afterRel ? (afterRel + 0x1000) : (minVaddr + 0x40000);
            uint64_t top = ehHdrVa ? ehHdrVa : (!fdes.empty() ? fdes.front().funcVa : textHi);
            roHi = (top > roLo) ? top : roLo;
        }
        parse_init_array();
        parse_symtab();
        if (isMemDump || has_plaintext_rodata()) {
            extract_mem_rtti_vtables();
        }
    }

    const ElfSectionSpan* find_section(const std::string& name) const {
        auto it = secByName.find(name);
        if (it == secByName.end()) return nullptr;
        return &sections[it->second];
    }

    bool va_to_off(uint64_t va, uint64_t& off) const {
        uint64_t q = va;
        if (isMemDump && imageBase != 0 && q >= imageBase && q < imageBase + maxMemsz) {
            q -= imageBase;
        }
        if (isMemDump) {
            uint64_t rel = (q >= minVaddr) ? (q - minVaddr) : q;
            if (rel < mf.size) {
                off = rel;
                return true;
            }
            return false;
        }
        for (const auto& s : loads) {
            if (q >= s.vaddr && q < s.vaddr + s.filesz) {
                off = (q - s.vaddr) + s.offset;
                return off < mf.size;
            }
        }
        return false;
    }

    uint64_t va_to_off_or_zero(uint64_t va) const {
        uint64_t off = 0;
        if (va_to_off(va, off)) return off;
        return 0;
    }

    uint64_t va_to_rva(uint64_t va) const {
        if (va == 0) return 0;
        if (isMemDump && imageBase != 0 && va >= imageBase && va < imageBase + maxMemsz) {
            va -= imageBase;
        }
        return va >= minVaddr ? (va - minVaddr) : va;
    }

    std::string_view cstr_at(uint64_t off, uint64_t maxEnd) const {
        if (off >= mf.size || off >= maxEnd) return {};
        const char* s = reinterpret_cast<const char*>(mf.data + off);
        size_t lim = static_cast<size_t>(std::min<uint64_t>(maxEnd, mf.size) - off);
        size_t len = ::strnlen(s, lim);
        return std::string_view(s, len);
    }

    // Read pointer value at VA (handles relocated runtime pointers when isMemDump == true)
    bool read_ptr_at(uint64_t va, uint64_t& val, bool* isExternal = nullptr) const {
        if (isExternal) *isExternal = false;
        if (isMemDump) {
            uint64_t off = 0;
            if (va_to_off(va, off) && off + 8 <= mf.size) {
                uint64_t raw = read_u64(mf.data + off);
                if (raw != 0) {
                    if (imageBase != 0 && raw >= imageBase && raw < imageBase + maxMemsz) {
                        val = raw - imageBase;
                        return true;
                    }
                    if (raw >= 0x100000000ULL) {
                        if (isExternal) *isExternal = true;
                        val = 0;
                        return false;
                    }
                    val = raw;
                    return true;
                }
            }
        }
        auto it = relMap.find(va);
        if (it != relMap.end()) {
            val = it->second;
            return true;
        }
        if (relExtSlots.count(va)) {
            if (isExternal) *isExternal = true;
            return false;
        }
        uint64_t off = 0;
        if (va_to_off(va, off) && off + 8 <= mf.size) {
            val = read_u64(mf.data + off);
            return val != 0;
        }
        return false;
    }

    bool has_plaintext_rodata() const {
        if (roHi <= roLo + 256) return false;
        uint64_t lo = va_to_off_or_zero(roLo);
        uint64_t hi = va_to_off_or_zero(roHi - 1);
        if (lo == 0 || hi <= lo || hi >= mf.size) return false;
        size_t good = 0, run = 0;
        size_t step = std::max<size_t>(1, (hi - lo) / 200000);
        for (size_t p = lo; p < hi; p += step) {
            uint8_t b = mf.data[p];
            if (b >= 32 && b < 127) {
                ++run;
            } else if (b == 0) {
                if (run >= 12) ++good;
                run = 0;
            } else {
                run = 0;
            }
        }
        return good >= 20;
    }

    void extract_fde_string_refs() {
        if (!fdeStrHashes.empty() || fdes.empty() || roHi <= roLo) return;
        fdeStrHashes.resize(fdes.size());
        uint32_t maxPcSeen[32];
        uint64_t pages[32];
        for (size_t fi = 0; fi < fdes.size(); ++fi) {
            uint32_t fsz = fdes[fi].sig.pcRange;
            if (fsz < 12) continue;
            uint64_t foff = 0;
            if (!va_to_off(fdes[fi].funcVa, foff) || foff + fsz > mf.size) continue;
            std::memset(maxPcSeen, 0, sizeof(maxPcSeen));
            uint64_t pc = fdes[fi].funcVa;
            uint32_t insnCount = fsz / 4;
            for (uint32_t idx = 0; idx < insnCount; ++idx, pc += 4) {
                uint32_t insn = read_u32(mf.data + foff + idx * 4);
                if ((insn & 0x9f000000u) == 0x90000000u) { // ADRP
                    uint32_t rd = insn & 0x1fu;
                    int64_t immlo = (insn >> 29) & 3;
                    int64_t immhi = (insn >> 5) & 0x7ffff;
                    int64_t imm = (immhi << 2) | immlo;
                    if (imm & (1LL << 20)) imm -= (1LL << 21);
                    pages[rd] = static_cast<uint64_t>(static_cast<int64_t>(pc & ~0xfffULL) + (imm << 12));
                    maxPcSeen[rd] = idx + 1;
                } else if ((insn & 0xff800000u) == 0x91000000u) { // ADD Xd, Xn, #imm12
                    uint32_t rn = (insn >> 5) & 0x1fu;
                    uint32_t tag = maxPcSeen[rn];
                    if (tag != 0 && (idx + 1 - tag) <= 8) {
                        uint64_t imm12 = (insn >> 10) & 0xfffu;
                        if ((insn >> 22) & 1u) imm12 <<= 12;
                        uint64_t targetVa = pages[rn] + imm12;
                        if (targetVa >= roLo && targetVa < roHi) {
                            uint64_t soff = 0;
                            if (va_to_off(targetVa, soff) && soff < mf.size) {
                                size_t slen = 0;
                                bool asciiOk = true;
                                size_t maxRead = std::min<size_t>(160, mf.size - soff);
                                while (slen < maxRead && mf.data[soff + slen] != 0) {
                                    uint8_t c = mf.data[soff + slen];
                                    if (c < 0x20 || c >= 0x7f) {
                                        if (c != '\n' && c != '\r' && c != '\t') { asciiOk = false; break; }
                                    }
                                    ++slen;
                                }
                                if (asciiOk && slen >= 6 && slen < maxRead && mf.data[soff + slen] == 0) {
                                    uint64_t h = fnv1a_64(mf.data + soff, slen);
                                    h ^= (slen * 0x9e3779b97f4a7c15ULL);
                                    fdeStrHashes[fi].push_back(h);
                                }
                            }
                        }
                    }
                }
            }
            auto& vec = fdeStrHashes[fi];
            if (vec.size() > 1) {
                std::sort(vec.begin(), vec.end());
                vec.erase(std::unique(vec.begin(), vec.end()), vec.end());
            }
        }
    }

private:
    void detect_mem_base() {
        // Infer imageBase automatically comparing live pointers in INIT_ARRAY / relRelative vs addends!
        if (initArrayVa) {
            uint64_t off = 0;
            if (va_to_off(initArrayVa, off) && off + 8 <= mf.size) {
                uint64_t live = read_u64(mf.data + off);
                auto it = relMap.find(initArrayVa);
                if (it != relMap.end() && live > it->second) {
                    uint64_t cand = live - it->second;
                    if ((cand & 0xfffULL) == 0 && cand >= 0x10000000ULL) {
                        imageBase = cand;
                        return;
                    }
                }
            }
        }
        std::unordered_map<uint64_t, int> votes;
        size_t checked = 0;
        for (const auto& [rOff, rAdd] : relRelative) {
            uint64_t foff = 0;
            if (!va_to_off(rOff, foff) || foff + 8 > mf.size) continue;
            uint64_t live = read_u64(mf.data + foff);
            if (live > rAdd) {
                uint64_t cand = live - rAdd;
                if ((cand & 0xfffULL) == 0 && cand >= 0x10000000ULL) {
                    if (++votes[cand] >= 16) {
                        imageBase = cand;
                        return;
                    }
                }
            }
            if (++checked >= 256) break;
        }
    }

    void extract_mem_rtti_vtables() {
        if (!memRttiVts.empty() || rwHi <= rwLo) return;
        uint64_t scanHi = (initArrayVa > rwLo && initArrayVa <= rwHi) ? initArrayVa : rwHi;
        uint64_t roStart = minVaddr + 0x100;
        uint64_t roEnd = !fdes.empty() ? fdes.front().funcVa : (textLo ? textLo : rwLo);

        auto read_zts_at = [&](uint64_t ztsVa, std::string& out) -> bool {
            if (ztsVa < roStart || ztsVa >= roEnd) return false;
            uint64_t zoff = 0;
            if (!va_to_off(ztsVa, zoff) || zoff >= mf.size) return false;
            std::string_view sv = cstr_at(zoff, std::min<uint64_t>(mf.size, zoff + 512));
            if (sv.size() < 2 || sv.size() >= 510) return false;
            char c0 = sv[0];
            if (!std::isdigit(static_cast<unsigned char>(c0)) && c0 != 'N' && c0 != 'S' && c0 != 'Z') return false;
            for (unsigned char c : sv) {
                if (c < 0x20 || c >= 0x7f) return false;
            }
            out.assign(sv.data(), sv.size());
            return true;
        };

        uint64_t cur = rwLo;
        while (cur + 24 <= scanHi) {
            uint64_t rttiVa = 0;
            if (read_ptr_at(cur + 8, rttiVa) && rttiVa >= rwLo && rttiVa < rwHi) {
                uint64_t ztsVa = 0;
                std::string zts;
                if (read_ptr_at(rttiVa + 8, ztsVa) && read_zts_at(ztsVa, zts)) {
                    uint64_t f0 = 0;
                    bool ext0 = false;
                    bool ok0 = (read_ptr_at(cur + 16, f0, &ext0) && fdeIdxByVa.count(f0)) || ext0;
                    if (ok0) {
                        uint64_t offTopOff = 0;
                        int64_t offTop = (va_to_off(cur, offTopOff) && offTopOff + 8 <= mf.size)
                                             ? read_s64(mf.data + offTopOff)
                                             : 0;
                        std::vector<uint64_t> slots;
                        uint64_t sp = cur + 16;
                        while (sp < scanHi) {
                            uint64_t fn = 0;
                            bool ext = false;
                            if (read_ptr_at(sp, fn, &ext) && fdeIdxByVa.count(fn)) {
                                slots.push_back(fn);
                                sp += 8;
                            } else if (ext) {
                                slots.push_back(0);
                                sp += 8;
                            } else {
                                break;
                            }
                        }
                        if (!slots.empty() && offTop == 0) {
                            MemRttiVt mv;
                            mv.vtVa = cur;
                            mv.rttiVa = rttiVa;
                            mv.zts = zts;
                            // Best-effort single-inheritance base class _ZTS lookup at rtti + 16
                            uint64_t baseRtti = 0;
                            if (read_ptr_at(rttiVa + 16, baseRtti) && baseRtti >= rwLo && baseRtti < rwHi) {
                                uint64_t bztsVa = 0;
                                if (read_ptr_at(baseRtti + 8, bztsVa)) {
                                    read_zts_at(bztsVa, mv.baseZts);
                                }
                            }
                            mv.slots = std::move(slots);
                            size_t idx = memRttiVts.size();
                            memRttiByZts.emplace(mv.zts, idx);
                            memRttiVts.push_back(std::move(mv));
                        }
                        cur = sp;
                        continue;
                    }
                }
            }
            cur += 8;
        }
    }

public:
    bool target_text_looks_plaintext() const {
        if (fdes.empty()) return false;
        size_t checks = 0;
        size_t okPrologue = 0;
        size_t step = std::max<size_t>(1, fdes.size() / 200);
        for (size_t i = 0; i < fdes.size() && checks < 200; i += step) {
            if (fdes[i].sig.pcRange < 8) continue;
            uint64_t off = 0;
            if (!va_to_off(fdes[i].funcVa, off) || off + 4 > mf.size) continue;
            uint32_t insn = read_u32(mf.data + off);
            ++checks;
            // Common AArch64 entry instructions: stp/sub sp, ret, b, adrp, mov, paciasp, bti
            if ((insn & 0x7f800000u) == 0x29000000u || // stp
                (insn & 0xffc003e0u) == 0xd10003e0u || // sub sp
                (insn & 0xffc00000u) == 0xa9800000u || // stp pre-index
                (insn & 0xffc00000u) == 0xa9000000u || // stp signed-offset
                insn == 0xd65f03c0u ||                  // ret
                insn == 0xd503233fu ||                  // paciasp
                (insn & 0xffffff3fu) == 0xd503241fu || // bti
                (insn & 0x9f000000u) == 0x90000000u || // adrp
                (insn & 0xfc000000u) == 0x14000000u || // b
                (insn & 0xffe0ffe0u) == 0xaa0003e0u) { // mov x, x
                ++okPrologue;
            }
        }
        return checks >= 10 && okPrologue * 3 >= checks;
    }

private:
    size_t compute_dynsym_count(uint64_t symOff) const {
        if (auto* sec = find_section(".dynsym")) {
            if (sec->size > 0) return static_cast<size_t>(sec->size / sizeof(Elf64_Sym));
        }
        // GNU_HASH walk gives exact dynamic symbol table count
        uint64_t ghOff = 0;
        if (gnuHashVa && va_to_off(gnuHashVa, ghOff) && ghOff + 16 <= mf.size) {
            uint32_t nbuckets = read_u32(mf.data + ghOff);
            uint32_t symoffset = read_u32(mf.data + ghOff + 4);
            uint32_t bloomSize = read_u32(mf.data + ghOff + 8);
            uint64_t bucketsOff = ghOff + 16 + static_cast<uint64_t>(bloomSize) * 8;
            uint64_t chainsOff = bucketsOff + static_cast<uint64_t>(nbuckets) * 4;
            if (chainsOff <= mf.size && nbuckets > 0) {
                uint32_t maxSym = 0;
                for (uint32_t b = 0; b < nbuckets; ++b) {
                    uint32_t v = read_u32(mf.data + bucketsOff + b * 4);
                    if (v > maxSym) maxSym = v;
                }
                if (maxSym >= symoffset) {
                    uint32_t idx = maxSym;
                    while (chainsOff + static_cast<uint64_t>(idx - symoffset) * 4 + 4 <= mf.size) {
                        uint32_t h = read_u32(mf.data + chainsOff + static_cast<uint64_t>(idx - symoffset) * 4);
                        if (h & 1u) return static_cast<size_t>(idx) + 1;
                        ++idx;
                    }
                }
                if (symoffset > 0) return symoffset;
            }
        }
        uint64_t shOff = 0;
        if (sysvHashVa && va_to_off(sysvHashVa, shOff) && shOff + 8 <= mf.size) {
            uint32_t nchain = read_u32(mf.data + shOff + 4);
            if (nchain > 0) return nchain;
        }
        // Upper bound from adjacent dynamic tables
        uint64_t bestVa = std::numeric_limits<uint64_t>::max();
        auto upd = [&](uint64_t v) { if (v > dynSymVa && v < bestVa) bestVa = v; };
        upd(gnuHashVa);
        upd(sysvHashVa);
        upd(versymVa);
        upd(verneedVa);
        upd(relaVa);
        upd(dynStrVa);
        if (bestVa != std::numeric_limits<uint64_t>::max()) {
            return static_cast<size_t>((bestVa - dynSymVa) / sizeof(Elf64_Sym));
        }
        (void)symOff;
        return 0;
    }

    void parse_dynsym() {
        uint64_t symOff = 0, strOff = 0;
        if (!va_to_off(dynSymVa, symOff) || !va_to_off(dynStrVa, strOff)) return;
        size_t count = compute_dynsym_count(symOff);
        uint64_t strEnd = strOff + dynStrSz;
        if (strEnd > mf.size) strEnd = mf.size;
        for (size_t i = 0; i < count; ++i) {
            size_t off = static_cast<size_t>(symOff) + i * sizeof(Elf64_Sym);
            if (off + sizeof(Elf64_Sym) > mf.size) break;
            Elf64_Sym s{};
            std::memcpy(&s, mf.data + off, sizeof(s));
            if (s.st_shndx == SHN_UNDEF || s.st_value == 0 || s.st_name >= dynStrSz) continue;
            std::string_view nm = cstr_at(strOff + s.st_name, strEnd);
            if (nm.empty()) continue;
            uint8_t stt = ELF64_ST_TYPE(s.st_info);
            if (stt == STT_FUNC || stt == STT_GNU_IFUNC) {
                dynFuncs.emplace(std::string(nm), DynFuncInfo{s.st_value, s.st_size, stt});
            } else if (stt == STT_OBJECT) {
                dynObjects.emplace(std::string(nm), DynFuncInfo{s.st_value, s.st_size, stt});
            }
        }
    }

    void parse_rela() {
        uint64_t relaOff = 0;
        if (!relaVa || !relaSz || !va_to_off(relaVa, relaOff)) return;
        size_t n = static_cast<size_t>(relaSz / (relaEnt ? relaEnt : 24));
        relRelative.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            size_t off = static_cast<size_t>(relaOff) + i * relaEnt;
            if (off + 24 > mf.size) break;
            uint64_t rOff = read_u64(mf.data + off);
            uint64_t rInfo = read_u64(mf.data + off + 8);
            int64_t rAdd = read_s64(mf.data + off + 16);
            uint32_t rType = static_cast<uint32_t>(rInfo & 0xffffffffu);
            if (rType == 0x403 /* R_AARCH64_RELATIVE */) {
                uint64_t add = static_cast<uint64_t>(rAdd);
                relRelative.emplace_back(rOff, add);
            } else if (rType == 0x101 || rType == 0x401 || rType == 0x402) {
                relExtSlots.insert(rOff);
            }
        }
        std::sort(relRelative.begin(), relRelative.end());
        relMap.reserve(relRelative.size());
        for (const auto& kv : relRelative) {
            relMap[kv.first] = kv.second;
        }
    }

    CieMeta parse_cie(uint64_t cieVa, std::unordered_map<uint64_t, CieMeta>& cache) const {
        auto it = cache.find(cieVa);
        if (it != cache.end()) return it->second;
        CieMeta m{};
        uint64_t off = 0;
        if (!va_to_off(cieVa, off) || off + 12 > mf.size) {
            cache[cieVa] = m;
            return m;
        }
        uint32_t len = read_u32(mf.data + off);
        if (len == 0 || len == 0xffffffffu) {
            cache[cieVa] = m;
            return m;
        }
        const uint8_t* body = mf.data + off + 4;
        const uint8_t* end = mf.data + std::min<size_t>(mf.size, off + 4 + len);
        if (body + 5 > end) {
            cache[cieVa] = m;
            return m;
        }
        uint32_t cieId = read_u32(body);
        if (cieId != 0) {
            cache[cieVa] = m;
            return m;
        }
        const uint8_t* cur = body + 4;
        uint8_t ver = *cur++;
        const char* aug = reinterpret_cast<const char*>(cur);
        size_t augLen = ::strnlen(aug, static_cast<size_t>(end - cur));
        cur += augLen + 1;
        if (ver >= 4) cur += 2; // address_size, segment_size
        (void)read_uleb128(cur, end); // code_align
        (void)read_sleb128(cur, end); // data_align
        if (ver == 1) {
            if (cur < end) ++cur;
        } else {
            (void)read_uleb128(cur, end);
        }
        if (augLen > 0 && aug[0] == 'z') {
            m.hasZ = true;
            uint64_t zlen = read_uleb128(cur, end);
            const uint8_t* zend = std::min(end, cur + zlen);
            for (size_t i = 1; i < augLen && cur < zend; ++i) {
                char c = aug[i];
                if (c == 'L') {
                    ++cur;
                } else if (c == 'P') {
                    uint8_t penc = *cur++;
                    uint64_t dummy = 0;
                    uint64_t cva = cieVa + static_cast<uint64_t>(cur - (mf.data + off));
                    read_eh_ptr(penc, cur, zend, cva, ehHdrVa, dummy);
                } else if (c == 'R') {
                    m.hasR = true;
                    m.rEnc = *cur++;
                }
            }
        }
        m.valid = true;
        cache[cieVa] = m;
        return m;
    }

    void parse_fdes() {
        uint64_t hdrOff = 0;
        if (!ehHdrVa || !va_to_off(ehHdrVa, hdrOff) || hdrOff + 12 > mf.size) return;
        uint8_t ver = mf.data[hdrOff];
        uint8_t ptrEnc = mf.data[hdrOff + 1];
        uint8_t cntEnc = mf.data[hdrOff + 2];
        uint8_t tblEnc = mf.data[hdrOff + 3];
        if (ver != 1 || cntEnc == EH_PE_omit || tblEnc == EH_PE_omit) return;

        const uint8_t* p = mf.data + hdrOff + 4;
        const uint8_t* mend = mf.data + mf.size;
        uint64_t ehPtrVa = 0;
        read_eh_ptr(ptrEnc, p, mend, ehHdrVa + 4, ehHdrVa, ehPtrVa);
        uint64_t fdeCnt = 0;
        read_eh_ptr(cntEnc, p, mend, ehHdrVa + static_cast<uint64_t>(p - (mf.data + hdrOff)), ehHdrVa, fdeCnt);
        if (fdeCnt == 0 || fdeCnt > 1000000) return;

        fdes.reserve(static_cast<size_t>(fdeCnt));
        std::unordered_map<uint64_t, CieMeta> cieCache;
        for (uint64_t i = 0; i < fdeCnt && p < mend; ++i) {
            uint64_t initLoc = 0, fdeVa = 0;
            uint64_t pva1 = ehHdrVa + static_cast<uint64_t>(p - (mf.data + hdrOff));
            if (!read_eh_ptr(tblEnc, p, mend, pva1, ehHdrVa, initLoc)) break;
            uint64_t pva2 = ehHdrVa + static_cast<uint64_t>(p - (mf.data + hdrOff));
            if (!read_eh_ptr(tblEnc, p, mend, pva2, ehHdrVa, fdeVa)) break;

            uint64_t fdeOff = 0;
            if (!va_to_off(fdeVa, fdeOff) || fdeOff + 16 > mf.size) continue;
            uint32_t flen = read_u32(mf.data + fdeOff);
            if (flen < 8 || flen == 0xffffffffu) continue;
            uint32_t cieBack = read_u32(mf.data + fdeOff + 4);
            if (cieBack == 0 || cieBack > fdeVa + 4) continue;
            uint64_t cieVa = (fdeVa + 4) - cieBack;
            CieMeta cie = parse_cie(cieVa, cieCache);

            const uint8_t* fcur = mf.data + fdeOff + 8;
            const uint8_t* fend = mf.data + std::min<size_t>(mf.size, fdeOff + 4 + flen);
            uint8_t rEnc = cie.hasR ? cie.rEnc : (EH_PE_pcrel | EH_PE_sdata4);
            uint64_t pcBegin = initLoc;
            uint64_t pcBeginDummy = 0;
            if (!read_eh_ptr(rEnc, fcur, fend, fdeVa + 8, ehHdrVa, pcBeginDummy)) continue;
            // Use initLoc (hdr table value) or pcBeginDummy (they match; initLoc avoids any textrel quirk)
            uint64_t pcRange = 0;
            uint8_t rangeEnc = (rEnc & 0x0fu);
            if (!read_eh_ptr(rangeEnc, fcur, fend, fdeVa, ehHdrVa, pcRange)) continue;

            if (cie.hasZ && fcur < fend) {
                uint64_t augLen = read_uleb128(fcur, fend);
                fcur = std::min(fend, fcur + augLen);
            }
            size_t cfiLen = static_cast<size_t>(fend - fcur);
            while (cfiLen > 0 && fcur[cfiLen - 1] == 0x00) --cfiLen;

            FdeSig sig;
            sig.pcRange = static_cast<uint32_t>(std::min<uint64_t>(pcRange, UINT32_MAX));
            sig.cfiLen = static_cast<uint32_t>(cfiLen);
            sig.cfiHash = cfiLen ? fnv1a_64(fcur, cfiLen) : 0;
            if (cfiLen) {
                std::memcpy(&sig.cfiPrefix, fcur, std::min<size_t>(cfiLen, 8));
            }
            fdes.push_back({pcBegin, sig});
        }
        std::sort(fdes.begin(), fdes.end(), [](const FdeEntry& a, const FdeEntry& b) {
            return a.funcVa < b.funcVa;
        });
        fdes.erase(std::unique(fdes.begin(), fdes.end(), [](const FdeEntry& a, const FdeEntry& b) {
            return a.funcVa == b.funcVa;
        }), fdes.end());
        fdeIdxByVa.reserve(fdes.size());
        for (size_t i = 0; i < fdes.size(); ++i) {
            fdeIdxByVa[fdes[i].funcVa] = i;
        }
    }

    void parse_init_array() {
        if (!initArrayVa || !initArraySz) return;
        size_t n = static_cast<size_t>(initArraySz / 8);
        initArrayFns.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            uint64_t v = 0;
            read_ptr_at(initArrayVa + i * 8, v);
            initArrayFns.push_back(v);
        }
    }

    void parse_symtab() {
        const auto* symSec = find_section(".symtab");
        const auto* strSec = find_section(".strtab");
        if (!symSec || !strSec) return;
        if (symSec->offset + symSec->size > mf.size || strSec->offset + strSec->size > mf.size) return;
        uint64_t strEnd = strSec->offset + strSec->size;
        size_t n = static_cast<size_t>(symSec->size / sizeof(Elf64_Sym));
        symFuncsByName.reserve(n / 2);
        for (size_t i = 0; i < n; ++i) {
            size_t off = static_cast<size_t>(symSec->offset) + i * sizeof(Elf64_Sym);
            Elf64_Sym s{};
            std::memcpy(&s, mf.data + off, sizeof(s));
            if (s.st_shndx == SHN_UNDEF || s.st_value == 0 || s.st_name == 0 || s.st_name >= strSec->size) continue;
            std::string_view nm = cstr_at(strSec->offset + s.st_name, strEnd);
            if (nm.empty()) continue;
            uint8_t stt = ELF64_ST_TYPE(s.st_info);
            if (stt == STT_FUNC) {
                symFuncsByName.emplace(nm, SymTabEntry{s.st_value, s.st_size, stt, nm});
            } else if (stt == STT_OBJECT) {
                if (nm.rfind("_ZTV", 0) == 0) {
                    symZtvs.push_back({s.st_value, s.st_size, stt, nm});
                } else if (nm.rfind("_ZTI", 0) == 0) {
                    symZtis.push_back({s.st_value, s.st_size, stt, nm});
                } else {
                    symObjects.push_back({s.st_value, s.st_size, stt, nm});
                }
            }
        }
    }

};

// -----------------------------------------------------------------------------
// Cross-Matcher: Maps Reference ELF VAs -> Target Stripped ELF VAs
// -----------------------------------------------------------------------------
class ElfCrossMatcher {
public:
    struct VTableSig {
        std::vector<FdeSig> sigs;
        bool operator==(const VTableSig& o) const { return sigs == o.sigs; }
    };
    struct VTableSigHash {
        size_t operator()(const VTableSig& v) const {
            uint64_t h = 14695981039346656037ULL ^ v.sigs.size();
            FdeSigHash fh;
            for (const auto& s : v.sigs) {
                h ^= fh(s) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            }
            return static_cast<size_t>(h);
        }
    };
    struct RefVt {
        uint64_t va = 0;
        std::string_view name;
        std::vector<uint64_t> funcs;
    };
    struct TargetVt {
        uint64_t va = 0;
        std::vector<uint64_t> funcs;
    };

    struct VTableInfo {
        uint64_t tgtVa = 0;
        size_t refSlots = 0;
        size_t tgtSlots = 0;
        int slotDelta = 0;
    };

    std::unordered_map<uint64_t, uint64_t> fnMap;       // ref func VA -> target func VA
    std::unordered_map<uint64_t, uint64_t> ztvMap;      // ref _ZTV VA -> target _ZTV VA
    std::unordered_map<uint64_t, VTableInfo> ztvInfoMap;
    std::unordered_map<std::string_view, uint64_t> ztvBySym; // _ZTV name -> target VA
    std::unordered_map<uint64_t, uint64_t> objMap;      // ref object VA -> target object VA
    std::unordered_set<uint64_t> vtRecoveredFns;
    std::unordered_set<uint64_t> driftBracketFns;
    std::unordered_set<uint64_t> stringAnchoredFns;
    std::unordered_set<uint64_t> rttiMatchedZtvs;
    std::unordered_map<FdeSig, uint32_t, FdeSigHash> tgtSigFreq;

    struct RefZtvSlotKey {
        uint64_t refZtvVa = 0;
        int32_t refSlot = -1;
        bool operator==(const RefZtvSlotKey& o) const {
            return refZtvVa == o.refZtvVa && refSlot == o.refSlot;
        }
    };
    struct RefZtvSlotKeyHash {
        size_t operator()(const RefZtvSlotKey& k) const {
            uint64_t h = k.refZtvVa * 0x9e3779b97f4a7c15ULL;
            h ^= static_cast<uint64_t>(static_cast<uint32_t>(k.refSlot)) + 0x517cc1b727220a95ULL;
            return static_cast<size_t>(h ^ (h >> 30));
        }
    };
    std::unordered_map<RefZtvSlotKey, int32_t, RefZtvSlotKeyHash> tgtSlotMap;
    std::unordered_map<uint64_t, std::vector<uint64_t>> tgtVtSlotsByVa;

    int32_t resolve_target_slot(uint64_t refZtvVa, int32_t refSlot, uint64_t tgtFnVa) const {
        if (refSlot < 0) return -1;
        if (refZtvVa) {
            auto sit = tgtSlotMap.find({refZtvVa, refSlot});
            if (sit != tgtSlotMap.end()) return sit->second;
            if (tgtFnVa) {
                auto zit = ztvMap.find(refZtvVa);
                if (zit != ztvMap.end()) {
                    auto vit = tgtVtSlotsByVa.find(zit->second);
                    if (vit != tgtVtSlotsByVa.end()) {
                        const auto& slots = vit->second;
                        int32_t bestSlot = -1;
                        int32_t bestDist = std::numeric_limits<int32_t>::max();
                        for (size_t k = 0; k < slots.size(); ++k) {
                            if (slots[k] == tgtFnVa) {
                                int32_t dist = std::abs(static_cast<int32_t>(k) - refSlot);
                                if (dist < bestDist) {
                                    bestDist = dist;
                                    bestSlot = static_cast<int32_t>(k);
                                }
                            }
                        }
                        if (bestSlot >= 0) return bestSlot;
                    }
                }
            }
            auto infoIt = ztvInfoMap.find(refZtvVa);
            if (infoIt != ztvInfoMap.end() && infoIt->second.slotDelta == 0) {
                return refSlot;
            }
        }
        return -1;
    }

    struct TargetOnlyVt {
        uint64_t vtVa = 0;
        std::string zts;
        std::string baseZts;
        std::vector<uint64_t> slots;
    };
    std::vector<TargetOnlyVt> targetOnlyVts;

    size_t anchorCount = 0;
    size_t vtableMatchedCount = 0;
    size_t rttiVtMatchedCount = 0;
    size_t stringAnchorCount = 0;
    size_t vtSlotRecoveredCount = 0;
    size_t driftBracketCount = 0;
    size_t fdeMatchedCount = 0;
    size_t targetVTableBlockCount = 0;
    bool targetPlaintext = false;

    void match(ElfImage& refElf, ElfImage& tgtElf) {
        targetPlaintext = tgtElf.target_text_looks_plaintext();
        tgtSigFreq.reserve(tgtElf.fdes.size());
        for (const auto& f : tgtElf.fdes) ++tgtSigFreq[f.sig];

        // 1. Collect candidate anchors as (rf_fde_idx, st_fde_idx, weight)
        struct Anchor { size_t ri; size_t si; int weight; };
        std::vector<Anchor> rawAnchors;

        // 1a. Exported .dynsym functions with matching names & sizes
        for (const auto& [name, stSym] : tgtElf.dynFuncs) {
            auto it = refElf.dynFuncs.find(name);
            if (it == refElf.dynFuncs.end()) continue;
            const auto& rfSym = it->second;
            fnMap[rfSym.va] = stSym.va;
            auto rfIt = refElf.fdeIdxByVa.find(rfSym.va);
            auto stIt = tgtElf.fdeIdxByVa.find(stSym.va);
            if (rfIt != refElf.fdeIdxByVa.end() && stIt != tgtElf.fdeIdxByVa.end()) {
                if (rfSym.size == stSym.size ||
                    refElf.fdes[rfIt->second].sig.pcRange == tgtElf.fdes[stIt->second].sig.pcRange) {
                    rawAnchors.push_back({rfIt->second, stIt->second, 5});
                }
            }
        }
        // Exported objects (_ZTV/_ZTI/data globals)
        for (const auto& [name, stObj] : tgtElf.dynObjects) {
            auto it = refElf.dynObjects.find(name);
            if (it != refElf.dynObjects.end()) {
                objMap[it->second.va] = stObj.va;
                if (name.rfind("_ZTV", 0) == 0) {
                    ztvMap[it->second.va] = stObj.va;
                }
            }
        }

        // 1b. Direct plaintext _ZTS RTTI primary vtable matching (memory dumps / unencrypted .rodata)
        if (!tgtElf.memRttiByZts.empty() && !refElf.symZtvs.empty()) {
            for (const auto& ztv : refElf.symZtvs) {
                if (ztv.name.size() <= 4 || ztv.name.rfind("_ZTV", 0) != 0) continue;
                std::string key(ztv.name.substr(4));
                auto mit = tgtElf.memRttiByZts.find(key);
                if (mit == tgtElf.memRttiByZts.end()) continue;
                const auto& mv = tgtElf.memRttiVts[mit->second];
                if (!ztvMap.count(ztv.va)) {
                    ztvMap[ztv.va] = mv.vtVa;
                    ++vtableMatchedCount;
                }
                ztvBySym[ztv.name] = mv.vtVa;
                rttiMatchedZtvs.insert(ztv.va);
                ++rttiVtMatchedCount;

                std::vector<uint64_t> rSlots;
                uint64_t cur = ztv.va + 16, end = ztv.va + ztv.size;
                while (cur < end) {
                    uint64_t v = 0;
                    if (refElf.read_ptr_at(cur, v) && refElf.fdeIdxByVa.count(v)) {
                        rSlots.push_back(v);
                        cur += 8;
                    } else if (refElf.relExtSlots.count(cur)) {
                        rSlots.push_back(0);
                        cur += 8;
                    } else {
                        break;
                    }
                }
                if (rSlots.size() == mv.slots.size()) {
                    for (size_t s = 0; s < rSlots.size(); ++s) {
                        if (!rSlots[s] || !mv.slots[s]) continue;
                        auto rit = refElf.fdeIdxByVa.find(rSlots[s]);
                        auto tit = tgtElf.fdeIdxByVa.find(mv.slots[s]);
                        if (rit != refElf.fdeIdxByVa.end() && tit != tgtElf.fdeIdxByVa.end()) {
                            const FdeSig& rs = refElf.fdes[rit->second].sig;
                            const FdeSig& ts = tgtElf.fdes[tit->second].sig;
                            if (rs.pcRange >= 20 && rs == ts) {
                                rawAnchors.push_back({rit->second, tit->second, 4});
                            }
                        }
                    }
                }
            }
        }

        // 1c. Plaintext .text ADRP+ADD .rodata String-Xref unique anchors!
        if (targetPlaintext && refElf.has_plaintext_rodata() && tgtElf.has_plaintext_rodata()) {
            refElf.extract_fde_string_refs();
            tgtElf.extract_fde_string_refs();
            std::unordered_map<uint64_t, std::pair<uint32_t, size_t>> rfStr, stStr;
            for (size_t ri = 0; ri < refElf.fdeStrHashes.size(); ++ri) {
                for (uint64_t h : refElf.fdeStrHashes[ri]) {
                    auto& p = rfStr[h];
                    ++p.first;
                    p.second = ri;
                }
            }
            for (size_t si = 0; si < tgtElf.fdeStrHashes.size(); ++si) {
                for (uint64_t h : tgtElf.fdeStrHashes[si]) {
                    auto& p = stStr[h];
                    ++p.first;
                    p.second = si;
                }
            }
            // Match pairs sharing a globally unique literal string (check consistent order via LIS afterward)
            std::unordered_map<uint64_t, uint32_t> pairVotes; // packed (ri << 32 | si)
            for (const auto& [h, rp] : rfStr) {
                if (rp.first != 1) continue;
                auto it = stStr.find(h);
                if (it != stStr.end() && it->second.first == 1) {
                    uint64_t key = (static_cast<uint64_t>(rp.second) << 32) | static_cast<uint32_t>(it->second.second);
                    ++pairVotes[key];
                }
            }
            for (const auto& [pk, vc] : pairVotes) {
                size_t ri = static_cast<size_t>(pk >> 32);
                size_t si = static_cast<size_t>(pk & 0xffffffffu);
                const FdeSig& rs = refElf.fdes[ri].sig;
                const FdeSig& ts = tgtElf.fdes[si].sig;
                // Require either multiple shared unique strings OR size/CFI compatibility to filter accidental template collisions
                uint32_t mn = std::min(rs.pcRange, ts.pcRange);
                uint32_t mx = std::max(rs.pcRange, ts.pcRange);
                if (vc >= 2 || (mn > 0 && mx <= mn * 3)) {
                    rawAnchors.push_back({ri, si, 4});
                    stringAnchoredFns.insert(refElf.fdes[ri].funcVa);
                    ++stringAnchorCount;
                }
            }
        }

        // 1d. Globally unique 1-to-1 non-trivial FDE signatures across whole binaries
        {
            std::unordered_map<FdeSig, std::pair<uint32_t, size_t>, FdeSigHash> rfGlobalCnt, stGlobalCnt;
            rfGlobalCnt.reserve(refElf.fdes.size());
            stGlobalCnt.reserve(tgtElf.fdes.size());
            for (size_t i = 0; i < refElf.fdes.size(); ++i) {
                auto& p = rfGlobalCnt[refElf.fdes[i].sig];
                ++p.first;
                p.second = i;
            }
            for (size_t j = 0; j < tgtElf.fdes.size(); ++j) {
                auto& p = stGlobalCnt[tgtElf.fdes[j].sig];
                ++p.first;
                p.second = j;
            }
            for (const auto& [sig, rc] : rfGlobalCnt) {
                if (rc.first != 1 || sig.pcRange < 24 || sig.cfiLen < 4) continue;
                auto it = stGlobalCnt.find(sig);
                if (it != stGlobalCnt.end() && it->second.first == 1) {
                    rawAnchors.push_back({rc.second, it->second.second, 3});
                }
            }
        }

        // 1c. .init_array LCS alignment
        align_init_array(refElf, tgtElf, rawAnchors);

        // 1d. Strict VTable (_ZTV) matching via .rela.dyn
        match_vtables(refElf, tgtElf, rawAnchors);

        // 2. Strict monotonic filtering (O(N log N) LIS)
        std::sort(rawAnchors.begin(), rawAnchors.end(), [](const Anchor& a, const Anchor& b) {
            if (a.ri != b.ri) return a.ri < b.ri;
            return a.weight > b.weight;
        });
        std::vector<std::pair<size_t, size_t>> pts;
        pts.reserve(rawAnchors.size());
        for (const auto& a : rawAnchors) {
            if (!pts.empty() && pts.back().first == a.ri) continue;
            pts.emplace_back(a.ri, a.si);
        }

        std::vector<std::pair<size_t, size_t>> lis;
        if (!pts.empty()) {
            std::vector<size_t> tails;
            std::vector<size_t> tailIdx;
            std::vector<ssize_t> prev(pts.size(), -1);
            for (size_t k = 0; k < pts.size(); ++k) {
                size_t si = pts[k].second;
                auto it = std::lower_bound(tails.begin(), tails.end(), si);
                size_t p = static_cast<size_t>(it - tails.begin());
                if (p == tails.size()) {
                    tails.push_back(si);
                    tailIdx.push_back(k);
                } else {
                    tails[p] = si;
                    tailIdx[p] = k;
                }
                if (p > 0) prev[k] = static_cast<ssize_t>(tailIdx[p - 1]);
            }
            for (ssize_t cur = static_cast<ssize_t>(tailIdx.back()); cur >= 0; cur = prev[static_cast<size_t>(cur)]) {
                lis.push_back(pts[static_cast<size_t>(cur)]);
            }
            std::reverse(lis.begin(), lis.end());
        }
        anchorCount = lis.size();

        fnMap.reserve(refElf.fdes.size());
        for (const auto& [ri, si] : lis) {
            fnMap[refElf.fdes[ri].funcVa] = tgtElf.fdes[si].funcVa;
        }

        // 3. Inter-anchor FDE gap alignment (exact fast path + recursive local unique split + banded DP)
        if (!refElf.fdes.empty() && !tgtElf.fdes.empty()) {
            // Left sentinel & right sentinel around all FDEs
            if (lis.empty()) {
                align_gap(refElf, tgtElf, 0, refElf.fdes.size(), 0, tgtElf.fdes.size());
            } else {
                if (lis.front().first > 0 && lis.front().second > 0) {
                    align_gap(refElf, tgtElf, 0, lis.front().first, 0, lis.front().second);
                }
                for (size_t k = 0; k + 1 < lis.size(); ++k) {
                    size_t r1 = lis[k].first + 1, r2 = lis[k + 1].first;
                    size_t s1 = lis[k].second + 1, s2 = lis[k + 1].second;
                    if (r1 < r2 && s1 < s2) {
                        align_gap(refElf, tgtElf, r1, r2, s1, s2);
                    }
                }
                size_t rl = lis.back().first + 1, sl = lis.back().second + 1;
                if (rl < refElf.fdes.size() && sl < tgtElf.fdes.size()) {
                    align_gap(refElf, tgtElf, rl, refElf.fdes.size(), sl, tgtElf.fdes.size());
                }
            }
        }
        propagate_vtables(refElf, tgtElf);
        refine_drifted_gaps(refElf, tgtElf);
        fdeMatchedCount = 0;
        for (const auto& f : refElf.fdes) {
            if (fnMap.count(f.funcVa)) ++fdeMatchedCount;
        }
        vtableMatchedCount = ztvMap.size();
    }

    uint64_t lookup_fn(uint64_t refVa) const {
        auto it = fnMap.find(refVa);
        return it != fnMap.end() ? it->second : 0;
    }

private:
    template <typename AnchorVec>
    void align_init_array(const ElfImage& refElf, const ElfImage& tgtElf, AnchorVec& out) {
        size_t n = refElf.initArrayFns.size();
        size_t m = tgtElf.initArrayFns.size();
        if (n == 0 || m == 0 || n * m > 2000000) return;
        std::vector<int> dp((n + 1) * (m + 1), 0);
        auto at = [&](size_t i, size_t j) -> int& { return dp[i * (m + 1) + j]; };
        auto sig_of = [](const ElfImage& elf, uint64_t va, FdeSig& s) -> bool {
            if (!va) return false;
            auto it = elf.fdeIdxByVa.find(va);
            if (it == elf.fdeIdxByVa.end()) return false;
            s = elf.fdes[it->second].sig;
            return true;
        };
        for (size_t i = n; i-- > 0;) {
            FdeSig rs{};
            bool hasR = sig_of(refElf, refElf.initArrayFns[i], rs);
            for (size_t j = m; j-- > 0;) {
                FdeSig ss{};
                if (hasR && sig_of(tgtElf, tgtElf.initArrayFns[j], ss) && rs == ss) {
                    at(i, j) = 1 + at(i + 1, j + 1);
                } else {
                    at(i, j) = std::max(at(i + 1, j), at(i, j + 1));
                }
            }
        }
        size_t i = 0, j = 0;
        while (i < n && j < m) {
            FdeSig rs{}, ss{};
            if (sig_of(refElf, refElf.initArrayFns[i], rs) &&
                sig_of(tgtElf, tgtElf.initArrayFns[j], ss) && rs == ss) {
                size_t ri = refElf.fdeIdxByVa.at(refElf.initArrayFns[i]);
                size_t si = tgtElf.fdeIdxByVa.at(tgtElf.initArrayFns[j]);
                out.push_back({ri, si, 2});
                ++i;
                ++j;
            } else if (at(i + 1, j) >= at(i, j + 1)) {
                ++i;
            } else {
                ++j;
            }
        }
    }

    template <typename AnchorVec>
    void match_vtables(const ElfImage& refElf, const ElfImage& tgtElf, AnchorVec& out) {
        if (refElf.symZtvs.empty() || tgtElf.relRelative.empty()) return;

        std::unordered_map<VTableSig, std::vector<RefVt>, VTableSigHash> rfGroups;
        for (const auto& ztv : refElf.symZtvs) {
            VTableSig vs;
            RefVt rv;
            rv.va = ztv.va;
            rv.name = ztv.name;
            uint64_t endVa = ztv.va + ztv.size;
            for (uint64_t slot = ztv.va; slot < endVa; slot += 8) {
                uint64_t fva = 0;
                if (refElf.read_ptr_at(slot, fva)) {
                    auto it = refElf.fdeIdxByVa.find(fva);
                    if (it != refElf.fdeIdxByVa.end()) {
                        rv.funcs.push_back(fva);
                        vs.sigs.push_back(refElf.fdes[it->second].sig);
                    }
                }
            }
            if (vs.sigs.size() >= 2) {
                rfGroups[std::move(vs)].push_back(std::move(rv));
            }
        }

        // Scan target R_AARCH64_RELATIVE in RW data range for RTTI + consecutive text FDE pointers
        const auto& rels = tgtElf.relRelative;
        std::unordered_map<VTableSig, std::vector<TargetVt>, VTableSigHash> stGroups;
        uint64_t rwLo = tgtElf.rwLo ? tgtElf.rwLo : 0;
        uint64_t rwHi = (tgtElf.initArrayVa > rwLo && tgtElf.initArrayVa <= tgtElf.rwHi)
                            ? tgtElf.initArrayVa
                            : tgtElf.rwHi;

        for (size_t idx = 0; idx < rels.size(); ++idx) {
            uint64_t off = rels[idx].first;
            uint64_t rttiCand = rels[idx].second;
            if (rwLo && (off < rwLo || off >= rwHi)) continue;
            if (rwLo && (rttiCand < rwLo || rttiCand >= tgtElf.rwHi)) continue;
            // RTTI pointer precedes virtual slots
            VTableSig vs;
            TargetVt tv;
            tv.va = off - 8;
            uint64_t cur = off + 8;
            size_t j = idx + 1;
            while (j < rels.size() && rels[j].first == cur) {
                auto it = tgtElf.fdeIdxByVa.find(rels[j].second);
                if (it == tgtElf.fdeIdxByVa.end()) break;
                tv.funcs.push_back(rels[j].second);
                vs.sigs.push_back(tgtElf.fdes[it->second].sig);
                cur += 8;
                ++j;
            }
            if (vs.sigs.size() >= 2) {
                stGroups[std::move(vs)].push_back(std::move(tv));
            }
        }

        for (auto& [vs, rlist] : rfGroups) {
            auto sit = stGroups.find(vs);
            if (sit == stGroups.end()) continue;
            auto& slist = sit->second;
            if (rlist.size() == slist.size() && (rlist.size() == 1 || rlist.size() <= 8)) {
                std::sort(rlist.begin(), rlist.end(), [](const RefVt& a, const RefVt& b) { return a.va < b.va; });
                std::sort(slist.begin(), slist.end(), [](const TargetVt& a, const TargetVt& b) { return a.va < b.va; });
                for (size_t i = 0; i < rlist.size(); ++i) {
                    ztvMap[rlist[i].va] = slist[i].va;
                    if (!rlist[i].name.empty()) ztvBySym[rlist[i].name] = slist[i].va;
                    ++vtableMatchedCount;
                    for (size_t f = 0; f < rlist[i].funcs.size(); ++f) {
                        uint64_t rfn = rlist[i].funcs[f];
                        uint64_t sfn = slist[i].funcs[f];
                        auto rit = refElf.fdeIdxByVa.find(rfn);
                        auto stit = tgtElf.fdeIdxByVa.find(sfn);
                        if (rit != refElf.fdeIdxByVa.end() && stit != tgtElf.fdeIdxByVa.end()) {
                            if (refElf.fdes[rit->second].sig.pcRange >= 16) {
                                out.push_back({rit->second, stit->second, 1});
                            }
                        }
                    }
                }
            }
        }
    }

    uint32_t sig_weight(const FdeSig& s) const {
        auto it = tgtSigFreq.find(s);
        uint32_t f = (it != tgtSigFreq.end()) ? it->second : 1000;
        if (f <= 2) return 1000;
        if (f <= 10) return 300;
        if (f <= 50) return 80;
        if (f <= 300) return 20;
        return 4;
    }

    bool is_boilerplate_stub(const FdeSig& s) const {
        if (s.pcRange > 24) return false;
        auto it = tgtSigFreq.find(s);
        return it != tgtSigFreq.end() && it->second > 200;
    }

    void align_gap(const ElfImage& refElf, const ElfImage& tgtElf,
                   size_t r1, size_t r2, size_t s1, size_t s2) {
        size_t dr = r2 - r1;
        size_t ds = s2 - s1;
        if (dr == 0 || ds == 0) return;

        // Fast exact 1-to-1 path
        if (dr == ds) {
            bool allEq = true;
            for (size_t d = 0; d < dr; ++d) {
                if (refElf.fdes[r1 + d].sig != tgtElf.fdes[s1 + d].sig) {
                    allEq = false;
                    break;
                }
            }
            if (allEq) {
                for (size_t d = 0; d < dr; ++d) {
                    fnMap[refElf.fdes[r1 + d].funcVa] = tgtElf.fdes[s1 + d].funcVa;
                }
                return;
            }
        }

        // Inverse-frequency weighted LCS DP with Drift Precision Guard
        if (dr * ds <= 2000000ULL) {
            std::vector<uint32_t> dp((dr + 1) * (ds + 1), 0);
            auto at = [&](size_t i, size_t j) -> uint32_t& { return dp[i * (ds + 1) + j]; };
            for (size_t i = dr; i-- > 0;) {
                const FdeSig& rsig = refElf.fdes[r1 + i].sig;
                uint32_t w = sig_weight(rsig);
                for (size_t j = ds; j-- > 0;) {
                    if (rsig == tgtElf.fdes[s1 + j].sig) {
                        at(i, j) = w + at(i + 1, j + 1);
                    } else {
                        uint32_t a = at(i + 1, j), b = at(i, j + 1);
                        at(i, j) = (a >= b ? a : b);
                    }
                }
            }
            bool highDrift = (dr != ds) && ((ds > dr + 4 && ds * 10 > dr * 11) || (dr > ds + 4 && dr * 10 > ds * 11));
            std::vector<std::pair<size_t, size_t>> matchedPairs;
            size_t i = 0, j = 0;
            while (i < dr && j < ds) {
                if (refElf.fdes[r1 + i].sig == tgtElf.fdes[s1 + j].sig) {
                    matchedPairs.emplace_back(i, j);
                    ++i;
                    ++j;
                } else if (at(i + 1, j) >= at(i, j + 1)) {
                    ++i;
                } else {
                    ++j;
                }
            }
            for (size_t k = 0; k < matchedPairs.size(); ++k) {
                auto [mi, mj] = matchedPairs[k];
                if (highDrift && is_boilerplate_stub(refElf.fdes[r1 + mi].sig)) {
                    // Only keep generic short getter stubs inside diverged gaps when directly contiguous to another match!
                    bool contiguousLeft = (k > 0 && matchedPairs[k - 1].first + 1 == mi && matchedPairs[k - 1].second + 1 == mj);
                    bool contiguousRight = (k + 1 < matchedPairs.size() && matchedPairs[k + 1].first == mi + 1 && matchedPairs[k + 1].second == mj + 1);
                    if (!contiguousLeft && !contiguousRight) continue;
                }
                fnMap[refElf.fdes[r1 + mi].funcVa] = tgtElf.fdes[s1 + mj].funcVa;
            }
            return;
        }

        // Larger gaps: split using locally unique FDE signatures in monotonic LIS order!
        std::unordered_map<FdeSig, std::pair<uint32_t, size_t>, FdeSigHash> rfCnt, stCnt;
        rfCnt.reserve(dr);
        stCnt.reserve(ds);
        for (size_t i = r1; i < r2; ++i) {
            auto& p = rfCnt[refElf.fdes[i].sig];
            ++p.first;
            p.second = i;
        }
        for (size_t j = s1; j < s2; ++j) {
            auto& p = stCnt[tgtElf.fdes[j].sig];
            ++p.first;
            p.second = j;
        }
        std::vector<std::pair<size_t, size_t>> pivots;
        for (const auto& [sig, rc] : rfCnt) {
            if (rc.first != 1) continue;
            auto it = stCnt.find(sig);
            if (it != stCnt.end() && it->second.first == 1) {
                pivots.emplace_back(rc.second, it->second.second);
            }
        }
        std::sort(pivots.begin(), pivots.end());
        // LIS on pivots
        std::vector<std::pair<size_t, size_t>> lis;
        if (!pivots.empty()) {
            std::vector<size_t> tails, tailIdx;
            std::vector<ssize_t> prev(pivots.size(), -1);
            for (size_t k = 0; k < pivots.size(); ++k) {
                size_t si = pivots[k].second;
                auto it = std::lower_bound(tails.begin(), tails.end(), si);
                size_t p = static_cast<size_t>(it - tails.begin());
                if (p == tails.size()) {
                    tails.push_back(si);
                    tailIdx.push_back(k);
                } else {
                    tails[p] = si;
                    tailIdx[p] = k;
                }
                if (p > 0) prev[k] = static_cast<ssize_t>(tailIdx[p - 1]);
            }
            for (ssize_t cur = static_cast<ssize_t>(tailIdx.back()); cur >= 0; cur = prev[static_cast<size_t>(cur)]) {
                lis.push_back(pivots[static_cast<size_t>(cur)]);
            }
            std::reverse(lis.begin(), lis.end());
        }
        if (lis.empty()) return;
        size_t pr = r1, ps = s1;
        for (const auto& [ri, si] : lis) {
            fnMap[refElf.fdes[ri].funcVa] = tgtElf.fdes[si].funcVa;
            if (ri > pr && si > ps) align_gap(refElf, tgtElf, pr, ri, ps, si);
            pr = ri + 1;
            ps = si + 1;
        }
        if (r2 > pr && s2 > ps) align_gap(refElf, tgtElf, pr, r2, ps, s2);
    }

    // RTTI-bounded VTable matching across __cxa_pure_virtual & version-drifted virtual slot insertions
    void propagate_vtables(const ElfImage& refElf, const ElfImage& tgtElf) {
        if (refElf.symZtvs.empty() || tgtElf.relRelative.empty()) return;
        uint64_t rwLo = tgtElf.rwLo ? tgtElf.rwLo : 0;
        uint64_t rwHi = (tgtElf.initArrayVa > rwLo && tgtElf.initArrayVa <= tgtElf.rwHi)
                            ? tgtElf.initArrayVa
                            : tgtElf.rwHi;

        struct FullVt {
            uint64_t va = 0;
            uint64_t rtti = 0;
            std::vector<uint64_t> slots; // 0 = external/pure_virtual
        };
        std::vector<FullVt> tgtVts;
        if (!tgtElf.memRttiVts.empty()) {
            tgtVts.reserve(tgtElf.memRttiVts.size());
            for (const auto& mv : tgtElf.memRttiVts) {
                tgtVts.push_back({mv.vtVa, mv.rttiVa, mv.slots});
            }
        } else {
            std::vector<uint64_t> allKeys;
            allKeys.reserve(tgtElf.relRelative.size() + tgtElf.relExtSlots.size());
            for (const auto& [off, _] : tgtElf.relRelative) {
                if (!rwLo || (off >= rwLo && off < rwHi)) allKeys.push_back(off);
            }
            for (uint64_t off : tgtElf.relExtSlots) {
                if (!rwLo || (off >= rwLo && off < rwHi)) allKeys.push_back(off);
            }
            std::sort(allKeys.begin(), allKeys.end());
            allKeys.erase(std::unique(allKeys.begin(), allKeys.end()), allKeys.end());

            uint64_t usedUntil = 0;
            for (uint64_t k : allKeys) {
                if (k < usedUntil) continue;
                auto rit = tgtElf.relMap.find(k);
                if (rit == tgtElf.relMap.end()) continue;
                uint64_t rtti = rit->second;
                if (rwLo && (rtti < rwLo || rtti >= tgtElf.rwHi)) continue;
                auto fit1 = tgtElf.relMap.find(k + 8);
                bool firstFnOk = (fit1 != tgtElf.relMap.end() && tgtElf.fdeIdxByVa.count(fit1->second)) ||
                                 tgtElf.relExtSlots.count(k + 8);
                if (!firstFnOk) continue;

                FullVt vt;
                vt.va = k - 8;
                vt.rtti = rtti;
                uint64_t cur = k + 8;
                while (true) {
                    auto sit = tgtElf.relMap.find(cur);
                    if (sit != tgtElf.relMap.end() && tgtElf.fdeIdxByVa.count(sit->second)) {
                        vt.slots.push_back(sit->second);
                        cur += 8;
                    } else if (tgtElf.relExtSlots.count(cur)) {
                        vt.slots.push_back(0);
                        cur += 8;
                    } else {
                        break;
                    }
                }
                if (!vt.slots.empty()) {
                    tgtVts.push_back(std::move(vt));
                    usedUntil = cur;
                }
            }
        }
        targetVTableBlockCount = tgtVts.size();

        // Build reverse index: target fn -> candidate FullVt indices + how many vtables share that fn
        std::unordered_map<uint64_t, std::vector<size_t>> vtIndicesByTgtFn;
        for (size_t vi = 0; vi < tgtVts.size(); ++vi) {
            for (uint64_t f : tgtVts[vi].slots) {
                if (f != 0) vtIndicesByTgtFn[f].push_back(vi);
            }
        }
        for (auto& [_, vec] : vtIndicesByTgtFn) {
            std::sort(vec.begin(), vec.end());
            vec.erase(std::unique(vec.begin(), vec.end()), vec.end());
        }

        auto extract_ref_slots = [&](uint64_t symVa, uint64_t symSz) -> std::vector<uint64_t> {
            std::vector<uint64_t> res;
            uint64_t cur = symVa + 16;
            uint64_t end = symVa + symSz;
            while (cur < end) {
                uint64_t v = 0;
                if (refElf.read_ptr_at(cur, v) && refElf.fdeIdxByVa.count(v)) {
                    res.push_back(v);
                    cur += 8;
                } else if (refElf.relExtSlots.count(cur)) {
                    res.push_back(0);
                    cur += 8;
                } else {
                    break; // Stop at secondary vtable inside same _ZTV
                }
            }
            return res;
        };

        std::unordered_map<uint64_t, size_t> tgtVtByVa;
        tgtVtByVa.reserve(tgtVts.size());
        for (size_t vi = 0; vi < tgtVts.size(); ++vi) tgtVtByVa[tgtVts[vi].va] = vi;

        for (const auto& ztv : refElf.symZtvs) {
            auto rSlots = extract_ref_slots(ztv.va, ztv.size);
            if (rSlots.empty()) continue;

            size_t bestVi = std::numeric_limits<size_t>::max();
            auto knownIt = ztvMap.find(ztv.va);
            if (knownIt != ztvMap.end()) {
                auto vit = tgtVtByVa.find(knownIt->second);
                if (vit != tgtVtByVa.end()) bestVi = vit->second;
            }

            if (bestVi == std::numeric_limits<size_t>::max()) {
                // Inverse-vtable-frequency weighted matching (class-unique methods dominate over shared base methods!)
                std::unordered_map<size_t, int64_t> scores;
                std::unordered_map<size_t, uint32_t> hits;
                uint32_t mappedCnt = 0;
                for (size_t i = 0; i < rSlots.size(); ++i) {
                    if (rSlots[i] == 0) continue;
                    uint64_t tfn = lookup_fn(rSlots[i]);
                    if (!tfn) continue;
                    ++mappedCnt;
                    auto it = vtIndicesByTgtFn.find(tfn);
                    if (it == vtIndicesByTgtFn.end()) continue;
                    size_t freq = it->second.size();
                    int64_t w = (freq == 1) ? 2000 : (freq <= 3) ? 400 : (freq <= 10) ? 100 : (freq <= 30) ? 25 : 4;
                    if (i == 0 || i == 1) w += 150; // destructor slots strong primary-vtable indicator!
                    for (size_t vi : it->second) {
                        scores[vi] += w;
                        ++hits[vi];
                    }
                }
                if (mappedCnt >= 2 && !scores.empty()) {
                    int64_t topScore = -1, secondScore = -1;
                    size_t cand = std::numeric_limits<size_t>::max();
                    for (const auto& [vi, sc] : scores) {
                        uint32_t h = hits[vi];
                        if (h < 2 || h * 3 < mappedCnt) continue;
                        // Bonus for similar total slot count
                        int diff = std::abs(static_cast<int>(tgtVts[vi].slots.size()) - static_cast<int>(rSlots.size()));
                        int64_t adj = sc - static_cast<int64_t>(diff) * 15;
                        if (adj > topScore) {
                            secondScore = topScore;
                            topScore = adj;
                            cand = vi;
                        } else if (adj > secondScore) {
                            secondScore = adj;
                        }
                    }
                    // Accept if high confidence score (either unique slot or dominant over runner-up)
                    if (cand != std::numeric_limits<size_t>::max() &&
                        (topScore >= 400 || (topScore >= 50 && topScore > secondScore + 30))) {
                        bestVi = cand;
                    }
                }
            }

            if (bestVi != std::numeric_limits<size_t>::max()) {
                const auto& tv = tgtVts[bestVi];
                if (!ztvMap.count(ztv.va)) {
                    ztvMap[ztv.va] = tv.va;
                    ++vtableMatchedCount;
                }
                if (!ztv.name.empty()) ztvBySym[ztv.name] = tv.va;
                tgtVtSlotsByVa.emplace(tv.va, tv.slots);
                VTableInfo info;
                info.tgtVa = tv.va;
                info.refSlots = rSlots.size();
                info.tgtSlots = tv.slots.size();
                info.slotDelta = static_cast<int>(tv.slots.size()) - static_cast<int>(rSlots.size());
                ztvInfoMap[ztv.va] = info;

                // Virtual slot sequence alignment: recover virtual methods whose code size changed between versions!
                std::vector<std::pair<size_t, size_t>> slotAnchors;
                size_t nr = rSlots.size(), nt = tv.slots.size();
                if (nr <= 512 && nt <= 512) {
                    std::vector<uint32_t> sdp((nr + 1) * (nt + 1), 0);
                    auto sat = [&](size_t i, size_t j) -> uint32_t& { return sdp[i * (nt + 1) + j]; };
                    auto slot_score = [&](size_t i, size_t j) -> uint32_t {
                        uint64_t rfn = rSlots[i], tfn = tv.slots[j];
                        if (rfn == 0 && tfn == 0) return 50;
                        if (rfn == 0 || tfn == 0) return 0;
                        if (lookup_fn(rfn) == tfn) return 500;
                        auto rit = refElf.fdeIdxByVa.find(rfn);
                        auto tit = tgtElf.fdeIdxByVa.find(tfn);
                        if (rit != refElf.fdeIdxByVa.end() && tit != tgtElf.fdeIdxByVa.end()) {
                            if (refElf.fdes[rit->second].sig == tgtElf.fdes[tit->second].sig &&
                                refElf.fdes[rit->second].sig.pcRange >= 16) {
                                return 200;
                            }
                        }
                        return 0;
                    };
                    for (size_t i = nr; i-- > 0;) {
                        for (size_t j = nt; j-- > 0;) {
                            uint32_t sc = slot_score(i, j);
                            uint32_t best = std::max(sat(i + 1, j), sat(i, j + 1));
                            if (sc > 0) best = std::max(best, sc + sat(i + 1, j + 1));
                            sat(i, j) = best;
                        }
                    }
                    size_t i = 0, j = 0;
                    while (i < nr && j < nt) {
                        uint32_t sc = slot_score(i, j);
                        if (sc > 0 && sat(i, j) == sc + sat(i + 1, j + 1)) {
                            slotAnchors.emplace_back(i, j);
                            tgtSlotMap[{ztv.va, static_cast<int32_t>(i)}] = static_cast<int32_t>(j);
                            if (rSlots[i] && tv.slots[j] && sc >= 200 && !fnMap.count(rSlots[i])) {
                                fnMap[rSlots[i]] = tv.slots[j];
                                vtRecoveredFns.insert(rSlots[i]);
                                ++vtSlotRecoveredCount;
                            }
                            ++i;
                            ++j;
                        } else if (sat(i + 1, j) >= sat(i, j + 1)) {
                            ++i;
                        } else {
                            ++j;
                        }
                    }
                    // Recover strictly 1-to-1 bracketed modified virtual methods (and map slot indices even on larger equal blocks)!
                    for (size_t k = 0; k + 1 < slotAnchors.size(); ++k) {
                        auto [ra, sa] = slotAnchors[k];
                        auto [rb, sb] = slotAnchors[k + 1];
                        if (rb - ra == sb - sa && rb - ra >= 2 && rb - ra <= 16) {
                            for (size_t d = 1; d < rb - ra; ++d) {
                                tgtSlotMap[{ztv.va, static_cast<int32_t>(ra + d)}] = static_cast<int32_t>(sa + d);
                                if (rb - ra <= 4) {
                                    uint64_t rf = rSlots[ra + d];
                                    uint64_t sf = tv.slots[sa + d];
                                    if (rf && sf && !fnMap.count(rf)) {
                                        fnMap[rf] = sf;
                                        vtRecoveredFns.insert(rf);
                                        ++vtSlotRecoveredCount;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (!tgtElf.memRttiVts.empty()) {
            std::unordered_set<uint64_t> matchedTgtVts;
            matchedTgtVts.reserve(ztvMap.size());
            for (const auto& [_, tva] : ztvMap) matchedTgtVts.insert(tva);
            for (const auto& mv : tgtElf.memRttiVts) {
                if (matchedTgtVts.count(mv.vtVa)) continue;
                if (mv.zts.find("NSt6__ndk1") != std::string::npos ||
                    mv.zts.find("$_") != std::string::npos ||
                    mv.zts.rfind("St", 0) == 0) {
                    continue;
                }
                targetOnlyVts.push_back({mv.vtVa, mv.zts, mv.baseZts, mv.slots});
            }
        }
    }

    // Post-alignment fuzzy-CFI + 1-to-1 bracket recovery for functions that changed size in newer binaries
    void refine_drifted_gaps(const ElfImage& refElf, const ElfImage& tgtElf) {
        if (refElf.fdes.empty() || tgtElf.fdes.empty()) return;

        // Collect all currently matched (ri, si) pairs and take strict O(N log N) LIS
        std::vector<std::pair<size_t, size_t>> pts;
        pts.reserve(fnMap.size());
        for (size_t ri = 0; ri < refElf.fdes.size(); ++ri) {
            auto fit = fnMap.find(refElf.fdes[ri].funcVa);
            if (fit == fnMap.end()) continue;
            auto sit = tgtElf.fdeIdxByVa.find(fit->second);
            if (sit != tgtElf.fdeIdxByVa.end()) {
                pts.emplace_back(ri, sit->second);
            }
        }
        std::vector<std::pair<size_t, size_t>> lis;
        if (!pts.empty()) {
            std::vector<size_t> tails, tailIdx;
            std::vector<ssize_t> prev(pts.size(), -1);
            for (size_t k = 0; k < pts.size(); ++k) {
                size_t si = pts[k].second;
                auto it = std::lower_bound(tails.begin(), tails.end(), si);
                size_t p = static_cast<size_t>(it - tails.begin());
                if (p == tails.size()) {
                    tails.push_back(si);
                    tailIdx.push_back(k);
                } else {
                    tails[p] = si;
                    tailIdx[p] = k;
                }
                if (p > 0) prev[k] = static_cast<ssize_t>(tailIdx[p - 1]);
            }
            for (ssize_t cur = static_cast<ssize_t>(tailIdx.back()); cur >= 0; cur = prev[static_cast<size_t>(cur)]) {
                lis.push_back(pts[static_cast<size_t>(cur)]);
            }
            std::reverse(lis.begin(), lis.end());
        }
        if (lis.empty()) return;

        auto cfi_exact = [](const FdeSig& a, const FdeSig& b) {
            return a.cfiLen >= 4 && b.cfiLen >= 4 && a.cfiHash == b.cfiHash;
        };
        auto cfi_prefix = [](const FdeSig& a, const FdeSig& b) {
            return a.cfiLen >= 4 && b.cfiLen >= 4 &&
                   (a.cfiPrefix & 0xffffffffULL) == (b.cfiPrefix & 0xffffffffULL);
        };

        auto record_drift = [&](uint64_t rva, uint64_t sva) {
            if (!fnMap.count(rva)) {
                fnMap[rva] = sva;
                driftBracketFns.insert(rva);
                ++driftBracketCount;
            }
        };

        for (size_t k = 0; k + 1 < lis.size(); ++k) {
            size_t r1 = lis[k].first, r2 = lis[k + 1].first;
            size_t s1 = lis[k].second, s2 = lis[k + 1].second;
            size_t dr = r2 - r1 - 1;
            size_t ds = s2 - s1 - 1;
            if (dr == 0 || ds == 0 || dr > 24 || ds > 36) continue;

            if (dr == 1 && ds == 1) {
                const FdeSig& rs = refElf.fdes[r1 + 1].sig;
                const FdeSig& ss = tgtElf.fdes[s1 + 1].sig;
                uint32_t mn = std::min(rs.pcRange, ss.pcRange);
                uint32_t mx = std::max(rs.pcRange, ss.pcRange);
                if (mn > 0 && ((cfi_prefix(rs, ss) && mx <= mn * 4) || (mn >= 32 && mx <= mn * 3))) {
                    record_drift(refElf.fdes[r1 + 1].funcVa, tgtElf.fdes[s1 + 1].funcVa);
                }
                continue;
            }

            if (dr == ds && dr <= 16) {
                std::vector<bool> ok(dr, false);
                size_t okCnt = 0;
                for (size_t d = 0; d < dr; ++d) {
                    const FdeSig& rs = refElf.fdes[r1 + 1 + d].sig;
                    const FdeSig& ss = tgtElf.fdes[s1 + 1 + d].sig;
                    uint32_t mn = std::min(rs.pcRange, ss.pcRange);
                    uint32_t mx = std::max(rs.pcRange, ss.pcRange);
                    if (mn > 0 && ((cfi_exact(rs, ss) && mx <= mn * 3) ||
                                   (cfi_prefix(rs, ss) && mx * 2 <= mn * 3) ||
                                   (mn >= 48 && mx * 2 <= mn * 3))) {
                        ok[d] = true;
                        ++okCnt;
                    }
                }
                if (okCnt * 2 >= dr) {
                    for (size_t d = 0; d < dr; ++d) {
                        if (ok[d]) {
                            record_drift(refElf.fdes[r1 + 1 + d].funcVa, tgtElf.fdes[s1 + 1 + d].funcVa);
                        }
                    }
                }
                continue;
            }

            // Small drifted gap (dr != ds): match string overlap + strong CFI unwind + close size via weighted DP
            auto has_str_overlap = [&](size_t ri, size_t si) -> bool {
                if (ri >= refElf.fdeStrHashes.size() || si >= tgtElf.fdeStrHashes.size()) return false;
                const auto& rv = refElf.fdeStrHashes[ri];
                const auto& sv = tgtElf.fdeStrHashes[si];
                if (rv.empty() || sv.empty()) return false;
                size_t a = 0, b = 0;
                while (a < rv.size() && b < sv.size()) {
                    if (rv[a] == sv[b]) return true;
                    if (rv[a] < sv[b]) ++a;
                    else ++b;
                }
                return false;
            };
            std::vector<uint32_t> dp((dr + 1) * (ds + 1), 0);
            auto at = [&](size_t i, size_t j) -> uint32_t& { return dp[i * (ds + 1) + j]; };
            auto pair_sc = [&](size_t i, size_t j) -> uint32_t {
                size_t ri = r1 + 1 + i, si = s1 + 1 + j;
                const FdeSig& rs = refElf.fdes[ri].sig;
                const FdeSig& ss = tgtElf.fdes[si].sig;
                uint32_t mn = std::min(rs.pcRange, ss.pcRange);
                uint32_t mx = std::max(rs.pcRange, ss.pcRange);
                if (mn == 0) return 0;
                if (has_str_overlap(ri, si) && mx <= mn * 4 + 64) {
                    return 2000;
                }
                if (rs.cfiLen >= 6 && ss.cfiLen >= 6 && rs.cfiHash == ss.cfiHash) {
                    if (mx * 2 <= mn * 3) return 1000;
                    if (mx <= mn * 2 + 64) return 400;
                }
                if (dr == 1 && ds <= 4 && rs.pcRange >= 128 && cfi_prefix(rs, ss) && mx * 2 <= mn * 3) {
                    return 200;
                }
                return 0;
            };
            for (size_t i = dr; i-- > 0;) {
                for (size_t j = ds; j-- > 0;) {
                    uint32_t sc = pair_sc(i, j);
                    uint32_t best = std::max(at(i + 1, j), at(i, j + 1));
                    if (sc > 0) best = std::max(best, sc + at(i + 1, j + 1));
                    at(i, j) = best;
                }
            }
            size_t i = 0, j = 0;
            while (i < dr && j < ds) {
                uint32_t sc = pair_sc(i, j);
                if (sc > 0 && at(i, j) == sc + at(i + 1, j + 1)) {
                    record_drift(refElf.fdes[r1 + 1 + i].funcVa, tgtElf.fdes[s1 + 1 + j].funcVa);
                    ++i;
                    ++j;
                } else if (at(i + 1, j) >= at(i, j + 1)) {
                    ++i;
                } else {
                    ++j;
                }
            }
        }
    }
};

// -----------------------------------------------------------------------------
// Fast Streaming DWARF2/3/4/5 Database Builder
// -----------------------------------------------------------------------------
enum class FieldOffsetStatus : uint8_t {
    RefOnly = 0,
    Verified = 1,
    Updated = 2,
    Inferred = 3
};

struct DwarfField {
    std::string name;
    std::string typeName;
    uint32_t offset = 0;
    uint32_t targetOffset = 0;
    uint32_t typeByteSize = 0;
    uint8_t accessibility = 1; // 1=public, 2=protected, 3=private
    FieldOffsetStatus offsetStatus = FieldOffsetStatus::RefOnly;
    int32_t offsetDelta = 0;
    bool isBitField = false;
    uint32_t bitOffset = 0;
    uint32_t bitSize = 0;
};

struct DwarfParam {
    std::string typeName;
    std::string name;
};

struct DwarfMethod {
    std::string name;
    std::string linkageName;
    std::string returnType = "void";
    std::vector<DwarfParam> params;
    uint64_t refVa = 0;
    int32_t vtableSlot = -1;
    uint8_t accessibility = 1;
    bool isVirtual = false;
    bool isStatic = false;
};

struct DwarfEnumVal {
    std::string name;
    int64_t value = 0;
};

struct DwarfClass {
    std::string qname;
    std::string ns;
    std::string shortName;
    std::vector<std::string> bases;
    std::vector<DwarfField> fields;
    std::vector<DwarfMethod> methods;
    std::vector<DwarfEnumVal> enumVals;
    std::string ztvName;
    uint64_t refVtableVa = 0;
    uint32_t byteSize = 0;
    uint32_t targetByteSize = 0;
    bool hasShiftedFields = false;
    bool isEnum = false;
    bool isStruct = false;
    bool isUnion = false;
    bool isComplete = false;
};

struct DwarfGlobalVar {
    std::string name;
    std::string linkageName;
    std::string typeName;
    uint64_t refVa = 0;
};

struct DwarfDatabase {
    std::vector<DwarfClass> classes;
    std::unordered_map<std::string, size_t> classIdxByQName;
    std::vector<DwarfMethod> freeFunctions;
    std::vector<DwarfGlobalVar> globals;

    // Cross-CU specification linkage table for methods
    std::unordered_map<std::string, uint64_t> defLowPcByLinkage;
    std::unordered_set<uint64_t> seenMethodVas;
    std::unordered_set<uint64_t> seenGlobalVas;
    size_t cuCount = 0;

    void parse(const ElfImage& refElf) {
        const auto* dbgInfo = refElf.find_section(".debug_info");
        const auto* dbgAbbr = refElf.find_section(".debug_abbrev");
        const auto* dbgStr  = refElf.find_section(".debug_str");
        if (!dbgInfo || !dbgAbbr) {
            throw std::runtime_error("Reference ELF has no .debug_info / .debug_abbrev sections");
        }
        const uint8_t* base = refElf.mf.data;
        size_t fsz = refElf.mf.size;
        if (dbgInfo->offset + dbgInfo->size > fsz || dbgAbbr->offset + dbgAbbr->size > fsz) {
            throw std::runtime_error("Truncated DWARF sections in reference ELF");
        }
        const auto* dbgLineStr = refElf.find_section(".debug_line_str");
        const auto* dbgStrOffs = refElf.find_section(".debug_str_offsets");
        (void)dbgLineStr;
        (void)dbgStrOffs;

        struct AttrSpec {
            uint16_t name = 0;
            uint16_t form = 0;
            int64_t implicitConst = 0;
        };
        struct AbbrevEntry {
            uint32_t code = 0;
            uint16_t tag = 0;
            bool hasChildren = false;
            std::vector<AttrSpec> attrs;
        };
        struct AbbrevTable {
            std::vector<AbbrevEntry> sorted; // dense or binary-searchable
            std::vector<int32_t> fastMap;
            const AbbrevEntry* find(uint32_t code) const {
                if (code < fastMap.size()) {
                    int32_t idx = fastMap[code];
                    return idx >= 0 ? &sorted[static_cast<size_t>(idx)] : nullptr;
                }
                auto it = std::lower_bound(sorted.begin(), sorted.end(), code,
                                           [](const AbbrevEntry& e, uint32_t c) { return e.code < c; });
                if (it != sorted.end() && it->code == code) return &(*it);
                return nullptr;
            }
        };

        std::unordered_map<uint64_t, AbbrevTable> abbrevCache;
        auto get_abbrev_table = [&](uint64_t relOff) -> const AbbrevTable& {
            auto it = abbrevCache.find(relOff);
            if (it != abbrevCache.end()) return it->second;
            AbbrevTable tbl;
            const uint8_t* p = base + dbgAbbr->offset + relOff;
            const uint8_t* end = base + dbgAbbr->offset + dbgAbbr->size;
            uint32_t maxCode = 0;
            while (p < end) {
                uint32_t code = static_cast<uint32_t>(read_uleb128(p, end));
                if (code == 0) break;
                AbbrevEntry ae;
                ae.code = code;
                ae.tag = static_cast<uint16_t>(read_uleb128(p, end));
                ae.hasChildren = (p < end && *p++ != 0);
                while (p < end) {
                    uint16_t an = static_cast<uint16_t>(read_uleb128(p, end));
                    uint16_t fm = static_cast<uint16_t>(read_uleb128(p, end));
                    if (an == 0 && fm == 0) break;
                    int64_t ic = 0;
                    if (fm == 0x21 /* DW_FORM_implicit_const */) {
                        ic = read_sleb128(p, end);
                    }
                    ae.attrs.push_back({an, fm, ic});
                }
                if (code > maxCode && code < 8192) maxCode = code;
                tbl.sorted.push_back(std::move(ae));
            }
            std::sort(tbl.sorted.begin(), tbl.sorted.end(), [](const AbbrevEntry& a, const AbbrevEntry& b) {
                return a.code < b.code;
            });
            tbl.fastMap.assign(std::min<uint32_t>(maxCode + 1, 8192), -1);
            for (size_t i = 0; i < tbl.sorted.size(); ++i) {
                uint32_t c = tbl.sorted[i].code;
                if (c < tbl.fastMap.size()) tbl.fastMap[c] = static_cast<int32_t>(i);
            }
            return abbrevCache.emplace(relOff, std::move(tbl)).first->second;
        };

        auto get_dbg_str = [&](uint64_t off) -> std::string_view {
            if (!dbgStr || off >= dbgStr->size) return {};
            const char* s = reinterpret_cast<const char*>(base + dbgStr->offset + off);
            size_t len = ::strnlen(s, static_cast<size_t>(dbgStr->size - off));
            return std::string_view(s, len);
        };

        // Compact per-CU DIE storage reused across all CUs
        struct RawDie {
            uint32_t cuRelOff = 0;
            uint16_t tag = 0;
            uint8_t addrSz = 8;
            bool hasChildren = false;
            int32_t parentIdx = -1;
            int32_t firstChild = -1;
            int32_t nextSibling = -1;

            std::string_view name;
            std::string_view linkageName;
            uint64_t typeRef = 0;     // CU-relative offset (if ref) or section-relative flagged
            bool typeRefGlobal = false;
            uint64_t specRef = 0;
            uint64_t origRef = 0;
            uint64_t objPtrRef = 0;
            uint64_t lowPc = 0;
            int64_t byteSize = -1;
            int64_t memberLoc = -1;
            int64_t constVal = 0;
            int64_t bitSize = 0;
            int64_t bitOff = 0;
            int32_t vtableSlot = -1;
            int64_t countVal = -1;
            uint64_t opAddr = 0;
            uint8_t encoding = 0;
            uint8_t accessibility = 1;
            bool isDecl = false;
            bool isArtificial = false;
            bool hasConst = false;
            bool hasType = false;
            bool hasMemberLoc = false;
            bool hasSpec = false;
            bool hasOrig = false;
            bool hasObjPtr = false;
            bool hasLowPc = false;
            bool isVirtual = false;
            bool isExternal = false;
        };

        std::vector<RawDie> cuDies;
        cuDies.reserve(32768);
        std::vector<int32_t> parentStack;
        std::vector<int32_t> lastChildStack;
        parentStack.reserve(64);
        lastChildStack.reserve(64);

        const uint8_t* infoStart = base + dbgInfo->offset;
        const uint8_t* infoEnd = infoStart + dbgInfo->size;
        const uint8_t* p = infoStart;

        while (p + 11 <= infoEnd) {
            uint64_t cuBaseOff = static_cast<uint64_t>(p - infoStart);
            uint32_t ulen = read_u32(p);
            if (ulen == 0 || ulen == 0xffffffffu) break; // stop gracefully on DWARF64 marker or pad
            const uint8_t* cuEnd = p + 4 + ulen;
            if (cuEnd > infoEnd) break;
            ++cuCount;

            uint16_t ver = read_u16(p + 4);
            uint64_t abbrOff = 0;
            uint8_t addrSz = 8;
            const uint8_t* cur = p + 6;
            if (ver >= 5) {
                uint8_t unitType = *cur++;
                (void)unitType;
                addrSz = *cur++;
                abbrOff = read_u32(cur);
                cur += 4;
            } else {
                abbrOff = read_u32(cur);
                cur += 4;
                addrSz = *cur++;
            }

            const AbbrevTable& tbl = get_abbrev_table(abbrOff);
            cuDies.clear();
            parentStack.clear();
            lastChildStack.clear();

            while (cur < cuEnd) {
                uint32_t dieRelOff = static_cast<uint32_t>(cur - p);
                uint32_t acode = static_cast<uint32_t>(read_uleb128(cur, cuEnd));
                if (acode == 0) {
                    if (!parentStack.empty()) {
                        parentStack.pop_back();
                        lastChildStack.pop_back();
                    }
                    continue;
                }
                const AbbrevEntry* ae = tbl.find(acode);
                if (!ae) break;

                RawDie d{};
                d.cuRelOff = dieRelOff;
                d.tag = ae->tag;
                d.addrSz = addrSz;
                d.hasChildren = ae->hasChildren;
                d.parentIdx = parentStack.empty() ? -1 : parentStack.back();

                for (const auto& as : ae->attrs) {
                    uint16_t an = as.name;
                    uint16_t fm = as.form;
                    // Indirect form
                    while (fm == 0x16 /* DW_FORM_indirect */ && cur < cuEnd) {
                        fm = static_cast<uint16_t>(read_uleb128(cur, cuEnd));
                    }

                    uint64_t uval = 0;
                    int64_t sval = 0;
                    std::string_view sv;
                    const uint8_t* blkPtr = nullptr;
                    size_t blkLen = 0;
                    bool gotU = false, gotS = false, gotRefGlobal = false;

                    switch (fm) {
                        case 0x01: // addr
                            if (addrSz == 4 && cur + 4 <= cuEnd) { uval = read_u32(cur); cur += 4; gotU = true; }
                            else if (cur + 8 <= cuEnd) { uval = read_u64(cur); cur += 8; gotU = true; }
                            break;
                        case 0x03: // block2
                            if (cur + 2 <= cuEnd) { blkLen = read_u16(cur); cur += 2; blkPtr = cur; cur = std::min(cuEnd, cur + blkLen); }
                            break;
                        case 0x04: // block4
                            if (cur + 4 <= cuEnd) { blkLen = read_u32(cur); cur += 4; blkPtr = cur; cur = std::min(cuEnd, cur + blkLen); }
                            break;
                        case 0x05: // data2
                            if (cur + 2 <= cuEnd) { uval = read_u16(cur); sval = read_s16(cur); cur += 2; gotU = gotS = true; }
                            break;
                        case 0x06: // data4
                            if (cur + 4 <= cuEnd) { uval = read_u32(cur); sval = read_s32(cur); cur += 4; gotU = gotS = true; }
                            break;
                        case 0x07: // data8
                            if (cur + 8 <= cuEnd) { uval = read_u64(cur); sval = read_s64(cur); cur += 8; gotU = gotS = true; }
                            break;
                        case 0x08: { // string
                            const char* s = reinterpret_cast<const char*>(cur);
                            size_t sl = ::strnlen(s, static_cast<size_t>(cuEnd - cur));
                            sv = std::string_view(s, sl);
                            cur = std::min(cuEnd, cur + sl + 1);
                            break;
                        }
                        case 0x09: // block
                            blkLen = static_cast<size_t>(read_uleb128(cur, cuEnd));
                            blkPtr = cur;
                            cur = std::min(cuEnd, cur + blkLen);
                            break;
                        case 0x0a: // block1
                            if (cur < cuEnd) { blkLen = *cur++; blkPtr = cur; cur = std::min(cuEnd, cur + blkLen); }
                            break;
                        case 0x0b: // data1
                        case 0x0c: // flag
                            if (cur < cuEnd) { uval = *cur; sval = static_cast<int8_t>(*cur); ++cur; gotU = gotS = true; }
                            break;
                        case 0x0d: // sdata
                            sval = read_sleb128(cur, cuEnd); uval = static_cast<uint64_t>(sval); gotU = gotS = true;
                            break;
                        case 0x0e: // strp
                            if (cur + 4 <= cuEnd) { uval = read_u32(cur); cur += 4; sv = get_dbg_str(uval); }
                            break;
                        case 0x0f: // udata
                            uval = read_uleb128(cur, cuEnd); sval = static_cast<int64_t>(uval); gotU = gotS = true;
                            break;
                        case 0x11: // ref1
                            if (cur < cuEnd) { uval = *cur++; gotU = true; }
                            break;
                        case 0x12: // ref2
                            if (cur + 2 <= cuEnd) { uval = read_u16(cur); cur += 2; gotU = true; }
                            break;
                        case 0x13: // ref4
                            if (cur + 4 <= cuEnd) { uval = read_u32(cur); cur += 4; gotU = true; }
                            break;
                        case 0x14: // ref8
                            if (cur + 8 <= cuEnd) { uval = read_u64(cur); cur += 8; gotU = true; }
                            break;
                        case 0x15: // ref_udata
                            uval = read_uleb128(cur, cuEnd); gotU = true;
                            break;
                        case 0x17: // sec_offset
                            if (cur + 4 <= cuEnd) { uval = read_u32(cur); cur += 4; gotU = true; }
                            break;
                        case 0x18: // exprloc
                            blkLen = static_cast<size_t>(read_uleb128(cur, cuEnd));
                            blkPtr = cur;
                            cur = std::min(cuEnd, cur + blkLen);
                            break;
                        case 0x19: // flag_present
                            uval = 1; sval = 1; gotU = gotS = true;
                            break;
                        case 0x20: // ref_sig8
                            if (cur + 8 <= cuEnd) { uval = read_u64(cur); cur += 8; gotU = gotRefGlobal = true; }
                            break;
                        case 0x21: // implicit_const
                            sval = as.implicitConst; uval = static_cast<uint64_t>(sval); gotU = gotS = true;
                            break;
                        case 0x10: // ref_addr
                            if (cur + 4 <= cuEnd) { uval = read_u32(cur); cur += 4; gotU = gotRefGlobal = true; }
                            break;
                        case 0x1a: // strx
                        case 0x1b: // addrx
                        case 0x23: // loclistx
                        case 0x24: // rnglistx
                            (void)read_uleb128(cur, cuEnd);
                            break;
                        case 0x1f: // line_strp
                            if (cur + 4 <= cuEnd) cur += 4;
                            break;
                        case 0x22: // strx1
                        case 0x25: // strx2
                        case 0x26: // strx3
                        case 0x27: // strx4
                        case 0x28: // addrx1
                        case 0x29: // addrx2
                        case 0x2a: // addrx3
                        case 0x2b: // addrx4
                            cur += (fm == 0x22 || fm == 0x28) ? 1 : (fm == 0x25 || fm == 0x29) ? 2 : (fm == 0x26 || fm == 0x2a) ? 3 : 4;
                            break;
                        default:
                            break;
                    }

                    // Assign relevant attributes
                    switch (an) {
                        case 0x03 /* DW_AT_name */: d.name = sv; break;
                        case 0x6e /* DW_AT_linkage_name */:
                        case 0x2007 /* DW_AT_MIPS_linkage_name */: d.linkageName = sv; break;
                        case 0x49 /* DW_AT_type */:
                            if (gotU && !gotRefGlobal) { d.typeRef = uval; d.hasType = true; }
                            else if (gotRefGlobal) { d.typeRef = uval; d.typeRefGlobal = true; d.hasType = true; }
                            break;
                        case 0x47 /* DW_AT_specification */:
                            if (gotU) { d.specRef = gotRefGlobal ? (uval - cuBaseOff) : uval; d.hasSpec = true; }
                            break;
                        case 0x31 /* DW_AT_abstract_origin */:
                            if (gotU) { d.origRef = gotRefGlobal ? (uval - cuBaseOff) : uval; d.hasOrig = true; }
                            break;
                        case 0x64 /* DW_AT_object_pointer */:
                            if (gotU) { d.objPtrRef = gotRefGlobal ? (uval - cuBaseOff) : uval; d.hasObjPtr = true; }
                            break;
                        case 0x11 /* DW_AT_low_pc */:
                            if (gotU && uval != 0) { d.lowPc = uval; d.hasLowPc = true; }
                            break;
                        case 0x0b /* DW_AT_byte_size */:
                            if (gotS) d.byteSize = sval;
                            break;
                        case 0x0c /* DW_AT_bit_offset */:
                            if (gotS) d.bitOff = sval;
                            break;
                        case 0x0d /* DW_AT_bit_size */:
                            if (gotS) d.bitSize = sval;
                            break;
                        case 0x38 /* DW_AT_data_member_location */:
                            if (gotU) {
                                d.memberLoc = static_cast<int64_t>(uval);
                                d.hasMemberLoc = true;
                            } else if (blkPtr && blkLen >= 2 && blkPtr[0] == 0x23 /* DW_OP_plus_uconst */) {
                                const uint8_t* bp = blkPtr + 1;
                                d.memberLoc = static_cast<int64_t>(read_uleb128(bp, blkPtr + blkLen));
                                d.hasMemberLoc = true;
                            }
                            break;
                        case 0x1c /* DW_AT_const_value */:
                            if (gotS) { d.constVal = sval; d.hasConst = true; }
                            break;
                        case 0x4d /* DW_AT_vtable_elem_location */:
                            d.isVirtual = true;
                            if (gotU) {
                                d.vtableSlot = static_cast<int32_t>(uval);
                            } else if (blkPtr && blkLen >= 1) {
                                uint8_t op = blkPtr[0];
                                if (op == 0x10 /* DW_OP_constu */ && blkLen >= 2) {
                                    const uint8_t* bp = blkPtr + 1;
                                    d.vtableSlot = static_cast<int32_t>(read_uleb128(bp, blkPtr + blkLen));
                                } else if (op >= 0x30 && op <= 0x4f /* DW_OP_lit0..31 */) {
                                    d.vtableSlot = static_cast<int32_t>(op - 0x30);
                                } else if (op == 0x08 && blkLen >= 2) {
                                    d.vtableSlot = blkPtr[1];
                                }
                            }
                            break;
                        case 0x32 /* DW_AT_accessibility */:
                            if (gotU) d.accessibility = static_cast<uint8_t>(uval);
                            break;
                        case 0x3c /* DW_AT_declaration */:
                            if (gotU && uval) d.isDecl = true;
                            break;
                        case 0x34 /* DW_AT_artificial */:
                            if (gotU && uval) d.isArtificial = true;
                            break;
                        case 0x3f /* DW_AT_external */:
                            if (gotU && uval) d.isExternal = true;
                            break;
                        case 0x3e /* DW_AT_encoding */:
                            if (gotU) d.encoding = static_cast<uint8_t>(uval);
                            break;
                        case 0x37 /* DW_AT_count */:
                            if (gotS) d.countVal = sval;
                            break;
                        case 0x2f /* DW_AT_upper_bound */:
                            if (gotS && d.countVal < 0) d.countVal = sval + 1;
                            break;
                        case 0x4c /* DW_AT_virtuality */:
                            if (gotU && uval > 0) d.isVirtual = true;
                            break;
                        case 0x02 /* DW_AT_location */:
                            if (blkPtr && blkLen == 9 && blkPtr[0] == 0x03 /* DW_OP_addr */) {
                                d.opAddr = read_u64(blkPtr + 1);
                            } else if (blkPtr && blkLen == 5 && blkPtr[0] == 0x03 && addrSz == 4) {
                                d.opAddr = read_u32(blkPtr + 1);
                            }
                            break;
                        default:
                            break;
                    }
                }

                int32_t myIdx = static_cast<int32_t>(cuDies.size());
                if (!lastChildStack.empty()) {
                    int32_t prevSib = lastChildStack.back();
                    if (prevSib >= 0) {
                        cuDies[static_cast<size_t>(prevSib)].nextSibling = myIdx;
                    } else if (d.parentIdx >= 0) {
                        cuDies[static_cast<size_t>(d.parentIdx)].firstChild = myIdx;
                    }
                    lastChildStack.back() = myIdx;
                }
                cuDies.push_back(d);
                if (ae->hasChildren) {
                    parentStack.push_back(myIdx);
                    lastChildStack.push_back(-1);
                }
            }

            // Index CU DIEs cleanly and extract types/methods/globals!
            auto find_die = [&](uint64_t relOff) -> int32_t {
                auto it = std::lower_bound(cuDies.begin(), cuDies.end(), relOff,
                                           [](const RawDie& e, uint64_t off) { return e.cuRelOff < off; });
                if (it != cuDies.end() && it->cuRelOff == relOff) {
                    return static_cast<int32_t>(it - cuDies.begin());
                }
                return -1;
            };

            // Qualified name helper inside CU
            auto build_qname = [&](int32_t idx, std::string& outNs, std::string& outShort) -> std::string {
                std::vector<std::string_view> parts;
                int32_t curIdx = idx;
                while (curIdx >= 0) {
                    const RawDie& d = cuDies[static_cast<size_t>(curIdx)];
                    if (d.tag == 0x11 /* compile_unit */ || d.tag == 0x39 /* namespace */ ||
                        d.tag == 0x02 /* class */ || d.tag == 0x13 /* struct */ ||
                        d.tag == 0x17 /* union */ || d.tag == 0x04 /* enum */ ||
                        d.tag == 0x16 /* typedef */ || d.tag == 0x2e /* subprogram */) {
                        if (!d.name.empty() && d.tag != 0x11) {
                            parts.push_back(d.name);
                        }
                    }
                    curIdx = d.parentIdx;
                }
                std::reverse(parts.begin(), parts.end());
                if (parts.empty()) return {};
                outShort = std::string(parts.back());
                outNs.clear();
                std::string full;
                for (size_t i = 0; i + 1 < parts.size(); ++i) {
                    if (!outNs.empty()) outNs += '.';
                    outNs.append(parts[i]);
                    if (!full.empty()) full += "::";
                    full.append(parts[i]);
                }
                if (!full.empty()) full += "::";
                full.append(parts.back());
                return full;
            };

            // Recursive type formatter inside CU (depth capped at 12)
            std::function<std::string(int32_t, int)> fmt_type = [&](int32_t idx, int dep) -> std::string {
                if (idx < 0 || dep > 10) return "void";
                const RawDie& d = cuDies[static_cast<size_t>(idx)];
                auto recurse = [&](int32_t tIdx) { return fmt_type(tIdx, dep + 1); };
                int32_t subIdx = (d.hasType && !d.typeRefGlobal) ? find_die(d.typeRef) : -1;

                switch (d.tag) {
                    case 0x24: // base_type
                        if (d.name == "_Bool" || d.name == "bool") return "bool";
                        if (d.name == "float") return "float";
                        if (d.name == "double") return "double";
                        if (d.name == "char") return "char";
                        if (d.name == "signed char") return "int8_t";
                        if (d.name == "unsigned char") return "uint8_t";
                        if (d.name == "short" || d.name == "short int") return "int16_t";
                        if (d.name == "unsigned short" || d.name == "short unsigned int") return "uint16_t";
                        if (d.name == "int") return "int32_t";
                        if (d.name == "unsigned int") return "uint32_t";
                        if (d.name == "long" || d.name == "long int" || d.name == "long long" || d.name == "long long int") return "int64_t";
                        if (d.name == "unsigned long" || d.name == "long unsigned int" || d.name == "long long unsigned int") return "uint64_t";
                        return d.name.empty() ? "void" : std::string(d.name);
                    case 0x0f: // pointer_type
                        return d.hasType ? (recurse(subIdx) + "*") : "void*";
                    case 0x10: // reference_type
                    case 0x42: // rvalue_reference_type
                        return d.hasType ? (recurse(subIdx) + "&") : "void*";
                    case 0x26: // const_type
                        return d.hasType ? recurse(subIdx) : "const void";
                    case 0x35: // volatile_type
                    case 0x37: // packed_type
                    case 0x16: // typedef
                        if (!d.name.empty() && d.name.size() < 48 &&
                            (d.name == "string" || d.name == "Vec2" || d.name == "Vec3" ||
                             d.name == "Color3B" || d.name == "Color4B" || d.name == "Size" || d.name == "Rect")) {
                            return std::string(d.name);
                        }
                        if (!d.name.empty() && !d.hasType) return std::string(d.name);
                        return d.hasType ? recurse(subIdx) : std::string(d.name.empty() ? "void" : d.name);
                    case 0x02: // class_type
                    case 0x13: // struct
                    case 0x17: // union
                    case 0x04: // enum
                        if (!d.name.empty()) {
                            std::string ns, sn;
                            std::string q = build_qname(idx, ns, sn);
                            // Simplify huge STL basic_string
                            if (q.find("basic_string<char") != std::string::npos) return "std::string";
                            return q;
                        }
                        return d.tag == 0x17 ? "anon_union" : (d.tag == 0x04 ? "anon_enum" : "anon_struct");
                    case 0x01: { // array_type
                        std::string elem = d.hasType ? recurse(subIdx) : "uint8_t";
                        int64_t cnt = -1;
                        for (int32_t c = d.firstChild; c >= 0; c = cuDies[static_cast<size_t>(c)].nextSibling) {
                            if (cuDies[static_cast<size_t>(c)].tag == 0x21 /* subrange */) {
                                cnt = cuDies[static_cast<size_t>(c)].countVal;
                                break;
                            }
                        }
                        if (cnt > 0) return elem + "[" + std::to_string(cnt) + "]";
                        return elem + "[]";
                    }
                    case 0x15: // subroutine_type
                        return d.hasType ? (recurse(subIdx) + "(*)(...)") : "void(*)(...)";
                    case 0x1f: // ptr_to_member_type
                        return "void*";
                    default:
                        return d.name.empty() ? "void" : std::string(d.name);
                }
            };

            auto type_byte_size = [&](int32_t idx) -> uint32_t {
                int guard = 0;
                while (idx >= 0 && guard++ < 8) {
                    const RawDie& d = cuDies[static_cast<size_t>(idx)];
                    if (d.byteSize > 0) return static_cast<uint32_t>(d.byteSize);
                    if (d.tag == 0x0f || d.tag == 0x10 || d.tag == 0x42 || d.tag == 0x1f) return addrSz;
                    if (!d.hasType || d.typeRefGlobal) break;
                    idx = find_die(d.typeRef);
                }
                return 0;
            };

            // Map CU-local out-of-line subprogram specifications -> low_pc inside same CU
            std::unordered_map<int32_t, uint64_t> localLowPcBySpecIdx;
            for (size_t i = 0; i < cuDies.size(); ++i) {
                const RawDie& d = cuDies[i];
                if (d.tag == 0x2e /* subprogram */ && d.hasLowPc) {
                    if (!d.linkageName.empty()) {
                        defLowPcByLinkage.emplace(std::string(d.linkageName), d.lowPc);
                    }
                    if (d.hasSpec) {
                        int32_t specIdx = find_die(d.specRef);
                        if (specIdx >= 0) localLowPcBySpecIdx[specIdx] = d.lowPc;
                    }
                    if (d.hasOrig) {
                        int32_t origIdx = find_die(d.origRef);
                        if (origIdx >= 0 && localLowPcBySpecIdx.find(origIdx) == localLowPcBySpecIdx.end()) {
                            localLowPcBySpecIdx[origIdx] = d.lowPc;
                        }
                    }
                }
            }

            // Helper to extract class/struct/enum DIEs and free functions/globals
            for (size_t i = 0; i < cuDies.size(); ++i) {
                const RawDie& d = cuDies[i];
                int32_t idx = static_cast<int32_t>(i);

                if (d.tag == 0x02 || d.tag == 0x13 || d.tag == 0x17 || d.tag == 0x04) {
                    if (d.isDecl || d.name.empty()) continue;
                    // Skip anonymous compiler-generated structs/lambdas
                    if (d.name.find("(anonymous") != std::string_view::npos) continue;

                    std::string ns, shortNm;
                    std::string qname = build_qname(idx, ns, shortNm);
                    if (qname.empty()) continue;

                    // Deduplicate identical already-completed STL / external types quickly!
                    auto existingIt = classIdxByQName.find(qname);
                    bool alreadyComplete = (existingIt != classIdxByQName.end() && classes[existingIt->second].isComplete);

                    if (alreadyComplete) {
                        // Still merge any newly discovered method implementations (low_pc)
                        DwarfClass& cls = classes[existingIt->second];
                        for (int32_t c = d.firstChild; c >= 0; c = cuDies[static_cast<size_t>(c)].nextSibling) {
                            const RawDie& m = cuDies[static_cast<size_t>(c)];
                            if (m.tag != 0x2e) continue;
                            uint64_t rva = m.lowPc;
                            if (!rva) {
                                auto lit = localLowPcBySpecIdx.find(c);
                                if (lit != localLowPcBySpecIdx.end()) rva = lit->second;
                            }
                            if (!rva && !m.linkageName.empty()) {
                                auto sit = refElf.symFuncsByName.find(m.linkageName);
                                if (sit != refElf.symFuncsByName.end()) rva = sit->second.va;
                            }
                            if (rva && !m.linkageName.empty()) {
                                for (auto& em : cls.methods) {
                                    if (em.refVa == 0 && em.linkageName == m.linkageName) {
                                        em.refVa = rva;
                                        break;
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    DwarfClass cls;
                    cls.qname = qname;
                    cls.ns = std::move(ns);
                    cls.shortName = std::move(shortNm);
                    cls.byteSize = d.byteSize > 0 ? static_cast<uint32_t>(d.byteSize) : 0;
                    cls.isEnum = (d.tag == 0x04);
                    cls.isStruct = (d.tag == 0x13);
                    cls.isUnion = (d.tag == 0x17);
                    cls.isComplete = (cls.byteSize > 0 || d.firstChild >= 0);

                    for (int32_t c = d.firstChild; c >= 0; c = cuDies[static_cast<size_t>(c)].nextSibling) {
                        const RawDie& ch = cuDies[static_cast<size_t>(c)];
                        if (ch.tag == 0x28 /* enumerator */) {
                            if (!ch.name.empty()) {
                                cls.enumVals.push_back({std::string(ch.name), ch.constVal});
                            }
                        } else if (ch.tag == 0x1c /* inheritance */) {
                            if (ch.hasType && !ch.typeRefGlobal) {
                                int32_t bIdx = find_die(ch.typeRef);
                                if (bIdx >= 0) cls.bases.push_back(fmt_type(bIdx, 0));
                            }
                        } else if (ch.tag == 0x0d /* member */) {
                            if (ch.isDecl) continue; // static member handled via linkageName/globals if any
                            DwarfField fld;
                            fld.name = ch.name.empty() ? ("field_0x" + std::to_string(ch.memberLoc >= 0 ? ch.memberLoc : 0))
                                                       : std::string(ch.name);
                            fld.offset = ch.memberLoc >= 0 ? static_cast<uint32_t>(ch.memberLoc) : 0;
                            fld.accessibility = ch.accessibility;
                            if (ch.hasType && !ch.typeRefGlobal) {
                                int32_t tidx = find_die(ch.typeRef);
                                fld.typeName = tidx >= 0 ? fmt_type(tidx, 0) : "uintptr_t";
                                fld.typeByteSize = tidx >= 0 ? type_byte_size(tidx) : 0;
                            } else {
                                fld.typeName = "uintptr_t";
                            }
                            if (ch.bitSize > 0) {
                                fld.isBitField = true;
                                fld.bitSize = static_cast<uint32_t>(ch.bitSize);
                                fld.bitOffset = static_cast<uint32_t>(ch.bitOff);
                            }
                            cls.fields.push_back(std::move(fld));
                        } else if (ch.tag == 0x2e /* subprogram */) {
                            if (ch.name.empty() && ch.linkageName.empty()) continue;
                            DwarfMethod dm;
                            dm.name = ch.name.empty() ? std::string(ch.linkageName) : std::string(ch.name);
                            dm.linkageName = std::string(ch.linkageName);
                            dm.accessibility = ch.accessibility;
                            dm.isVirtual = ch.isVirtual;
                            dm.vtableSlot = ch.vtableSlot;
                            if (ch.hasType && !ch.typeRefGlobal) {
                                int32_t ridx = find_die(ch.typeRef);
                                dm.returnType = ridx >= 0 ? fmt_type(ridx, 0) : "void";
                            }
                            bool hasThis = ch.hasObjPtr;
                            for (int32_t pIdx = ch.firstChild; pIdx >= 0; pIdx = cuDies[static_cast<size_t>(pIdx)].nextSibling) {
                                const RawDie& prm = cuDies[static_cast<size_t>(pIdx)];
                                if (prm.tag != 0x05 /* formal_parameter */) continue;
                                // Artificial 'this' pointer in C++ DWARF has DW_AT_artificial, name == "this", or DW_AT_object_pointer
                                if (prm.isArtificial || prm.name == "this" ||
                                    (ch.hasObjPtr && prm.cuRelOff == ch.objPtrRef)) {
                                    hasThis = true;
                                    continue;
                                }
                                std::string pt = "uintptr_t";
                                if (prm.hasType && !prm.typeRefGlobal) {
                                    int32_t tidx = find_die(prm.typeRef);
                                    if (tidx >= 0) pt = fmt_type(tidx, 0);
                                }
                                std::string pn = prm.name.empty() ? ("a" + std::to_string(dm.params.size())) : std::string(prm.name);
                                dm.params.push_back({std::move(pt), std::move(pn)});
                            }
                            dm.isStatic = !hasThis && !dm.isVirtual && dm.name != cls.shortName &&
                                          (dm.name.empty() || dm.name[0] != '~');
                            uint64_t rva = ch.lowPc;
                            if (!rva) {
                                auto lit = localLowPcBySpecIdx.find(c);
                                if (lit != localLowPcBySpecIdx.end()) rva = lit->second;
                            }
                            if (!rva && !dm.linkageName.empty()) {
                                auto sit = refElf.symFuncsByName.find(dm.linkageName);
                                if (sit != refElf.symFuncsByName.end()) rva = sit->second.va;
                            }
                            dm.refVa = rva;
                            if (rva) seenMethodVas.insert(rva);
                            cls.methods.push_back(std::move(dm));
                        }
                    }

                    // Sort fields by byte offset
                    std::sort(cls.fields.begin(), cls.fields.end(), [](const DwarfField& a, const DwarfField& b) {
                        if (a.offset != b.offset) return a.offset < b.offset;
                        return a.bitOffset < b.bitOffset;
                    });

                    if (existingIt != classIdxByQName.end()) {
                        classes[existingIt->second] = std::move(cls);
                    } else {
                        classIdxByQName[cls.qname] = classes.size();
                        classes.push_back(std::move(cls));
                    }
                } else if (d.tag == 0x2e && d.hasLowPc) {
                    // Free / namespace-level function (not member specification)
                    if (!d.hasSpec && !d.hasOrig && d.parentIdx >= 0 &&
                        (cuDies[static_cast<size_t>(d.parentIdx)].tag == 0x11 ||
                         cuDies[static_cast<size_t>(d.parentIdx)].tag == 0x39)) {
                        if (!seenMethodVas.count(d.lowPc)) {
                            seenMethodVas.insert(d.lowPc);
                            DwarfMethod fm;
                            std::string ns, sn;
                            std::string q = build_qname(idx, ns, sn);
                            fm.name = q.empty() ? (d.name.empty() ? std::string(d.linkageName) : std::string(d.name)) : q;
                            fm.linkageName = std::string(d.linkageName);
                            fm.refVa = d.lowPc;
                            if (d.hasType && !d.typeRefGlobal) {
                                int32_t ridx = find_die(d.typeRef);
                                fm.returnType = ridx >= 0 ? fmt_type(ridx, 0) : "void";
                            }
                            for (int32_t pIdx = d.firstChild; pIdx >= 0; pIdx = cuDies[static_cast<size_t>(pIdx)].nextSibling) {
                                const RawDie& prm = cuDies[static_cast<size_t>(pIdx)];
                                if (prm.tag != 0x05) continue;
                                std::string pt = "uintptr_t";
                                if (prm.hasType && !prm.typeRefGlobal) {
                                    int32_t tidx = find_die(prm.typeRef);
                                    if (tidx >= 0) pt = fmt_type(tidx, 0);
                                }
                                std::string pn = prm.name.empty() ? ("a" + std::to_string(fm.params.size())) : std::string(prm.name);
                                fm.params.push_back({std::move(pt), std::move(pn)});
                            }
                            freeFunctions.push_back(std::move(fm));
                        }
                    }
                } else if (d.tag == 0x34 /* variable */ && d.opAddr != 0) {
                    if (!seenGlobalVas.count(d.opAddr)) {
                        seenGlobalVas.insert(d.opAddr);
                        DwarfGlobalVar gv;
                        gv.name = d.name.empty() ? std::string(d.linkageName) : std::string(d.name);
                        gv.linkageName = std::string(d.linkageName);
                        gv.refVa = d.opAddr;
                        if (d.hasType && !d.typeRefGlobal) {
                            int32_t tidx = find_die(d.typeRef);
                            gv.typeName = tidx >= 0 ? fmt_type(tidx, 0) : "uintptr_t";
                        } else {
                            gv.typeName = "uintptr_t";
                        }
                        globals.push_back(std::move(gv));
                    }
                }
            }

            p = cuEnd;
        }

        // Backfill any still-zero refVa methods via cross-CU linkage map + .symtab
        for (auto& cls : classes) {
            for (auto& m : cls.methods) {
                if (m.refVa == 0 && !m.linkageName.empty()) {
                    auto it1 = defLowPcByLinkage.find(m.linkageName);
                    if (it1 != defLowPcByLinkage.end()) {
                        m.refVa = it1->second;
                    } else {
                        auto it2 = refElf.symFuncsByName.find(m.linkageName);
                        if (it2 != refElf.symFuncsByName.end()) m.refVa = it2->second.va;
                    }
                }
            }
        }
    }

};

// -----------------------------------------------------------------------------
// Helpers for Sanitized Identifiers & Valid C Output
// -----------------------------------------------------------------------------
inline std::string c_ident(std::string_view sv) {
    if (sv.empty()) return "_";
    std::string out;
    out.reserve(sv.size() + 2);
    if (std::isdigit(static_cast<unsigned char>(sv[0]))) out.push_back('_');
    for (unsigned char c : sv) {
        if (std::isalnum(c) || c == '_') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    return out;
}

inline std::string c_type_from_dwarf(std::string_view t) {
    if (t.empty() || t == "void") return "void";
    if (t == "bool") return "uint8_t";
    if (t == "float") return "float";
    if (t == "double") return "double";
    if (t == "char") return "char";
    if (t == "int8_t" || t == "uint8_t" || t == "int16_t" || t == "uint16_t" ||
        t == "int32_t" || t == "uint32_t" || t == "int64_t" || t == "uint64_t") {
        return std::string(t);
    }
    if (t.back() == '*' || t.back() == '&' || t.find('*') != std::string_view::npos) return "void*";
    return "uint8_t";
}

inline const char* access_str(uint8_t acc) {
    switch (acc) {
        case 2: return "protected";
        case 3: return "private";
        default: return "public";
    }
}

inline std::string demangle_zts(std::string_view zts) {
    if (zts.empty()) return {};
    size_t pos = 0;
    bool nested = false;
    if (zts[0] == 'N') {
        nested = true;
        pos = 1;
    }
    std::string out;
    while (pos < zts.size()) {
        if (nested && zts[pos] == 'E') break;
        if (!std::isdigit(static_cast<unsigned char>(zts[pos]))) {
            // Template or special encoding fallback: return raw _ZTS cleanly
            return out.empty() ? std::string(zts) : (out + "::" + std::string(zts.substr(pos)));
        }
        size_t len = 0;
        while (pos < zts.size() && std::isdigit(static_cast<unsigned char>(zts[pos]))) {
            len = len * 10 + static_cast<size_t>(zts[pos] - '0');
            ++pos;
        }
        if (len == 0 || pos + len > zts.size()) {
            return out.empty() ? std::string(zts) : out;
        }
        if (!out.empty()) out += "::";
        out.append(zts.substr(pos, len));
        pos += len;
        if (!nested) break;
    }
    return out.empty() ? std::string(zts) : out;
}

// -----------------------------------------------------------------------------
// Main Entry: DWARF Reference ELF + Target Main ELF -> Il2CppDumper Outputs
// -----------------------------------------------------------------------------
// -----------------------------------------------------------------------------
// AArch64 Target Class Size & Member Field Offset Recovery (Consensus + Weighted LIS)
// -----------------------------------------------------------------------------
struct LayoutRecoveryStats {
    size_t classesAnalyzed = 0;
    size_t sizesVerified = 0;
    size_t sizesChanged = 0;
    size_t fieldsVerified = 0;
    size_t fieldsUpdated = 0;
    size_t fieldsInferred = 0;
    size_t classesWithFieldDrift = 0;
};

struct A64ThisAccess {
    uint32_t off;
    uint8_t size;
};

inline bool decode_arm64_bitmask_imm(uint32_t insn, uint64_t& out) {
    uint32_t sf = (insn >> 31) & 1u;
    uint32_t n = (insn >> 22) & 1u;
    if (!sf && n) return false;
    uint32_t immr = (insn >> 16) & 63u;
    uint32_t imms = (insn >> 10) & 63u;
    uint32_t comb = (n << 6) | (~imms & 63u);
    int len = -1;
    for (int b = 6; b >= 0; --b) {
        if ((comb >> b) & 1u) { len = b; break; }
    }
    if (len < 1) return false;
    uint32_t esize = 1u << len;
    uint32_t levels = esize - 1u;
    uint32_t s = imms & levels;
    uint32_t r = immr & levels;
    if (s == levels) return false;
    uint64_t welem = (s + 1 >= 64) ? ~0ULL : ((1ULL << (s + 1)) - 1ULL);
    uint64_t mask = (esize == 64) ? ~0ULL : ((1ULL << esize) - 1ULL);
    welem &= mask;
    if (r != 0) {
        welem = ((welem >> r) | (welem << (esize - r))) & mask;
    }
    uint64_t res = 0;
    for (uint32_t shift = 0; shift < (sf ? 64u : 32u); shift += esize) {
        res |= (welem << shift);
    }
    out = res;
    return true;
}

inline std::vector<uint32_t> extract_alloc_sizes_in_create(const ElfImage& elf, uint64_t fnVa, uint32_t fdeSize) {
    std::vector<uint32_t> allocs;
    uint64_t foff = 0;
    if (!fnVa || fdeSize < 12 || !elf.va_to_off(fnVa, foff)) return allocs;
    uint32_t limit = std::min<uint32_t>(fdeSize, 220u);
    if (foff + limit > elf.mf.size) return allocs;
    const uint8_t* code = elf.mf.data + foff;

    bool hasW0 = false;
    uint64_t w0Val = 0;
    for (uint32_t pc = 0; pc + 4 <= limit; pc += 4) {
        uint32_t insn = read_u32(code + pc);
        if ((insn & 0xfc000000u) == 0x94000000u) { // BL
            if (hasW0 && w0Val >= 8 && w0Val <= 0x200000) {
                allocs.push_back(static_cast<uint32_t>(w0Val));
            } else {
                allocs.push_back(0);
            }
            hasW0 = false;
            if (allocs.size() >= 4) break;
            continue;
        }
        if ((insn & 0x7f80001fu) == 0x52800000u) { // MOVZ w0/x0, #imm16{, lsl #hw*16}
            uint32_t hw = (insn >> 21) & 3u;
            uint32_t imm16 = (insn >> 5) & 0xffffu;
            hasW0 = true;
            w0Val = static_cast<uint64_t>(imm16) << (hw * 16);
        } else if ((insn & 0x7f80001fu) == 0x72800000u) { // MOVK w0/x0
            if (hasW0) {
                uint32_t hw = (insn >> 21) & 3u;
                uint32_t imm16 = (insn >> 5) & 0xffffu;
                uint64_t clr = ~(0xffffULL << (hw * 16));
                w0Val = (w0Val & clr) | (static_cast<uint64_t>(imm16) << (hw * 16));
            }
        } else if ((insn & 0x7f8003ffu) == 0x320003e0u) { // ORR w0/x0, wzr/xzr, #imm
            uint64_t imm = 0;
            if (decode_arm64_bitmask_imm(insn, imm)) {
                hasW0 = true;
                w0Val = imm;
            } else {
                hasW0 = false;
            }
        } else if ((insn & 0x1c000000u) == 0x10000000u || (insn & 0x0e000000u) == 0x0a000000u ||
                   (insn & 0x3b000000u) == 0x39000000u || (insn & 0x3a000000u) == 0x28000000u) {
            uint32_t rd = insn & 31u;
            if (rd == 0) hasW0 = false;
        }
    }
    return allocs;
}

inline void extract_this_accesses(const ElfImage& elf, uint64_t fnVa, uint32_t fdeSize,
                                  std::vector<A64ThisAccess>& out) {
    out.clear();
    uint64_t foff = 0;
    if (!fnVa || fdeSize < 8 || !elf.va_to_off(fnVa, foff)) return;
    uint32_t scanBytes = std::min<uint32_t>(fdeSize, 2000u) & ~3u;
    if (foff + scanBytes > elf.mf.size) return;
    const uint8_t* code = elf.mf.data + foff;

    std::array<int32_t, 31> regOff;
    regOff.fill(-1);
    regOff[0] = 0; // AAPCS64 this parameter

    struct Snap {
        uint32_t targetPc;
        std::array<int32_t, 31> regs;
    };
    std::vector<Snap> snaps;
    auto push_snap = [&](int64_t relBytes) {
        if (relBytes <= 0 || snaps.size() >= 32) return;
        uint32_t tpc = static_cast<uint32_t>(relBytes);
        if (tpc >= scanBytes) return;
        for (auto& s : snaps) {
            if (s.targetPc == tpc) {
                for (int r = 0; r <= 30; ++r) {
                    if (s.regs[r] < 0 && regOff[r] >= 0) s.regs[r] = regOff[r];
                }
                return;
            }
        }
        snaps.push_back({tpc, regOff});
    };

    bool prevEndedBlock = false;
    for (uint32_t pc = 0; pc + 4 <= scanBytes; pc += 4) {
        if (prevEndedBlock) {
            for (int r = 0; r <= 18; ++r) regOff[r] = -1;
            prevEndedBlock = false;
        }
        for (const auto& s : snaps) {
            if (s.targetPc == pc) {
                for (int r = 0; r <= 30; ++r) {
                    if (regOff[r] < 0 && s.regs[r] >= 0) regOff[r] = s.regs[r];
                }
                break;
            }
        }

        uint32_t insn = read_u32(code + pc);

        if (insn == 0xd65f03c0u || (insn & 0xfffffc1fu) == 0xd61f0000u) { // RET / BR
            prevEndedBlock = true;
            continue;
        }
        if ((insn & 0xfc000000u) == 0x14000000u) { // B
            int32_t imm26 = static_cast<int32_t>(insn << 6) >> 6;
            push_snap(static_cast<int64_t>(pc) + static_cast<int64_t>(imm26) * 4);
            prevEndedBlock = true;
            continue;
        }
        if ((insn & 0xff000010u) == 0x54000000u) { // B.cond
            int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
            if (imm19 & 0x40000) imm19 |= ~0x7ffff;
            push_snap(static_cast<int64_t>(pc) + static_cast<int64_t>(imm19) * 4);
            continue;
        }
        if ((insn & 0x7e000000u) == 0x34000000u) { // CBZ / CBNZ
            int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
            if (imm19 & 0x40000) imm19 |= ~0x7ffff;
            push_snap(static_cast<int64_t>(pc) + static_cast<int64_t>(imm19) * 4);
            continue;
        }
        if ((insn & 0x7e000000u) == 0x36000000u) { // TBZ / TBNZ
            int32_t imm14 = static_cast<int32_t>((insn >> 5) & 0x3fffu);
            if (imm14 & 0x2000) imm14 |= ~0x3fff;
            push_snap(static_cast<int64_t>(pc) + static_cast<int64_t>(imm14) * 4);
            continue;
        }
        if ((insn & 0xfc000000u) == 0x94000000u || (insn & 0xfffffc1fu) == 0xd63f0000u) { // BL / BLR
            for (int r = 0; r <= 18; ++r) regOff[r] = -1;
            continue;
        }

        // MOV Xd, Xm (ORR Xd, XZR, Xm)
        if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) {
            uint32_t rd = insn & 31u;
            uint32_t rm = (insn >> 16) & 31u;
            if (rd < 31) regOff[rd] = (rm < 31) ? regOff[rm] : -1;
            continue;
        }

        // ADD Xd, Xn, #imm12{, lsl #12} (sf == 1)
        if ((insn & 0xff000000u) == 0x91000000u) {
            uint32_t sh = (insn >> 22) & 1u;
            uint32_t imm12 = (insn >> 10) & 0xfffu;
            uint32_t rn = (insn >> 5) & 31u;
            uint32_t rd = insn & 31u;
            uint32_t addImm = imm12 << (sh ? 12 : 0);
            if (rd < 31) {
                if (rn < 31 && regOff[rn] >= 0) {
                    uint32_t eff = static_cast<uint32_t>(regOff[rn]) + addImm;
                    if (eff < 0x40000u) {
                        regOff[rd] = static_cast<int32_t>(eff);
                        if (sh == 0 && addImm >= 8 && eff >= 8 && rd != rn) {
                            if (out.empty() || out.back().off != eff || out.back().size != 8) {
                                out.push_back({eff, 8});
                            }
                        }
                    } else {
                        regOff[rd] = -1;
                    }
                } else {
                    regOff[rd] = -1;
                }
            }
            continue;
        }

        // Unsigned-offset LDR/STR (GPR B/H/W/X & SIMD B/H/S/D/Q)
        if ((insn & 0x3b000000u) == 0x39000000u) {
            uint32_t size = (insn >> 30) & 3u;
            uint32_t vbit = (insn >> 26) & 1u;
            uint32_t opc = (insn >> 22) & 3u;
            if (vbit == 0 && opc == 2 && size == 3) continue; // PRFM
            uint32_t shift = size;
            if (vbit == 1) {
                if ((opc & 2u) != 0) {
                    if (size == 0) shift = 4;
                    else continue;
                }
            }
            uint32_t imm12 = (insn >> 10) & 0xfffu;
            uint32_t rn = (insn >> 5) & 31u;
            uint32_t rt = insn & 31u;
            uint32_t disp = imm12 << shift;
            if (rn < 31 && regOff[rn] >= 0) {
                uint32_t eff = static_cast<uint32_t>(regOff[rn]) + disp;
                uint8_t accSz = static_cast<uint8_t>(1u << shift);
                if (eff >= 8 && eff < 0x40000u) {
                    if (out.empty() || out.back().off != eff || out.back().size != accSz) {
                        out.push_back({eff, accSz});
                    }
                }
            }
            bool isLoad = (vbit == 0) ? (opc != 0) : ((opc & 1u) != 0);
            if (isLoad && vbit == 0 && rt < 31) regOff[rt] = -1;
            continue;
        }

        // LDP / STP (GPR & SIMD)
        if ((insn & 0x3a000000u) == 0x28000000u) {
            uint32_t mode = (insn >> 23) & 3u;
            uint32_t opc = (insn >> 30) & 3u;
            bool isSimd = ((insn >> 26) & 1u) != 0;
            if (mode >= 1 && opc < 3) {
                uint32_t scale = isSimd ? (2u + opc) : ((opc & 2u) ? 3u : 2u);
                int32_t imm7 = static_cast<int32_t>(insn << 10) >> 25;
                int32_t disp = imm7 * (1 << scale);
                uint32_t rn = (insn >> 5) & 31u;
                uint32_t rt1 = insn & 31u;
                uint32_t rt2 = (insn >> 10) & 31u;
                bool isLoad = ((insn >> 22) & 1u) != 0;
                if ((mode == 2 || mode == 3) && rn < 31 && regOff[rn] >= 0 && disp >= 0) {
                    uint32_t sz = 1u << scale;
                    uint32_t e1 = static_cast<uint32_t>(regOff[rn]) + static_cast<uint32_t>(disp);
                    uint32_t e2 = e1 + sz;
                    if (e1 >= 8 && e1 < 0x40000u) {
                        if (out.empty() || out.back().off != e1 || out.back().size != sz) {
                            out.push_back({e1, static_cast<uint8_t>(sz)});
                        }
                    }
                    if (e2 >= 8 && e2 < 0x40000u) {
                        if (out.empty() || out.back().off != e2 || out.back().size != sz) {
                            out.push_back({e2, static_cast<uint8_t>(sz)});
                        }
                    }
                }
                if (isLoad && !isSimd) {
                    if (rt1 < 31) regOff[rt1] = -1;
                    if (rt2 < 31) regOff[rt2] = -1;
                }
                if ((mode == 1 || mode == 3) && rn < 31) regOff[rn] = -1;
            }
            continue;
        }

        // Any other GPR write clobbers regOff[Rd]
        uint32_t top = insn & 0x1c000000u;
        if (top == 0x10000000u || (insn & 0x0e000000u) == 0x0a000000u ||
            (insn & 0x3f000000u) == 0x18000000u) {
            uint32_t rd = insn & 31u;
            if (rd < 31) regOff[rd] = -1;
        } else if ((insn & 0x3b000000u) == 0x38000000u && ((insn >> 22) & 3u) != 0 && ((insn >> 26) & 1u) == 0) {
            uint32_t rd = insn & 31u;
            if (rd < 31) regOff[rd] = -1;
        }
    }
}

inline void recover_target_layouts(const ElfImage& refElf, const ElfImage& tgtElf,
                                   const ElfCrossMatcher& matcher, DwarfDatabase& db,
                                   LayoutRecoveryStats& stats) {
    if (!matcher.targetPlaintext || !refElf.has_plaintext_rodata()) return;

    std::vector<A64ThisAccess> ar, at;
    std::vector<uint32_t> dp;
    std::vector<std::pair<uint32_t, uint32_t>> lcsPairs;

    for (auto& c : db.classes) {
        if (c.isEnum || c.isUnion || c.byteSize == 0) continue;
        if (c.qname.rfind("std::", 0) == 0 || c.qname.rfind("__", 0) == 0 ||
            c.ns.rfind("std", 0) == 0 || c.shortName.rfind("__", 0) == 0) continue;

        bool hasMatchedMethod = false;
        for (const auto& m : c.methods) {
            if (m.refVa && matcher.lookup_fn(m.refVa)) { hasMatchedMethod = true; break; }
        }
        if (!hasMatchedMethod) continue;
        ++stats.classesAnalyzed;

        // 1. Exact class allocation size recovery via matched ::create() factories
        uint32_t recoveredSize = 0;
        for (int pass = 0; pass < 2 && recoveredSize == 0; ++pass) {
            for (const auto& m : c.methods) {
                if (!m.isStatic || !m.refVa) continue;
                bool nameOk = (pass == 0) ? (m.name == "create") : (m.name.rfind("create", 0) == 0);
                if (!nameOk) continue;
                if (m.returnType.find('*') == std::string::npos) continue;
                uint64_t tgtCreateVa = matcher.lookup_fn(m.refVa);
                if (!tgtCreateVa) continue;
                auto rfi = refElf.fdeIdxByVa.find(m.refVa);
                auto tfi = tgtElf.fdeIdxByVa.find(tgtCreateVa);
                if (rfi == refElf.fdeIdxByVa.end() || tfi == tgtElf.fdeIdxByVa.end()) continue;

                auto rAllocs = extract_alloc_sizes_in_create(refElf, m.refVa, refElf.fdes[rfi->second].sig.pcRange);
                auto tAllocs = extract_alloc_sizes_in_create(tgtElf, tgtCreateVa, tgtElf.fdes[tfi->second].sig.pcRange);
                for (size_t bi = 0; bi < rAllocs.size() && bi < tAllocs.size(); ++bi) {
                    if (rAllocs[bi] == c.byteSize && tAllocs[bi] >= 8 &&
                        tAllocs[bi] <= std::max<uint32_t>(c.byteSize * 4u + 0x1000u, 0x20000u)) {
                        recoveredSize = tAllocs[bi];
                        break;
                    }
                }
                if (recoveredSize != 0) break;
            }
        }
        if (recoveredSize != 0) {
            c.targetByteSize = recoveredSize;
            ++stats.sizesVerified;
            if (c.targetByteSize != c.byteSize) ++stats.sizesChanged;
        }

        if (c.fields.empty()) continue;

        // 2. Collect unique ref field offsets belonging to this class
        std::vector<uint32_t> uniqOffs;
        uniqOffs.reserve(c.fields.size());
        for (const auto& f : c.fields) {
            if (f.offset < c.byteSize) uniqOffs.push_back(f.offset);
        }
        if (uniqOffs.empty()) continue;
        std::sort(uniqOffs.begin(), uniqOffs.end());
        uniqOffs.erase(std::unique(uniqOffs.begin(), uniqOffs.end()), uniqOffs.end());
        uint32_t minOwnOff = uniqOffs.front();

        // 3. Weighted LCS of [this, #imm] accesses across matched non-static methods
        std::unordered_map<uint32_t, std::unordered_map<uint32_t, uint32_t>> fieldVotes;
        std::unordered_map<uint32_t, uint32_t> baseDeltaVotes;
        bool sameKnownSize = (c.targetByteSize != 0 && c.targetByteSize == c.byteSize);

        for (const auto& m : c.methods) {
            if (m.isStatic || !m.refVa) continue;
            uint64_t tgtVa = matcher.lookup_fn(m.refVa);
            if (!tgtVa) continue;
            auto rfi = refElf.fdeIdxByVa.find(m.refVa);
            auto tfi = tgtElf.fdeIdxByVa.find(tgtVa);
            if (rfi == refElf.fdeIdxByVa.end() || tfi == tgtElf.fdeIdxByVa.end()) continue;

            extract_this_accesses(refElf, m.refVa, refElf.fdes[rfi->second].sig.pcRange, ar);
            extract_this_accesses(tgtElf, tgtVa, tgtElf.fdes[tfi->second].sig.pcRange, at);
            if (ar.empty() || at.empty() || ar.size() > 160 || at.size() > 160) continue;

            size_t n = ar.size(), msz = at.size();
            dp.assign((n + 1) * (msz + 1), 0);
            auto dat = [&](size_t i, size_t j) -> uint32_t& { return dp[i * (msz + 1) + j]; };
            auto acc_score = [&](size_t i, size_t j) -> uint32_t {
                if (c.targetByteSize != 0 && at[j].off >= c.targetByteSize) return 0;
                int64_t d = static_cast<int64_t>(at[j].off) - static_cast<int64_t>(ar[i].off);
                if (d < -0x400 || d > 0x2000) return 0;
                uint32_t sc = 100;
                if (ar[i].size == at[j].size) sc += 60;
                if (d == 0) sc += (sameKnownSize ? 50 : 25);
                return sc;
            };
            for (size_t i = n; i-- > 0;) {
                for (size_t j = msz; j-- > 0;) {
                    uint32_t best = std::max(dat(i + 1, j), dat(i, j + 1));
                    uint32_t sc = acc_score(i, j);
                    if (sc > 0) best = std::max(best, sc + dat(i + 1, j + 1));
                    dat(i, j) = best;
                }
            }
            lcsPairs.clear();
            size_t i = 0, j = 0;
            while (i < n && j < msz) {
                uint32_t sc = acc_score(i, j);
                if (sc > 0 && dat(i, j) == sc + dat(i + 1, j + 1)) {
                    lcsPairs.emplace_back(ar[i].off, at[j].off);
                    ++i; ++j;
                } else if (dat(i + 1, j) >= dat(i, j + 1)) {
                    ++i;
                } else {
                    ++j;
                }
            }
            if (lcsPairs.empty()) continue;

            uint32_t mw = (ar.size() <= 6) ? 6u : (ar.size() <= 18) ? 3u : 1u;
            std::sort(lcsPairs.begin(), lcsPairs.end());
            lcsPairs.erase(std::unique(lcsPairs.begin(), lcsPairs.end()), lcsPairs.end());
            for (const auto& [ro, to] : lcsPairs) {
                if (ro >= minOwnOff) {
                    fieldVotes[ro][to] += mw;
                } else if (ro >= 0x80) {
                    int32_t bd = static_cast<int32_t>(to) - static_cast<int32_t>(ro);
                    baseDeltaVotes[static_cast<uint32_t>(bd)] += mw;
                }
            }
        }

        if (fieldVotes.empty()) {
            if (c.targetByteSize != 0 && c.targetByteSize != c.byteSize) c.hasShiftedFields = true;
            continue;
        }

        // 4. Pick top target candidate per field and filter outliers with Max-Weight Monotonic LIS
        struct Cand {
            uint32_t refOff = 0;
            uint32_t tgtOff = 0;
            uint32_t weight = 0;
            uint32_t sumWeight = 0;
        };
        std::vector<Cand> cands;
        for (uint32_t r : uniqOffs) {
            auto vit = fieldVotes.find(r);
            if (vit == fieldVotes.end() || vit->second.empty()) continue;
            uint32_t bestT = 0, bestW = 0, sumW = 0;
            for (const auto& [t, w] : vit->second) {
                sumW += w;
                int64_t bestDist = std::abs(static_cast<int64_t>(bestT) - static_cast<int64_t>(r));
                int64_t curDist = std::abs(static_cast<int64_t>(t) - static_cast<int64_t>(r));
                if (w > bestW || (w == bestW && curDist < bestDist)) {
                    bestW = w;
                    bestT = t;
                }
            }
            if (bestW >= 2 || (bestW == 1 && sumW == 1 && uniqOffs.size() <= 16)) {
                cands.push_back({r, bestT, bestW, sumW});
            }
        }

        std::unordered_map<uint32_t, uint32_t> anchorMap;
        if (!cands.empty()) {
            size_t k = cands.size();
            std::vector<uint64_t> lisWeight(k, 0);
            std::vector<int> prevIdx(k, -1);
            size_t bestEnd = 0;
            uint64_t bestTotal = 0;
            for (size_t idx = 0; idx < k; ++idx) {
                uint64_t bw = cands[idx].weight;
                int bp = -1;
                for (size_t p = 0; p < idx; ++p) {
                    if (cands[p].tgtOff < cands[idx].tgtOff) {
                        uint64_t candW = lisWeight[p] + cands[idx].weight;
                        if (candW > bw) {
                            bw = candW;
                            bp = static_cast<int>(p);
                        }
                    }
                }
                lisWeight[idx] = bw;
                prevIdx[idx] = bp;
                if (bw > bestTotal) {
                    bestTotal = bw;
                    bestEnd = idx;
                }
            }
            std::vector<std::pair<uint32_t, uint32_t>> kept;
            for (int cur = static_cast<int>(bestEnd); cur >= 0; cur = prevIdx[cur]) {
                kept.emplace_back(cands[cur].refOff, cands[cur].tgtOff);
                anchorMap[cands[cur].refOff] = cands[cur].tgtOff;
            }
            std::reverse(kept.begin(), kept.end());

            // Runner-up rescue between accepted monotonic anchors
            for (uint32_t r : uniqOffs) {
                if (anchorMap.count(r)) continue;
                auto vit = fieldVotes.find(r);
                if (vit == fieldVotes.end()) continue;
                uint32_t tLo = 0, tHi = std::numeric_limits<uint32_t>::max();
                for (const auto& [arOff, atOff] : kept) {
                    if (arOff < r) tLo = atOff;
                    else if (arOff > r) { tHi = atOff; break; }
                }
                uint32_t bestT = 0, bestW = 0;
                for (const auto& [t, w] : vit->second) {
                    if (t <= tLo || t >= tHi || w < 2) continue;
                    if (w > bestW) { bestW = w; bestT = t; }
                }
                if (bestW >= 2) anchorMap[r] = bestT;
            }
        }

        if (anchorMap.empty()) {
            if (c.targetByteSize != 0 && c.targetByteSize != c.byteSize) c.hasShiftedFields = true;
            continue;
        }

        std::vector<std::pair<uint32_t, uint32_t>> sortedAnchors(anchorMap.begin(), anchorMap.end());
        std::sort(sortedAnchors.begin(), sortedAnchors.end());

        bool hasDomBaseDelta = false;
        int32_t domBaseDelta = 0;
        if (!baseDeltaVotes.empty()) {
            uint32_t bw = 0, sumBw = 0;
            uint32_t bdRaw = 0;
            for (const auto& [dRaw, w] : baseDeltaVotes) {
                sumBw += w;
                if (w > bw) { bw = w; bdRaw = dRaw; }
            }
            if (bw >= 6 && bw * 2 > sumBw) {
                hasDomBaseDelta = true;
                domBaseDelta = static_cast<int32_t>(bdRaw);
            }
        }

        int slotDelta = 0;
        if (c.refVtableVa) {
            auto vit = matcher.ztvInfoMap.find(c.refVtableVa);
            if (vit != matcher.ztvInfoMap.end()) slotDelta = vit->second.slotDelta;
        }
        bool anyShift = (c.targetByteSize != 0 && c.targetByteSize != c.byteSize) || (slotDelta != 0);
        for (const auto& [ra, ta] : sortedAnchors) {
            if (ra != ta) { anyShift = true; break; }
        }
        c.hasShiftedFields = anyShift;
        if (anyShift) ++stats.classesWithFieldDrift;

        // 5. Assign final targetOffset + FieldOffsetStatus for all fields (including rigid interval inference)
        for (auto& f : c.fields) {
            auto ait = anchorMap.find(f.offset);
            if (ait != anchorMap.end()) {
                f.targetOffset = ait->second;
                f.offsetDelta = static_cast<int32_t>(f.targetOffset) - static_cast<int32_t>(f.offset);
                if (f.targetOffset == f.offset) {
                    f.offsetStatus = FieldOffsetStatus::Verified;
                    ++stats.fieldsVerified;
                } else {
                    f.offsetStatus = FieldOffsetStatus::Updated;
                    ++stats.fieldsUpdated;
                }
                continue;
            }

            // Binary-find bracketing anchors
            auto up = std::upper_bound(sortedAnchors.begin(), sortedAnchors.end(), f.offset,
                                       [](uint32_t val, const std::pair<uint32_t, uint32_t>& p) {
                                           return val < p.first;
                                       });
            if (up != sortedAnchors.begin() && up != sortedAnchors.end()) {
                auto lo = up - 1;
                int64_t dLo = static_cast<int64_t>(lo->second) - static_cast<int64_t>(lo->first);
                int64_t dHi = static_cast<int64_t>(up->second) - static_cast<int64_t>(up->first);
                if (dLo == dHi) {
                    int64_t cand = static_cast<int64_t>(f.offset) + dLo;
                    uint32_t maxSz = c.targetByteSize ? c.targetByteSize : 0x40000u;
                    if (cand >= 0 && static_cast<uint32_t>(cand) < maxSz) {
                        f.targetOffset = static_cast<uint32_t>(cand);
                        f.offsetDelta = static_cast<int32_t>(dLo);
                        f.offsetStatus = (dLo == 0 && !anyShift) ? FieldOffsetStatus::Verified
                                                                 : FieldOffsetStatus::Inferred;
                        ++stats.fieldsInferred;
                        continue;
                    }
                }
            } else if (up == sortedAnchors.begin() && hasDomBaseDelta && !sortedAnchors.empty()) {
                int64_t dFirst = static_cast<int64_t>(sortedAnchors.front().second) -
                                 static_cast<int64_t>(sortedAnchors.front().first);
                if (dFirst == domBaseDelta) {
                    int64_t cand = static_cast<int64_t>(f.offset) + dFirst;
                    uint32_t maxSz = c.targetByteSize ? c.targetByteSize : 0x40000u;
                    if (cand >= 0 && static_cast<uint32_t>(cand) < maxSz) {
                        f.targetOffset = static_cast<uint32_t>(cand);
                        f.offsetDelta = static_cast<int32_t>(dFirst);
                        f.offsetStatus = (dFirst == 0 && !anyShift) ? FieldOffsetStatus::Verified
                                                                    : FieldOffsetStatus::Inferred;
                        ++stats.fieldsInferred;
                        continue;
                    }
                }
            }

            f.targetOffset = f.offset;
            f.offsetStatus = FieldOffsetStatus::RefOnly;
        }
    }
}

inline void run_dwarf_to_elf_dump(const std::string& refElfPath,
                                  const std::string& targetElfPath,
                                  const std::string& outDir,
                                  uint64_t explicitBase = 0) {
    namespace fs = std::filesystem;
    fs::create_directories(outDir);

    std::printf("Initializing DWARF Reference ELF...\n");
    std::printf("Reference File: %s\n", refElfPath.c_str());
    ElfImage refElf;
    refElf.load(refElfPath);
    std::printf("Ref ELF: %zu FDEs, %zu dynsym funcs, %zu symtab funcs, %zu vtables (_ZTV)\n",
                refElf.fdes.size(), refElf.dynFuncs.size(),
                refElf.symFuncsByName.size(), refElf.symZtvs.size());

    std::printf("Initializing Target ELF...\n");
    std::printf("Binary File:    %s\n", targetElfPath.c_str());
    ElfImage tgtElf;
    tgtElf.load(targetElfPath, explicitBase);
    std::printf("Target ELF: %zu FDEs, %zu dynsym funcs, %zu R_AARCH64_RELATIVE relocs (%s)\n",
                tgtElf.fdes.size(), tgtElf.dynFuncs.size(), tgtElf.relRelative.size(),
                tgtElf.isMemDump ? "MemoryDump" : "DiskELF");
    if (tgtElf.isMemDump || explicitBase != 0) {
        uint64_t outBase = explicitBase ? explicitBase : tgtElf.imageBase;
        std::printf("Dump Base: 0x%llx | Out VA Base: 0x%llx | Extracted Runtime _ZTS RTTI VTables: %zu\n",
                    static_cast<unsigned long long>(tgtElf.imageBase),
                    static_cast<unsigned long long>(outBase),
                    tgtElf.memRttiVts.size());
    }
    uint64_t displayBase = explicitBase ? explicitBase : tgtElf.imageBase;

    std::printf("Cross-matching Reference -> Target RVAs...\n");
    ElfCrossMatcher matcher;
    matcher.match(refElf, tgtElf);
    int64_t fdeDrift = static_cast<int64_t>(tgtElf.fdes.size()) - static_cast<int64_t>(refElf.fdes.size());
    std::printf("Target Text: %s\n",
                matcher.targetPlaintext ? "Plaintext AArch64 (ADRP+ADD Strings + RTTI active)"
                                        : "Encrypted/Packed on disk (RELA + EH_FRAME structural match active)");
    if (std::abs(fdeDrift) > 500) {
        std::printf("Version Drift Detected: %+lld functions vs DWARF ref (%s -> %s)\n",
                    static_cast<long long>(fdeDrift),
                    fdeDrift > 0 ? "DWARF is OLDER" : "DWARF is NEWER",
                    matcher.targetPlaintext ? "verify fields; RTTI + Strings active" : "verify fields on [+N slots] classes");
    }
    std::printf("Matched Anchors: %zu (StrXref: %zu, RTTI_VT: %zu) | VTables: %zu (+%zu new target) | FDE Funcs: %zu / %zu (%.1f%%) | VTSlot: %zu | Drift: %zu\n",
                matcher.anchorCount, matcher.stringAnchorCount, matcher.rttiVtMatchedCount,
                matcher.vtableMatchedCount, matcher.targetOnlyVts.size(),
                matcher.fdeMatchedCount, refElf.fdes.size(),
                refElf.fdes.empty() ? 0.0 : (100.0 * static_cast<double>(matcher.fdeMatchedCount) / refElf.fdes.size()),
                matcher.vtSlotRecoveredCount, matcher.driftBracketCount);

    std::printf("Parsing DWARF debug info (.debug_info / .debug_abbrev / .debug_str)...\n");
    DwarfDatabase db;
    db.parse(refElf);
    std::printf("Parsed %zu CUs -> %zu unique types/classes/enums, %zu free funcs, %zu globals\n",
                db.cuCount, db.classes.size(), db.freeFunctions.size(), db.globals.size());

    // Link _ZTV symbols to DwarfClasses by exact mangled _ZTS name match first, then virtual function pointer fallback!
    std::unordered_map<std::string_view, uint64_t> refZtvByZts;
    refZtvByZts.reserve(refElf.symZtvs.size());
    for (const auto& ztv : refElf.symZtvs) {
        if (ztv.name.size() > 4 && ztv.name.rfind("_ZTV", 0) == 0) {
            refZtvByZts.emplace(ztv.name.substr(4), ztv.va);
        }
    }
    auto encode_zts = [](std::string_view qn) -> std::string {
        if (qn.empty() || qn.find('<') != std::string_view::npos) return {};
        std::vector<std::string_view> parts;
        size_t pos = 0;
        while (pos < qn.size()) {
            size_t col = qn.find("::", pos);
            std::string_view part = (col == std::string_view::npos) ? qn.substr(pos) : qn.substr(pos, col - pos);
            if (!part.empty()) parts.push_back(part);
            if (col == std::string_view::npos) break;
            pos = col + 2;
        }
        if (parts.empty()) return {};
        std::string res;
        if (parts.size() > 1) res.push_back('N');
        for (std::string_view p : parts) {
            res += std::to_string(p.size());
            res.append(p);
        }
        if (parts.size() > 1) res.push_back('E');
        return res;
    };
    for (auto& cls : db.classes) {
        std::string zts = encode_zts(cls.qname);
        if (zts.empty()) continue;
        auto zit = refZtvByZts.find(zts);
        if (zit != refZtvByZts.end()) {
            cls.refVtableVa = zit->second;
            cls.ztvName = "_ZTV" + zts;
        }
    }

    std::unordered_map<uint64_t, size_t> classIdxByFnVa;
    for (size_t ci = 0; ci < db.classes.size(); ++ci) {
        for (const auto& m : db.classes[ci].methods) {
            if (m.refVa && m.isVirtual) {
                classIdxByFnVa[m.refVa] = ci;
            }
        }
    }
    for (const auto& ztv : refElf.symZtvs) {
        uint64_t endVa = ztv.va + ztv.size;
        for (uint64_t slot = ztv.va; slot < endVa; slot += 8) {
            uint64_t fva = 0;
            if (refElf.read_ptr_at(slot, fva)) {
                auto it = classIdxByFnVa.find(fva);
                if (it != classIdxByFnVa.end()) {
                    DwarfClass& cls = db.classes[it->second];
                    if (cls.refVtableVa == 0) {
                        cls.refVtableVa = ztv.va;
                        cls.ztvName = std::string(ztv.name);
                        break;
                    }
                }
            }
        }
    }

    LayoutRecoveryStats layoutStats;
    if (matcher.targetPlaintext && refElf.has_plaintext_rodata()) {
        std::printf("Verifying class sizes & field offsets via AArch64 consensus LCS...\n");
        recover_target_layouts(refElf, tgtElf, matcher, db, layoutStats);
        std::printf("Layout Recovery: %zu classes analyzed | Sizes: %zu verified (%zu changed) | Fields: %zu Verified, %zu Updated, %zu Inferred (%zu drifted classes)\n",
                    layoutStats.classesAnalyzed, layoutStats.sizesVerified, layoutStats.sizesChanged,
                    layoutStats.fieldsVerified, layoutStats.fieldsUpdated, layoutStats.fieldsInferred,
                    layoutStats.classesWithFieldDrift);
    }

    // Order classes: project/game classes first, third-party/std last
    auto is_stdlib = [](const DwarfClass& c) {
        return c.qname.rfind("std::", 0) == 0 || c.qname.rfind("__", 0) == 0 ||
               c.ns.rfind("std", 0) == 0 || c.shortName.rfind("__", 0) == 0;
    };
    auto is_internal_free_fn = [](const DwarfMethod& m) {
        return m.name.rfind("std::", 0) == 0 || m.name.rfind("__", 0) == 0;
    };
    std::vector<size_t> order;
    order.reserve(db.classes.size());
    for (size_t i = 0; i < db.classes.size(); ++i) {
        const auto& c = db.classes[i];
        if (!c.isEnum && c.fields.empty() && c.methods.empty() && c.byteSize == 0) continue;
        if (is_stdlib(c)) continue;
        order.push_back(i);
    }
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (db.classes[a].ns != db.classes[b].ns) return db.classes[a].ns < db.classes[b].ns;
        return db.classes[a].shortName < db.classes[b].shortName;
    });

    // -------------------------------------------------------------------------
    // 1. Emit dump.cs
    // -------------------------------------------------------------------------
    std::string dumpCsPath = (fs::path(outDir) / "dump.cs").string();
    std::printf("Generating dump.cs...\n");
    {
        FastWriter w(dumpCsPath);
        w.write("// DWARF -> ELF Dump generated by CodexLibDumper\n");
        w.write("// DWARF Reference: "); w.write(refElfPath); w.write("\n");
        w.write("// Target Binary:   "); w.write(targetElfPath); w.write("\n");
        w.write("// Target Mode:     ");
        if (tgtElf.isMemDump) {
            w.write("Decrypted MemoryDump (DumpBase: 0x");
            w.write_HEX(tgtElf.imageBase);
            if (displayBase != 0 && displayBase != tgtElf.imageBase) {
                w.write(", VA Base: 0x");
                w.write_HEX(displayBase);
            }
            w.write(matcher.targetPlaintext ? ", Plaintext AArch64 + _ZTS RTTI + StringXref)" : ")");
        } else {
            w.write(matcher.targetPlaintext ? "Plaintext ELF" : "Encrypted/Packed ELF on disk (FDE+RELA+Dynsym Structural Match)");
            if (displayBase != 0) {
                w.write(" (VA Base: 0x");
                w.write_HEX(displayBase);
                w.write(")");
            }
        }
        w.write("\n// Version Drift:   Ref ");
        w.write_udec(refElf.fdes.size());
        w.write(" FDEs vs Target ");
        w.write_udec(tgtElf.fdes.size());
        w.write(" FDEs (Delta: ");
        w.write_dec(fdeDrift);
        w.write(" funcs)\n// Note:            Filtered STL internals (std::/__*). Fields tagged [Verified]/[Ref: 0x..., +0x...]/[Inferred] reflect Target offsets; TargetVPtr = *obj (_ZTV + 0x10).\n");
        w.write("// Matched FDEs:    ");
        w.write_udec(matcher.fdeMatchedCount);
        w.write(" / ");
        w.write_udec(refElf.fdes.size());
        w.write(" | VTables: ");
        w.write_udec(matcher.vtableMatchedCount);
        w.write(" (RTTI: ");
        w.write_udec(matcher.rttiVtMatchedCount);
        w.write(", NewTargetOnly: ");
        w.write_udec(matcher.targetOnlyVts.size());
        w.write(", VTSlot: ");
        w.write_udec(matcher.vtSlotRecoveredCount);
        w.write(", DriftBracket: ");
        w.write_udec(matcher.driftBracketCount);
        w.write(", StrXref: ");
        w.write_udec(matcher.stringAnchorCount);
        w.write(")\n// Layout Recovery: ");
        w.write_udec(layoutStats.sizesVerified);
        w.write(" Sizes (");
        w.write_udec(layoutStats.sizesChanged);
        w.write(" changed) | Fields: ");
        w.write_udec(layoutStats.fieldsVerified);
        w.write(" Verified, ");
        w.write_udec(layoutStats.fieldsUpdated);
        w.write(" Updated, ");
        w.write_udec(layoutStats.fieldsInferred);
        w.write(" Inferred\n\n");

        for (size_t idx : order) {
            const DwarfClass& c = db.classes[idx];
            w.write("// Namespace: ");
            w.write(c.ns);
            w.write("\n");
            w.write("public ");
            if (c.isEnum) w.write("enum ");
            else if (c.isStruct && c.methods.empty()) w.write("struct ");
            else w.write("class ");
            w.write(c.shortName);
            if (!c.bases.empty()) {
                w.write(" : ");
                for (size_t bi = 0; bi < c.bases.size(); ++bi) {
                    if (bi > 0) w.write(", ");
                    w.write(c.bases[bi]);
                }
            }
            uint32_t shownSize = c.targetByteSize ? c.targetByteSize : c.byteSize;
            w.write(" // Size: 0x");
            w.write_HEX(shownSize);
            if (c.targetByteSize && c.targetByteSize != c.byteSize) {
                w.write(" (Ref: 0x");
                w.write_HEX(c.byteSize);
                w.write(", ");
                int64_t sd = static_cast<int64_t>(c.targetByteSize) - static_cast<int64_t>(c.byteSize);
                if (sd > 0) w.write("+");
                w.write_dec(sd);
                w.write(")");
            }
            int classSlotDelta = 0;
            if (c.refVtableVa) {
                auto ztit = matcher.ztvMap.find(c.refVtableVa);
                if (ztit != matcher.ztvMap.end()) {
                    uint64_t ztvRva = tgtElf.va_to_rva(ztit->second);
                    uint64_t vptrRva = ztvRva + 0x10; // *obj stores _ZTV + 0x10
                    w.write(" | TargetVPtr: 0x");
                    w.write_HEX(vptrRva);
                    if (displayBase != 0) {
                        w.write(" (VA: 0x");
                        w.write_HEX(displayBase + vptrRva);
                        w.write(")");
                    }
                    w.write(" | TargetZTV: 0x");
                    w.write_HEX(ztvRva);
                }
                w.write(" | RefZTV: 0x");
                w.write_HEX(refElf.va_to_rva(c.refVtableVa));
                auto vit = matcher.ztvInfoMap.find(c.refVtableVa);
                if (vit != matcher.ztvInfoMap.end()) {
                    classSlotDelta = vit->second.slotDelta;
                    w.write(" (Slots: ");
                    w.write_udec(vit->second.refSlots);
                    if (vit->second.slotDelta != 0) {
                        w.write(" -> ");
                        w.write_udec(vit->second.tgtSlots);
                        w.write(", ");
                        if (vit->second.slotDelta > 0) w.write("+");
                        w.write_dec(vit->second.slotDelta);
                        w.write(" slots DRIFT");
                    } else {
                        w.write(" exact");
                    }
                    w.write(")");
                }
            }
            w.write("\n{\n");

            if (c.isEnum) {
                w.write("\t// Fields\n\tpublic int value__; // 0x0\n");
                for (const auto& ev : c.enumVals) {
                    w.write("\tpublic const ");
                    w.write(c.shortName);
                    w.write(" ");
                    w.write(ev.name);
                    w.write(" = ");
                    w.write_dec(ev.value);
                    w.write("; // 0x0\n");
                }
            } else {
                bool classShifted = c.hasShiftedFields ||
                                    (c.targetByteSize != 0 && c.targetByteSize != c.byteSize) ||
                                    (classSlotDelta != 0);
                if (!c.fields.empty()) {
                    w.write("\t// Fields\n");
                    for (const auto& f : c.fields) {
                        uint32_t outOff = (f.offsetStatus == FieldOffsetStatus::RefOnly) ? f.offset : f.targetOffset;
                        w.write("\t");
                        w.write(access_str(f.accessibility));
                        w.write(" ");
                        w.write(f.typeName);
                        w.write(" ");
                        w.write(f.name);
                        w.write("; // 0x");
                        w.write_HEX(outOff);
                        if (f.isBitField) {
                            w.write(" (bits ");
                            w.write_udec(f.bitOffset);
                            w.write("..");
                            w.write_udec(f.bitOffset + f.bitSize);
                            w.write(")");
                        }
                        if (f.offsetStatus == FieldOffsetStatus::Verified) {
                            w.write(" [Verified]");
                        } else if (f.offsetStatus == FieldOffsetStatus::Updated ||
                                   f.offsetStatus == FieldOffsetStatus::Inferred) {
                            w.write(f.offsetStatus == FieldOffsetStatus::Inferred ? " [Inferred, Ref: 0x" : " [Ref: 0x");
                            w.write_HEX(f.offset);
                            if (f.offsetDelta != 0) {
                                w.write(f.offsetDelta > 0 ? ", +0x" : ", -0x");
                                w.write_HEX(static_cast<uint64_t>(f.offsetDelta > 0 ? f.offsetDelta : -f.offsetDelta));
                            }
                            w.write("]");
                        } else if (classShifted) {
                            w.write(" [RefOnly - class shifted]");
                        }
                        w.write("\n");
                    }
                }
                if (!c.methods.empty()) {
                    w.write("\n\t// Methods\n");
                    for (const auto& m : c.methods) {
                        uint64_t tgtVa = m.refVa ? matcher.lookup_fn(m.refVa) : 0;
                        int32_t tgtSlot = (m.vtableSlot >= 0) ? matcher.resolve_target_slot(c.refVtableVa, m.vtableSlot, tgtVa) : -1;
                        auto write_slot_tags = [&]() {
                            if (m.vtableSlot < 0) return;
                            if (tgtSlot >= 0) {
                                w.write(" [Slot: "); w.write_dec(tgtSlot); w.write("]");
                                if (tgtSlot != m.vtableSlot) {
                                    w.write(" (RefSlot: "); w.write_dec(m.vtableSlot); w.write(")");
                                }
                            } else {
                                w.write(" [RefSlot: "); w.write_dec(m.vtableSlot);
                                if (classSlotDelta != 0) w.write(" - unverified");
                                w.write("]");
                            }
                        };
                        if (tgtVa != 0) {
                            uint64_t rva = tgtElf.va_to_rva(tgtVa);
                            uint64_t foff = tgtElf.va_to_off_or_zero(tgtVa);
                            uint64_t outVa = displayBase + rva;
                            w.write("\t// RVA: 0x"); w.write_HEX(rva);
                            w.write(" Offset: 0x"); w.write_HEX(foff);
                            w.write(" VA: 0x"); w.write_HEX(outVa);
                            if (m.refVa) {
                                w.write(" [Ref: 0x"); w.write_HEX(refElf.va_to_rva(m.refVa)); w.write("]");
                            }
                            write_slot_tags();
                            if (m.refVa && matcher.vtRecoveredFns.count(m.refVa)) {
                                w.write(" [VTableSlot]");
                            }
                            if (m.refVa && matcher.driftBracketFns.count(m.refVa)) {
                                w.write(" [Drift]");
                            }
                            if (m.refVa && matcher.stringAnchoredFns.count(m.refVa)) {
                                w.write(" [StrRef]");
                            }
                            w.write("\n");
                        } else if (m.refVa != 0) {
                            w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Unmatched RefVA: 0x");
                            w.write_HEX(refElf.va_to_rva(m.refVa));
                            write_slot_tags();
                            if (m.refVa && matcher.vtRecoveredFns.count(m.refVa)) {
                                w.write(" [VTableSlot]");
                            }
                            if (m.refVa && matcher.driftBracketFns.count(m.refVa)) {
                                w.write(" [Drift]");
                            }
                            w.write("\n");
                        } else {
                            w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Inline/Abstract");
                            write_slot_tags();
                            if (m.refVa && matcher.vtRecoveredFns.count(m.refVa)) {
                                w.write(" [VTableSlot]");
                            }
                            if (m.refVa && matcher.driftBracketFns.count(m.refVa)) {
                                w.write(" [Drift]");
                            }
                            w.write("\n");
                        }
                        w.write("\t");
                        w.write(access_str(m.accessibility));
                        if (m.isStatic) w.write(" static");
                        else if (m.isVirtual) w.write(" virtual");
                        w.write(" ");
                        w.write(m.returnType);
                        w.write(" ");
                        w.write(m.name);
                        w.write("(");
                        for (size_t pi = 0; pi < m.params.size(); ++pi) {
                            if (pi > 0) w.write(", ");
                            w.write(m.params[pi].typeName);
                            w.write(" ");
                            w.write(m.params[pi].name);
                        }
                        w.write(") { }\n");
                    }
                }
            }
            w.write("}\n\n");
        }

        bool hasPublicFree = std::any_of(db.freeFunctions.begin(), db.freeFunctions.end(),
                                         [&](const DwarfMethod& m) { return !is_internal_free_fn(m); });
        if (hasPublicFree) {
            w.write("// Namespace: <GlobalFunctions>\npublic static class GlobalFunctions\n{\n\t// Methods\n");
            for (const auto& m : db.freeFunctions) {
                if (is_internal_free_fn(m)) continue;
                uint64_t tgtVa = m.refVa ? matcher.lookup_fn(m.refVa) : 0;
                if (tgtVa != 0) {
                    uint64_t rva = tgtElf.va_to_rva(tgtVa);
                    w.write("\t// RVA: 0x"); w.write_HEX(rva);
                    w.write(" Offset: 0x"); w.write_HEX(tgtElf.va_to_off_or_zero(tgtVa));
                    w.write(" VA: 0x"); w.write_HEX(displayBase + rva);
                    w.write(" [Ref: 0x"); w.write_HEX(refElf.va_to_rva(m.refVa)); w.write("]");
                    if (matcher.driftBracketFns.count(m.refVa)) w.write(" [Drift]");
                    w.write("\n");
                } else {
                    w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // Unmatched RefVA: 0x");
                    w.write_HEX(refElf.va_to_rva(m.refVa)); w.write("\n");
                }
                w.write("\tpublic static ");
                w.write(m.returnType);
                w.write(" ");
                w.write(m.name);
                w.write("(");
                for (size_t pi = 0; pi < m.params.size(); ++pi) {
                    if (pi > 0) w.write(", ");
                    w.write(m.params[pi].typeName);
                    w.write(" ");
                    w.write(m.params[pi].name);
                }
                w.write(") { }\n");
            }
            w.write("}\n\n");
        }

        if (!db.globals.empty()) {
            w.write("// Namespace: <GlobalVariables>\npublic static class GlobalVariables\n{\n");
            for (const auto& g : db.globals) {
                auto oit = matcher.objMap.find(g.refVa);
                w.write("\t// ");
                if (oit != matcher.objMap.end()) {
                    w.write("TargetVA: 0x"); w.write_HEX(tgtElf.va_to_rva(oit->second));
                    w.write(" | ");
                }
                w.write("RefVA: 0x"); w.write_HEX(refElf.va_to_rva(g.refVa)); w.write("\n");
                w.write("\tpublic static ");
                w.write(g.typeName);
                w.write(" ");
                w.write(g.name);
                w.write(";\n");
            }
            w.write("}\n\n");
        }

        if (!matcher.targetOnlyVts.empty()) {
            w.write("// =============================================================================\n");
            w.write("// Target-Only Classes Extracted from Runtime RTTI (Added after DWARF ref)\n");
            w.write("// =============================================================================\n\n");
            for (const auto& tv : matcher.targetOnlyVts) {
                std::string dname = demangle_zts(tv.zts);
                w.write("// Namespace: <TargetOnly_RTTI>\npublic class ");
                w.write(dname);
                if (!tv.baseZts.empty()) {
                    w.write(" : ");
                    w.write(demangle_zts(tv.baseZts));
                }
                uint64_t ztvRva = tgtElf.va_to_rva(tv.vtVa);
                uint64_t vptrRva = ztvRva + 0x10;
                w.write(" // TargetVPtr: 0x");
                w.write_HEX(vptrRva);
                if (displayBase != 0) {
                    w.write(" (VA: 0x");
                    w.write_HEX(displayBase + vptrRva);
                    w.write(")");
                }
                w.write(" | TargetZTV: 0x");
                w.write_HEX(ztvRva);
                w.write(" (Slots: ");
                w.write_udec(tv.slots.size());
                w.write(")\n{\n\t// Methods\n");
                for (size_t s = 0; s < tv.slots.size(); ++s) {
                    if (tv.slots[s] == 0) {
                        w.write("\t// RVA: 0x0 Offset: 0x0 VA: 0x0 // __cxa_pure_virtual [Slot: ");
                        w.write_udec(s);
                        w.write("]\n");
                    } else {
                        uint64_t rva = tgtElf.va_to_rva(tv.slots[s]);
                        uint64_t foff = tgtElf.va_to_off_or_zero(tv.slots[s]);
                        w.write("\t// RVA: 0x"); w.write_HEX(rva);
                        w.write(" Offset: 0x"); w.write_HEX(foff);
                        w.write(" VA: 0x"); w.write_HEX(displayBase + rva);
                        w.write(" [Slot: "); w.write_udec(s); w.write("]\n");
                    }
                    w.write("\tpublic virtual void vfunc_");
                    w.write_udec(s);
                    w.write("() { }\n");
                }
                w.write("}\n\n");
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Emit pure-C valid il2cpp.h, script.json, stringliteral.json
    // -------------------------------------------------------------------------
    std::string il2cppHPath = (fs::path(outDir) / "il2cpp.h").string();
    std::string scriptJsonPath = (fs::path(outDir) / "script.json").string();
    std::string strLitJsonPath = (fs::path(outDir) / "stringliteral.json").string();
    std::printf("Generating il2cpp.h, script.json, stringliteral.json...\n");

    {
        FastWriter hw(il2cppHPath);
        hw.write("#pragma once\n#include <stdint.h>\n#include <stddef.h>\n\n#pragma pack(push, 1)\n\n");

        std::unordered_map<std::string, uint32_t> seenStructNames;
        std::vector<std::pair<std::string, size_t>> emittedStructs;
        emittedStructs.reserve(order.size());

        for (size_t idx : order) {
            const DwarfClass& c = db.classes[idx];
            uint32_t classSize = c.targetByteSize ? c.targetByteSize : c.byteSize;
            if (is_stdlib(c) || c.isEnum || classSize == 0) continue;
            std::string base = c_ident(c.qname);
            uint32_t cnt = ++seenStructNames[base];
            std::string cname = (cnt == 1) ? base : (base + "_" + std::to_string(cnt));
            hw.write("typedef struct "); hw.write(cname); hw.write(" "); hw.write(cname); hw.write(";\n");
            emittedStructs.emplace_back(std::move(cname), idx);
        }
        hw.write("\n");

        for (const auto& [cname, idx] : emittedStructs) {
            const DwarfClass& c = db.classes[idx];
            uint32_t classSize = c.targetByteSize ? c.targetByteSize : c.byteSize;
            hw.write("struct "); hw.write(cname); hw.write(" {\n");
            struct HFld {
                uint32_t off;
                uint8_t priority; // 0 = verified/updated/inferred, 1 = RefOnly
                size_t fieldIdx;
            };
            std::vector<HFld> hfields;
            hfields.reserve(c.fields.size());
            for (size_t fi = 0; fi < c.fields.size(); ++fi) {
                const auto& f = c.fields[fi];
                if (f.isBitField) continue;
                uint32_t effOff = (f.offsetStatus == FieldOffsetStatus::RefOnly) ? f.offset : f.targetOffset;
                if (effOff >= classSize) continue;
                hfields.push_back({effOff, static_cast<uint8_t>(f.offsetStatus == FieldOffsetStatus::RefOnly ? 1 : 0), fi});
            }
            std::sort(hfields.begin(), hfields.end(), [](const HFld& a, const HFld& b) {
                if (a.off != b.off) return a.off < b.off;
                if (a.priority != b.priority) return a.priority < b.priority;
                return a.fieldIdx < b.fieldIdx;
            });

            uint32_t curOff = 0;
            uint32_t padIdx = 0;
            std::unordered_set<std::string> usedFld;
            for (const auto& hf : hfields) {
                const auto& f = c.fields[hf.fieldIdx];
                if (hf.off < curOff) continue;
                if (hf.off > curOff) {
                    hw.write("\tuint8_t _pad"); hw.write_udec(padIdx++);
                    hw.write("["); hw.write_udec(hf.off - curOff); hw.write("];\n");
                    curOff = hf.off;
                }
                std::string ct = c_type_from_dwarf(f.typeName);
                uint32_t sz = 1;
                if (ct == "void*") sz = 8;
                else if (ct == "double" || ct == "int64_t" || ct == "uint64_t") sz = 8;
                else if (ct == "float" || ct == "int32_t" || ct == "uint32_t") sz = 4;
                else if (ct == "int16_t" || ct == "uint16_t") sz = 2;
                else { ct = "uint8_t"; sz = 1; }
                if (curOff + sz > classSize) continue;

                std::string fn = c_ident(f.name);
                if (!usedFld.insert(fn).second) fn += "_at_" + std::to_string(hf.off);
                hw.write("\t"); hw.write(ct); hw.write(" "); hw.write(fn); hw.write(";\n");
                curOff += sz;
            }
            if (curOff < classSize) {
                hw.write("\tuint8_t _tail_pad["); hw.write_udec(classSize - curOff); hw.write("];\n");
            }
            hw.write("};\n\n");
        }
        hw.write("#pragma pack(pop)\n");
    }

    {
        FastWriter sw(scriptJsonPath);
        sw.write("{\n  \"ScriptMethod\": [\n");
        std::vector<uint64_t> allAddrs;
        allAddrs.reserve(matcher.fnMap.size());
        bool firstM = true;
        std::string tmp;

        auto emit_method = [&](uint64_t rva, const std::string& fullName, const std::string& sig) {
            if (!firstM) sw.write(",\n");
            firstM = false;
            tmp.clear();
            tmp += "    {\"Address\":";
            tmp += std::to_string(rva);
            tmp += ",\"Name\":";
            append_json_escaped(tmp, fullName);
            tmp += ",\"Signature\":";
            append_json_escaped(tmp, sig);
            tmp += ",\"TypeSignature\":\"\"}";
            sw.write(tmp);
            allAddrs.push_back(rva);
        };

        for (size_t idx : order) {
            const DwarfClass& c = db.classes[idx];
            if (is_stdlib(c)) continue;
            for (const auto& m : c.methods) {
                uint64_t tgtVa = m.refVa ? matcher.lookup_fn(m.refVa) : 0;
                if (!tgtVa) continue;
                uint64_t rva = tgtElf.va_to_rva(tgtVa);
                std::string sig = m.returnType + " " + c.qname + "::" + m.name + "(";
                for (size_t pi = 0; pi < m.params.size(); ++pi) {
                    if (pi > 0) sig += ", ";
                    sig += m.params[pi].typeName + " " + m.params[pi].name;
                }
                sig += ")";
                emit_method(rva, c.qname + "$$" + m.name, sig);
            }
        }
        for (const auto& m : db.freeFunctions) {
            if (is_internal_free_fn(m)) continue;
            uint64_t tgtVa = m.refVa ? matcher.lookup_fn(m.refVa) : 0;
            if (!tgtVa) continue;
            uint64_t rva = tgtElf.va_to_rva(tgtVa);
            std::string sig = m.returnType + " " + m.name + "(";
            for (size_t pi = 0; pi < m.params.size(); ++pi) {
                if (pi > 0) sig += ", ";
                sig += m.params[pi].typeName + " " + m.params[pi].name;
            }
            sig += ")";
            emit_method(rva, m.name, sig);
        }

        sw.write("\n  ],\n  \"ScriptString\": [],\n  \"ScriptMetadata\": [],\n  \"ScriptMetadataMethod\": [\n");
        bool firstMeta = true;
        for (const auto& [name, stObj] : tgtElf.dynObjects) {
            if (!firstMeta) sw.write(",\n");
            firstMeta = false;
            uint64_t rva = tgtElf.va_to_rva(stObj.va);
            tmp.clear();
            tmp += "    {\"Address\":";
            tmp += std::to_string(rva);
            tmp += ",\"Name\":";
            append_json_escaped(tmp, name);
            tmp += ",\"MethodAddress\":";
            tmp += std::to_string(rva);
            tmp += "}";
            sw.write(tmp);
        }
        for (const auto& [nm, tgtVa] : matcher.ztvBySym) {
            if (!firstMeta) sw.write(",\n");
            firstMeta = false;
            uint64_t rva = tgtElf.va_to_rva(tgtVa);
            tmp.clear();
            tmp += "    {\"Address\":";
            tmp += std::to_string(rva);
            tmp += ",\"Name\":";
            append_json_escaped(tmp, nm);
            tmp += ",\"MethodAddress\":";
            tmp += std::to_string(rva);
            tmp += "}";
            sw.write(tmp);
        }
        for (const auto& tv : matcher.targetOnlyVts) {
            if (!firstMeta) sw.write(",\n");
            firstMeta = false;
            uint64_t rva = tgtElf.va_to_rva(tv.vtVa);
            tmp.clear();
            tmp += "    {\"Address\":";
            tmp += std::to_string(rva);
            tmp += ",\"Name\":";
            append_json_escaped(tmp, "_ZTV" + tv.zts);
            tmp += ",\"MethodAddress\":";
            tmp += std::to_string(rva);
            tmp += "}";
            sw.write(tmp);
        }

        std::sort(allAddrs.begin(), allAddrs.end());
        allAddrs.erase(std::unique(allAddrs.begin(), allAddrs.end()), allAddrs.end());
        sw.write("\n  ],\n  \"Addresses\": [\n");
        for (size_t i = 0; i < allAddrs.size(); ++i) {
            if (i > 0) sw.write(",\n");
            sw.write("    ");
            sw.write_udec(allAddrs[i]);
        }
        sw.write("\n  ]\n}\n");
    }

    {
        FastWriter stw(strLitJsonPath);
        if (tgtElf.has_plaintext_rodata() && tgtElf.roHi > tgtElf.roLo) {
            stw.write("[\n");
            uint64_t lo = tgtElf.va_to_off_or_zero(tgtElf.roLo);
            uint64_t hi = tgtElf.va_to_off_or_zero(tgtElf.roHi - 1);
            bool firstS = true;
            std::string tmp;
            if (lo > 0 && hi > lo && hi <= tgtElf.mf.size) {
                uint64_t p = lo;
                while (p < hi) {
                    uint8_t c = tgtElf.mf.data[p];
                    if (c >= 0x20 && c < 0x7f) {
                        uint64_t start = p;
                        bool ok = true;
                        while (p < hi && tgtElf.mf.data[p] != 0) {
                            uint8_t ch = tgtElf.mf.data[p];
                            if (ch < 0x20 || ch >= 0x7f) {
                                if (ch != '\n' && ch != '\r' && ch != '\t') { ok = false; break; }
                            }
                            ++p;
                        }
                        if (ok && p < hi && tgtElf.mf.data[p] == 0 && (p - start) >= 4 && (p - start) <= 256) {
                            if (!firstS) stw.write(",\n");
                            firstS = false;
                            tmp.clear();
                            tmp += "  {\"value\":";
                            append_json_escaped(tmp, std::string_view(reinterpret_cast<const char*>(tgtElf.mf.data + start),
                                                                    static_cast<size_t>(p - start)));
                            tmp += ",\"address\":";
                            tmp += std::to_string(tgtElf.roLo + (start - lo));
                            tmp += "}";
                            stw.write(tmp);
                        }
                        ++p;
                    } else {
                        ++p;
                    }
                }
            }
            stw.write("\n]\n");
        } else {
            stw.write("[]\n");
        }
    }
}

} // namespace codex::dwarf
