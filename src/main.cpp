#include "codex_metadata.hpp"
#include "decompiler.hpp"
#include "dummy_dll.hpp"
#include "dwarf_dumper.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;

static uint64_t parse_hex_u64(const std::string& s) {
    if (s.empty()) return 0;
    char* endp = nullptr;
    unsigned long long val = std::strtoull(s.c_str(), &endp, 16);
    if (endp == s.c_str()) return 0;
    return static_cast<uint64_t>(val);
}

static uint64_t extract_base_from_filename(const std::string& path) {
    std::string base = fs::path(path).filename().string();
    auto us = base.find('_');
    if (us == std::string::npos || us < 6) return 0;
    std::string prefix = base.substr(0, us);
    for (char c : prefix) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return 0;
    }
    return parse_hex_u64(prefix);
}

static void print_usage(const char* prog) {
    std::printf("Usage: %s <global-metadata.dat | dwarf_ref.so> <target.so> [output_dir] [--base 0xHEX] [--out DIR] [--no-dummydll]\n", prog);
}

static bool is_elf_file(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    uint8_t magic[4]{};
    ssize_t r = ::read(fd, magic, sizeof(magic));
    ::close(fd);
    return r == 4 && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
}

int main(int argc, char** argv) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    std::string metaPath;
    std::string elfPath;
    std::string outDir = ".";
    uint64_t baseAddr = 0;
    bool hasExplicitBase = false;
    bool genDummyDll = true;

    std::vector<std::string> pos;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--base" && i + 1 < argc) {
            baseAddr = parse_hex_u64(argv[++i]);
            hasExplicitBase = true;
        } else if (a == "--out" && i + 1 < argc) {
            outDir = argv[++i];
        } else if (a == "--no-dummydll") {
            genDummyDll = false;
        } else if (a == "-h" || a == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            pos.push_back(std::move(a));
        }
    }

    if (pos.size() < 2) {
        print_usage(argv[0]);
        return 1;
    }
    metaPath = pos[0];
    elfPath = pos[1];
    if (pos.size() >= 3) outDir = pos[2];

    if (!hasExplicitBase) {
        if (!::isatty(STDIN_FILENO)) {
            // Drain single optional line if caller piped start address (legacy Auto.sh compatibility)
            std::string line;
            if (std::getline(std::cin, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
                    line.pop_back();
                }
                if (!line.empty()) {
                    baseAddr = parse_hex_u64(line);
                    hasExplicitBase = (baseAddr != 0);
                }
            }
        }
        if (!hasExplicitBase) {
            baseAddr = extract_base_from_filename(elfPath);
        }
    }

    try {
        auto t0 = std::chrono::steady_clock::now();
        if (is_elf_file(metaPath)) {
            std::printf("Detected ELF Reference Metadata mode (DWARF -> Stripped/MemoryDump ELF)\n");
            codex::dwarf::run_dwarf_to_elf_dump(metaPath, elfPath, outDir, baseAddr);
            auto t1 = std::chrono::steady_clock::now();
            double secs = std::chrono::duration<double>(t1 - t0).count();
            std::printf("Done! Output written to %s (%.2fs)\n", outDir.c_str(), secs);
            return 0;
        }

        std::printf("Initializing metadata...\n");
        std::printf("Metadata File: %s\n", metaPath.c_str());
        codex::Metadata meta;
        meta.load(metaPath);
        std::printf("Loaded %zu images, %zu types, %zu methods, %zu fields\n",
                    meta.images.size(), meta.typeDefs.size(), meta.methods.size(), meta.fields.size());

        std::printf("Initializing il2cpp...\n");
        std::printf("Binary File:   %s\n", elfPath.c_str());
        if (baseAddr != 0) {
            std::printf("ImageBase:     0x%llx\n", static_cast<unsigned long long>(baseAddr));
        } else {
            std::printf("ImageBase:     auto-detect\n");
        }

        codex::Il2CppBinary bin;
        bin.load(elfPath, meta, baseAddr);
        std::printf("Detected Base: 0x%llx (%s)\n",
                    static_cast<unsigned long long>(bin.imageBase),
                    bin.isMemDump ? "MemoryDump" : "ELF");
        std::printf("CodeRegistration:     0x%llx (%llu methods)\n",
                    static_cast<unsigned long long>(bin.codeRegRva),
                    static_cast<unsigned long long>(bin.codeReg.methodPointersCount));
        std::printf("MetadataRegistration: 0x%llx (%lld types)\n",
                    static_cast<unsigned long long>(bin.metaRegRva),
                    static_cast<long long>(bin.metaReg.typesCount));

        fs::create_directories(outDir);
        codex::Executor ex(meta, bin);

        std::string dumpCsPath = (fs::path(outDir) / "dump.cs").string();
        std::printf("Generating dump.cs...\n");
        codex::generate_dump_cs(ex, dumpCsPath);

        std::string il2cppHPath = (fs::path(outDir) / "il2cpp.h").string();
        std::string scriptJsonPath = (fs::path(outDir) / "script.json").string();
        std::string strLitJsonPath = (fs::path(outDir) / "stringliteral.json").string();
        std::printf("Generating il2cpp.h, script.json, stringliteral.json...\n");
        codex::generate_il2cpp_h_and_scripts(ex, il2cppHPath, scriptJsonPath, strLitJsonPath);

        if (genDummyDll) {
            std::string dummyDir = (fs::path(outDir) / "DummyDll").string();
            std::printf("Generating DummyDll assemblies...\n");
            codex::dummy::generate_dummy_dlls(ex, dummyDir);
        }

        auto t1 = std::chrono::steady_clock::now();
        double secs = std::chrono::duration<double>(t1 - t0).count();
        std::printf("Done! Output written to %s (%.2fs)\n", outDir.c_str(), secs);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "ERROR: %s\n", e.what());
        return 1;
    }
    return 0;
}
