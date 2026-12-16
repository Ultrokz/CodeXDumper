CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O3 -s -static-libstdc++ -Wall -Wextra -Wno-unused-function
TARGET = ../Dumpers/CodexLibDumper.so

all: $(TARGET)

$(TARGET): main.cpp codex_metadata.hpp decompiler.hpp dummy_dll.hpp dwarf_dumper.hpp
	$(CXX) $(CXXFLAGS) main.cpp -o $(TARGET)

clean:
	rm -f $(TARGET)
