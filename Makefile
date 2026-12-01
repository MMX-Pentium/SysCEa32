# WCECL-and-PELauncher-for-ARMNT
# Builds standalone ARMNT (IMAGE_FILE_MACHINE_ARMNT) binaries using llvm-mingw.
#
# Usage:
#   make -j4
#   LLVM_MINGW=/path/to/llvm-mingw make -j4
#   make clean

LLVM_MINGW ?= /opt/llvm-mingw

ifneq ($(wildcard $(LLVM_MINGW)/bin/armv7-w64-mingw32-g++),)
  TOOLCHAIN_PREFIX := $(LLVM_MINGW)/bin/
else
  TOOLCHAIN_PREFIX :=
endif

ifeq ($(origin CXX), default)
  CXX := $(TOOLCHAIN_PREFIX)armv7-w64-mingw32-g++
endif
NM      ?= $(TOOLCHAIN_PREFIX)armv7-w64-mingw32-nm
CXXFILT ?= $(TOOLCHAIN_PREFIX)llvm-cxxfilt
WINDRES ?= $(TOOLCHAIN_PREFIX)armv7-w64-mingw32-windres
PYTHON3 ?= python3

BUILD_DIR := build
OUT_DIR   ?= dist

LDFLAGS := -static

# --- pelauncher (GUI, CLI, Stub) ---
PELAUNCHER_DIR      := pelauncher/pelauncher
PELAUNCHER_CLI_DIR  := pelauncher/pelauncher_cli
PELAUNCHER_STUB_DIR := pelauncher/pelauncher_stub
PELAUNCHER_BUILD    := $(BUILD_DIR)/pelauncher_obj
PELAUNCHER_CXXFLAGS := -O2 -Wall -Wextra -fms-extensions -DUNICODE -D_UNICODE -I$(PELAUNCHER_DIR)
PELAUNCHER_LIBS     := -lcomctl32 -lcomdlg32 -lshell32 -lntdll

PELAUNCHER_CORE_SRCS := \
	$(PELAUNCHER_DIR)/loader.cpp \
	$(PELAUNCHER_DIR)/logging.cpp \
	$(PELAUNCHER_DIR)/pe_logging.cpp \
	$(PELAUNCHER_DIR)/state.cpp \
	$(PELAUNCHER_DIR)/util.cpp
PELAUNCHER_CORE_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_CORE_SRCS))

PELAUNCHER_UI_SRCS := \
	$(PELAUNCHER_DIR)/pelauncher.cpp \
	$(PELAUNCHER_DIR)/ui.cpp
PELAUNCHER_UI_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_UI_SRCS))
PELAUNCHER_RES     := $(BUILD_DIR)/pelauncher_res.o

# --- WCECL COREDLL.dll ---
COREDLL_DIR       := wcecl/COREDLL
COREDLL_BUILD     := $(BUILD_DIR)/coredll_obj
COREDLL_SRCS      := $(sort $(wildcard $(COREDLL_DIR)/*.cpp))
COREDLL_OBJS      := $(patsubst $(COREDLL_DIR)/%.cpp,$(COREDLL_BUILD)/%.o,$(COREDLL_SRCS))
COREDLL_DEF       := $(BUILD_DIR)/COREDLL_armnt.def
COREDLL_VENEERS_S := $(BUILD_DIR)/coredll_a32_veneers.S
COREDLL_VENEERS_O := $(BUILD_DIR)/coredll_a32_veneers.o
COREDLL_CXXFLAGS  := -O2 -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -DCOREDLL_EXPORTS \
	-D_WINDOWS -D_USRDLL -D_WIN32_WINNT=0x0A00 -fms-extensions -Wno-everything -I$(COREDLL_DIR)
COREDLL_LIBS      := -lkernel32 -luser32 -lgdi32 -lwinspool -lcomdlg32 -ladvapi32 \
	-lshell32 -lole32 -loleaut32 -luuid -lodbc32 -lodbccp32 -lcomctl32 \
	-limm32 -lrasapi32 -lcrypt32 -lpsapi -lmsimg32 -lwinmm

# --- WCECL commctrl.dll ---
COMMCTRL_DIR       := wcecl/COMMCTRL
COMMCTRL_BUILD     := $(BUILD_DIR)/commctrl_obj
COMMCTRL_OBJ       := $(COMMCTRL_BUILD)/commctrl_dll.o
COMMCTRL_DEF       := $(BUILD_DIR)/commctrl_armnt.def
COMMCTRL_VENEERS_S := $(BUILD_DIR)/commctrl_a32_veneers.S
COMMCTRL_VENEERS_O := $(BUILD_DIR)/commctrl_a32_veneers.o
COMMCTRL_CXXFLAGS  := -O2 -Wall -Wextra -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -D_WIN32_WINNT=0x0A00 -fms-extensions
COMMCTRL_LIBS      := -lkernel32 -luser32 -lgdi32 -lcomctl32

TARGETS := \
	$(OUT_DIR)/COREDLL.dll \
	$(OUT_DIR)/commctrl.dll \
	$(OUT_DIR)/pelauncher_stub.exe \
	$(OUT_DIR)/pelauncher.exe \
	$(OUT_DIR)/pelauncher_cli.exe

.PHONY: all clean

all: $(TARGETS)

# --- pelauncher_stub.exe ---
# Windows ARMNT kernel mandates IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x40).
# ImageBase=0x10000000 keeps ASLR placement well above WinCE's fixed 0x00010000.
$(OUT_DIR)/pelauncher_stub.exe: $(PELAUNCHER_STUB_DIR)/main.cpp
	@mkdir -p $(OUT_DIR)
	$(CXX) $(PELAUNCHER_CXXFLAGS) -mwindows -municode $< -o $@ $(LDFLAGS) \
		-Wl,--image-base,0x10000000 -Xlinker --stack -Xlinker 0x100000,0x10000

$(PELAUNCHER_BUILD)/%.o: $(PELAUNCHER_DIR)/%.cpp
	@mkdir -p $(PELAUNCHER_BUILD)
	$(CXX) -c $(PELAUNCHER_CXXFLAGS) $< -o $@

$(PELAUNCHER_RES): $(PELAUNCHER_DIR)/pelauncher.rc $(PELAUNCHER_DIR)/resource.h \
		$(PELAUNCHER_DIR)/pelauncher.ico $(PELAUNCHER_DIR)/small.ico
	@mkdir -p $(BUILD_DIR)
	$(WINDRES) -I$(PELAUNCHER_DIR) $< -O coff -o $@

$(OUT_DIR)/pelauncher.exe: $(PELAUNCHER_UI_OBJS) $(PELAUNCHER_CORE_OBJS) $(PELAUNCHER_RES)
	@mkdir -p $(OUT_DIR)
	$(CXX) -mwindows -municode $^ -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

$(OUT_DIR)/pelauncher_cli.exe: $(PELAUNCHER_CLI_DIR)/main.cpp $(PELAUNCHER_CORE_OBJS)
	@mkdir -p $(OUT_DIR)
	$(CXX) $(PELAUNCHER_CXXFLAGS) -mconsole $< $(PELAUNCHER_CORE_OBJS) -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

# --- COREDLL.dll ---
$(COREDLL_BUILD)/%.o: $(COREDLL_DIR)/%.cpp
	@mkdir -p $(COREDLL_BUILD)
	$(CXX) -c $(COREDLL_CXXFLAGS) $< -o $@

$(COREDLL_DEF): $(COREDLL_DIR)/Exports.def $(COREDLL_OBJS) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(COREDLL_VENEERS_S) \
		$(NM) $(CXXFILT) $(COREDLL_DIR)/Exports.def $(COREDLL_DEF) $(COREDLL_OBJS)

$(COREDLL_VENEERS_O): $(COREDLL_DEF)
	$(CXX) -c $(COREDLL_VENEERS_S) -o $@

$(OUT_DIR)/COREDLL.dll: $(COREDLL_OBJS) $(COREDLL_VENEERS_O) $(COREDLL_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(COREDLL_OBJS) $(COREDLL_VENEERS_O) $(COREDLL_DEF) -o $@ $(COREDLL_LIBS)

# --- commctrl.dll ---
$(COMMCTRL_OBJ): $(COMMCTRL_DIR)/commctrl_dll.cpp
	@mkdir -p $(COMMCTRL_BUILD)
	$(CXX) -c $(COMMCTRL_CXXFLAGS) $< -o $@

$(COMMCTRL_DEF): $(COMMCTRL_DIR)/Exports.def $(COMMCTRL_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(COMMCTRL_VENEERS_S) \
		$(NM) $(CXXFILT) $(COMMCTRL_DIR)/Exports.def $(COMMCTRL_DEF) $(COMMCTRL_OBJ)

$(COMMCTRL_VENEERS_O): $(COMMCTRL_DEF)
	$(CXX) -c $(COMMCTRL_VENEERS_S) -o $@

$(OUT_DIR)/commctrl.dll: $(COMMCTRL_OBJ) $(COMMCTRL_VENEERS_O) $(COMMCTRL_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(COMMCTRL_OBJ) $(COMMCTRL_VENEERS_O) $(COMMCTRL_DEF) -o $@ $(COMMCTRL_LIBS)

clean:
	rm -rf $(BUILD_DIR) $(OUT_DIR)
