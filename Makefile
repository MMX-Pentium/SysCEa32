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
HOST_CXX ?= g++

BUILD_DIR := build
OUT_DIR   ?= dist

LDFLAGS := -static

# --- pelauncher (GUI, CLI, Stub) ---
PELAUNCHER_DIR      := pelauncher/pelauncher
PELAUNCHER_CLI_DIR  := pelauncher/pelauncher_cli
PELAUNCHER_STUB_DIR := pelauncher/pelauncher_stub
PELAUNCHER_BUILD    := $(BUILD_DIR)/pelauncher_obj
PELAUNCHER_CXXFLAGS := -O2 -Wall -Wextra -fms-extensions -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0603 -I$(PELAUNCHER_DIR) -Icommon
PELAUNCHER_LIBS     := -lcomctl32 -lcomdlg32 -lshell32 -lntdll

PELAUNCHER_CORE_SRCS := \
	$(PELAUNCHER_DIR)/debug_trace.cpp \
	$(PELAUNCHER_DIR)/loader.cpp \
	$(PELAUNCHER_DIR)/logging.cpp \
	$(PELAUNCHER_DIR)/pe_image.cpp \
	$(PELAUNCHER_DIR)/pe_logging.cpp \
	$(PELAUNCHER_DIR)/state.cpp \
	$(PELAUNCHER_DIR)/util.cpp \
	$(PELAUNCHER_DIR)/wce_staging.cpp
PELAUNCHER_CORE_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_CORE_SRCS))

PELAUNCHER_UI_SRCS := \
	$(PELAUNCHER_DIR)/pelauncher.cpp \
	$(PELAUNCHER_DIR)/ui.cpp
PELAUNCHER_UI_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_UI_SRCS))
PELAUNCHER_RES           := $(BUILD_DIR)/pelauncher_res.o
PELAUNCHER_STUB_RES      := $(BUILD_DIR)/pelauncher_stub_res.o
PELAUNCHER_MANIFEST      := $(PELAUNCHER_DIR)/app.manifest
PELAUNCHER_STUB_MANIFEST := $(PELAUNCHER_STUB_DIR)/stub.manifest

# --- WCECL COREDLL.dll ---
COREDLL_DIR       := wcecl/COREDLL
COREDLL_BUILD     := $(BUILD_DIR)/coredll_obj
COREDLL_SRCS      := $(sort $(wildcard $(COREDLL_DIR)/*.cpp))
COREDLL_OBJS      := $(patsubst $(COREDLL_DIR)/%.cpp,$(COREDLL_BUILD)/%.o,$(COREDLL_SRCS))
COREDLL_DEF       := $(BUILD_DIR)/COREDLL_armnt.def
COREDLL_VENEERS_S := $(BUILD_DIR)/coredll_a32_veneers.S
COREDLL_VENEERS_O := $(BUILD_DIR)/coredll_a32_veneers.o
# A32 entry veneers enforce 8-byte SP alignment for all WinCE callers, so
# -mstackrealign is unnecessary and would otherwise force frame pointers/spills
# into every wrapper function.
COREDLL_CXXFLAGS  := -O2 -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -DCOREDLL_EXPORTS \
	-D_WINDOWS -D_USRDLL -D_WIN32_WINNT=0x0603 -fms-extensions -Wno-everything -I$(COREDLL_DIR) -Icommon
COREDLL_LIBS      := -lkernel32 -luser32 -lgdi32 -lwinspool -lcomdlg32 -ladvapi32 \
	-lshell32 -lole32 -loleaut32 -luuid -lodbc32 -lodbccp32 -lcomctl32 \
	-limm32 -lrasapi32 -lcrypt32 -lpsapi -lmsimg32 -lwinmm -lversion -lbcrypt

# --- WCECL commctrl.dll ---
COMMCTRL_DIR       := wcecl/COMMCTRL
COMMCTRL_BUILD     := $(BUILD_DIR)/commctrl_obj
COMMCTRL_OBJ       := $(COMMCTRL_BUILD)/commctrl_dll.o
COMMCTRL_DEF       := $(BUILD_DIR)/commctrl_armnt.def
COMMCTRL_VENEERS_S := $(BUILD_DIR)/commctrl_a32_veneers.S
COMMCTRL_VENEERS_O := $(BUILD_DIR)/commctrl_a32_veneers.o
COMMCTRL_CXXFLAGS  := -O2 -Wall -Wextra -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -D_WIN32_WINNT=0x0603 -fms-extensions -Icommon
COMMCTRL_LIBS      := -lkernel32 -luser32 -lgdi32 -lcomctl32

# --- WCECL Phase D native OS shims (aygshell / gx / ws2 / winsock / toolhelp) ---
SHIM_CXXFLAGS      := -O2 -Wall -Wextra -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -D_WIN32_WINNT=0x0603 -fms-extensions -Icommon

AYGSHELL_DIR       := wcecl/AYGSHELL
AYGSHELL_BUILD     := $(BUILD_DIR)/aygshell_obj
AYGSHELL_OBJ       := $(AYGSHELL_BUILD)/aygshell_dll.o
AYGSHELL_DEF       := $(BUILD_DIR)/aygshell_armnt.def
AYGSHELL_VENEERS_S := $(BUILD_DIR)/aygshell_a32_veneers.S
AYGSHELL_VENEERS_O := $(BUILD_DIR)/aygshell_a32_veneers.o
AYGSHELL_LIBS      := -lkernel32 -luser32 -lgdi32 -lcomctl32 -lshlwapi

GX_DIR             := wcecl/GX
GX_BUILD           := $(BUILD_DIR)/gx_obj
GX_OBJ             := $(GX_BUILD)/gx_dll.o
GX_DEF             := $(BUILD_DIR)/gx_armnt.def
GX_VENEERS_S       := $(BUILD_DIR)/gx_a32_veneers.S
GX_VENEERS_O       := $(BUILD_DIR)/gx_a32_veneers.o
GX_LIBS            := -lkernel32 -luser32 -lgdi32

WS2_DIR            := wcecl/WS2
WS2_BUILD          := $(BUILD_DIR)/ws2_obj
WS2_OBJ            := $(WS2_BUILD)/ws2_dll.o
WS2_DEF            := $(BUILD_DIR)/ws2_armnt.def
WS2_VENEERS_S      := $(BUILD_DIR)/ws2_a32_veneers.S
WS2_VENEERS_O      := $(BUILD_DIR)/ws2_a32_veneers.o
WINSOCK_DEF        := $(BUILD_DIR)/winsock_armnt.def
WINSOCK_VENEERS_S  := $(BUILD_DIR)/winsock_a32_veneers.S
WINSOCK_VENEERS_O  := $(BUILD_DIR)/winsock_a32_veneers.o
WS2_LIBS           := -lkernel32 -lws2_32 -luser32

TOOLHELP_DIR       := wcecl/TOOLHELP
TOOLHELP_BUILD     := $(BUILD_DIR)/toolhelp_obj
TOOLHELP_OBJ       := $(TOOLHELP_BUILD)/toolhelp_dll.o
TOOLHELP_DEF       := $(BUILD_DIR)/toolhelp_armnt.def
TOOLHELP_VENEERS_S := $(BUILD_DIR)/toolhelp_a32_veneers.S
TOOLHELP_VENEERS_O := $(BUILD_DIR)/toolhelp_a32_veneers.o
TOOLHELP_LIBS      := -lkernel32

SHCORE_DIR         := wcecl/SHCORE
SHCORE_BUILD       := $(BUILD_DIR)/shcore_obj
SHCORE_OBJ         := $(SHCORE_BUILD)/shcore_dll.o
SHCORE_DEF         := $(BUILD_DIR)/wceshc_armnt.def
SHCORE_VENEERS_S   := $(BUILD_DIR)/wceshc_a32_veneers.S
SHCORE_VENEERS_O   := $(BUILD_DIR)/wceshc_a32_veneers.o
SHCORE_LIBS        := -lkernel32 -luser32 -lgdi32 -ladvapi32

IPHLPAPI_DIR       := wcecl/IPHLPAPI
IPHLPAPI_BUILD     := $(BUILD_DIR)/iphlpapi_obj
IPHLPAPI_OBJ       := $(IPHLPAPI_BUILD)/iphlpapi_dll.o
IPHLPAPI_DEF       := $(BUILD_DIR)/wceiphlp_armnt.def
IPHLPAPI_VENEERS_S := $(BUILD_DIR)/wceiphlp_a32_veneers.S
IPHLPAPI_VENEERS_O := $(BUILD_DIR)/wceiphlp_a32_veneers.o
IPHLPAPI_LIBS      := -lkernel32

WININET_DIR        := wcecl/WININET
WININET_BUILD      := $(BUILD_DIR)/wininet_obj
WININET_OBJ        := $(WININET_BUILD)/wininet_dll.o
WININET_DEF        := $(BUILD_DIR)/wceinet_armnt.def
WININET_VENEERS_S  := $(BUILD_DIR)/wceinet_a32_veneers.S
WININET_VENEERS_O  := $(BUILD_DIR)/wceinet_a32_veneers.o
WININET_LIBS       := -lkernel32

CESHELL_DIR        := wcecl/CESHELL
CESHELL_BUILD      := $(BUILD_DIR)/ceshell_obj
CESHELL_OBJ        := $(CESHELL_BUILD)/ceshell_dll.o
CESHELL_DEF        := $(BUILD_DIR)/ceshell_armnt.def
CESHELL_VENEERS_S  := $(BUILD_DIR)/ceshell_a32_veneers.S
CESHELL_VENEERS_O  := $(BUILD_DIR)/ceshell_a32_veneers.o
CESHELL_LIBS       := -lkernel32 -luser32 -lgdi32 -ladvapi32

CELLCORE_DIR       := wcecl/CELLCORE
CELLCORE_BUILD     := $(BUILD_DIR)/cellcore_obj
CELLCORE_OBJ       := $(CELLCORE_BUILD)/cellcore_dll.o
CELLCORE_DEF       := $(BUILD_DIR)/cellcore_armnt.def
CELLCORE_VENEERS_S := $(BUILD_DIR)/cellcore_a32_veneers.S
CELLCORE_VENEERS_O := $(BUILD_DIR)/cellcore_a32_veneers.o
CELLCORE_LIBS      := -lkernel32 -luser32

SHLWAPI_DIR        := wcecl/SHLWAPI
SHLWAPI_BUILD      := $(BUILD_DIR)/shlwapi_obj
SHLWAPI_OBJ        := $(SHLWAPI_BUILD)/shlwapi_dll.o
SHLWAPI_DEF        := $(BUILD_DIR)/wceshlw_armnt.def
SHLWAPI_VENEERS_S  := $(BUILD_DIR)/wceshlw_a32_veneers.S
SHLWAPI_VENEERS_O  := $(BUILD_DIR)/wceshlw_a32_veneers.o
SHLWAPI_LIBS       := -lkernel32

OLE32_DIR          := wcecl/OLE32
OLE32_BUILD        := $(BUILD_DIR)/ole32_obj
OLE32_OBJ          := $(OLE32_BUILD)/ole32_dll.o
OLE32_DEF          := $(BUILD_DIR)/wce32_armnt.def
OLE32_VENEERS_S    := $(BUILD_DIR)/wce32_a32_veneers.S
OLE32_VENEERS_O    := $(BUILD_DIR)/wce32_a32_veneers.o
OLE32_LIBS         := -lkernel32

OLEAUT32_DIR       := wcecl/OLEAUT32
OLEAUT32_BUILD     := $(BUILD_DIR)/oleaut32_obj
OLEAUT32_OBJ       := $(OLEAUT32_BUILD)/oleaut32_dll.o
OLEAUT32_DEF       := $(BUILD_DIR)/wceoleau_armnt.def
OLEAUT32_VENEERS_S := $(BUILD_DIR)/wceoleau_a32_veneers.S
OLEAUT32_VENEERS_O := $(BUILD_DIR)/wceoleau_a32_veneers.o
OLEAUT32_LIBS      := -lkernel32

URLMON_DIR         := wcecl/URLMON
URLMON_BUILD       := $(BUILD_DIR)/urlmon_obj
URLMON_OBJ         := $(URLMON_BUILD)/urlmon_dll.o
URLMON_DEF         := $(BUILD_DIR)/wceurl_armnt.def
URLMON_VENEERS_S   := $(BUILD_DIR)/wceurl_a32_veneers.S
URLMON_VENEERS_O   := $(BUILD_DIR)/wceurl_a32_veneers.o
URLMON_LIBS        := -lkernel32

COMMDLG_DIR        := wcecl/COMMDLG
COMMDLG_BUILD      := $(BUILD_DIR)/commdlg_obj
COMMDLG_OBJ        := $(COMMDLG_BUILD)/commdlg_dll.o
COMMDLG_DEF        := $(BUILD_DIR)/commdlg_armnt.def
COMMDLG_VENEERS_S  := $(BUILD_DIR)/commdlg_a32_veneers.S
COMMDLG_VENEERS_O  := $(BUILD_DIR)/commdlg_a32_veneers.o
COMMDLG_LIBS       := -lkernel32 -lcomdlg32

DOCLIST_DIR        := wcecl/DOCLIST
DOCLIST_BUILD      := $(BUILD_DIR)/doclist_obj
DOCLIST_OBJ        := $(DOCLIST_BUILD)/doclist_dll.o
DOCLIST_DEF        := $(BUILD_DIR)/doclist_armnt.def
DOCLIST_VENEERS_S  := $(BUILD_DIR)/doclist_a32_veneers.S
DOCLIST_VENEERS_O  := $(BUILD_DIR)/doclist_a32_veneers.o
DOCLIST_LIBS       := -lkernel32 -luser32 -lcomctl32

TARGETS := \
	$(OUT_DIR)/COREDLL.dll \
	$(OUT_DIR)/commctrl.dll \
	$(OUT_DIR)/commdlg.dll \
	$(OUT_DIR)/doclist.dll \
	$(OUT_DIR)/aygshell.dll \
	$(OUT_DIR)/gx.dll \
	$(OUT_DIR)/ws2.dll \
	$(OUT_DIR)/winsock.dll \
	$(OUT_DIR)/toolhelp.dll \
	$(OUT_DIR)/wceshc.dll \
	$(OUT_DIR)/wceiphlp.dll \
	$(OUT_DIR)/wceinet.dll \
	$(OUT_DIR)/ceshell.dll \
	$(OUT_DIR)/cellcore.dll \
	$(OUT_DIR)/wceshlw.dll \
	$(OUT_DIR)/wce32.dll \
	$(OUT_DIR)/wceoleau.dll \
	$(OUT_DIR)/wceurl.dll \
	$(OUT_DIR)/pelauncher_stub.exe \
	$(OUT_DIR)/pelauncher.exe \
	$(OUT_DIR)/pelauncher_cli.exe

.PHONY: all clean test

all: $(TARGETS)

# --- pelauncher_stub.exe ---
# Windows ARMNT kernel mandates IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x40).
# ImageBase=0x10000000 keeps ASLR placement well above WinCE's fixed 0x00010000.
$(PELAUNCHER_STUB_RES): $(PELAUNCHER_STUB_DIR)/stub.rc $(PELAUNCHER_STUB_MANIFEST)
	@mkdir -p $(BUILD_DIR)
	$(WINDRES) -I$(PELAUNCHER_STUB_DIR) $< -O coff -o $@

$(OUT_DIR)/pelauncher_stub.exe: $(PELAUNCHER_STUB_DIR)/main.cpp $(PELAUNCHER_STUB_RES)
	@mkdir -p $(OUT_DIR)
	$(CXX) $(PELAUNCHER_CXXFLAGS) -mwindows -municode $< $(PELAUNCHER_STUB_RES) -o $@ $(LDFLAGS) \
		-Wl,--image-base,0x10000000 -Xlinker --stack -Xlinker 0x100000,0x10000

$(PELAUNCHER_BUILD)/%.o: $(PELAUNCHER_DIR)/%.cpp
	@mkdir -p $(PELAUNCHER_BUILD)
	$(CXX) -c $(PELAUNCHER_CXXFLAGS) $< -o $@

$(PELAUNCHER_BUILD)/debug_trace.o: $(PELAUNCHER_DIR)/debug_trace.h common/wce_pe_patcher.h common/wce_dll_cache.h
$(PELAUNCHER_BUILD)/pe_image.o: $(PELAUNCHER_DIR)/pe_image.h common/wce_pe_patcher.h
$(PELAUNCHER_BUILD)/wce_staging.o: $(PELAUNCHER_DIR)/wce_staging.h $(PELAUNCHER_DIR)/pe_image.h $(PELAUNCHER_DIR)/state.h common/wce_pe_patcher.h common/wce_dll_cache.h common/wce_window_mode.h
$(PELAUNCHER_BUILD)/state.o: $(PELAUNCHER_DIR)/state.h
$(PELAUNCHER_BUILD)/pelauncher.o: $(PELAUNCHER_DIR)/state.h $(PELAUNCHER_DIR)/resource.h common/wce_window_mode.h
$(PELAUNCHER_BUILD)/ui.o: $(PELAUNCHER_DIR)/state.h $(PELAUNCHER_DIR)/resource.h common/wce_window_mode.h
$(PELAUNCHER_BUILD)/loader.o: $(PELAUNCHER_DIR)/pe_image.h $(PELAUNCHER_DIR)/debug_trace.h $(PELAUNCHER_DIR)/wce_staging.h $(PELAUNCHER_DIR)/state.h common/wce_pe_patcher.h common/wce_dll_cache.h common/wce_host_platform.h

$(PELAUNCHER_RES): $(PELAUNCHER_DIR)/pelauncher.rc $(PELAUNCHER_DIR)/resource.h \
		$(PELAUNCHER_DIR)/pelauncher.ico $(PELAUNCHER_DIR)/small.ico $(PELAUNCHER_MANIFEST)
	@mkdir -p $(BUILD_DIR)
	$(WINDRES) -I$(PELAUNCHER_DIR) $< -O coff -o $@

$(OUT_DIR)/pelauncher.exe: $(PELAUNCHER_UI_OBJS) $(PELAUNCHER_CORE_OBJS) $(PELAUNCHER_RES)
	@mkdir -p $(OUT_DIR)
	$(CXX) -mwindows -municode $^ -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

$(OUT_DIR)/pelauncher_cli.exe: $(PELAUNCHER_CLI_DIR)/main.cpp $(PELAUNCHER_DIR)/state.h common/wce_window_mode.h $(PELAUNCHER_CORE_OBJS)
	@mkdir -p $(OUT_DIR)
	$(CXX) $(PELAUNCHER_CXXFLAGS) -mconsole $< $(PELAUNCHER_CORE_OBJS) -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

# --- COREDLL.dll ---
$(COREDLL_BUILD)/%.o: $(COREDLL_DIR)/%.cpp
	@mkdir -p $(COREDLL_BUILD)
	$(CXX) -c $(COREDLL_CXXFLAGS) $< -o $@

$(COREDLL_BUILD)/wce_path.o: common/wce_pe_patcher.h common/wce_dll_cache.h
$(COREDLL_BUILD)/arm_rt_wcecl.o: common/wce_host_platform.h
$(COREDLL_BUILD)/dllmain.o: common/wce_host_platform.h
$(COREDLL_BUILD)/wce_device_config.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h
$(COREDLL_BUILD)/mmsystem_wcecl.o: $(COREDLL_DIR)/wce_device_config.h
$(COREDLL_BUILD)/winuser_wcecl.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h
$(COREDLL_BUILD)/other.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h
$(COREDLL_BUILD)/wingdi_wcecl.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h
$(COREDLL_BUILD)/phasef_core_wcecl.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h
$(COREDLL_BUILD)/phase2_subsys_wcecl.o: $(COREDLL_DIR)/wce_device_config.h common/wce_window_mode.h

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

# --- aygshell.dll ---
$(AYGSHELL_OBJ): $(AYGSHELL_DIR)/aygshell_dll.cpp $(AYGSHELL_DIR)/phase4_deferred_aygshell.inc common/wce_window_mode.h
	@mkdir -p $(AYGSHELL_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(AYGSHELL_DEF): $(AYGSHELL_DIR)/Exports.def $(AYGSHELL_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(AYGSHELL_VENEERS_S) \
		$(NM) $(CXXFILT) $(AYGSHELL_DIR)/Exports.def $(AYGSHELL_DEF) $(AYGSHELL_OBJ)

$(AYGSHELL_VENEERS_O): $(AYGSHELL_DEF)
	$(CXX) -c $(AYGSHELL_VENEERS_S) -o $@

$(OUT_DIR)/aygshell.dll: $(AYGSHELL_OBJ) $(AYGSHELL_VENEERS_O) $(AYGSHELL_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(AYGSHELL_OBJ) $(AYGSHELL_VENEERS_O) $(AYGSHELL_DEF) -o $@ $(AYGSHELL_LIBS)

# --- gx.dll ---
$(GX_OBJ): $(GX_DIR)/gx_dll.cpp common/wce_window_mode.h
	@mkdir -p $(GX_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(GX_DEF): $(GX_DIR)/Exports.def $(GX_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(GX_VENEERS_S) \
		$(NM) $(CXXFILT) $(GX_DIR)/Exports.def $(GX_DEF) $(GX_OBJ)

$(GX_VENEERS_O): $(GX_DEF)
	$(CXX) -c $(GX_VENEERS_S) -o $@

$(OUT_DIR)/gx.dll: $(GX_OBJ) $(GX_VENEERS_O) $(GX_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(GX_OBJ) $(GX_VENEERS_O) $(GX_DEF) -o $@ $(GX_LIBS)

# --- ws2.dll & winsock.dll ---
$(WS2_OBJ): $(WS2_DIR)/ws2_dll.cpp
	@mkdir -p $(WS2_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(WS2_DEF): $(WS2_DIR)/ws2_Exports.def $(WS2_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(WS2_VENEERS_S) \
		$(NM) $(CXXFILT) $(WS2_DIR)/ws2_Exports.def $(WS2_DEF) $(WS2_OBJ)

$(WS2_VENEERS_O): $(WS2_DEF)
	$(CXX) -c $(WS2_VENEERS_S) -o $@

$(OUT_DIR)/ws2.dll: $(WS2_OBJ) $(WS2_VENEERS_O) $(WS2_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(WS2_OBJ) $(WS2_VENEERS_O) $(WS2_DEF) -o $@ $(WS2_LIBS)

$(WINSOCK_DEF): $(WS2_DIR)/winsock_Exports.def $(WS2_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(WINSOCK_VENEERS_S) \
		$(NM) $(CXXFILT) $(WS2_DIR)/winsock_Exports.def $(WINSOCK_DEF) $(WS2_OBJ)

$(WINSOCK_VENEERS_O): $(WINSOCK_DEF)
	$(CXX) -c $(WINSOCK_VENEERS_S) -o $@

$(OUT_DIR)/winsock.dll: $(WS2_OBJ) $(WINSOCK_VENEERS_O) $(WINSOCK_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(WS2_OBJ) $(WINSOCK_VENEERS_O) $(WINSOCK_DEF) -o $@ $(WS2_LIBS)

# --- toolhelp.dll ---
$(TOOLHELP_OBJ): $(TOOLHELP_DIR)/toolhelp_dll.cpp
	@mkdir -p $(TOOLHELP_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(TOOLHELP_DEF): $(TOOLHELP_DIR)/Exports.def $(TOOLHELP_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(TOOLHELP_VENEERS_S) \
		$(NM) $(CXXFILT) $(TOOLHELP_DIR)/Exports.def $(TOOLHELP_DEF) $(TOOLHELP_OBJ)

$(TOOLHELP_VENEERS_O): $(TOOLHELP_DEF)
	$(CXX) -c $(TOOLHELP_VENEERS_S) -o $@

$(OUT_DIR)/toolhelp.dll: $(TOOLHELP_OBJ) $(TOOLHELP_VENEERS_O) $(TOOLHELP_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(TOOLHELP_OBJ) $(TOOLHELP_VENEERS_O) $(TOOLHELP_DEF) -o $@ $(TOOLHELP_LIBS)

# --- wceshc.dll (WinCE shcore.dll shim) ---
$(SHCORE_OBJ): $(SHCORE_DIR)/shcore_dll.cpp
	@mkdir -p $(SHCORE_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(SHCORE_DEF): $(SHCORE_DIR)/Exports.def $(SHCORE_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(SHCORE_VENEERS_S) \
		$(NM) $(CXXFILT) $(SHCORE_DIR)/Exports.def $(SHCORE_DEF) $(SHCORE_OBJ)

$(SHCORE_VENEERS_O): $(SHCORE_DEF)
	$(CXX) -c $(SHCORE_VENEERS_S) -o $@

$(OUT_DIR)/wceshc.dll: $(SHCORE_OBJ) $(SHCORE_VENEERS_O) $(SHCORE_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(SHCORE_OBJ) $(SHCORE_VENEERS_O) $(SHCORE_DEF) -o $@ $(SHCORE_LIBS)

# --- wceiphlp.dll (WinCE iphlpapi.dll shim) ---
$(IPHLPAPI_OBJ): $(IPHLPAPI_DIR)/iphlpapi_dll.cpp
	@mkdir -p $(IPHLPAPI_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(IPHLPAPI_DEF): $(IPHLPAPI_DIR)/Exports.def $(IPHLPAPI_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(IPHLPAPI_VENEERS_S) \
		$(NM) $(CXXFILT) $(IPHLPAPI_DIR)/Exports.def $(IPHLPAPI_DEF) $(IPHLPAPI_OBJ)

$(IPHLPAPI_VENEERS_O): $(IPHLPAPI_DEF)
	$(CXX) -c $(IPHLPAPI_VENEERS_S) -o $@

$(OUT_DIR)/wceiphlp.dll: $(IPHLPAPI_OBJ) $(IPHLPAPI_VENEERS_O) $(IPHLPAPI_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(IPHLPAPI_OBJ) $(IPHLPAPI_VENEERS_O) $(IPHLPAPI_DEF) -o $@ $(IPHLPAPI_LIBS)

# --- wceinet.dll (WinCE wininet.dll shim) ---
$(WININET_OBJ): $(WININET_DIR)/wininet_dll.cpp
	@mkdir -p $(WININET_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(WININET_DEF): $(WININET_DIR)/Exports.def $(WININET_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(WININET_VENEERS_S) \
		$(NM) $(CXXFILT) $(WININET_DIR)/Exports.def $(WININET_DEF) $(WININET_OBJ)

$(WININET_VENEERS_O): $(WININET_DEF)
	$(CXX) -c $(WININET_VENEERS_S) -o $@

$(OUT_DIR)/wceinet.dll: $(WININET_OBJ) $(WININET_VENEERS_O) $(WININET_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(WININET_OBJ) $(WININET_VENEERS_O) $(WININET_DEF) -o $@ $(WININET_LIBS)

# --- ceshell.dll ---
$(CESHELL_OBJ): $(CESHELL_DIR)/ceshell_dll.cpp
	@mkdir -p $(CESHELL_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(CESHELL_DEF): $(CESHELL_DIR)/Exports.def $(CESHELL_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(CESHELL_VENEERS_S) \
		$(NM) $(CXXFILT) $(CESHELL_DIR)/Exports.def $(CESHELL_DEF) $(CESHELL_OBJ)

$(CESHELL_VENEERS_O): $(CESHELL_DEF)
	$(CXX) -c $(CESHELL_VENEERS_S) -o $@

$(OUT_DIR)/ceshell.dll: $(CESHELL_OBJ) $(CESHELL_VENEERS_O) $(CESHELL_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(CESHELL_OBJ) $(CESHELL_VENEERS_O) $(CESHELL_DEF) -o $@ $(CESHELL_LIBS)

# --- cellcore.dll ---
$(CELLCORE_OBJ): $(CELLCORE_DIR)/cellcore_dll.cpp
	@mkdir -p $(CELLCORE_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(CELLCORE_DEF): $(CELLCORE_DIR)/Exports.def $(CELLCORE_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(CELLCORE_VENEERS_S) \
		$(NM) $(CXXFILT) $(CELLCORE_DIR)/Exports.def $(CELLCORE_DEF) $(CELLCORE_OBJ)

$(CELLCORE_VENEERS_O): $(CELLCORE_DEF)
	$(CXX) -c $(CELLCORE_VENEERS_S) -o $@

$(OUT_DIR)/cellcore.dll: $(CELLCORE_OBJ) $(CELLCORE_VENEERS_O) $(CELLCORE_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(CELLCORE_OBJ) $(CELLCORE_VENEERS_O) $(CELLCORE_DEF) -o $@ $(CELLCORE_LIBS)

# --- wceshlw.dll (WinCE shlwapi.dll shim) ---
$(SHLWAPI_OBJ): $(SHLWAPI_DIR)/shlwapi_dll.cpp
	@mkdir -p $(SHLWAPI_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(SHLWAPI_DEF): $(SHLWAPI_DIR)/Exports.def $(SHLWAPI_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(SHLWAPI_VENEERS_S) \
		$(NM) $(CXXFILT) $(SHLWAPI_DIR)/Exports.def $(SHLWAPI_DEF) $(SHLWAPI_OBJ)

$(SHLWAPI_VENEERS_O): $(SHLWAPI_DEF)
	$(CXX) -c $(SHLWAPI_VENEERS_S) -o $@

$(OUT_DIR)/wceshlw.dll: $(SHLWAPI_OBJ) $(SHLWAPI_VENEERS_O) $(SHLWAPI_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(SHLWAPI_OBJ) $(SHLWAPI_VENEERS_O) $(SHLWAPI_DEF) -o $@ $(SHLWAPI_LIBS)

# --- wce32.dll (WinCE ole32.dll shim) ---
$(OLE32_OBJ): $(OLE32_DIR)/ole32_dll.cpp
	@mkdir -p $(OLE32_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(OLE32_DEF): $(OLE32_DIR)/Exports.def $(OLE32_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(OLE32_VENEERS_S) \
		$(NM) $(CXXFILT) $(OLE32_DIR)/Exports.def $(OLE32_DEF) $(OLE32_OBJ)

$(OLE32_VENEERS_O): $(OLE32_DEF)
	$(CXX) -c $(OLE32_VENEERS_S) -o $@

$(OUT_DIR)/wce32.dll: $(OLE32_OBJ) $(OLE32_VENEERS_O) $(OLE32_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(OLE32_OBJ) $(OLE32_VENEERS_O) $(OLE32_DEF) -o $@ $(OLE32_LIBS)

# --- wceoleau.dll (WinCE oleaut32.dll shim) ---
$(OLEAUT32_OBJ): $(OLEAUT32_DIR)/oleaut32_dll.cpp
	@mkdir -p $(OLEAUT32_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(OLEAUT32_DEF): $(OLEAUT32_DIR)/Exports.def $(OLEAUT32_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(OLEAUT32_VENEERS_S) \
		$(NM) $(CXXFILT) $(OLEAUT32_DIR)/Exports.def $(OLEAUT32_DEF) $(OLEAUT32_OBJ)

$(OLEAUT32_VENEERS_O): $(OLEAUT32_DEF)
	$(CXX) -c $(OLEAUT32_VENEERS_S) -o $@

$(OUT_DIR)/wceoleau.dll: $(OLEAUT32_OBJ) $(OLEAUT32_VENEERS_O) $(OLEAUT32_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(OLEAUT32_OBJ) $(OLEAUT32_VENEERS_O) $(OLEAUT32_DEF) -o $@ $(OLEAUT32_LIBS)

# --- wceurl.dll (WinCE urlmon.dll shim) ---
$(URLMON_OBJ): $(URLMON_DIR)/urlmon_dll.cpp
	@mkdir -p $(URLMON_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(URLMON_DEF): $(URLMON_DIR)/Exports.def $(URLMON_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(URLMON_VENEERS_S) \
		$(NM) $(CXXFILT) $(URLMON_DIR)/Exports.def $(URLMON_DEF) $(URLMON_OBJ)

$(URLMON_VENEERS_O): $(URLMON_DEF)
	$(CXX) -c $(URLMON_VENEERS_S) -o $@

$(OUT_DIR)/wceurl.dll: $(URLMON_OBJ) $(URLMON_VENEERS_O) $(URLMON_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(URLMON_OBJ) $(URLMON_VENEERS_O) $(URLMON_DEF) -o $@ $(URLMON_LIBS)

# --- commdlg.dll ---
$(COMMDLG_OBJ): $(COMMDLG_DIR)/commdlg_dll.cpp
	@mkdir -p $(COMMDLG_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(COMMDLG_DEF): $(COMMDLG_DIR)/Exports.def $(COMMDLG_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(COMMDLG_VENEERS_S) \
		$(NM) $(CXXFILT) $(COMMDLG_DIR)/Exports.def $(COMMDLG_DEF) $(COMMDLG_OBJ)

$(COMMDLG_VENEERS_O): $(COMMDLG_DEF)
	$(CXX) -c $(COMMDLG_VENEERS_S) -o $@

$(OUT_DIR)/commdlg.dll: $(COMMDLG_OBJ) $(COMMDLG_VENEERS_O) $(COMMDLG_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(COMMDLG_OBJ) $(COMMDLG_VENEERS_O) $(COMMDLG_DEF) -o $@ $(COMMDLG_LIBS)

# --- doclist.dll ---
$(DOCLIST_OBJ): $(DOCLIST_DIR)/doclist_dll.cpp
	@mkdir -p $(DOCLIST_BUILD)
	$(CXX) -c $(SHIM_CXXFLAGS) $< -o $@

$(DOCLIST_DEF): $(DOCLIST_DIR)/Exports.def $(DOCLIST_OBJ) scripts/gen_coredll_def.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(DOCLIST_VENEERS_S) \
		$(NM) $(CXXFILT) $(DOCLIST_DIR)/Exports.def $(DOCLIST_DEF) $(DOCLIST_OBJ)

$(DOCLIST_VENEERS_O): $(DOCLIST_DEF)
	$(CXX) -c $(DOCLIST_VENEERS_S) -o $@

$(OUT_DIR)/doclist.dll: $(DOCLIST_OBJ) $(DOCLIST_VENEERS_O) $(DOCLIST_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(DOCLIST_OBJ) $(DOCLIST_VENEERS_O) $(DOCLIST_DEF) -o $@ $(DOCLIST_LIBS)

test: tests/test_pe_image.cpp tests/test_host_platform.cpp $(PELAUNCHER_DIR)/pe_image.cpp $(PELAUNCHER_DIR)/pe_image.h common/wce_pe_patcher.h common/wce_pe_portable_types.h common/wce_host_platform.h
	@mkdir -p $(BUILD_DIR)
	$(HOST_CXX) -std=c++17 -O2 -Wall -Wextra -I$(PELAUNCHER_DIR) -Icommon tests/test_pe_image.cpp $(PELAUNCHER_DIR)/pe_image.cpp -o $(BUILD_DIR)/test_pe_image
	./$(BUILD_DIR)/test_pe_image
	$(HOST_CXX) -std=c++17 -O2 -Wall -Wextra -Icommon tests/test_host_platform.cpp -o $(BUILD_DIR)/test_host_platform
	./$(BUILD_DIR)/test_host_platform
	$(PYTHON3) -m unittest discover -s tests -p 'test_*.py' -v

clean:
	rm -rf $(BUILD_DIR) $(OUT_DIR)
