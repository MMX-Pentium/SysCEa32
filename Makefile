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

# Automatic header dependency tracking: -MMD writes a .d file next to every
# object and -MP adds phony targets for the headers it mentions, so a deleted
# header cannot break the next build. The generated .d files are included at
# the end of this Makefile.
DEPFLAGS := -MMD -MP

# --- pelauncher (GUI, CLI, Stub) ---
PELAUNCHER_DIR      := pelauncher/pelauncher
PELAUNCHER_CLI_DIR  := pelauncher/pelauncher_cli
PELAUNCHER_STUB_DIR := pelauncher/pelauncher_stub
PELAUNCHER_BUILD    := $(BUILD_DIR)/pelauncher_obj
PELAUNCHER_CXXFLAGS := -O2 -Wall -Wextra -fms-extensions -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0603 -I$(PELAUNCHER_DIR) -Icommon
PELAUNCHER_LIBS     := -lcomctl32 -lcomdlg32 -lshell32 -lntdll

PELAUNCHER_CORE_SRCS := \
	$(PELAUNCHER_DIR)/child_peb.cpp \
	$(PELAUNCHER_DIR)/cli_options.cpp \
	$(PELAUNCHER_DIR)/debug_trace.cpp \
	$(PELAUNCHER_DIR)/fixed_base_reserve.cpp \
	$(PELAUNCHER_DIR)/loader.cpp \
	$(PELAUNCHER_DIR)/logging.cpp \
	$(PELAUNCHER_DIR)/pe_diag.cpp \
	$(PELAUNCHER_DIR)/pe_image.cpp \
	$(PELAUNCHER_DIR)/pe_logging.cpp \
	$(PELAUNCHER_DIR)/state.cpp \
	$(PELAUNCHER_DIR)/util.cpp \
	$(PELAUNCHER_DIR)/wce_staging.cpp \
	$(PELAUNCHER_DIR)/wce_trampoline.cpp
PELAUNCHER_CORE_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_CORE_SRCS))

PELAUNCHER_UI_SRCS := \
	$(PELAUNCHER_DIR)/pelauncher.cpp \
	$(PELAUNCHER_DIR)/ui.cpp
PELAUNCHER_UI_OBJS := $(patsubst $(PELAUNCHER_DIR)/%.cpp,$(PELAUNCHER_BUILD)/%.o,$(PELAUNCHER_UI_SRCS))
PELAUNCHER_CLI_MAIN_OBJ := $(PELAUNCHER_BUILD)/pelauncher_cli_main.o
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

# --- WCECL shim DLLs (commctrl / commdlg / doclist / aygshell / gx / ws2 /
#     winsock / toolhelp / wceshc / wceiphlp / wceinet / ceshell / cellcore /
#     wceshlw / wce32 / wceoleau / wceurl) ---
SHIM_CXXFLAGS      := -O2 -Wall -Wextra -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -D_WIN32_WINNT=0x0603 -fms-extensions -Icommon
COMMCTRL_CXXFLAGS  := -O2 -Wall -Wextra -DUNICODE -D_UNICODE -DWIN32 -DNDEBUG -D_WIN32_WINNT=0x0603 -fms-extensions -Icommon
COMMCTRL_LIBS      := -lkernel32 -luser32 -lgdi32 -lcomctl32

# Template generating the compile rule for one shim translation unit:
#   DEFINE_SHIM_OBJ(<source dir>, <object dir stem>, <source file>, <flags>)
# produces build/<object dir stem>/<source file>.o.
define DEFINE_SHIM_OBJ
$(BUILD_DIR)/$(2)/$(3:.cpp=.o): $(1)/$(3)
	@mkdir -p $(BUILD_DIR)/$(2)
	$(CXX) -c $(4) $(DEPFLAGS) $$< -o $$@
endef

# Template generating the .def / veneer / DLL rules shared by every shim:
#   DEFINE_SHIM_DLL(<dll stem>, <def stem>, <veneer stem>, <def source dir>,
#                   <input .def file>, <shim object path>, <link libraries>)
# produces build/<def stem>_armnt.def, build/<veneer stem>_a32_veneers.{S,o}
# and dist/<dll stem>.dll.
define DEFINE_SHIM_DLL
$(BUILD_DIR)/$(2)_armnt.def: $(4)/$(5) $(6) scripts/gen_coredll_def.py scripts/pe_utils.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(BUILD_DIR)/$(3)_a32_veneers.S \
		$(NM) $(CXXFILT) $(4)/$(5) $$@ $(6)

$(BUILD_DIR)/$(3)_a32_veneers.o: $(BUILD_DIR)/$(2)_armnt.def
	$(CXX) -c $(BUILD_DIR)/$(3)_a32_veneers.S -o $$@

$(OUT_DIR)/$(1).dll: $(6) $(BUILD_DIR)/$(3)_a32_veneers.o $(BUILD_DIR)/$(2)_armnt.def
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(6) $(BUILD_DIR)/$(3)_a32_veneers.o $(BUILD_DIR)/$(2)_armnt.def -o $$@ $(7)

SHIM_DLL_TARGETS += $(OUT_DIR)/$(1).dll
endef

SHIM_DLL_TARGETS :=

# Object rules (winsock.dll intentionally reuses build/ws2_obj/ws2_dll.o).
COMMCTRL_SRCS := commctrl_dll.cpp commctrl_cmdbar.cpp commctrl_dpa_dsa.cpp commctrl_mru.cpp
COMMCTRL_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/commctrl_obj/%.o,$(COMMCTRL_SRCS))
$(foreach s,$(COMMCTRL_SRCS),$(eval $(call DEFINE_SHIM_OBJ,wcecl/COMMCTRL,commctrl_obj,$(s),$(COMMCTRL_CXXFLAGS))))

AYGSHELL_SRCS := aygshell_dll.cpp aygshell_menubar.cpp aygshell_image.cpp aygshell_window.cpp
AYGSHELL_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/aygshell_obj/%.o,$(AYGSHELL_SRCS))
$(foreach s,$(AYGSHELL_SRCS),$(eval $(call DEFINE_SHIM_OBJ,wcecl/AYGSHELL,aygshell_obj,$(s),$(SHIM_CXXFLAGS))))

$(eval $(call DEFINE_SHIM_OBJ,wcecl/COMMDLG,commdlg_obj,commdlg_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/DOCLIST,doclist_obj,doclist_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/GX,gx_obj,gx_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/WS2,ws2_obj,ws2_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/TOOLHELP,toolhelp_obj,toolhelp_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/SHCORE,shcore_obj,shcore_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/IPHLPAPI,iphlpapi_obj,iphlpapi_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/WININET,wininet_obj,wininet_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/CESHELL,ceshell_obj,ceshell_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/CELLCORE,cellcore_obj,cellcore_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/SHLWAPI,shlwapi_obj,shlwapi_dll.cpp,$(SHIM_CXXFLAGS)))
OLE32_SRCS := ole32_dll.cpp ole32_imaging.cpp
OLE32_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/ole32_obj/%.o,$(OLE32_SRCS))
$(foreach s,$(OLE32_SRCS),$(eval $(call DEFINE_SHIM_OBJ,wcecl/OLE32,ole32_obj,$(s),$(SHIM_CXXFLAGS))))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/OLEAUT32,oleaut32_obj,oleaut32_dll.cpp,$(SHIM_CXXFLAGS)))
$(eval $(call DEFINE_SHIM_OBJ,wcecl/URLMON,urlmon_obj,urlmon_dll.cpp,$(SHIM_CXXFLAGS)))

# .def / veneer / DLL rules, in dist/ target order.
$(eval $(call DEFINE_SHIM_DLL,commctrl,commctrl,commctrl,wcecl/COMMCTRL,Exports.def,$(COMMCTRL_OBJS),$(COMMCTRL_LIBS)))
$(eval $(call DEFINE_SHIM_DLL,commdlg,commdlg,commdlg,wcecl/COMMDLG,Exports.def,$(BUILD_DIR)/commdlg_obj/commdlg_dll.o,-lkernel32 -lcomdlg32))
$(eval $(call DEFINE_SHIM_DLL,doclist,doclist,doclist,wcecl/DOCLIST,Exports.def,$(BUILD_DIR)/doclist_obj/doclist_dll.o,-lkernel32 -luser32 -lcomctl32))
$(eval $(call DEFINE_SHIM_DLL,aygshell,aygshell,aygshell,wcecl/AYGSHELL,Exports.def,$(AYGSHELL_OBJS),-lkernel32 -luser32 -lgdi32 -lcomctl32 -lshlwapi))
$(eval $(call DEFINE_SHIM_DLL,gx,gx,gx,wcecl/GX,Exports.def,$(BUILD_DIR)/gx_obj/gx_dll.o,-lkernel32 -luser32 -lgdi32))
$(eval $(call DEFINE_SHIM_DLL,ws2,ws2,ws2,wcecl/WS2,ws2_Exports.def,$(BUILD_DIR)/ws2_obj/ws2_dll.o,-lkernel32 -lws2_32 -luser32))
$(eval $(call DEFINE_SHIM_DLL,winsock,winsock,winsock,wcecl/WS2,winsock_Exports.def,$(BUILD_DIR)/ws2_obj/ws2_dll.o,-lkernel32 -lws2_32 -luser32))
$(eval $(call DEFINE_SHIM_DLL,toolhelp,toolhelp,toolhelp,wcecl/TOOLHELP,Exports.def,$(BUILD_DIR)/toolhelp_obj/toolhelp_dll.o,-lkernel32))
$(eval $(call DEFINE_SHIM_DLL,wceshc,wceshc,wceshc,wcecl/SHCORE,Exports.def,$(BUILD_DIR)/shcore_obj/shcore_dll.o,-lkernel32 -luser32 -lgdi32 -ladvapi32))
$(eval $(call DEFINE_SHIM_DLL,wceiphlp,wceiphlp,wceiphlp,wcecl/IPHLPAPI,Exports.def,$(BUILD_DIR)/iphlpapi_obj/iphlpapi_dll.o,-lkernel32))
$(eval $(call DEFINE_SHIM_DLL,wceinet,wceinet,wceinet,wcecl/WININET,Exports.def,$(BUILD_DIR)/wininet_obj/wininet_dll.o,-lkernel32))
$(eval $(call DEFINE_SHIM_DLL,ceshell,ceshell,ceshell,wcecl/CESHELL,Exports.def,$(BUILD_DIR)/ceshell_obj/ceshell_dll.o,-lkernel32 -luser32 -lgdi32 -ladvapi32))
$(eval $(call DEFINE_SHIM_DLL,cellcore,cellcore,cellcore,wcecl/CELLCORE,Exports.def,$(BUILD_DIR)/cellcore_obj/cellcore_dll.o,-lkernel32 -luser32))
$(eval $(call DEFINE_SHIM_DLL,wceshlw,wceshlw,wceshlw,wcecl/SHLWAPI,Exports.def,$(BUILD_DIR)/shlwapi_obj/shlwapi_dll.o,-lkernel32))
$(eval $(call DEFINE_SHIM_DLL,wce32,wce32,wce32,wcecl/OLE32,Exports.def,$(OLE32_OBJS),-lkernel32 -lgdi32))
$(eval $(call DEFINE_SHIM_DLL,wceoleau,wceoleau,wceoleau,wcecl/OLEAUT32,Exports.def,$(BUILD_DIR)/oleaut32_obj/oleaut32_dll.o,-lkernel32))
$(eval $(call DEFINE_SHIM_DLL,wceurl,wceurl,wceurl,wcecl/URLMON,Exports.def,$(BUILD_DIR)/urlmon_obj/urlmon_dll.o,-lkernel32))

TARGETS := \
	$(OUT_DIR)/COREDLL.dll \
	$(SHIM_DLL_TARGETS) \
	$(OUT_DIR)/pelauncher_stub.exe \
	$(OUT_DIR)/pelauncher.exe \
	$(OUT_DIR)/pelauncher_cli.exe

.DEFAULT_GOAL := all
.PHONY: all clean test

all: $(TARGETS)

# --- pelauncher_stub.exe ---
# Windows ARMNT kernel mandates IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x40).
# ImageBase=0x10000000 keeps ASLR placement well above WinCE's fixed 0x00010000.
$(PELAUNCHER_STUB_RES): $(PELAUNCHER_STUB_DIR)/stub.rc $(PELAUNCHER_STUB_MANIFEST)
	@mkdir -p $(BUILD_DIR)
	$(WINDRES) -I$(PELAUNCHER_STUB_DIR) $< -O coff -o $@

# WinCE apps such as jbpianoplus.exe request up to 4MB of stack reserve and
# allocate large frames (e.g. 192KB) without _chkstk. Because Windows cannot
# invoke user-mode VEH when SP itself has already jumped into MEM_RESERVE,
# reserve 4MB and initially commit 512KB here.
$(OUT_DIR)/pelauncher_stub.exe: $(PELAUNCHER_STUB_DIR)/main.cpp $(PELAUNCHER_STUB_RES)
	@mkdir -p $(OUT_DIR)
	$(CXX) $(PELAUNCHER_CXXFLAGS) -mwindows -municode $< $(PELAUNCHER_STUB_RES) -o $@ $(LDFLAGS) \
		-Wl,--image-base,0x10000000 -Xlinker --stack -Xlinker 0x400000,0x80000

$(PELAUNCHER_BUILD)/%.o: $(PELAUNCHER_DIR)/%.cpp
	@mkdir -p $(PELAUNCHER_BUILD)
	$(CXX) -c $(PELAUNCHER_CXXFLAGS) $(DEPFLAGS) $< -o $@

# Separate object so its .d file never collides with the GUI pelauncher.o.
$(PELAUNCHER_CLI_MAIN_OBJ): $(PELAUNCHER_CLI_DIR)/main.cpp
	@mkdir -p $(PELAUNCHER_BUILD)
	$(CXX) -c $(PELAUNCHER_CXXFLAGS) $(DEPFLAGS) $< -o $@

$(PELAUNCHER_RES): $(PELAUNCHER_DIR)/pelauncher.rc $(PELAUNCHER_DIR)/resource.h \
		$(PELAUNCHER_DIR)/pelauncher.ico $(PELAUNCHER_DIR)/small.ico $(PELAUNCHER_MANIFEST)
	@mkdir -p $(BUILD_DIR)
	$(WINDRES) -I$(PELAUNCHER_DIR) $< -O coff -o $@

$(OUT_DIR)/pelauncher.exe: $(PELAUNCHER_UI_OBJS) $(PELAUNCHER_CORE_OBJS) $(PELAUNCHER_RES)
	@mkdir -p $(OUT_DIR)
	$(CXX) -mwindows -municode $^ -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

$(OUT_DIR)/pelauncher_cli.exe: $(PELAUNCHER_CLI_MAIN_OBJ) $(PELAUNCHER_CORE_OBJS)
	@mkdir -p $(OUT_DIR)
	$(CXX) -mconsole $^ -o $@ $(LDFLAGS) $(PELAUNCHER_LIBS)

# --- COREDLL.dll ---
$(COREDLL_BUILD)/%.o: $(COREDLL_DIR)/%.cpp
	@mkdir -p $(COREDLL_BUILD)
	$(CXX) -c $(COREDLL_CXXFLAGS) $(DEPFLAGS) $< -o $@

$(COREDLL_DEF): $(COREDLL_DIR)/Exports.def $(COREDLL_OBJS) scripts/gen_coredll_def.py scripts/pe_utils.py
	@mkdir -p $(BUILD_DIR)
	$(PYTHON3) scripts/gen_coredll_def.py --a32-veneers $(COREDLL_VENEERS_S) \
		$(NM) $(CXXFILT) $(COREDLL_DIR)/Exports.def $(COREDLL_DEF) $(COREDLL_OBJS)

$(COREDLL_VENEERS_O): $(COREDLL_DEF)
	$(CXX) -c $(COREDLL_VENEERS_S) -o $@

$(OUT_DIR)/COREDLL.dll: $(COREDLL_OBJS) $(COREDLL_VENEERS_O) $(COREDLL_DEF)
	@mkdir -p $(OUT_DIR)
	$(CXX) -shared -static $(COREDLL_OBJS) $(COREDLL_VENEERS_O) $(COREDLL_DEF) -o $@ $(COREDLL_LIBS)

# --- host unit tests ---
TEST_PE_IMAGE_BIN          := $(BUILD_DIR)/test_pe_image
TEST_HOST_PLATFORM_BIN     := $(BUILD_DIR)/test_host_platform
TEST_FIXED_BASE_RESERVE_BIN := $(BUILD_DIR)/test_fixed_base_reserve

$(TEST_PE_IMAGE_BIN): tests/test_pe_image.cpp $(PELAUNCHER_DIR)/pe_image.cpp \
		$(PELAUNCHER_DIR)/pe_image.h common/wce_pe_patcher.h common/wce_pe_portable_types.h
	@mkdir -p $(BUILD_DIR)
	$(HOST_CXX) -std=c++17 -O2 -Wall -Wextra -I$(PELAUNCHER_DIR) -Icommon \
		tests/test_pe_image.cpp $(PELAUNCHER_DIR)/pe_image.cpp -o $@

$(TEST_HOST_PLATFORM_BIN): tests/test_host_platform.cpp common/wce_host_platform.h
	@mkdir -p $(BUILD_DIR)
	$(HOST_CXX) -std=c++17 -O2 -Wall -Wextra -Icommon tests/test_host_platform.cpp -o $@

$(TEST_FIXED_BASE_RESERVE_BIN): tests/test_fixed_base_reserve.cpp $(PELAUNCHER_DIR)/fixed_base_reserve.h
	@mkdir -p $(BUILD_DIR)
	$(HOST_CXX) -std=c++17 -O2 -Wall -Wextra -I$(PELAUNCHER_DIR) tests/test_fixed_base_reserve.cpp -o $@

test: $(TEST_PE_IMAGE_BIN) $(TEST_HOST_PLATFORM_BIN) $(TEST_FIXED_BASE_RESERVE_BIN)
	./$(TEST_PE_IMAGE_BIN)
	./$(TEST_HOST_PLATFORM_BIN)
	./$(TEST_FIXED_BASE_RESERVE_BIN)
	$(PYTHON3) -m unittest discover -s tests -p 'test_*.py' -v

clean:
	rm -rf $(BUILD_DIR) $(OUT_DIR)

# Auto-generated header dependencies from -MMD -MP. Missing .d files (fresh
# tree, first build after clean) are ignored by -include.
-include $(wildcard $(BUILD_DIR)/*.d $(BUILD_DIR)/*/*.d $(BUILD_DIR)/*/*/*.d)
